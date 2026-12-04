package bundle

import (
	"encoding/json"
	"errors"
	"fmt"

	"mydocker/internal/outputquota"
)

// OutputQuotaSchemaVersion binds the encoded spool budget and complete fixed
// policy while preserving every earlier bundle's nil wire representation.
const OutputQuotaSchemaVersion uint32 = 5

// bindOutputQuota resolves the canonical copied Attempt limit after all other
// bundle features; it performs no output allocation or execution.
func (bundle *Bundle) bindOutputQuota() error {
	if bundle.Limits.OutputSpoolLimitBytes == nil {
		return nil
	}
	policy, err := outputquota.Resolve(*bundle.Limits.OutputSpoolLimitBytes)
	if err != nil {
		return err
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		return err
	}
	bundle.SchemaVersion = OutputQuotaSchemaVersion
	bundle.EffectiveOutputQuota = &policy
	bundle.OutputQuotaSHA256 = digest
	return nil
}

// outputQuotaBase projects only the additive v5 policy away for the existing
// security/view/workspace validators. It never computes a publication checksum.
func (bundle Bundle) outputQuotaBase() Bundle {
	if bundle.SchemaVersion != OutputQuotaSchemaVersion {
		return bundle
	}
	bundle.SchemaVersion = SchemaVersion
	if bundle.Process.Security != nil {
		bundle.SchemaVersion = RestrictedSchemaVersion
	}
	if bundle.RootfsView != nil {
		bundle.SchemaVersion = RootfsViewSchemaVersion
	}
	if bundle.Workspace != nil {
		bundle.SchemaVersion = WorkspaceSchemaVersion
	}
	return bundle
}

// validateOutputQuota binds numeric intent, every fixed setting and digest;
// historical bundle versions cannot silently carry unenforced new limits.
func (bundle Bundle) validateOutputQuota() error {
	if bundle.SchemaVersion == WallTimeSchemaVersion {
		return bundle.wallTimeBase().validateOutputQuota()
	}
	if bundle.SchemaVersion != OutputQuotaSchemaVersion {
		if bundle.Limits.OutputSpoolLimitBytes != nil || bundle.EffectiveOutputQuota != nil || bundle.OutputQuotaSHA256 != "" {
			return errors.New("bundle before v5 forbids output quota")
		}
		return nil
	}
	if bundle.Limits.OutputSpoolLimitBytes == nil || bundle.EffectiveOutputQuota == nil {
		return errors.New("bundle v5 requires explicit and effective output quota")
	}
	want, err := outputquota.Resolve(*bundle.Limits.OutputSpoolLimitBytes)
	if err != nil {
		return err
	}
	if *bundle.EffectiveOutputQuota != want {
		return errors.New("bundle output quota differs from copied Attempt limit")
	}
	digest, err := want.EvidenceDigest()
	if err != nil {
		return err
	}
	if bundle.OutputQuotaSHA256 != digest {
		return errors.New("bundle output quota digest differs")
	}
	return nil
}

// validateOutputQuotaVocabulary rejects raw historical additions including
// null and validates the complete v5 policy before field defaults are trusted.
func validateOutputQuotaVocabulary(raw map[string]json.RawMessage, bundle Bundle) error {
	if bundle.SchemaVersion != OutputQuotaSchemaVersion {
		for _, field := range []string{"effective_output_quota", "output_quota_sha256"} {
			if _, present := raw[field]; present {
				return fmt.Errorf("bundle before v5 forbids %s, including null", field)
			}
		}
		var limits map[string]json.RawMessage
		if err := json.Unmarshal(raw["limits"], &limits); err != nil {
			return err
		}
		if _, present := limits["output_spool_limit_bytes"]; present {
			return errors.New("bundle before v5 forbids output_spool_limit_bytes")
		}
		return nil
	}
	if err := bundle.validateOutputQuota(); err != nil {
		return err
	}
	return outputquota.ValidatePolicyJSON(raw["effective_output_quota"], *bundle.EffectiveOutputQuota)
}
