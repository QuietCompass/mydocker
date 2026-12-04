package bundle

import (
	"encoding/json"
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/walltime"
)

// WallTimeSchemaVersion binds the Attempt execution budget and complete fixed
// policy while preserving every earlier bundle's nil wire representation.
const WallTimeSchemaVersion uint32 = 6

// bindWallTime resolves the canonical copied Attempt limit after all other
// bundle features; it performs no output allocation or execution.
func (bundle *Bundle) bindWallTime() error {
	if err := domain.ValidateWallTimeProcess(bundle.Limits.WallTimeLimitMilliseconds, bundle.Process); err != nil {
		return err
	}
	if bundle.Limits.WallTimeLimitMilliseconds == nil {
		return nil
	}
	policy, err := walltime.Resolve(*bundle.Limits.WallTimeLimitMilliseconds)
	if err != nil {
		return err
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		return err
	}
	bundle.SchemaVersion = WallTimeSchemaVersion
	bundle.EffectiveWallTime = &policy
	bundle.WallTimeSHA256 = digest
	return nil
}

// wallTimeBase projects only the additive v6 policy away for the existing
// security/view/workspace validators. It never computes a publication checksum.
func (bundle Bundle) wallTimeBase() Bundle {
	if bundle.SchemaVersion != WallTimeSchemaVersion {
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
	if bundle.Limits.OutputSpoolLimitBytes != nil {
		bundle.SchemaVersion = OutputQuotaSchemaVersion
	}
	bundle.Limits.WallTimeLimitMilliseconds = nil
	bundle.EffectiveWallTime = nil
	bundle.WallTimeSHA256 = ""
	return bundle
}

// validateWallTime binds numeric intent, every fixed setting and digest;
// historical bundle versions cannot silently carry unenforced new limits.
func (bundle Bundle) validateWallTime() error {
	if err := domain.ValidateWallTimeProcess(bundle.Limits.WallTimeLimitMilliseconds, bundle.Process); err != nil {
		return err
	}
	if bundle.SchemaVersion != WallTimeSchemaVersion {
		if bundle.Limits.WallTimeLimitMilliseconds != nil || bundle.EffectiveWallTime != nil || bundle.WallTimeSHA256 != "" {
			return errors.New("bundle before v6 forbids wall time")
		}
		return nil
	}
	if bundle.Limits.WallTimeLimitMilliseconds == nil || bundle.EffectiveWallTime == nil {
		return errors.New("bundle v6 requires explicit and effective wall time")
	}
	want, err := walltime.Resolve(*bundle.Limits.WallTimeLimitMilliseconds)
	if err != nil {
		return err
	}
	if *bundle.EffectiveWallTime != want {
		return errors.New("bundle wall time differs from copied Attempt limit")
	}
	digest, err := want.EvidenceDigest()
	if err != nil {
		return err
	}
	if bundle.WallTimeSHA256 != digest {
		return errors.New("bundle wall time digest differs")
	}
	return nil
}

// validateWallTimeVocabulary rejects raw historical additions including
// null and validates the complete v6 policy before field defaults are trusted.
func validateWallTimeVocabulary(raw map[string]json.RawMessage, bundle Bundle) error {
	if bundle.SchemaVersion != WallTimeSchemaVersion {
		for _, field := range []string{"effective_wall_time", "wall_time_sha256"} {
			if _, present := raw[field]; present {
				return fmt.Errorf("bundle before v6 forbids %s, including null", field)
			}
		}
		var limits map[string]json.RawMessage
		if err := json.Unmarshal(raw["limits"], &limits); err != nil {
			return err
		}
		if _, present := limits["wall_time_limit_ms"]; present {
			return errors.New("bundle before v6 forbids wall_time_limit_ms")
		}
		return nil
	}
	if err := bundle.validateWallTime(); err != nil {
		return err
	}
	return walltime.ValidatePolicyJSON(raw["effective_wall_time"], *bundle.EffectiveWallTime)
}
