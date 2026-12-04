package shim

import (
	"encoding/json"
	"errors"
	"fmt"

	"mydocker/internal/outputquota"
	"mydocker/internal/strictjson"
)

// OutputQuotaRuntimeConfigVersion adds independent immutable encoded-spool
// policy. Nil output limits retain the original v1-v4 config bytes and digest.
const OutputQuotaRuntimeConfigVersion uint32 = 5

// BindRuntimeOutputQuota freezes copied Attempt intent after optional security,
// rootfs view and Workspace binding, without allocating or starting a spool.
func BindRuntimeOutputQuota(config RuntimeConfig, limitBytes *int64) (RuntimeConfig, error) {
	if config.SchemaVersion == WallTimeRuntimeConfigVersion || config.WallTimeLimitMilliseconds != nil || config.EffectiveWallTime != nil || config.WallTimeSHA256 != "" || config.SchemaVersion == OutputQuotaRuntimeConfigVersion || config.OutputSpoolLimitBytes != nil || config.EffectiveOutputQuota != nil || config.OutputQuotaSHA256 != "" {
		return RuntimeConfig{}, errors.New("runtime output quota requires new unbound intent")
	}
	if err := config.validateSecurity(); err != nil {
		return RuntimeConfig{}, err
	}
	if err := config.validateRootfsView(); err != nil {
		return RuntimeConfig{}, err
	}
	if err := config.validateWorkspace(); err != nil {
		return RuntimeConfig{}, err
	}
	if limitBytes == nil {
		return config, nil
	}
	if config.Mode != ModeInit {
		return RuntimeConfig{}, errors.New("only Attempt init can bind output quota")
	}
	policy, err := outputquota.Resolve(*limitBytes)
	if err != nil {
		return RuntimeConfig{}, err
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		return RuntimeConfig{}, err
	}
	limit := *limitBytes
	config.OutputSpoolLimitBytes = &limit
	config.EffectiveOutputQuota = &policy
	config.OutputQuotaSHA256 = digest
	config.SchemaVersion = OutputQuotaRuntimeConfigVersion
	return config, nil
}

// outputQuotaBase removes only v5 output fields when delegating historical
// validation; the original config remains the object hashed for launch evidence.
func (config RuntimeConfig) outputQuotaBase() RuntimeConfig {
	if config.SchemaVersion != OutputQuotaRuntimeConfigVersion {
		return config
	}
	config.SchemaVersion = SchemaVersion
	if config.Process.Security != nil {
		config.SchemaVersion = RestrictedRuntimeConfigVersion
	}
	if config.RootfsView != nil {
		config.SchemaVersion = RootfsViewRuntimeConfigVersion
	}
	if config.Workspace != nil {
		config.SchemaVersion = WorkspaceRuntimeConfigVersion
	}
	config.OutputSpoolLimitBytes = nil
	config.EffectiveOutputQuota = nil
	config.OutputQuotaSHA256 = ""
	return config
}

// validateOutputQuota binds complete fixed settings to explicit numeric intent,
// never accepting a digest alone or reinterpreting an older launch document.
func (config RuntimeConfig) validateOutputQuota() error {
	if config.SchemaVersion != OutputQuotaRuntimeConfigVersion {
		if config.OutputSpoolLimitBytes != nil || config.EffectiveOutputQuota != nil || config.OutputQuotaSHA256 != "" {
			return errors.New("runtime config before v5 forbids output quota")
		}
		return nil
	}
	if config.Mode != ModeInit || config.OutputSpoolLimitBytes == nil || config.EffectiveOutputQuota == nil {
		return errors.New("runtime config v5 requires init and explicit complete output quota")
	}
	want, err := outputquota.Resolve(*config.OutputSpoolLimitBytes)
	if err != nil {
		return err
	}
	if *config.EffectiveOutputQuota != want {
		return errors.New("runtime output quota differs from copied Attempt limit")
	}
	digest, err := want.EvidenceDigest()
	if err != nil {
		return err
	}
	if config.OutputQuotaSHA256 != digest {
		return errors.New("runtime output quota digest differs")
	}
	return nil
}

// validateRuntimeOutputQuotaVocabulary rejects even null new fields in old
// versions and defers full v5 policy validation to the typed/raw joint reader.
func validateRuntimeOutputQuotaVocabulary(fields map[string]json.RawMessage, version uint32) error {
	if version == OutputQuotaRuntimeConfigVersion {
		return nil
	}
	for _, field := range []string{"output_spool_limit_bytes", "effective_output_quota", "output_quota_sha256"} {
		if _, present := fields[field]; present {
			return fmt.Errorf("runtime config before v5 forbids %s, including null", field)
		}
	}
	return nil
}

// validateRuntimeOutputQuotaBaseVocabulary checks all canonical v5 policy fields
// and reuses strict historical raw validators without changing original bytes.
func validateRuntimeOutputQuotaBaseVocabulary(payload []byte, fields map[string]json.RawMessage) error {
	var config RuntimeConfig
	if err := strictjson.Decode(payload, &config); err != nil {
		return err
	}
	if err := config.validateOutputQuota(); err != nil {
		return err
	}
	if err := outputquota.ValidatePolicyJSON(fields["effective_output_quota"], *config.EffectiveOutputQuota); err != nil {
		return err
	}
	base := config.outputQuotaBase()
	version, err := json.Marshal(base.SchemaVersion)
	if err != nil {
		return err
	}
	fields["schema_version"] = version
	for _, name := range []string{"output_spool_limit_bytes", "effective_output_quota", "output_quota_sha256"} {
		delete(fields, name)
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return validateRuntimeConfigVocabulary(encoded)
}
