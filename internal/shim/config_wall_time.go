package shim

import (
	"encoding/json"
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/strictjson"
	"mydocker/internal/walltime"
)

// WallTimeRuntimeConfigVersion adds independent immutable Attempt wall-time
// policy. Nil time limits retain the original v1-v5 config bytes and digest.
const WallTimeRuntimeConfigVersion uint32 = 6

// BindRuntimeWallTime freezes copied Attempt intent after optional security,
// rootfs view, Workspace and output binding, without starting a timer or process.
func BindRuntimeWallTime(config RuntimeConfig, limitMilliseconds *int64) (RuntimeConfig, error) {
	if config.SchemaVersion == WallTimeRuntimeConfigVersion || config.WallTimeLimitMilliseconds != nil || config.EffectiveWallTime != nil || config.WallTimeSHA256 != "" {
		return RuntimeConfig{}, errors.New("runtime wall time requires new unbound intent")
	}
	if err := config.validateOutputQuota(); err != nil {
		return RuntimeConfig{}, err
	}
	base := config.outputQuotaBase()
	if err := base.validateSecurity(); err != nil {
		return RuntimeConfig{}, err
	}
	if err := base.validateRootfsView(); err != nil {
		return RuntimeConfig{}, err
	}
	if err := base.validateWorkspace(); err != nil {
		return RuntimeConfig{}, err
	}
	if limitMilliseconds == nil {
		return config, nil
	}
	if config.Mode != ModeInit {
		return RuntimeConfig{}, errors.New("only Attempt init can bind wall time")
	}
	if err := domain.ValidateWallTimeProcess(limitMilliseconds, config.Process); err != nil {
		return RuntimeConfig{}, err
	}
	policy, err := walltime.Resolve(*limitMilliseconds)
	if err != nil {
		return RuntimeConfig{}, err
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		return RuntimeConfig{}, err
	}
	limit := *limitMilliseconds
	config.WallTimeLimitMilliseconds = &limit
	config.EffectiveWallTime = &policy
	config.WallTimeSHA256 = digest
	config.SchemaVersion = WallTimeRuntimeConfigVersion
	return config, nil
}

// wallTimeBase removes only v6 wall-time fields when delegating historical
// validation; the original config remains the object hashed for launch evidence.
func (config RuntimeConfig) wallTimeBase() RuntimeConfig {
	if config.SchemaVersion != WallTimeRuntimeConfigVersion {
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
	if config.OutputSpoolLimitBytes != nil {
		config.SchemaVersion = OutputQuotaRuntimeConfigVersion
	}
	config.WallTimeLimitMilliseconds = nil
	config.EffectiveWallTime = nil
	config.WallTimeSHA256 = ""
	return config
}

// validateWallTime binds complete fixed settings to explicit numeric intent,
// never accepting a digest alone or reinterpreting an older launch document.
func (config RuntimeConfig) validateWallTime() error {
	if err := domain.ValidateWallTimeProcess(config.WallTimeLimitMilliseconds, config.Process); err != nil {
		return err
	}
	if config.SchemaVersion != WallTimeRuntimeConfigVersion {
		if config.WallTimeLimitMilliseconds != nil || config.EffectiveWallTime != nil || config.WallTimeSHA256 != "" {
			return errors.New("runtime config before v6 forbids wall time")
		}
		return nil
	}
	if config.Mode != ModeInit || config.WallTimeLimitMilliseconds == nil || config.EffectiveWallTime == nil {
		return errors.New("runtime config v6 requires init and explicit complete wall time")
	}
	want, err := walltime.Resolve(*config.WallTimeLimitMilliseconds)
	if err != nil {
		return err
	}
	if *config.EffectiveWallTime != want {
		return errors.New("runtime wall time differs from copied Attempt limit")
	}
	digest, err := want.EvidenceDigest()
	if err != nil {
		return err
	}
	if config.WallTimeSHA256 != digest {
		return errors.New("runtime wall time digest differs")
	}
	return nil
}

// validateRuntimeWallTimeVocabulary rejects even null new fields in old
// versions and defers full v6 policy validation to the typed/raw joint reader.
func validateRuntimeWallTimeVocabulary(fields map[string]json.RawMessage, version uint32) error {
	if version == WallTimeRuntimeConfigVersion {
		return nil
	}
	for _, field := range []string{"wall_time_limit_ms", "effective_wall_time", "wall_time_sha256"} {
		if _, present := fields[field]; present {
			return fmt.Errorf("runtime config before v6 forbids %s, including null", field)
		}
	}
	return nil
}

// validateRuntimeWallTimeBaseVocabulary checks all canonical v6 policy fields
// and reuses strict historical raw validators without changing original bytes.
func validateRuntimeWallTimeBaseVocabulary(payload []byte, fields map[string]json.RawMessage) error {
	var config RuntimeConfig
	if err := strictjson.Decode(payload, &config); err != nil {
		return err
	}
	if err := config.validateWallTime(); err != nil {
		return err
	}
	if err := walltime.ValidatePolicyJSON(fields["effective_wall_time"], *config.EffectiveWallTime); err != nil {
		return err
	}
	base := config.wallTimeBase()
	version, err := json.Marshal(base.SchemaVersion)
	if err != nil {
		return err
	}
	fields["schema_version"] = version
	for _, name := range []string{"wall_time_limit_ms", "effective_wall_time", "wall_time_sha256"} {
		delete(fields, name)
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return validateRuntimeConfigVocabulary(encoded)
}
