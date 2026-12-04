package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/strictjson"
)

// IORuntimeConfigVersion adds immutable I/O intent requiring a later rootfs-bound
// seal before Release. Old configs retain their original bytes and fingerprints.
const IORuntimeConfigVersion uint32 = 7

// BindRuntimeIO copies a new final policy binding without applying kernel limits
// or sealing a gate. Nil preserves old intent; already bound input is rejected.
func BindRuntimeIO(config RuntimeConfig, policy *domain.IOPolicy) (RuntimeConfig, error) {
	if config.SchemaVersion < SchemaVersion || config.SchemaVersion >= IORuntimeConfigVersion || config.IO != nil || config.IOPolicySHA256 != "" {
		return RuntimeConfig{}, errors.New("runtime I/O requires new unbound intent")
	}
	if err := config.validateWallTime(); err != nil {
		return RuntimeConfig{}, err
	}
	base := config.wallTimeBase()
	if err := base.validateOutputQuota(); err != nil {
		return RuntimeConfig{}, err
	}
	base = base.outputQuotaBase()
	if err := base.validateSecurity(); err != nil {
		return RuntimeConfig{}, err
	}
	if err := base.validateRootfsView(); err != nil {
		return RuntimeConfig{}, err
	}
	if err := base.validateWorkspace(); err != nil {
		return RuntimeConfig{}, err
	}
	if policy == nil {
		return config, nil
	}
	config.IO = policy.Clone()
	digest, err := policy.EvidenceDigest()
	if err != nil {
		return RuntimeConfig{}, err
	}
	config.IOPolicySHA256 = digest
	config.SchemaVersion = IORuntimeConfigVersion
	if err := config.validateIO(); err != nil {
		return RuntimeConfig{}, err
	}
	return config, nil
}

// ioBase removes only the additive v7 fields for older validators; its version
// is selected from original features, never used as a new publication or digest.
func (config RuntimeConfig) ioBase() RuntimeConfig {
	if config.SchemaVersion != IORuntimeConfigVersion {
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
	if config.WallTimeLimitMilliseconds != nil {
		config.SchemaVersion = WallTimeRuntimeConfigVersion
	}
	config.IO = nil
	config.IOPolicySHA256 = ""
	return config
}

// validateIO binds the exact copied policy and requires the managed private
// image view and restricted init; a digest never substitutes for complete intent.
func (config RuntimeConfig) validateIO() error {
	if config.SchemaVersion != IORuntimeConfigVersion {
		if config.IO != nil || config.IOPolicySHA256 != "" {
			return errors.New("runtime config before v7 forbids I/O intent")
		}
		return nil
	}
	if config.Mode != ModeInit || config.IO == nil || config.Process.Security == nil || config.Process.Security.Profile != "restricted-v1" || config.RootfsView == nil || config.RootfsView.Profile != "private-devpts-v1" {
		return errors.New("runtime I/O requires restricted init with managed private image view")
	}
	digest, err := config.IO.EvidenceDigest()
	if err != nil {
		return err
	}
	if config.IOPolicySHA256 != digest {
		return errors.New("runtime I/O policy digest differs")
	}
	return nil
}

// validateRuntimeIOVocabulary forbids new fields even when null in old configs,
// and projects only raw v7 I/O members away before historical vocabulary checks.
func validateRuntimeIOVocabulary(payload []byte, fields map[string]json.RawMessage, version uint32) error {
	if version != IORuntimeConfigVersion {
		for _, name := range []string{"io", "io_policy_sha256"} {
			if _, exists := fields[name]; exists {
				return fmt.Errorf("runtime config before v7 forbids %s", name)
			}
		}
		return nil
	}
	var config RuntimeConfig
	if err := strictjson.Decode(payload, &config); err != nil {
		return err
	}
	if err := config.validateIO(); err != nil {
		return err
	}
	projectedVersion, err := json.Marshal(config.ioBase().SchemaVersion)
	if err != nil {
		return err
	}
	fields["schema_version"] = projectedVersion
	delete(fields, "io")
	delete(fields, "io_policy_sha256")
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return validateRuntimeConfigVocabulary(raw)
}
