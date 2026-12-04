package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"mydocker/internal/domain"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
)

// ExecutorRuntimeConfigVersion carries complete resolved external-E authority.
// Actor, AppArmor and private executable proofs bind this digest separately.
const ExecutorRuntimeConfigVersion uint32 = 8

// BindRuntimeExecutor is the final builder step after existing optional features.
// It copies authority, validates the full process and refuses retained rebinding.
// The launcher computes WrapperEvidence afterward; this binder neither invents
// that evidence nor substitutes for the final RuntimeConfig.Validate call.
func BindRuntimeExecutor(config RuntimeConfig, binding *domain.ExecutorBinding) (RuntimeConfig, error) {
	if config.SchemaVersion < SchemaVersion || config.SchemaVersion >= ExecutorRuntimeConfigVersion || config.Executor != nil || config.ExecutorBindingSHA256 != "" {
		return RuntimeConfig{}, errors.New("executor binding requires new unbound runtime intent")
	}
	if err := config.validateExecutorPredecessor(); err != nil {
		return RuntimeConfig{}, err
	}
	if binding == nil {
		if err := config.validateExecutor(); err != nil {
			return RuntimeConfig{}, err
		}
		return config, nil
	}
	config.Process = config.Process.Clone()
	config.Executor = binding.Clone()
	digest, err := config.Executor.EvidenceDigest()
	if err != nil {
		return RuntimeConfig{}, err
	}
	config.ExecutorBindingSHA256 = digest
	config.SchemaVersion = ExecutorRuntimeConfigVersion
	if err := config.validateExecutor(); err != nil {
		return RuntimeConfig{}, err
	}
	return config, nil
}

// validateExecutorPredecessor checks the declared old feature version before a
// builder advances it. Owner/path/final evidence validation stays at publication,
// consistent with the preceding binders and the real launch construction order.
func (config RuntimeConfig) validateExecutorPredecessor() error {
	if err := config.validateIO(); err != nil {
		return err
	}
	base := config.ioBase()
	if err := base.validateWallTime(); err != nil {
		return err
	}
	base = base.wallTimeBase()
	if err := base.validateOutputQuota(); err != nil {
		return err
	}
	base = base.outputQuotaBase()
	if err := base.validateSecurity(); err != nil {
		return err
	}
	if err := base.validateRootfsView(); err != nil {
		return err
	}
	return base.validateWorkspace()
}

// validateExecutor keeps old versions free of unresolved selectors and checks
// complete v8 authority against the actual immutable managed image/process.
func (config RuntimeConfig) validateExecutor() error {
	if err := validateExecutorStorage(config.Storage, config.StoragePolicySHA256, config.SchemaVersion == ExecutorRuntimeConfigVersion && config.Executor != nil); err != nil {
		return err
	}
	if config.SchemaVersion != ExecutorRuntimeConfigVersion {
		if config.Executor != nil || config.ExecutorBindingSHA256 != "" || config.Process.Executor != nil {
			return errors.New("runtime config before v8 forbids executor binding and selection")
		}
		return nil
	}
	if config.Mode != ModeInit || config.Executor == nil || config.RootfsView == nil || config.RootfsView.Profile != "private-devpts-v1" {
		return errors.New("executor runtime requires bound init and managed private image view")
	}
	if err := config.Executor.ValidateFor(config.RootfsViewImageDigest, config.Process); err != nil {
		return err
	}
	return config.InitSpec().validateExecutor()
}

// validateExecutor joins the immutable wrapper selector and complete authority;
// the wrapper must not infer executor mode from a selector without its binding.
func (spec InitSpec) validateExecutor() error {
	if err := validateExecutorStorage(spec.Storage, spec.StoragePolicySHA256, spec.Executor != nil); err != nil {
		return err
	}
	if spec.Executor == nil {
		if spec.ExecutorBindingSHA256 != "" || spec.Process.Executor != nil {
			return errors.New("init executor selection lacks complete binding")
		}
		return nil
	}
	if err := spec.Executor.ValidateFor(spec.Executor.ImageDigest, spec.Process); err != nil {
		return err
	}
	digest, err := spec.Executor.EvidenceDigest()
	if err != nil {
		return err
	}
	if digest != spec.ExecutorBindingSHA256 {
		return errors.New("init executor binding digest differs")
	}
	return nil
}

// executorBase projects only for previous pure validators. Deep-copying Process
// prevents the projection from erasing the original selector and its evidence.
func (config RuntimeConfig) executorBase() RuntimeConfig {
	if config.SchemaVersion != ExecutorRuntimeConfigVersion {
		return config
	}
	config.Storage = nil
	config.StoragePolicySHA256 = ""
	config.Executor = nil
	config.ExecutorBindingSHA256 = ""
	config.Process = config.Process.Clone()
	config.Process.Executor = nil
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
	if config.IO != nil {
		config.SchemaVersion = IORuntimeConfigVersion
	}
	return config
}

// validateRuntimeExecutorVocabulary rejects old raw presence including null,
// and preserves all unrelated raw fields when checking v8's older features.
func validateRuntimeExecutorVocabulary(payload []byte, fields map[string]json.RawMessage, version uint32) error {
	var process map[string]json.RawMessage
	if raw, present := fields["process"]; present {
		if err := strictjson.Decode(raw, &process); err != nil {
			return err
		}
	}
	if version != ExecutorRuntimeConfigVersion {
		for _, key := range []string{"executor", "executor_binding_sha256", "storage", "storage_policy_sha256"} {
			if _, found := fields[key]; found {
				return errors.New("runtime config before v8 forbids " + key)
			}
		}
		if _, found := process["executor"]; found {
			return errors.New("runtime config before v8 forbids process.executor")
		}
		return nil
	}
	for _, key := range []string{"storage", "storage_policy_sha256"} {
		if raw, ok := fields[key]; ok && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("Executor storage fields must not be null")
		}
	}
	var config RuntimeConfig
	if err := strictjson.Decode(payload, &config); err != nil {
		return err
	}
	if err := config.validateExecutor(); err != nil {
		return err
	}
	if config.Storage != nil {
		if err := storagepolicy.ValidatePolicyJSON(fields["storage"], *config.Storage); err != nil {
			return err
		}
	}
	delete(fields, "storage")
	delete(fields, "storage_policy_sha256")
	delete(fields, "executor")
	delete(fields, "executor_binding_sha256")
	delete(process, "executor")
	var err error
	fields["process"], err = json.Marshal(process)
	if err != nil {
		return err
	}
	fields["schema_version"], err = json.Marshal(config.executorBase().SchemaVersion)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return validateRuntimeConfigVocabulary(raw)
}
