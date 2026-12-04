package shim

import (
	"errors"
	"mydocker/internal/storagepolicy"
)

// BindRuntimeExecutorStorage copies the original Sandbox-derived Attempt
// policy after Executor binding and before final wrapper evidence. It performs
// no quota or seccomp effect and refuses to replace any existing storage input.
func BindRuntimeExecutorStorage(config RuntimeConfig, policy storagepolicy.Policy) (RuntimeConfig, error) {
	if config.SchemaVersion != ExecutorRuntimeConfigVersion || config.Executor == nil || config.Storage != nil || config.StoragePolicySHA256 != "" {
		return RuntimeConfig{}, errors.New("storage requires a fresh bound Executor config")
	}
	if err := config.validateExecutor(); err != nil {
		return RuntimeConfig{}, err
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		return RuntimeConfig{}, err
	}
	config.Storage = storagepolicy.ClonePolicy(&policy)
	config.StoragePolicySHA256 = digest
	if err := config.validateExecutor(); err != nil {
		return RuntimeConfig{}, err
	}
	return config, nil
}

// validateExecutorStorage joins all effective semantics and exact digest; nil
// remains metadata omission, never evidence that an actual actor may run without
// quota. The actual birth/finalization boundary separately requires the policy.
func validateExecutorStorage(policy *storagepolicy.Policy, digest string, bound bool) error {
	if policy == nil {
		if digest != "" {
			return errors.New("storage digest lacks effective policy")
		}
		return nil
	}
	if !bound || policy.Scope != storagepolicy.AttemptUpperWork {
		return errors.New("Attempt storage requires a bound Executor")
	}
	expected, err := policy.EvidenceDigest()
	if err != nil {
		return err
	}
	if expected != digest {
		return errors.New("Executor storage policy digest differs")
	}
	return nil
}
