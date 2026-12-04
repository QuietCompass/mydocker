package state

import (
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
	"reflect"
)

// validateContainerStorageOrigin binds each retained Attempt policy to the
// original immutable Sandbox specification. A valid standalone policy cannot
// replace or omit the Sandbox's budget during restore or a state transaction.
func validateContainerStorageOrigin(sandbox domain.Sandbox, spec domain.ContainerSpec) error {
	if sandbox.Spec.Resources.Limits.Storage == nil && spec.Limits.Storage == nil && sandbox.Spec.Resources.Limits.WorkspaceStorage == nil && spec.Limits.WorkspaceStorage == nil {
		return nil
	}
	expected, err := domain.ResolveResourceLimits(sandbox.Spec.Resources)
	if err != nil {
		return err
	}
	if spec.Process.Executor == nil || !reflect.DeepEqual(expected.Storage, spec.Limits.Storage) || !reflect.DeepEqual(expected.WorkspaceStorage, spec.Limits.WorkspaceStorage) {
		return fmt.Errorf("Attempt storage differs from original Sandbox: %w", ErrInvariantViolation)
	}
	return nil
}

// validateReplayStorage preserves opaque legacy responses while validating any
// real new storage slot, including complete false-valued effective semantics.
func validateReplayStorage(raw json.RawMessage) error {
	for _, item := range []struct {
		path  []string
		scope storagepolicy.Scope
	}{
		{[]string{"sandbox", "spec", "resources", "limits", "storage"}, ""},
		{[]string{"sandbox", "spec", "resources", "limits", "workspace_storage"}, ""},
		{[]string{"container_attempt", "container", "spec", "limits", "storage"}, storagepolicy.AttemptUpperWork},
		{[]string{"container_attempt", "container", "spec", "limits", "workspace_storage"}, storagepolicy.WorkspaceData},
		{[]string{"workspace", "workspace", "storage"}, storagepolicy.WorkspaceData},
		{[]string{"workspace", "storage"}, storagepolicy.WorkspaceData},
	} {
		values, err := ioWire(raw, item.path)
		if err != nil {
			return err
		}
		for _, value := range values {
			if item.scope != "" {
				var policy storagepolicy.Policy
				if err := strictjson.Decode(value, &policy); err != nil {
					return err
				}
				if err := storagepolicy.ValidatePolicyJSON(value, policy); err != nil {
					return err
				}
				if policy.Scope != item.scope {
					return fmt.Errorf("replay storage scope: %w", ErrInvalidRecord)
				}
			} else {
				var limits storagepolicy.Limits
				if err := strictjson.Decode(value, &limits); err != nil {
					return err
				}
				if err := storagepolicy.ValidateLimitsJSON(value, limits); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
