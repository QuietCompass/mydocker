package bundle

import (
	"encoding/json"
	"errors"
	"fmt"
)

// bindWorkspace freezes the shared lease projection after process and optional
// view resolution; no mutable acquisition journal or host path enters a bundle.
func (bundle *Bundle) bindWorkspace(input Input) error {
	if input.Workspace == nil {
		return nil
	}
	binding := input.Workspace
	if err := binding.ValidateFor(binding.Owner, binding.SandboxID, bundle.Owner.AttemptID, bundle.ImageDigest, bundle.Process); err != nil {
		return fmt.Errorf("validate bundle workspace: %w", err)
	}
	digest, err := binding.EvidenceDigest()
	if err != nil {
		return err
	}
	bundle.SchemaVersion = WorkspaceSchemaVersion
	bundle.Workspace = binding.Clone()
	bundle.WorkspaceBindingSHA256 = digest
	return nil
}

// validateWorkspace requires a complete v4 lease bound to the realized process
// and Attempt; callers separately compare its owner with their launch authority.
func (bundle Bundle) validateWorkspace() error {
	if bundle.SchemaVersion == WallTimeSchemaVersion {
		return bundle.wallTimeBase().validateWorkspace()
	}
	if bundle.SchemaVersion == OutputQuotaSchemaVersion {
		return bundle.outputQuotaBase().validateWorkspace()
	}
	if bundle.SchemaVersion != WorkspaceSchemaVersion {
		if bundle.Workspace != nil || bundle.WorkspaceBindingSHA256 != "" {
			return errors.New("bundle before v4 cannot contain workspace binding")
		}
		return nil
	}
	if bundle.Workspace == nil {
		return errors.New("bundle v4 requires immutable workspace binding")
	}
	binding := bundle.Workspace
	if err := binding.ValidateFor(binding.Owner, binding.SandboxID, bundle.Owner.AttemptID, bundle.ImageDigest, bundle.Process); err != nil {
		return err
	}
	digest, err := binding.EvidenceDigest()
	if err != nil {
		return err
	}
	if bundle.WorkspaceBindingSHA256 != digest {
		return errors.New("workspace binding digest does not match")
	}
	return nil
}

// validateWorkspaceVocabulary refuses even null workspace fields in historical
// bytes and forbids an omitted v4 view from concealing partial raw view fields.
func validateWorkspaceVocabulary(raw map[string]json.RawMessage, value Bundle) error {
	if value.SchemaVersion != WorkspaceSchemaVersion {
		for _, field := range []string{"workspace", "workspace_binding_sha256"} {
			if _, present := raw[field]; present {
				return fmt.Errorf("bundle before v4 forbids %s, including null", field)
			}
		}
	}
	if value.SchemaVersion == WorkspaceSchemaVersion && value.RootfsView == nil {
		for _, field := range []string{"rootfs_view", "effective_rootfs_view", "rootfs_view_sha256"} {
			if _, present := raw[field]; present {
				return fmt.Errorf("workspace bundle without view forbids %s, including null", field)
			}
		}
	}
	return nil
}
