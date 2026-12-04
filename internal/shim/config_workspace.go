package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"mydocker/internal/ownership"
)

// BindRuntimeWorkspace freezes the shared lease after security and optional
// rootfs-view binding. Nil preserves historical bytes; a retained lease cannot
// be rebound, removed or silently supplied with another image identity.
func BindRuntimeWorkspace(config RuntimeConfig, binding *ownership.WorkspaceAttachmentBinding, imageDigest string) (RuntimeConfig, error) {
	if config.Workspace != nil || config.WorkspaceBindingSHA256 != "" || config.WorkspaceImageDigest != "" || config.SchemaVersion == WorkspaceRuntimeConfigVersion {
		return RuntimeConfig{}, errors.New("runtime workspace requires an unbound lease intent")
	}
	if err := config.validateSecurity(); err != nil {
		return RuntimeConfig{}, err
	}
	if err := config.validateRootfsView(); err != nil {
		return RuntimeConfig{}, err
	}
	if binding == nil {
		if imageDigest != "" {
			return RuntimeConfig{}, errors.New("runtime without workspace cannot carry workspace image evidence")
		}
		return config, nil
	}
	if config.Mode != ModeInit || config.Process.Security == nil || (config.SchemaVersion != RestrictedRuntimeConfigVersion && config.SchemaVersion != RootfsViewRuntimeConfigVersion) {
		return RuntimeConfig{}, errors.New("runtime workspace requires restricted init security")
	}
	if err := binding.ValidateFor(config.Owner, config.SandboxID, config.AttemptID, imageDigest, config.Process); err != nil {
		return RuntimeConfig{}, err
	}
	digest, err := binding.EvidenceDigest()
	if err != nil {
		return RuntimeConfig{}, err
	}
	config.Workspace = binding.Clone()
	config.WorkspaceBindingSHA256 = digest
	config.WorkspaceImageDigest = imageDigest
	config.SchemaVersion = WorkspaceRuntimeConfigVersion
	if err := config.validateWorkspace(); err != nil {
		return RuntimeConfig{}, err
	}
	return config, nil
}

// validateWorkspace ties the immutable v4 lease to every surrounding launch
// identity and, when supplied, the same image used by the independent mount view.
func (config RuntimeConfig) validateWorkspace() error {
	if config.SchemaVersion != WorkspaceRuntimeConfigVersion {
		if config.Workspace != nil || config.WorkspaceBindingSHA256 != "" || config.WorkspaceImageDigest != "" {
			return errors.New("runtime config before v4 cannot contain workspace binding")
		}
		return nil
	}
	if config.Mode != ModeInit || config.Workspace == nil {
		return errors.New("runtime config v4 requires init and complete workspace binding")
	}
	if err := config.Workspace.ValidateFor(config.Owner, config.SandboxID, config.AttemptID, config.WorkspaceImageDigest, config.Process); err != nil {
		return err
	}
	if config.Workspace.ContainerID != config.ContainerID {
		return errors.New("runtime workspace container differs from init")
	}
	if config.RootfsView != nil && config.RootfsViewImageDigest != config.WorkspaceImageDigest {
		return errors.New("runtime workspace and rootfs view use different images")
	}
	digest, err := config.Workspace.EvidenceDigest()
	if err != nil {
		return err
	}
	if config.WorkspaceBindingSHA256 != digest {
		return errors.New("runtime workspace binding digest does not match")
	}
	return nil
}

// validateRuntimeWorkspaceVocabulary rejects new fields in all older versions
// and raw partial/null optional v4 views before typed decoding could hide them.
func validateRuntimeWorkspaceVocabulary(fields map[string]json.RawMessage, version uint32) error {
	if version != WorkspaceRuntimeConfigVersion {
		for _, field := range []string{"workspace", "workspace_binding_sha256", "workspace_image_digest"} {
			if _, present := fields[field]; present {
				return fmt.Errorf("runtime config before v4 forbids %s, including null", field)
			}
		}
		return nil
	}
	view, present := fields["rootfs_view"]
	if present && bytes.Equal(bytes.TrimSpace(view), []byte("null")) {
		return errors.New("workspace runtime config cannot contain a null rootfs view")
	}
	if !present {
		for _, field := range []string{"effective_rootfs_view", "rootfs_view_sha256", "rootfs_view_image_digest"} {
			if _, present := fields[field]; present {
				return fmt.Errorf("workspace runtime config without view forbids %s, including null", field)
			}
		}
	}
	return nil
}
