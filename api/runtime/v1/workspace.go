package v1

import (
	"errors"
	"fmt"
)

// WorkspaceSpec fixes a persistent data resource's numeric non-root owner; host paths and mount policy are not public inputs.
type WorkspaceSpec struct {
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

// Workspace projects Sandbox-owned data independently of an Attempt's writable layer.
type Workspace struct {
	Storage    *WorkspaceStoragePolicy `json:"storage,omitempty"`
	ID         string                  `json:"id"`
	SandboxID  string                  `json:"sandbox_id"`
	Spec       WorkspaceSpec           `json:"spec"`
	Generation uint64                  `json:"generation"`
	Phase      string                  `json:"phase"`
}

// CreateWorkspaceRequest binds an immutable data resource to the Sandbox selected by the route.
type CreateWorkspaceRequest struct {
	SandboxID   string        `json:"-"`
	WorkspaceID string        `json:"workspace_id"`
	Spec        WorkspaceSpec `json:"spec"`
}

// GetWorkspaceRequest selects one globally unique Workspace without a mutation body.
type GetWorkspaceRequest struct {
	WorkspaceID string `json:"-"`
}

// DeleteWorkspaceRequest selects explicit data deletion under the caller's operation ID.
type DeleteWorkspaceRequest struct {
	WorkspaceID string `json:"-"`
}

// ListWorkspacesRequest selects a deterministic collection within one Sandbox.
type ListWorkspacesRequest struct {
	SandboxID string `json:"-"`
}

// WorkspaceResponse contains only public data; source identities, receipts and cleanup authority remain private.
type WorkspaceResponse struct {
	Workspace Workspace  `json:"workspace"`
	Operation *Operation `json:"operation,omitempty"`
}

// WorkspaceListResponse contains the immutable read projection ordered by Workspace ID.
type WorkspaceListResponse struct {
	Workspaces []Workspace `json:"workspaces"`
}

// WorkspaceAttachmentSpec requests one exclusive RW or RO view at the fixed /workspace target.
type WorkspaceAttachmentSpec struct {
	WorkspaceID string `json:"workspace_id"`
	Mode        string `json:"mode"`
}

// Validate rejects root and syscall sentinel identities before persistent data acquisition.
func (spec WorkspaceSpec) Validate() error {
	if spec.UID == 0 || spec.UID == ^uint32(0) || spec.GID == 0 || spec.GID == ^uint32(0) {
		return NewError(CodeInvalidArgument, "spec", "workspace UID and GID must be explicit non-root numeric identities")
	}
	return nil
}

// Validate requires explicit resource and parent identity even for direct client or adapter calls.
func (request CreateWorkspaceRequest) Validate() error {
	if err := ValidateResourceID("sandbox_id", request.SandboxID); err != nil {
		return err
	}
	if err := ValidateResourceID("workspace_id", request.WorkspaceID); err != nil {
		return err
	}
	return request.Spec.Validate()
}

// Validate accepts only the immutable first generation and defined durable Workspace phases.
func (workspace Workspace) Validate() error {
	if workspace.Storage != nil {
		if err := workspace.Storage.Validate(); err != nil {
			return err
		}
	}
	if err := ValidateResourceID("workspace_id", workspace.ID); err != nil {
		return err
	}
	if err := ValidateResourceID("sandbox_id", workspace.SandboxID); err != nil {
		return err
	}
	if err := workspace.Spec.Validate(); err != nil {
		return err
	}
	if workspace.Generation != 1 {
		return errors.New("Workspace generation must be one")
	}
	if workspace.Phase != "creating" && workspace.Phase != "ready" && workspace.Phase != "deleting" {
		return errors.New("unsupported Workspace phase")
	}
	return nil
}

// Validate rejects incomplete or cross-resource mutation projections and private replay payloads.
func (response WorkspaceResponse) Validate() error {
	if err := response.Workspace.Validate(); err != nil {
		return err
	}
	if response.Operation == nil {
		return nil
	}
	if err := response.Operation.Validate(); err != nil {
		return err
	}
	if response.Operation.Target != (ResourceRef{Kind: "workspace", ID: response.Workspace.ID}) || len(response.Operation.Response) != 0 {
		return errors.New("Workspace response contains mismatched operation or private replay data")
	}
	return nil
}

// Validate checks every public record and rejects duplicate or unordered collection identities.
func (response WorkspaceListResponse) Validate() error {
	previous := ""
	for index, workspace := range response.Workspaces {
		if err := workspace.Validate(); err != nil {
			return fmt.Errorf("workspaces[%d]: %w", index, err)
		}
		if index > 0 && workspace.ID <= previous {
			return errors.New("Workspace list must be strictly ordered by ID")
		}
		previous = workspace.ID
	}
	return nil
}

// ValidateFor confines the additive attachment field to explicit restricted image-backed execution; nil preserves legacy wire behavior.
func (spec *WorkspaceAttachmentSpec) ValidateFor(imageDigest, rootFS string, process ProcessSpec) error {
	if spec == nil {
		return nil
	}
	if err := ValidateResourceID("workspace.workspace_id", spec.WorkspaceID); err != nil {
		return err
	}
	if spec.Mode != "rw" && spec.Mode != "ro" {
		return NewError(CodeInvalidArgument, "workspace.mode", "must be rw or ro")
	}
	if imageDigest == "" || rootFS != "" || process.Security == nil {
		return NewError(CodeInvalidArgument, "workspace", "requires an image-backed explicitly restricted Attempt")
	}
	if err := ValidateImageDigest("image_digest", imageDigest); err != nil {
		return err
	}
	return process.Security.Validate()
}
