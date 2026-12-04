package domain

import "mydocker/internal/storagepolicy"

// WorkspaceID names persistent Sandbox-owned data independently of any Attempt snapshot.
type WorkspaceID string

// Validate applies the same opaque resource identity contract as Sandbox and Attempt IDs.
func (id WorkspaceID) Validate() error { return validateID("workspace_id", string(id)) }

// WorkspaceSpec fixes the owning Sandbox and non-root data identity for the lifetime of a Workspace.
type WorkspaceSpec struct {
	SandboxID SandboxID `json:"sandbox_id"`
	UID       uint32    `json:"uid"`
	GID       uint32    `json:"gid"`
}

// Validate rejects implicit root identities and syscall sentinel IDs before directory creation.
func (spec WorkspaceSpec) Validate() error {
	if err := spec.SandboxID.Validate(); err != nil {
		return err
	}
	if spec.UID == 0 || spec.UID == ^uint32(0) || spec.GID == 0 || spec.GID == ^uint32(0) {
		return NewError(CodeInvalidArgument, "workspace.identity", "UID and GID must be explicit non-root numeric identities")
	}
	return nil
}

// WorkspacePhase records durable data intent without inferring attachment absence.
type WorkspacePhase string

const (
	WorkspaceCreating WorkspacePhase = "creating"
	WorkspaceReady    WorkspacePhase = "ready"
	WorkspaceDeleting WorkspacePhase = "deleting"
)

// Workspace is persistent data owned by one Sandbox, never an Attempt upper/work pair.
type Workspace struct {
	Storage    *storagepolicy.Policy `json:"storage,omitempty"`
	ID         WorkspaceID           `json:"id"`
	Spec       WorkspaceSpec         `json:"spec"`
	Generation Generation            `json:"generation"`
	Phase      WorkspacePhase        `json:"phase"`
}

// Validate requires a complete immutable generation and a bounded resource phase.
func (workspace Workspace) Validate() error {
	if workspace.Storage != nil {
		if err := workspace.Storage.Validate(); err != nil {
			return err
		}
		if workspace.Storage.Scope != storagepolicy.WorkspaceData {
			return NewError(CodeInvalidArgument, "workspace.storage.scope", "must be workspace_data")
		}
	}
	if err := workspace.ID.Validate(); err != nil {
		return err
	}
	if err := workspace.Spec.Validate(); err != nil {
		return err
	}
	if workspace.Generation != InitialGeneration {
		return NewError(CodeInvalidArgument, "workspace.generation", "must be the immutable initial generation")
	}
	if workspace.Phase != WorkspaceCreating && workspace.Phase != WorkspaceReady && workspace.Phase != WorkspaceDeleting {
		return NewError(CodeInvalidArgument, "workspace.phase", "is unsupported")
	}
	return nil
}

// WorkspaceMode selects a kernel-enforced view; both modes require the exclusive C1 lease.
type WorkspaceMode string

const (
	WorkspaceReadWrite WorkspaceMode = "rw"
	WorkspaceReadOnly  WorkspaceMode = "ro"
	WorkspaceTarget                  = "/workspace"
)

// WorkspaceAttachmentSpec selects an existing Workspace without exposing a host path or configurable target.
type WorkspaceAttachmentSpec struct {
	WorkspaceID WorkspaceID   `json:"workspace_id"`
	Mode        WorkspaceMode `json:"mode"`
}

// Clone preserves legacy nil and prevents mutation of immutable create/replay input through a borrowed pointer.
func (spec *WorkspaceAttachmentSpec) Clone() *WorkspaceAttachmentSpec {
	if spec == nil {
		return nil
	}
	clone := *spec
	return &clone
}

// Validate rejects unspecified access modes and malformed Workspace identities.
func (spec WorkspaceAttachmentSpec) Validate() error {
	if err := spec.WorkspaceID.Validate(); err != nil {
		return err
	}
	if spec.Mode != WorkspaceReadOnly && spec.Mode != WorkspaceReadWrite {
		return NewError(CodeInvalidArgument, "workspace.mode", "must be rw or ro")
	}
	return nil
}

// ValidateFor confines attachments to explicitly restricted image-backed Attempts; data UID/GID equality is checked against the stored Workspace in the create transaction.
func (spec *WorkspaceAttachmentSpec) ValidateFor(imageDigest, rootFS string, process ProcessSpec) error {
	if spec == nil {
		return nil
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	if imageDigest == "" || rootFS != "" || process.Security == nil {
		return NewError(CodeInvalidArgument, "workspace", "requires an image-backed explicitly restricted Attempt")
	}
	if err := ValidateSHA256Digest("image_digest", imageDigest); err != nil {
		return err
	}
	return process.Security.Validate()
}
