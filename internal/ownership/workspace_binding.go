package ownership

import (
	"errors"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
)

// WorkspaceAttachmentBinding is the single immutable projection of an exclusive
// lease. It contains no acquisition state or host path and preserves the exact
// pre-v12 BindingDigest JSON vocabulary; its enclosing documents are versioned.
type WorkspaceAttachmentBinding struct {
	WorkspaceID         domain.WorkspaceID           `json:"workspace_id"`
	WorkspaceGeneration domain.Generation            `json:"workspace_generation"`
	SandboxID           domain.SandboxID             `json:"sandbox_id"`
	ContainerID         domain.ContainerID           `json:"container_id"`
	AttemptID           domain.AttemptID             `json:"attempt_id"`
	Owner               OwnerKey                     `json:"owner"`
	Fingerprint         operation.RequestFingerprint `json:"fingerprint"`
	Source              WorkspaceSourceAuthority     `json:"source"`
	Mode                domain.WorkspaceMode         `json:"mode"`
	Target              string                       `json:"target"`
}

// Clone preserves nil legacy input and detaches the immutable value at all
// bundle, config, request and state boundaries.
func (binding *WorkspaceAttachmentBinding) Clone() *WorkspaceAttachmentBinding {
	if binding == nil {
		return nil
	}
	copy := *binding
	return &copy
}

// Validate rejects incomplete or substituted lease/source identities without
// interpreting its digest as a live kernel or deletion authority.
func (binding WorkspaceAttachmentBinding) Validate() error {
	if err := binding.Source.Validate(); err != nil {
		return err
	}
	for _, err := range []error{binding.SandboxID.Validate(), binding.ContainerID.Validate(), binding.AttemptID.Validate(), binding.Owner.Validate(), binding.Fingerprint.Validate(), (domain.WorkspaceAttachmentSpec{WorkspaceID: binding.WorkspaceID, Mode: binding.Mode}).Validate()} {
		if err != nil {
			return err
		}
	}
	if binding.WorkspaceID != binding.Source.WorkspaceID || binding.WorkspaceGeneration != binding.Source.Owner.Generation || binding.Target != domain.WorkspaceTarget || binding.Owner.Target != (operation.Target{Kind: operation.TargetContainer, ID: string(binding.ContainerID)}) || binding.Owner.Generation != domain.InitialGeneration {
		return errors.New("workspace immutable attachment scope differs")
	}
	return nil
}

// ValidateFor binds an immutable lease to its actual image-backed restricted
// launch, including numeric data ownership; it never changes the process policy.
func (binding WorkspaceAttachmentBinding) ValidateFor(owner OwnerKey, sandbox domain.SandboxID, attempt domain.AttemptID, image string, process domain.ProcessSpec) error {
	if err := binding.Validate(); err != nil {
		return err
	}
	if err := (&domain.WorkspaceAttachmentSpec{WorkspaceID: binding.WorkspaceID, Mode: binding.Mode}).ValidateFor(image, "", process); err != nil {
		return err
	}
	if binding.Owner != owner || binding.SandboxID != sandbox || binding.AttemptID != attempt || process.Security == nil || binding.Source.UID != process.Security.UID || binding.Source.GID != process.Security.GID {
		return errors.New("workspace immutable attachment differs from launch authority or numeric identity")
	}
	return nil
}

// EvidenceDigest preserves the original lease hash exactly, excluding any
// mutable journal stage and adding no implicit schema or defaults.
func (binding WorkspaceAttachmentBinding) EvidenceDigest() (string, error) {
	if err := binding.Validate(); err != nil {
		return "", err
	}
	return EvidenceDigest(binding)
}

// UnmarshalJSON requires every immutable field and rejects null, duplicate,
// unknown and case-aliased vocabulary before it can enter a launch document.
func (binding *WorkspaceAttachmentBinding) UnmarshalJSON(payload []byte) error {
	type wire WorkspaceAttachmentBinding
	var decoded wire
	if err := decodeWorkspaceKernelJSON(payload, &decoded); err != nil {
		return err
	}
	value := WorkspaceAttachmentBinding(decoded)
	if err := value.Validate(); err != nil {
		return err
	}
	*binding = value
	return nil
}

// WorkspaceAcquisitionReceipt recovers the immutable pre-adoption projection
// used in Workspace intents and backend journals. Adoption only transfers an
// existing resource into host inventory; no other receipt field is normalized.
// This does not alter the original receipt or authorize acquisition/cleanup.
func WorkspaceAcquisitionReceipt(receipt Receipt) (Receipt, error) {
	if err := receipt.Validate(); err != nil {
		return Receipt{}, err
	}
	switch receipt.Kind {
	case KindInitProcess, KindMountNamespace, KindRootfsMount:
		if receipt.Provider != ProviderLinux {
			return Receipt{}, errors.New("Workspace acquisition requires Linux receipt")
		}
	case KindAttemptCgroup:
		if receipt.Provider != ProviderCgroupV2 {
			return Receipt{}, errors.New("Workspace acquisition requires cgroup receipt")
		}
	default:
		return Receipt{}, errors.New("unsupported Workspace acquisition receipt role")
	}
	result := receipt.Clone()
	result.Adopted = false
	return result, nil
}
