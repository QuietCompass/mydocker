package provider

import (
	"errors"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

// ExecutorIOBinding extends final I/O admission with the original birth-first
// namespace pin and independent Bundle. It is routing intent, never a substitute
// for the actor's held source/process/namespace originals across the write gate.
type ExecutorIOBinding struct {
	Reference ExecutorActorReference `json:"reference"`
	Binding   domain.ExecutorBinding `json:"binding"`
	Pin       ownership.Receipt      `json:"pin"`
	Bundle    ownership.Receipt      `json:"bundle"`
}

// validateExecutorIO joins every actor-owned source to one original birth while
// keeping the independent Builder receipt out of the actor digest vocabulary.
func validateExecutorIO(request IOAdmissionRequest) error {
	parts := []ownership.Receipt{request.Init, request.MountNamespace, request.Rootfs, request.Storage.Snapshot, request.Storage.Overlay}
	if request.Executor == nil {
		for _, receipt := range parts {
			if receipt.Attributes["actor_incarnation"] != "" || receipt.Attributes["actor_birth_sha256"] != "" || receipt.Attributes["profile"] == "executor-newborn-v1" || receipt.Attributes["profile"] == "executor-namespace-v1" || receipt.Attributes["profile"] == "namespace-executor-v1" {
				return errors.New("actor I/O receipts require complete Executor binding")
			}
		}
		return nil
	}
	value := request.Executor
	if err := value.Binding.Validate(); err != nil {
		return err
	}
	ref := value.Reference
	if ref.SchemaVersion != 1 || ref.Owner != request.Owner || ref.SandboxID != request.SandboxID || ref.AttemptID != request.AttemptID || !validDigest(ref.Incarnation) || !validDigest(ref.BirthSHA256) {
		return errors.New("actor I/O reference differs from original request")
	}
	parts = append(parts, value.Pin)
	for _, receipt := range parts {
		if err := receipt.Validate(); err != nil {
			return err
		}
		profile := "namespace-executor-v1"
		switch receipt.Kind {
		case ownership.KindInitProcess:
			profile = "executor-newborn-v1"
		case ownership.KindMountNamespace, ownership.KindMountNamespacePin:
			profile = "executor-namespace-v1"
		}
		if receipt.Owner != ref.Owner || receipt.Attributes["profile"] != profile || receipt.Attributes["actor_incarnation"] != ref.Incarnation || receipt.Attributes["actor_birth_sha256"] != ref.BirthSHA256 || receipt.Attributes["sandbox_id"] != string(ref.SandboxID) || receipt.Attributes["attempt_id"] != string(ref.AttemptID) {
			return errors.New("actor I/O source graph changed birth or owner")
		}
	}
	if err := (OwnedReceiptRequest{Owner: request.Owner, Receipt: value.Pin}).ValidateFor(ownership.ProviderLinux, ownership.KindMountNamespacePin); err != nil {
		return err
	}
	if err := (OwnedReceiptRequest{Owner: request.Owner, Receipt: value.Bundle}).ValidateFor(ownership.ProviderFilesystem, ownership.KindBundle); err != nil {
		return err
	}
	if value.Bundle.Attributes["attempt_id"] != string(request.AttemptID) || value.Bundle.Attributes["image_digest"] != value.Binding.ImageDigest ||
		value.Bundle.Attributes["snapshot_key"] != request.Storage.Snapshot.Attributes["snapshot_key"] || value.Bundle.Attributes["chain_id"] != request.Storage.Snapshot.Attributes["parent_chain_id"] ||
		request.Storage.Snapshot.Attributes["image_digest"] != value.Binding.ImageDigest {
		return errors.New("actor I/O independent Bundle differs from admitted image and original Snapshot")
	}
	var workspace *ownership.WorkspaceAttachmentBinding
	if request.Workspace != nil {
		workspace = &request.Workspace.Pin.Plan.Binding
		root, err := ownership.WorkspaceAcquisitionReceipt(request.Rootfs)
		if err != nil || workspace.Source.SchemaVersion != 2 || !SameWorkspaceKernelReceipt(request.Workspace.Rootfs, root) {
			return errors.New("actor I/O requires its quota Workspace and rootfs")
		}
	}
	if err := ValidateWorkspaceBundleBinding(workspace, value.Bundle); err != nil {
		return err
	}
	return nil
}

// Clone isolates both receipt maps across actor transport and durable callbacks.
func (value *ExecutorIOBinding) Clone() *ExecutorIOBinding {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Pin = value.Pin.Clone()
	copy.Bundle = value.Bundle.Clone()
	return &copy
}
