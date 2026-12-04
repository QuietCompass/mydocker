package provider

import (
	"context"
	"errors"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
)

// ValidateWorkspaceBundleBinding compares immutable lease identity with the
// complete realized bundle receipt; nil explicitly forbids the new vocabulary.
func ValidateWorkspaceBundleBinding(binding *ownership.WorkspaceAttachmentBinding, receipt ownership.Receipt) error {
	value, present := receipt.Attributes["workspace_binding_sha256"]
	if binding == nil {
		if present {
			return errors.New("legacy bundle carries workspace binding")
		}
		return nil
	}
	digest, err := binding.EvidenceDigest()
	if err != nil {
		return err
	}
	if !present || value != digest || binding.Owner != receipt.Owner || string(binding.AttemptID) != receipt.Attributes["attempt_id"] {
		return errors.New("bundle receipt differs from immutable Workspace lease")
	}
	return nil
}

// WorkspaceRootfsObservationRequest binds a fresh read-only ACK query to the
// exact completed rootfs checkpoint and all original preparation dependencies.
type WorkspaceRootfsObservationRequest struct {
	Preparation RootfsRequest
	Receipt     ownership.Receipt
}

// Validate rejects a query for legacy, partial or cross-owner rootfs authority.
func (request WorkspaceRootfsObservationRequest) Validate() error {
	if err := request.Preparation.Validate(); err != nil {
		return err
	}
	if request.Preparation.Workspace == nil {
		return errors.New("typed Workspace observation requires explicit immutable binding")
	}
	if err := (OwnedReceiptRequest{Owner: request.Preparation.Owner, Receipt: request.Receipt}).ValidateFor(ownership.ProviderLinux, ownership.KindRootfsMount); err != nil {
		return err
	}
	source := request.Receipt.Attributes["source_id"]
	if request.Receipt.Attributes["profile"] == "namespace-executor-v1" {
		if _, mixed := request.Receipt.Attributes["source_id"]; mixed {
			return errors.New("Executor rootfs checkpoint contains a legacy source attribute")
		}
		source = request.Receipt.Attributes["rootfs_source_id"]
	}
	if request.Receipt.Attributes["attempt_id"] != string(request.Preparation.AttemptID) || source != string(request.Preparation.SourceID) {
		return errors.New("rootfs checkpoint differs from preparation scope")
	}
	return nil
}

// WorkspaceRootfsObservation carries actual PID1 facts and both independently
// checked receipt and ACK hashes; hash-only inspection cannot implement this API.
type WorkspaceRootfsObservation struct {
	RootfsReceiptSHA256     string                            `json:"rootfs_receipt_sha256"`
	RootfsPreparationSHA256 string                            `json:"rootfs_preparation_sha256"`
	Actual                  isolation.WorkspaceRootfsEvidence `json:"actual"`
}

// Clone detaches option arrays before an engine constructs durable MountIntent.
func (observation WorkspaceRootfsObservation) Clone() WorkspaceRootfsObservation {
	observation.Actual = observation.Actual.Clone()
	return observation
}

// ValidateFor binds a readback to the checkpoint and immutable lease without
// treating that digest as a substitute for the provider's live identity checks.
func (observation WorkspaceRootfsObservation) ValidateFor(request WorkspaceRootfsObservationRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	digest, err := ownership.EvidenceDigest(request.Receipt.Clone())
	if err != nil {
		return err
	}
	binding, err := request.Preparation.Workspace.EvidenceDigest()
	if err != nil {
		return err
	}
	preparationDigest := request.Receipt.Attributes["launcher_evidence_sha256"]
	if request.Receipt.Attributes["profile"] == "namespace-executor-v1" {
		preparationDigest = request.Receipt.Attributes["rootfs_evidence_sha256"]
		if request.Receipt.Attributes["launcher_evidence_sha256"] != "" || !validDigest(request.Receipt.Attributes["wrapper_evidence_sha256"]) {
			return errors.New("Executor Workspace ACK mixed legacy and finalization evidence")
		}
		for _, original := range []ownership.Receipt{request.Preparation.Process, request.Preparation.PID, request.Preparation.Mount} {
			if !validDigest(original.Attributes["actor_incarnation"]) || !validDigest(original.Attributes["actor_birth_sha256"]) || original.Attributes["actor_incarnation"] != request.Receipt.Attributes["actor_incarnation"] || original.Attributes["actor_birth_sha256"] != request.Receipt.Attributes["actor_birth_sha256"] {
				return errors.New("Executor Workspace ACK differs from original birth")
			}
		}
	}
	if !validDigest(observation.RootfsReceiptSHA256) || !validDigest(observation.RootfsPreparationSHA256) || observation.RootfsReceiptSHA256 != digest || observation.RootfsPreparationSHA256 != preparationDigest {
		return errors.New("Workspace readback differs from durable rootfs checkpoint")
	}
	return observation.Actual.ValidateFor(binding, observation.Actual.MountNamespaceInode)
}

// WorkspaceRootfsObserver is required only for explicit Workspace Attempts.
// It never prepares/re-pivots a root or reconstructs missing historical ACKs.
type WorkspaceRootfsObserver interface {
	ObserveWorkspaceRootfs(context.Context, WorkspaceRootfsObservationRequest) (WorkspaceRootfsObservation, error)
}
