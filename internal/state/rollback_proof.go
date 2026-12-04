package state

import (
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

const failedCreateRollbackProofSchemaVersion uint32 = 1

// ContainerCreateBinding is the immutable identity recorded when a lifecycle
// create first publishes its pair. A later failure proof must match this
// independently persisted binding rather than choosing an operation by ID.
type ContainerCreateBinding struct {
	SchemaVersion      uint32                       `json:"schema_version"`
	ContainerID        domain.ContainerID           `json:"container_id"`
	AttemptID          domain.AttemptID             `json:"attempt_id"`
	CreateOperationID  operation.OperationID        `json:"create_operation_id"`
	RequestFingerprint operation.RequestFingerprint `json:"request_fingerprint"`
	SpecIdentitySHA256 string                       `json:"spec_identity_sha256"`
}

// Clone returns an independent immutable create-binding value.
func (binding ContainerCreateBinding) Clone() ContainerCreateBinding {
	return binding
}

// Validate rejects an incomplete create binding before it can anchor a proof.
func (binding ContainerCreateBinding) Validate() error {
	if binding.SchemaVersion != failedCreateRollbackProofSchemaVersion {
		return fmt.Errorf("Container create binding schema %d: %w", binding.SchemaVersion, ErrUnsupportedSchema)
	}
	if err := binding.ContainerID.Validate(); err != nil {
		return fmt.Errorf("Container create binding Container ID: %w: %v", ErrInvalidRecord, err)
	}
	if err := binding.AttemptID.Validate(); err != nil {
		return fmt.Errorf("Container create binding Attempt ID: %w: %v", ErrInvalidRecord, err)
	}
	if err := binding.CreateOperationID.Validate(); err != nil {
		return fmt.Errorf("Container create binding operation ID: %w: %v", ErrInvalidRecord, err)
	}
	if err := binding.RequestFingerprint.Validate(); err != nil {
		return fmt.Errorf("Container create binding fingerprint: %w: %v", ErrInvalidRecord, err)
	}
	if !validStateSHA256(binding.SpecIdentitySHA256) {
		return fmt.Errorf("Container create binding spec digest is not canonical: %w", ErrInvalidRecord)
	}
	return nil
}

// NewContainerCreateBinding binds a freshly created pair to the exact durable
// operation and canonical request fingerprint that published its incarnation.
func NewContainerCreateBinding(pair domain.ContainerAttempt, operationID operation.OperationID, fingerprint operation.RequestFingerprint) (ContainerCreateBinding, error) {
	if err := pair.Validate(); err != nil {
		return ContainerCreateBinding{}, fmt.Errorf("Container create binding pair: %w: %v", ErrInvalidRecord, err)
	}
	if err := operationID.Validate(); err != nil {
		return ContainerCreateBinding{}, fmt.Errorf("Container create binding operation ID: %w: %v", ErrInvalidRecord, err)
	}
	expected, err := failedCreateRequestFingerprint(pair)
	if err != nil {
		return ContainerCreateBinding{}, err
	}
	if !fingerprint.Equal(expected) {
		return ContainerCreateBinding{}, fmt.Errorf("Container create binding fingerprint differs from current create intent: %w", ErrInvalidRecord)
	}
	specIdentity, err := failedCreateSpecIdentitySHA256(pair)
	if err != nil {
		return ContainerCreateBinding{}, err
	}
	binding := ContainerCreateBinding{
		SchemaVersion: failedCreateRollbackProofSchemaVersion, ContainerID: pair.Container.ID,
		AttemptID: pair.Attempt.ID, CreateOperationID: operationID,
		RequestFingerprint: fingerprint, SpecIdentitySHA256: specIdentity,
	}
	if err := binding.Validate(); err != nil {
		return ContainerCreateBinding{}, err
	}
	return binding, nil
}

// validateContainerCreateBindingForPair re-derives both canonical digests from
// the current immutable pair and rejects a binding transplanted from any other
// Attempt or spec incarnation.
func validateContainerCreateBindingForPair(pair domain.ContainerAttempt, binding ContainerCreateBinding) error {
	if err := binding.Validate(); err != nil {
		return err
	}
	if binding.ContainerID != pair.Container.ID || binding.AttemptID != pair.Attempt.ID {
		return fmt.Errorf("Container create binding identifies a different pair: %w", ErrInvalidRecord)
	}
	fingerprint, err := failedCreateRequestFingerprint(pair)
	if err != nil {
		return err
	}
	if !binding.RequestFingerprint.Equal(fingerprint) {
		return fmt.Errorf("Container create binding fingerprint differs from retained create intent: %w", ErrInvalidRecord)
	}
	specIdentity, err := failedCreateSpecIdentitySHA256(pair)
	if err != nil {
		return err
	}
	if binding.SpecIdentitySHA256 != specIdentity {
		return fmt.Errorf("Container create binding spec identity differs from retained pair: %w", ErrInvalidRecord)
	}
	return nil
}

// validateContainerCreateBindingOperation confirms a retained full operation
// has the exact create identity recorded when the pair was first published.
func validateContainerCreateBindingOperation(binding ContainerCreateBinding, record OperationRecord) error {
	target := operation.Target{Kind: operation.TargetContainer, ID: string(binding.ContainerID)}
	if record.Operation.ID != binding.CreateOperationID || record.Operation.Type != operation.TypeCreate ||
		!record.Operation.Target.Equal(target) || !record.Operation.Fingerprint.Equal(binding.RequestFingerprint) {
		return fmt.Errorf("Container create binding differs from its operation: %w", ErrInvalidRecord)
	}
	return nil
}

// validateInitialContainerCreateBindingOperation admits a binding only while
// its exact create is the current side-effect-free durable intent. This keeps a
// later or terminal operation from being transplanted onto a fresh pair.
func validateInitialContainerCreateBindingOperation(binding ContainerCreateBinding, record OperationRecord) error {
	if err := validateContainerCreateBindingOperation(binding, record); err != nil {
		return err
	}
	if !record.Operation.State.Active() || record.Operation.Stage != operation.StagePersistIntent {
		return fmt.Errorf("initial Container create binding requires an active persist-intent operation: %w", ErrInvalidRecord)
	}
	return nil
}

// validateContainerCreateBindingReference accepts either the full original
// create or its fail-closed retention tombstone while preserving the exact
// type, target, and canonical fingerprint binding.
func (data memoryData) validateContainerCreateBindingReference(binding ContainerCreateBinding) error {
	if record, exists := data.operations[binding.CreateOperationID]; exists {
		return validateContainerCreateBindingOperation(binding, record)
	}
	retired, exists := data.retiredOperationFor(binding.CreateOperationID)
	target := operation.Target{Kind: operation.TargetContainer, ID: string(binding.ContainerID)}
	if !exists || retired.Type != operation.TypeCreate || !retired.Target.Equal(target) ||
		!retired.Fingerprint.Equal(binding.RequestFingerprint) {
		return fmt.Errorf("Container create binding has no exact retained operation identity: %w", ErrInvalidRecord)
	}
	return nil
}

// validateContainerCreateBindingLifecycle ties the immutable original-create
// identity to the pair phase at whole-store commit and reopen boundaries. A
// Creating pair is recoverable only while its full original create remains
// running; a published execution must instead point at a successful terminal
// create, except for the exact failed-create operation independently pinned by
// a complete rollback proof. Legacy non-Creating pairs without a v7 binding
// remain readable but gain no rollback-proof deletion authority.
func (data memoryData) validateContainerCreateBindingLifecycle(record ContainerAttemptRecord) error {
	pair := record.ContainerAttempt
	binding := record.CreateBinding
	if pair.Attempt.Phase == domain.AttemptCreating {
		if binding == nil {
			return fmt.Errorf("Creating Container/Attempt is missing its original create binding: %w", ErrInvalidRecord)
		}
		create, exists := data.operations[binding.CreateOperationID]
		if !exists {
			return fmt.Errorf("Creating Container/Attempt original create is not retained in full: %w", ErrInvalidRecord)
		}
		if err := validateContainerCreateBindingOperation(*binding, create); err != nil {
			return err
		}
		if create.Operation.State != operation.StateRunning {
			return fmt.Errorf("Creating Container/Attempt original create is not restart-resumable: %w", ErrInvalidRecord)
		}
		return nil
	}

	if binding == nil {
		// v1-v6 terminal histories cannot safely reconstruct the original create
		// identity. Keeping them unbound is deliberately fail closed: they cannot
		// acquire a v7 proof or use one to authorize metadata deletion.
		return nil
	}
	if record.FailedCreateRollbackProof != nil {
		create, exists := data.operations[binding.CreateOperationID]
		if !exists {
			return fmt.Errorf("proved failed create is not retained in full: %w", ErrInvalidRecord)
		}
		return validateFailedCreateRollbackProofOperation(record, *record.FailedCreateRollbackProof, create)
	}
	if failedCreateHistoryRequiresRollbackProof(pair) {
		return fmt.Errorf("bound failed-create history is missing its complete rollback proof: %w", ErrInvalidRecord)
	}
	if create, exists := data.operations[binding.CreateOperationID]; exists {
		if err := validateContainerCreateBindingOperation(*binding, create); err != nil {
			return err
		}
		if create.Operation.State != operation.StateSucceeded || create.Operation.Result != operation.ResultSucceeded {
			return fmt.Errorf("published Container/Attempt original create is not a successful terminal create: %w", ErrInvalidRecord)
		}
		return nil
	}
	retired, exists := data.retiredOperationFor(binding.CreateOperationID)
	target := operation.Target{Kind: operation.TargetContainer, ID: string(binding.ContainerID)}
	if !exists || retired.Type != operation.TypeCreate || !retired.Target.Equal(target) ||
		!retired.Fingerprint.Equal(binding.RequestFingerprint) || retired.Reason != operation.ReasonNone {
		return fmt.Errorf("published Container/Attempt has no successful retained create identity: %w", ErrInvalidRecord)
	}
	return nil
}

// FailedCreateRollbackProof pins the one exact create incarnation whose
// durable inverse journal proves that a retained failed Attempt owns no host
// resources. It is authorization evidence, not a diagnostic summary.
type FailedCreateRollbackProof struct {
	SchemaVersion          uint32                       `json:"schema_version"`
	ContainerID            domain.ContainerID           `json:"container_id"`
	AttemptID              domain.AttemptID             `json:"attempt_id"`
	CreateOperationID      operation.OperationID        `json:"create_operation_id"`
	RequestFingerprint     operation.RequestFingerprint `json:"request_fingerprint"`
	SpecIdentitySHA256     string                       `json:"spec_identity_sha256"`
	JournalSHA256          string                       `json:"journal_sha256"`
	ActionableInverseCount uint32                       `json:"actionable_inverse_count"`
	FailureReason          operation.ReasonClass        `json:"failure_reason"`
}

// Clone returns an independent proof value for persistence boundaries.
func (proof FailedCreateRollbackProof) Clone() FailedCreateRollbackProof {
	return proof
}

// Validate rejects incomplete identities, noncanonical digests, and an
// unclassified failure before a proof can influence retention or deletion.
func (proof FailedCreateRollbackProof) Validate() error {
	if proof.SchemaVersion != failedCreateRollbackProofSchemaVersion {
		return fmt.Errorf("failed-create rollback proof schema %d: %w", proof.SchemaVersion, ErrUnsupportedSchema)
	}
	if err := proof.ContainerID.Validate(); err != nil {
		return fmt.Errorf("failed-create rollback proof Container ID: %w: %v", ErrInvalidRecord, err)
	}
	if err := proof.AttemptID.Validate(); err != nil {
		return fmt.Errorf("failed-create rollback proof Attempt ID: %w: %v", ErrInvalidRecord, err)
	}
	if err := proof.CreateOperationID.Validate(); err != nil {
		return fmt.Errorf("failed-create rollback proof operation ID: %w: %v", ErrInvalidRecord, err)
	}
	if err := proof.RequestFingerprint.Validate(); err != nil {
		return fmt.Errorf("failed-create rollback proof request fingerprint: %w: %v", ErrInvalidRecord, err)
	}
	if !validStateSHA256(proof.SpecIdentitySHA256) || !validStateSHA256(proof.JournalSHA256) {
		return fmt.Errorf("failed-create rollback proof digest is not canonical: %w", ErrInvalidRecord)
	}
	if !proof.FailureReason.Valid() || proof.FailureReason == operation.ReasonNone {
		return fmt.Errorf("failed-create rollback proof reason %q is invalid: %w", proof.FailureReason, ErrInvalidRecord)
	}
	return nil
}

// NewFailedCreateRollbackProof derives deletion authorization from one exact
// stopped Attempt and its already-finalized, completely successful rollback
// journal. Callers must persist the proof and both source records atomically.
func NewFailedCreateRollbackProof(pairRecord ContainerAttemptRecord, record OperationRecord) (FailedCreateRollbackProof, error) {
	pair := pairRecord.ContainerAttempt
	if pairRecord.CreateBinding == nil {
		return FailedCreateRollbackProof{}, fmt.Errorf("failed-create rollback proof requires an original create binding: %w", ErrInvalidRecord)
	}
	binding := pairRecord.CreateBinding.Clone()
	if err := validateContainerCreateBindingForPair(pair, binding); err != nil {
		return FailedCreateRollbackProof{}, err
	}
	if err := validateContainerCreateBindingOperation(binding, record); err != nil {
		return FailedCreateRollbackProof{}, err
	}
	if !completeFailedCreateRollback(record) {
		return FailedCreateRollbackProof{}, fmt.Errorf("create operation %q lacks a complete rollback journal: %w", record.Operation.ID, ErrInvalidRecord)
	}
	journal, err := failedCreateRollbackJournalSHA256(record)
	if err != nil {
		return FailedCreateRollbackProof{}, err
	}
	proof := FailedCreateRollbackProof{
		SchemaVersion:          failedCreateRollbackProofSchemaVersion,
		ContainerID:            binding.ContainerID,
		AttemptID:              binding.AttemptID,
		CreateOperationID:      binding.CreateOperationID,
		RequestFingerprint:     binding.RequestFingerprint,
		SpecIdentitySHA256:     binding.SpecIdentitySHA256,
		JournalSHA256:          journal,
		ActionableInverseCount: actionableInverseCount(record.Receipts),
		FailureReason:          record.Operation.Reason,
	}
	if err := validateFailedCreateRollbackProofForRecord(pairRecord, proof); err != nil {
		return FailedCreateRollbackProof{}, err
	}
	return proof, nil
}

// validateFailedCreateRollbackProofForRecord binds the persisted proof to the
// independent create identity stored before any host acquisition occurred.
func validateFailedCreateRollbackProofForRecord(pairRecord ContainerAttemptRecord, proof FailedCreateRollbackProof) error {
	pair := pairRecord.ContainerAttempt
	if err := proof.Validate(); err != nil {
		return err
	}
	if pairRecord.CreateBinding == nil {
		return fmt.Errorf("failed-create rollback proof has no original create binding: %w", ErrInvalidRecord)
	}
	binding := pairRecord.CreateBinding.Clone()
	if err := validateContainerCreateBindingForPair(pair, binding); err != nil {
		return err
	}
	if !failedCreateHistoryRequiresRollbackProof(pair) {
		return fmt.Errorf("failed-create rollback proof is attached to non-failure history: %w", ErrInvalidRecord)
	}
	if proof.ContainerID != pair.Container.ID || proof.AttemptID != pair.Attempt.ID {
		return fmt.Errorf("failed-create rollback proof identifies a different Container incarnation: %w", ErrInvalidRecord)
	}
	if proof.CreateOperationID != binding.CreateOperationID || !proof.RequestFingerprint.Equal(binding.RequestFingerprint) ||
		proof.SpecIdentitySHA256 != binding.SpecIdentitySHA256 {
		return fmt.Errorf("failed-create rollback proof differs from original create binding: %w", ErrInvalidRecord)
	}
	return nil
}

// validateFailedCreateRollbackProofOperation re-derives the complete proof from
// its pinned operation, rejecting a different operation, journal, or reason
// even when the surrounding file checksum was recomputed after tampering.
func validateFailedCreateRollbackProofOperation(pairRecord ContainerAttemptRecord, proof FailedCreateRollbackProof, record OperationRecord) error {
	pair := pairRecord.ContainerAttempt
	if err := validateFailedCreateRollbackProofForRecord(pairRecord, proof); err != nil {
		return err
	}
	if err := validateContainerCreateBindingOperation(*pairRecord.CreateBinding, record); err != nil {
		return err
	}
	if record.Operation.ID != proof.CreateOperationID || !completeFailedCreateRollback(record) {
		return fmt.Errorf("failed-create rollback proof does not name a complete create rollback: %w", ErrInvalidRecord)
	}
	if !record.Operation.Fingerprint.Equal(proof.RequestFingerprint) || record.Operation.Reason != proof.FailureReason {
		return fmt.Errorf("failed-create rollback proof operation binding differs from its journal: %w", ErrInvalidRecord)
	}
	if !failedContainerHistoryMatchesProof(pair, record) {
		return fmt.Errorf("failed-create rollback proof does not match retained failure history: %w", ErrInvalidRecord)
	}
	journal, err := failedCreateRollbackJournalSHA256(record)
	if err != nil {
		return err
	}
	if proof.JournalSHA256 != journal || proof.ActionableInverseCount != actionableInverseCount(record.Receipts) {
		return fmt.Errorf("failed-create rollback proof journal summary differs from its operation: %w", ErrInvalidRecord)
	}
	return nil
}

// failedCreateRequestFingerprint reconstructs the exact semantic value used by
// BeginContainerCreate, including explicit rootfs view, without depending on lifecycle's private wire struct.
func failedCreateRequestFingerprint(pair domain.ContainerAttempt) (operation.RequestFingerprint, error) {
	semantic := struct {
		SandboxID   domain.SandboxID                `json:"sandbox_id"`
		ContainerID domain.ContainerID              `json:"container_id"`
		AttemptID   domain.AttemptID                `json:"attempt_id"`
		Process     domain.ProcessSpec              `json:"process"`
		ImageDigest string                          `json:"image_digest,omitempty"`
		RootFS      string                          `json:"rootfs,omitempty"`
		RootfsView  *domain.AttemptRootfsViewSpec   `json:"rootfs_view,omitempty"`
		Workspace   *domain.WorkspaceAttachmentSpec `json:"workspace,omitempty"`
	}{
		SandboxID: pair.Container.SandboxID, ContainerID: pair.Container.ID,
		AttemptID: pair.Attempt.ID, Process: pair.Container.Spec.Process.Clone(),
		ImageDigest: pair.Container.Spec.ImageDigest, RootFS: pair.Container.Spec.RootFS,
		RootfsView: pair.Container.Spec.RootfsView.Clone(),
		Workspace:  pair.Container.Spec.Workspace.Clone(),
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(semantic)
	if err != nil {
		return operation.RequestFingerprint{}, fmt.Errorf("fingerprint retained failed create intent: %w", err)
	}
	return fingerprint, nil
}

// failedCreateSpecIdentitySHA256 hashes immutable persisted identity and spec,
// including resolved limits that are intentionally outside the client request.
func failedCreateSpecIdentitySHA256(pair domain.ContainerAttempt) (string, error) {
	digest, err := ownership.EvidenceDigest(struct {
		ContainerID domain.ContainerID   `json:"container_id"`
		AttemptID   domain.AttemptID     `json:"attempt_id"`
		SandboxID   domain.SandboxID     `json:"sandbox_id"`
		Spec        domain.ContainerSpec `json:"spec"`
	}{pair.Container.ID, pair.Attempt.ID, pair.Container.SandboxID, pair.Container.Spec.Clone()})
	if err != nil {
		return "", fmt.Errorf("digest retained failed create spec: %w", err)
	}
	return digest, nil
}

// failedCreateRollbackJournalSHA256 hashes the immutable operation binding,
// terminal result, primary cause, acquisitions, and ordered inverse progress.
func failedCreateRollbackJournalSHA256(record OperationRecord) (string, error) {
	value := record.Clone()
	digest, err := ownership.EvidenceDigest(struct {
		HostProfile   HostProfile         `json:"host_profile"`
		Operation     operation.Operation `json:"operation"`
		RollbackCause *rollback.Cause     `json:"rollback_cause"`
		Receipts      []ownership.Receipt `json:"receipts"`
		Rollback      []rollback.Record   `json:"rollback"`
	}{value.HostProfile, value.Operation, value.RollbackCause, value.Receipts, value.Rollback})
	if err != nil {
		return "", fmt.Errorf("digest failed create rollback journal: %w", err)
	}
	return digest, nil
}

// actionableInverseCount counts exact receipt roles that require their own
// persisted cleanup descriptor rather than sharing a process lifetime.
func actionableInverseCount(receipts []ownership.Receipt) uint32 {
	var count uint32
	for _, receipt := range receipts {
		if receiptRequiresInverse(receipt.Kind) {
			count++
		}
	}
	return count
}

// sameFailedCreateRollbackProof compares authorization values without relying
// on pointer identity during CAS updates.
func sameFailedCreateRollbackProof(left, right *FailedCreateRollbackProof) bool {
	return reflect.DeepEqual(left, right)
}
