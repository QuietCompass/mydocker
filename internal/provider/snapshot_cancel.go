package provider

import (
	"errors"
	"fmt"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

// SnapshotCancelRequest carries the complete original acquisition and the
// durable rollback facts read together by the engine. It is an internal call
// value, not a new persistent cleanup-proof schema or a reference-drain proof.
type SnapshotCancelRequest struct {
	Request SnapshotRequest       `json:"request"`
	Fence   SnapshotRollbackFence `json:"fence"`
}

// SnapshotRollbackFence preserves the active create operation, original cause
// and exact pre-snapshot receipt prefix. The engine must obtain all fields from
// the same authoritative Store view; validation checks their consistency but
// cannot authenticate a caller or establish filesystem/process/FD absence.
type SnapshotRollbackFence struct {
	SchemaVersion   uint32               `json:"schema_version"`
	CreateOperation operation.Operation  `json:"create_operation"`
	RollbackCause   rollback.Cause       `json:"rollback_cause"`
	Receipts        [3]ownership.Receipt `json:"receipts"`
}

// Clone detaches all operation response bytes and receipt diagnostic maps so
// callers can retain or compare the original fence across provider boundaries.
func (fence SnapshotRollbackFence) Clone() SnapshotRollbackFence {
	clone := fence
	clone.CreateOperation = fence.CreateOperation.Clone()
	for index := range fence.Receipts {
		clone.Receipts[index] = fence.Receipts[index].Clone()
	}
	return clone
}

// Clone returns an independent cancellation value without borrowing mutable
// receipt or operation data from a Store view or a prior backend invocation.
func (request SnapshotCancelRequest) Clone() SnapshotCancelRequest {
	clone := request
	clone.Fence = request.Fence.Clone()
	return clone
}

// ValidateFor requires the original active create rollback and its exact
// dependency prefix to agree with the independently validated create binding.
// It grants no authority to adopt unknown resources or infer drained references.
func (fence SnapshotRollbackFence) ValidateFor(request SnapshotRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if fence.SchemaVersion != 1 {
		return errors.New("snapshot rollback fence requires schema 1")
	}
	create := fence.CreateOperation
	if err := create.Validate(); err != nil {
		return fmt.Errorf("snapshot rollback create: %w", err)
	}
	if create.Type != operation.TypeCreate || create.Target.Kind != operation.TargetContainer || !create.State.Active() || create.Stage != operation.StageRollback {
		return errors.New("snapshot cancellation requires the original active Container create rollback")
	}
	if err := fence.RollbackCause.Validate(); err != nil {
		return fmt.Errorf("snapshot rollback cause: %w", err)
	}
	if create.ID != request.Owner.OperationID || create.Target != request.Owner.Target || create.ID != request.CreateBinding.CreateOperationID || create.Fingerprint != request.CreateBinding.RequestFingerprint {
		return errors.New("snapshot rollback operation differs from the original create binding")
	}
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, fence.Receipts[:]); err != nil {
		return fmt.Errorf("snapshot rollback receipt prefix: %w", err)
	}
	for _, receipt := range fence.Receipts {
		if receipt.Owner != request.Owner || receipt.Adopted {
			return errors.New("snapshot rollback receipt differs from the original unadopted acquisition")
		}
	}
	return nil
}

// Validate rejects an incomplete or substituted original rollback fence before
// any filesystem observation, including a supposedly already-absent fast path.
func (request SnapshotCancelRequest) Validate() error {
	return request.Fence.ValidateFor(request.Request)
}
