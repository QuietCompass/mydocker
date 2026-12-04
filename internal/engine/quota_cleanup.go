package engine

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// snapshotCleanupGuard borrows the caller's target lock rather than acquiring
// it again. Only synchronous rollback routes construct this private capability.
type snapshotCleanupGuard struct {
	engine      *Engine
	operationID operation.OperationID
	active      atomic.Bool
}

// newSnapshotCleanupGuardLocked creates invocation-local authority while the
// caller holds the original Container target lock; callers must revoke it before
// releasing that lock. This helper performs no host observation or mutation.
func (engine *Engine) newSnapshotCleanupGuardLocked(id operation.OperationID) *snapshotCleanupGuard {
	guard := &snapshotCleanupGuard{engine: engine, operationID: id}
	guard.active.Store(true)
	return guard
}

// Verify rereads independent original store records under the already-held
// target lock. It rejects the uncertain init window even when no init receipt
// exists, and never turns a post-init absence observation into release authority.
func (guard *snapshotCleanupGuard) Verify(ctx context.Context) (provider.SnapshotRollbackState, error) {
	var result provider.SnapshotRollbackState
	if !guard.active.Load() {
		return result, errors.New("snapshot lifecycle guard expired")
	}
	err := guard.engine.store.View(ctx, func(reader state.Reader) error {
		create, err := reader.GetOperation(guard.operationID)
		if err != nil {
			return err
		}
		if create.RollbackCause == nil || len(create.Receipts) < 3 || len(create.Receipts) > 4 {
			return errors.New("quota cleanup requires an original pre-init rollback prefix; entered-init cleanup is unavailable")
		}
		if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, create.Receipts); err != nil {
			return err
		}
		if len(create.Rollback) != len(create.Receipts) {
			return errors.New("quota cleanup requires every original rollback descriptor")
		}
		for index, record := range create.Rollback {
			receipt, _, err := ownership.ReceiptFromDescriptor(record.Descriptor)
			if err != nil || !record.Started || !reflect.DeepEqual(receipt, create.Receipts[index]) {
				return errors.Join(errors.New("quota cleanup rollback original is missing, reordered or unfenced"), err)
			}
		}
		retained, err := reader.GetContainerAttempt(domain.ContainerID(create.Operation.Target.ID))
		if err != nil {
			return err
		}
		prefix := create
		prefix.Receipts = create.Receipts[:3]
		request, err := snapshotRequestFromCreate(prefix, retained)
		if err != nil {
			return err
		}
		result.Request = request
		result.Fence = provider.SnapshotRollbackFence{SchemaVersion: 1, CreateOperation: create.Operation.Clone(), RollbackCause: create.RollbackCause.Clone()}
		for index := range result.Fence.Receipts {
			result.Fence.Receipts[index] = create.Receipts[index].Clone()
		}
		if len(create.Receipts) == 4 {
			receipt := create.Receipts[3].Clone()
			result.Snapshot = &receipt
		}
		return result.Validate()
	})
	if err != nil || !guard.active.Load() {
		return provider.SnapshotRollbackState{}, errors.Join(err, errors.New("snapshot lifecycle guard did not verify"))
	}
	return result, nil
}

// removeSnapshotRollbackLocked supplies a live borrow only to providers that
// implement the quota boundary. Legacy implementations retain their old route.
func (engine *Engine) removeSnapshotRollbackLocked(ctx context.Context, id operation.OperationID, receipt ownership.Receipt) (provider.CleanupObservation, error) {
	backend, ok := engine.providers.Filesystem.(provider.FencedSnapshotCleaner)
	if !ok {
		return engine.providers.Filesystem.RemoveSnapshot(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
	}
	guard := engine.newSnapshotCleanupGuardLocked(id)
	defer guard.active.Store(false)
	observation, err := backend.RemoveSnapshotWithGuard(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt}, guard)
	if err == nil {
		err = observation.Validate()
	}
	if err != nil {
		return provider.CleanupObservation{}, err
	}
	return observation, nil
}
