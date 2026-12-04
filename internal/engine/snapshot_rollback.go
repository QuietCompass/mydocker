package engine

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// pendingSnapshotCleanup binds receipt-free cancellation into final rollback
// evidence without introducing a synthetic acquisition receipt or inverse.
// Request deliberately retains its existing wire shape: the live rollback
// fence is invocation data and must not silently change historical proof digests.
type pendingSnapshotCleanup struct {
	Request     provider.SnapshotRequest    `json:"request"`
	Observation provider.CleanupObservation `json:"observation"`
}

// inspectSnapshotForCleanup preserves ordinary receipt verification while
// allowing only recovery of an already-fenced cleanup to read a deleting
// snapshot's original publication. Unknown identity still blocks the full gate.
func (engine *Engine) inspectSnapshotForCleanup(ctx context.Context, receipt ownership.Receipt) (provider.ResourceObservation, error) {
	if _, owned, err := engine.executorRuntimeForReceipt(ctx, receipt); err != nil || owned {
		if err != nil {
			return provider.ResourceObservation{}, err
		}
		return engine.inspectReceipt(ctx, receipt)
	}
	backend := engine.providers.Filesystem
	if backend == nil || (reflect.ValueOf(backend).Kind() == reflect.Ptr && reflect.ValueOf(backend).IsNil()) {
		return provider.ResourceObservation{}, errors.New("filesystem provider is unavailable for snapshot cleanup discovery")
	}
	observation, err := backend.InspectSnapshotForCleanup(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	if err := observation.Validate(); err != nil {
		return provider.ResourceObservation{}, err
	}
	if observation.Presence == provider.PresencePresent && observation.EvidenceSHA256 != receipt.EvidenceSHA256 {
		return provider.ResourceObservation{}, errors.New("snapshot cleanup evidence differs from its original receipt")
	}
	return observation, nil
}

// cancelPendingSnapshotAcquisition handles the one image-backed acquisition
// window after streams and before the snapshot receipt. The durable rollback
// cause fences re-creation; every retry cancels and rechecks the original key
// before earlier resources can be removed, including after daemon reopening.
// Its complete original operation, cause and three receipts cross the provider
// boundary as independent values obtained with the pair in this one Store view.
func (engine *Engine) cancelPendingSnapshotAcquisition(ctx context.Context, operationID operation.OperationID) (*pendingSnapshotCleanup, error) {
	var request *provider.SnapshotCancelRequest
	err := engine.store.View(ctx, func(reader state.Reader) error {
		create, err := reader.GetOperation(operationID)
		if err != nil {
			return err
		}
		if create.Operation.ID != operationID || create.Operation.Type != operation.TypeCreate || create.Operation.Target.Kind != operation.TargetContainer || !create.Operation.State.Active() || create.Operation.Stage != operation.StageRollback || create.RollbackCause == nil {
			return errors.New("pending snapshot cancellation requires the original active rollback fence")
		}
		retained, err := reader.GetContainerAttempt(domain.ContainerID(create.Operation.Target.ID))
		if err != nil {
			return err
		}
		pair := retained.ContainerAttempt
		if retained.ExecutorBinding != nil || pair.Container.Spec.Process.Executor != nil {
			if len(create.Receipts) < 3 {
				return nil
			}
			return errors.New("Executor acquisition requires its original actor cancellation, not legacy Snapshot cancellation")
		}
		if pair.Container.Spec.ImageDigest == "" || len(create.Receipts) != 3 {
			return nil
		}
		original, err := snapshotRequestFromCreate(create, retained)
		if err != nil {
			return err
		}
		cancel := provider.SnapshotCancelRequest{Request: original, Fence: provider.SnapshotRollbackFence{
			SchemaVersion: 1, CreateOperation: create.Operation.Clone(), RollbackCause: create.RollbackCause.Clone(),
		}}
		for index := range cancel.Fence.Receipts {
			cancel.Fence.Receipts[index] = create.Receipts[index].Clone()
		}
		if err := cancel.Validate(); err != nil {
			return err
		}
		request = &cancel
		return nil
	})
	if err != nil || request == nil {
		return nil, err
	}
	backend := engine.providers.Filesystem
	if backend == nil || (reflect.ValueOf(backend).Kind() == reflect.Ptr && reflect.ValueOf(backend).IsNil()) {
		return nil, errors.New("filesystem provider is unavailable for pending snapshot cancellation")
	}
	var observation provider.CleanupObservation
	if guarded, ok := backend.(provider.FencedSnapshotCleaner); ok {
		guard := engine.newSnapshotCleanupGuardLocked(operationID)
		defer guard.active.Store(false)
		observation, err = guarded.CancelSnapshotWithGuard(ctx, *request, guard)
	} else {
		observation, err = backend.CancelSnapshot(ctx, *request)
	}
	if err != nil {
		return nil, err
	}
	if err := observation.Validate(); err != nil {
		return nil, err
	}
	return &pendingSnapshotCleanup{Request: request.Request, Observation: observation}, nil
}
