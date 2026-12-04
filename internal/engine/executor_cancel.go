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

// pendingExecutorCleanup retains actual acquisition-closure provenance for the
// final rollback verification. It does not assert removal of any resource, and
// cannot replace the separate original receipt cleanup/absence observations.
type pendingExecutorCleanup struct {
	Request     provider.ExecutorCancelRequest                `json:"request"`
	Observation provider.ExecutorAcquisitionClosedObservation `json:"observation"`
}

// executorCancellationOriginals captures the durable cancellation direction in
// one Store view. Earlier prefixes cannot have invoked the actor and return nil;
// once the birth window was entered, an absent actor must remain unknown.
func (engine *Engine) executorCancellationOriginals(ctx context.Context, id operation.OperationID) (*executorCreateOriginals, error) {
	var result *executorCreateOriginals
	err := engine.store.View(ctx, func(reader state.Reader) error {
		create, err := reader.GetOperation(id)
		if err != nil {
			return err
		}
		if create.Operation.Type != operation.TypeCreate || create.Operation.Target.Kind != operation.TargetContainer || !create.Operation.State.Active() || create.Operation.Stage != operation.StageRollback || create.RollbackCause == nil || create.RollbackCause.Validate() != nil {
			return errors.New("Executor cancellation lacks its exact durable rollback fence")
		}
		pair, err := reader.GetContainerAttempt(domain.ContainerID(create.Operation.Target.ID))
		if err != nil {
			return err
		}
		if pair.ExecutorBinding == nil {
			if create.ExecutorBinding != nil || pair.ContainerAttempt.Container.Spec.Process.Executor != nil {
				return errors.New("Executor cancellation lost its original admission")
			}
			return nil
		}
		owner, err := ownership.NewOwnerKey(create.Operation.ID, create.Operation.Target, pair.ContainerAttempt.Container.Status.Generation)
		if err != nil {
			return err
		}
		original, err := loadExecutorCreateOriginals(reader, owner)
		if err != nil {
			return err
		}
		if err := original.validateImmutable(owner); err != nil {
			return err
		}
		if len(original.Create.Receipts) < 3 {
			return nil
		}
		result = &original
		return nil
	})
	return result, err
}

// cancelPendingExecutorAcquisition closes only the actual original acquisition
// producer after the durable fence. A verified old image and before/after Store
// snapshot supply the same immutable birth; cancellation never resolves catalog
// approval or substitutes legacy Snapshot cleanup for an actor-owned source.
func (engine *Engine) cancelPendingExecutorAcquisition(ctx context.Context, id operation.OperationID) (*pendingExecutorCleanup, error) {
	original, err := engine.executorCancellationOriginals(ctx, id)
	if err != nil || original == nil {
		return nil, err
	}
	if engine.providers.Executor == nil {
		return nil, executorDispatcherUnavailable()
	}
	resolver, err := engine.executorImageResolver()
	if err != nil {
		return nil, err
	}
	pair := original.Pair.ContainerAttempt
	imageRequest := provider.ExecutorImageRequest{Image: provider.ImageProcessRequest{ImageDigest: pair.Container.Spec.ImageDigest, Process: pair.Container.Spec.Process.Clone(), RootfsView: pair.Container.Spec.RootfsView.Clone()}, Executor: *original.Pair.ExecutorBinding}
	image, err := resolver.ResolveExecutorImage(ctx, imageRequest)
	if err != nil {
		return nil, err
	}
	if err := image.ValidateFor(imageRequest); err != nil {
		return nil, err
	}
	current, err := engine.executorCancellationOriginals(ctx, id)
	if err != nil || !reflect.DeepEqual(current, original) {
		return nil, errors.Join(errors.New("Executor rollback originals changed during image observation"), err)
	}
	birth, err := executorNewbornFromOriginal(*original, image)
	if err != nil {
		return nil, err
	}
	request := provider.ExecutorCancelRequest{SchemaVersion: 1, Birth: birth, CreateOperation: original.Create.Operation.Clone(), RollbackCause: original.Create.RollbackCause.Clone(), Receipts: cloneReceipts(original.Create.Receipts), StateRevision: uint64(original.Create.Revision)}
	if len(request.Receipts) > 3 {
		ref, err := executorReferenceFromOriginal(birth, request.Receipts)
		if err != nil {
			return nil, err
		}
		request.Reference = &ref
	}
	if err := request.Validate(); err != nil {
		return nil, err
	}
	observed, err := engine.providers.Executor.CancelPendingCreate(ctx, request.Clone())
	if err != nil {
		return nil, err
	}
	// The client is responsible for authenticating its retained actor peer. If
	// Init was already checkpointed, its exact incarnation adds a second join.
	incarnation := observed.Reference.Incarnation
	if request.Reference != nil {
		incarnation = request.Reference.Incarnation
	}
	if err := observed.ValidateFor(request, incarnation); err != nil {
		return nil, err
	}
	current, err = engine.executorCancellationOriginals(ctx, id)
	if err != nil || !reflect.DeepEqual(current, original) {
		return nil, errors.Join(errors.New("Executor rollback changed across acquisition closure"), err)
	}
	return &pendingExecutorCleanup{Request: request, Observation: observed}, nil
}
