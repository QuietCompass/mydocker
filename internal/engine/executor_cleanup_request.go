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

// removeExecutorResource joins the caller's locked cleanup operation to the
// initial create and current Attempt in one Store view. A rollback with no
// checkpointed Init uses the authenticated reference from acquisition closure.
func (engine *Engine) removeExecutorResource(ctx context.Context, actor ExecutorActor, id operation.OperationID, receipt ownership.Receipt, cancelled *provider.ExecutorActorReference) (provider.CleanupObservation, error) {
	var request provider.ExecutorCleanupRequest
	err := engine.store.View(ctx, func(reader state.Reader) error {
		op, err := reader.GetOperation(id)
		if err != nil {
			return err
		}
		create, err := reader.GetOperation(receipt.Owner.OperationID)
		if err != nil {
			return err
		}
		pair, err := reader.GetContainerAttempt(domain.ContainerID(receipt.Owner.Target.ID))
		if err != nil {
			return err
		}
		request, err = executorCleanupRequest(op, create, pair, receipt, cancelled)
		return err
	})
	if err != nil {
		return provider.CleanupObservation{}, err
	}
	observation, err := actor.RemoveResource(ctx, request)
	if err != nil {
		return provider.CleanupObservation{}, err
	}
	return observation, observation.Validate()
}

// executorCleanupRequest validates the durable original and its precise adoption
// projection before constructing the actor RPC. A changed resource, Attempt or
// birth cannot be removed even when independently valid.
func executorCleanupRequest(op, create state.OperationRecord, pair state.ContainerAttemptRecord, receipt ownership.Receipt, cancelled *provider.ExecutorActorReference) (provider.ExecutorCleanupRequest, error) {
	var request provider.ExecutorCleanupRequest
	p := pair.ContainerAttempt
	if pair.ExecutorBinding == nil || !reflect.DeepEqual(pair.ExecutorBinding, create.ExecutorBinding) || pair.CreateBinding == nil || pair.CreateBinding.CreateOperationID != create.Operation.ID || pair.CreateBinding.RequestFingerprint != create.Operation.Fingerprint || create.Operation.ID != receipt.Owner.OperationID || create.Operation.Type != operation.TypeCreate || create.Operation.Target != receipt.Owner.Target || create.Operation.Target.ID != string(p.Container.ID) {
		return request, errors.New("Executor cleanup lost its original bound create")
	}
	wantBinding, err := state.NewContainerCreateBinding(p, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil || wantBinding != *pair.CreateBinding {
		return request, errors.Join(errors.New("Executor cleanup changed original Attempt binding"), err)
	}
	if err := pair.ExecutorBinding.ValidateFor(p.Container.Spec.ImageDigest, p.Container.Spec.Process); err != nil {
		return request, err
	}
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, create.Receipts); err != nil {
		return request, err
	}
	original, err := receiptByKind(create.Receipts, receipt.Kind)
	if err != nil {
		return request, err
	}
	switch op.Operation.Type {
	case operation.TypeDelete:
		if p.Attempt.Phase != domain.AttemptStopped || create.Operation.State != operation.StateSucceeded || cancelled != nil || !ownership.IsExecutorReceiptJournal(create.Receipts) {
			return request, errors.New("Executor delete requires the stopped original Attempt and completed create")
		}
		if err := ownership.ValidateReceiptJournalProfile(operation.TargetContainer, create.Receipts); err != nil {
			return request, err
		}
		owned, err := receiptByKind(pair.HostResources, receipt.Kind)
		if err != nil || !reflect.DeepEqual(owned, receipt) {
			return request, errors.New("Executor delete receipt differs from current owner")
		}
		if !original.Adopted {
			original, err = original.Adopt()
			if err != nil {
				return request, err
			}
		}
	case operation.TypeCreate:
		if op.RollbackCause == nil || op.RollbackCause.Validate() != nil || op.Operation.ID != create.Operation.ID || cancelled == nil {
			return request, errors.New("Executor rollback requires the original completed acquisition fence")
		}
	default:
		return request, errors.New("unsupported Executor removal operation")
	}
	if !reflect.DeepEqual(original, receipt) {
		return request, errors.New("Executor cleanup resource changed from create")
	}
	var ref provider.ExecutorActorReference
	if len(create.Receipts) > 3 {
		if !ownership.IsExecutorReceiptJournal(create.Receipts) {
			return request, errors.New("Executor cleanup lost the newborn receipt")
		}
		init := create.Receipts[3]
		ref = provider.ExecutorActorReference{SchemaVersion: 1, Owner: init.Owner, Incarnation: init.Attributes["actor_incarnation"], BirthSHA256: init.Attributes["actor_birth_sha256"], SandboxID: domain.SandboxID(init.Attributes["sandbox_id"]), AttemptID: domain.AttemptID(init.Attributes["attempt_id"])}
		if cancelled != nil && *cancelled != ref {
			return request, errors.New("Executor cancellation refers to a different newborn")
		}
	} else if len(create.Receipts) == 3 && cancelled != nil {
		ref = *cancelled
	} else {
		return request, errors.New("Executor cleanup has no original actor reference")
	}
	if ref.Owner != receipt.Owner || ref.AttemptID != p.Attempt.ID || ref.SandboxID != p.Container.SandboxID {
		return request, errors.New("Executor cleanup reference scope changed")
	}
	request = provider.ExecutorCleanupRequest{SchemaVersion: 1, Reference: ref, Resource: provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt.Clone()}, Operation: op.Operation.Clone()}
	return request, request.Validate()
}
