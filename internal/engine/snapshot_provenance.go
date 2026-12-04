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

// snapshotRequestFromCreate projects only a complete original three-receipt
// create into the filesystem request. Both records must come from one Store
// view; callers additionally require either the acquisition or rollback fence.
func snapshotRequestFromCreate(create state.OperationRecord, retained state.ContainerAttemptRecord) (provider.SnapshotRequest, error) {
	if err := create.Operation.Validate(); err != nil {
		return provider.SnapshotRequest{}, err
	}
	if create.Operation.Type != operation.TypeCreate || create.Operation.Target.Kind != operation.TargetContainer || !create.Operation.State.Active() {
		return provider.SnapshotRequest{}, errors.New("snapshot request requires the original active Container create")
	}
	pair := retained.ContainerAttempt
	if pair.Attempt.Phase != domain.AttemptCreating || create.Operation.Target.ID != string(pair.Container.ID) {
		return provider.SnapshotRequest{}, errors.New("snapshot create target differs from its retained creating pair")
	}
	binding, err := state.NewContainerCreateBinding(pair, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil {
		return provider.SnapshotRequest{}, err
	}
	if retained.CreateBinding == nil || *retained.CreateBinding != binding {
		return provider.SnapshotRequest{}, errors.New("snapshot request lost the independently persisted Container create binding")
	}
	owner, err := ownership.NewOwnerKey(create.Operation.ID, create.Operation.Target, pair.Container.Status.Generation)
	if err != nil {
		return provider.SnapshotRequest{}, err
	}
	if len(create.Receipts) != 3 {
		return provider.SnapshotRequest{}, errors.New("snapshot request requires the original three-receipt acquisition prefix")
	}
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, create.Receipts); err != nil {
		return provider.SnapshotRequest{}, err
	}
	for _, receipt := range create.Receipts {
		if receipt.Owner != owner || receipt.Adopted {
			return provider.SnapshotRequest{}, errors.New("snapshot request differs from its original acquisition owner")
		}
	}
	request := provider.SnapshotRequest{
		Owner: owner, SandboxID: pair.Container.SandboxID, AttemptID: pair.Attempt.ID, ImageDigest: pair.Container.Spec.ImageDigest,
		CreateBinding: provider.SnapshotCreateBinding(binding),
	}
	if err := request.Validate(); err != nil {
		return provider.SnapshotRequest{}, err
	}
	return request, nil
}

// snapshotRequestForAcquisition rereads the original operation and pair in one
// Store view immediately before EnsureSnapshot. It rejects a newly fenced
// rollback or stale immutable pair/receipt prefix instead of authorizing effects
// from the earlier independent reads in the outer acquisition loop.
func (engine *Engine) snapshotRequestForAcquisition(ctx context.Context, owner ownership.OwnerKey, pair domain.ContainerAttempt, receipts []ownership.Receipt) (provider.SnapshotRequest, error) {
	var request provider.SnapshotRequest
	err := engine.store.View(ctx, func(reader state.Reader) error {
		create, err := reader.GetOperation(owner.OperationID)
		if err != nil {
			return err
		}
		if create.Operation.Stage == operation.StageRollback || create.RollbackCause != nil {
			return errors.New("snapshot acquisition is fenced by original create rollback")
		}
		retained, err := reader.GetContainerAttempt(domain.ContainerID(owner.Target.ID))
		if err != nil {
			return err
		}
		current, err := snapshotRequestFromCreate(create, retained)
		if err != nil {
			return err
		}
		expected, err := state.NewContainerCreateBinding(pair, owner.OperationID, create.Operation.Fingerprint)
		if err != nil {
			return err
		}
		if current.Owner != owner || expected != *retained.CreateBinding || !reflect.DeepEqual(create.Receipts, receipts) {
			return errors.New("snapshot acquisition changed its original pair or receipt prefix")
		}
		request = current
		return nil
	})
	if err != nil {
		return provider.SnapshotRequest{}, err
	}
	return request, nil
}
