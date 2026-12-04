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

// workspaceBackendFor routes the independent lease to its original actor when
// the Attempt is admitted. It never gives the old kernel backend an actor pin.
func (engine *Engine) workspaceBackendFor(pair domain.ContainerAttempt) (provider.WorkspaceAttachmentProvider, error) {
	if pair.Container.Spec.Process.Executor != nil {
		backend, ok := engine.providers.Executor.(provider.WorkspaceAttachmentProvider)
		if !ok {
			return nil, errors.New("Executor actor Workspace owner unavailable")
		}
		return backend, nil
	}
	if engine.providers.WorkspaceAttachments == nil {
		return nil, errors.New("Workspace attachment owner unavailable")
	}
	return engine.providers.WorkspaceAttachments, nil
}

// workspaceRecoveryBackend selects by the same snapshot's pair and immutable
// create admission. Missing pairs or a changed incarnation cannot downgrade an
// actor-owned lease to the old host namespace backend during discovery.
func (engine *Engine) workspaceRecoveryBackend(snapshot recoverySnapshot, lease state.WorkspaceAttachmentRecord, create state.OperationRecord) (provider.WorkspaceAttachmentProvider, error) {
	for _, record := range snapshot.containers {
		pair := record.ContainerAttempt
		if pair.Container.ID != lease.ContainerID {
			continue
		}
		if pair.Attempt.ID != lease.AttemptID || pair.Container.SandboxID != lease.SandboxID || record.CreateBinding == nil || record.CreateBinding.CreateOperationID != create.Operation.ID || create.Operation.Target != (operation.Target{Kind: operation.TargetContainer, ID: string(pair.Container.ID)}) {
			return nil, errors.New("Workspace recovery changed original Attempt or create")
		}
		if (record.ExecutorBinding == nil) != (create.ExecutorBinding == nil) || (record.ExecutorBinding != nil && !reflect.DeepEqual(record.ExecutorBinding, create.ExecutorBinding)) {
			return nil, errors.New("Workspace recovery lost its original Executor admission")
		}
		return engine.workspaceBackendFor(pair)
	}
	return nil, errors.New("unreleased Workspace lease lost its original Attempt")
}

// executorWorkspaceRootfs observes the actor's held final ACK against every
// original birth-first receipt. The independent Bundle receipt supplies only a
// path-free source ID; the daemon does not resolve actor mounts or filesystem paths.
func (engine *Engine) executorWorkspaceRootfs(ctx context.Context, owner ownership.OwnerKey, pair domain.ContainerAttempt, dns []string, receipts []ownership.Receipt, binding *ownership.WorkspaceAttachmentBinding) (provider.WorkspaceRootfsObservation, error) {
	if len(receipts) != 11 || !ownership.IsExecutorReceiptJournal(receipts) {
		return provider.WorkspaceRootfsObservation{}, errors.New("Executor Workspace requires its complete birth-first rootfs checkpoint")
	}
	if err := ownership.ValidateReceiptJournalProfile(operation.TargetContainer, receipts); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	observer, ok := engine.providers.Executor.(provider.WorkspaceRootfsObserver)
	if !ok {
		return provider.WorkspaceRootfsObservation{}, errors.New("Executor actor final Workspace observer unavailable")
	}
	published := receipts[9].Clone()
	if err := provider.ValidateWorkspaceBundleBinding(binding, published); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	request := provider.WorkspaceRootfsObservationRequest{Preparation: provider.RootfsRequest{Owner: owner, AttemptID: pair.Attempt.ID,
		Process: receipts[3].Clone(), PID: receipts[4].Clone(), Mount: receipts[5].Clone(), SourceID: provider.OpaqueID(published.Attributes["rootfs_source_id"]),
		DNS: append([]string(nil), dns...), RootfsView: pair.Container.Spec.RootfsView.Clone(), Bundle: &published, Workspace: binding.Clone()}, Receipt: receipts[10].Clone()}
	if err := request.Validate(); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	observed, err := observer.ObserveWorkspaceRootfs(ctx, request)
	if err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	if err := observed.ValidateFor(request); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	return observed.Clone(), nil
}
