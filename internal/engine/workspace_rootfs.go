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

// workspaceBindingFor reads the exact transaction-reserved immutable lease;
// it never creates a replacement binding from caller input or an observed path.
func (engine *Engine) workspaceBindingFor(ctx context.Context, owner ownership.OwnerKey, pair domain.ContainerAttempt) (*ownership.WorkspaceAttachmentBinding, error) {
	if pair.Container.Spec.Workspace == nil {
		return nil, nil
	}
	var result ownership.WorkspaceAttachmentBinding
	err := engine.store.View(ctx, func(reader state.Reader) error {
		lease, err := reader.GetWorkspaceAttachment(pair.Attempt.ID)
		if err != nil {
			return err
		}
		if err := lease.Validate(); err != nil {
			return err
		}
		op, err := reader.GetOperation(owner.OperationID)
		if err != nil {
			return err
		}
		if !op.Operation.State.Active() || op.Operation.Type != operation.TypeCreate || op.Operation.Stage == operation.StageRollback || op.RollbackCause != nil || lease.Owner != owner || lease.ContainerID != pair.Container.ID || lease.SandboxID != pair.Container.SandboxID || lease.State == state.WorkspaceLeaseReleasePending || lease.State == state.WorkspaceLeaseReleased {
			return errors.New("Workspace acquisition lacks its exact active create lease")
		}
		result = lease.Binding()
		if err := result.ValidateFor(owner, pair.Container.SandboxID, pair.Attempt.ID, pair.Container.Spec.ImageDigest, pair.Container.Spec.Process); err != nil {
			return err
		}
		if pair.Container.Spec.Workspace.WorkspaceID != result.WorkspaceID || pair.Container.Spec.Workspace.Mode != result.Mode {
			return errors.New("Workspace lease differs from immutable Attempt specification")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result.Clone(), nil
}

// requireWorkspacePinBeforeRootfs acquires or verifies the separately journaled
// namespace pin before pivot. Missing/uncertain backend effects preserve Creating.
func (engine *Engine) requireWorkspacePinBeforeRootfs(ctx context.Context, pair domain.ContainerAttempt) error {
	if pair.Container.Spec.Workspace == nil {
		return nil
	}
	return engine.ensureWorkspacePin(ctx, pair)
}

// observeWorkspaceRootfs consumes the live typed ACK only after the rootfs
// receipt is durably checkpointed. Its actual identities are the independent
// input for the following MountIntent; a hash-only provider cannot substitute.
func (engine *Engine) observeWorkspaceRootfs(ctx context.Context, owner ownership.OwnerKey, pair domain.ContainerAttempt, dns []string, receipts []ownership.Receipt) (provider.WorkspaceRootfsObservation, error) {
	binding, err := engine.workspaceBindingFor(ctx, owner, pair)
	if err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	if binding == nil {
		return provider.WorkspaceRootfsObservation{}, errors.New("Workspace readback is not available for legacy Attempts")
	}
	if len(receipts) != 10 && pair.Container.Spec.Process.Executor == nil {
		return provider.WorkspaceRootfsObservation{}, errors.New("Workspace readback requires complete image rootfs checkpoint")
	}
	if err := engine.store.View(ctx, func(reader state.Reader) error {
		op, err := reader.GetOperation(owner.OperationID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(op.Receipts, receipts) {
			return errors.New("Workspace rootfs observation precedes exact durable receipt checkpoint")
		}
		return nil
	}); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	if pair.Container.Spec.Process.Executor != nil {
		return engine.executorWorkspaceRootfs(ctx, owner, pair, dns, receipts, binding)
	}
	observer, ok := engine.providers.Isolation.(provider.WorkspaceRootfsObserver)
	if !ok {
		return provider.WorkspaceRootfsObservation{}, domain.NewError(domain.CodeFailedPrecondition, "workspace.rootfs", "isolation provider cannot observe actual Workspace rootfs identity")
	}
	scope := provider.OwnedReceiptRequest{Owner: owner, Receipt: receipts[8]}
	resolved, err := engine.providers.Filesystem.ResolveBundle(ctx, scope)
	if err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	if err := resolved.ValidateFor(scope); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	if !reflect.DeepEqual(resolved.Workspace, binding) || !sameRootfsView(resolved.RootfsView, pair.Container.Spec.RootfsView) {
		return provider.WorkspaceRootfsObservation{}, errors.New("Workspace resolved bundle differs from durable lease")
	}
	bundle := receipts[8].Clone()
	request := provider.WorkspaceRootfsObservationRequest{Preparation: provider.RootfsRequest{Owner: owner, AttemptID: pair.Attempt.ID, Process: receipts[5].Clone(), PID: receipts[6].Clone(), Mount: receipts[7].Clone(), SourceID: resolved.RootfsSourceID, DNS: append([]string(nil), dns...), RootfsView: resolved.RootfsView.Clone(), Bundle: &bundle, Workspace: binding.Clone()}, Receipt: receipts[9].Clone()}
	actual, err := observer.ObserveWorkspaceRootfs(ctx, request)
	if err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	if err := actual.ValidateFor(request); err != nil {
		return provider.WorkspaceRootfsObservation{}, err
	}
	return actual.Clone(), nil
}

// verifyWorkspaceRootfsBoundary prevents Created publication until the typed
// rootfs observation and independently checkpointed real mount both exist.
func (engine *Engine) verifyWorkspaceRootfsBoundary(ctx context.Context, owner ownership.OwnerKey, pair domain.ContainerAttempt, dns []string, receipts []ownership.Receipt) error {
	if pair.Container.Spec.Workspace == nil {
		return nil
	}
	actual, err := engine.observeWorkspaceRootfs(ctx, owner, pair, dns, receipts)
	if err != nil {
		return err
	}
	if err := engine.ensureWorkspaceMount(ctx, pair, receipts, actual); err != nil {
		return err
	}
	return engine.store.View(ctx, func(reader state.Reader) error { return state.RequireWorkspaceAttached(reader, pair) })
}
