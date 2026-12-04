package engine

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// workspaceAttachment loads the exact lease and original create journal in one
// View; cleanup never substitutes adopted receipts or a later same-ID create.
func (engine *Engine) workspaceAttachment(ctx context.Context, pair domain.ContainerAttempt) (lease state.WorkspaceAttachmentRecord, create state.OperationRecord, resultErr error) {
	resultErr = engine.store.View(ctx, func(reader state.Reader) error {
		var err error
		lease, err = reader.GetWorkspaceAttachment(pair.Attempt.ID)
		if err != nil {
			return err
		}
		if err := lease.Validate(); err != nil {
			return err
		}
		if lease.ContainerID != pair.Container.ID || lease.SandboxID != pair.Container.SandboxID || pair.Container.Spec.Workspace == nil || lease.WorkspaceID != pair.Container.Spec.Workspace.WorkspaceID || lease.Mode != pair.Container.Spec.Workspace.Mode {
			return errors.New("Workspace lease differs from exact Container Attempt")
		}
		create, err = reader.GetOperation(lease.Owner.OperationID)
		if err != nil {
			return err
		}
		if create.Operation.Type != operation.TypeCreate || create.Operation.Target != lease.Owner.Target || create.Operation.Fingerprint != lease.Fingerprint {
			return errors.New("Workspace lease lost original create authority")
		}
		return nil
	})
	return lease.Clone(), create.Clone(), resultErr
}

// workspacePinPlan consumes the immutable pre-adoption receipt journal rather
// than reconstructing namespace or cgroup facts from paths or numeric PIDs.
func workspacePinPlan(lease state.WorkspaceAttachmentRecord, create state.OperationRecord) (provider.WorkspacePinPlanRequest, error) {
	init, err := receiptByKind(create.Receipts, ownership.KindInitProcess)
	if err != nil {
		return provider.WorkspacePinPlanRequest{}, err
	}
	ns, err := receiptByKind(create.Receipts, ownership.KindMountNamespace)
	if err != nil {
		return provider.WorkspacePinPlanRequest{}, err
	}
	cgroup, err := receiptByKind(create.Receipts, ownership.KindAttemptCgroup)
	if err != nil {
		return provider.WorkspacePinPlanRequest{}, err
	}
	for _, receipt := range []*ownership.Receipt{&init, &ns, &cgroup} {
		pending, err := ownership.WorkspaceAcquisitionReceipt(*receipt)
		if err != nil {
			return provider.WorkspacePinPlanRequest{}, err
		}
		*receipt = pending
	}
	request := provider.WorkspacePinPlanRequest{Binding: lease.Binding(), Init: init, MountNamespace: ns, Cgroup: cgroup}
	return request, request.Validate()
}

// checkpointWorkspace appends one independent lease phase through the
// coordinator's exact operation/CAS gate; callers retain no mutable store aliases.
func (engine *Engine) checkpointWorkspace(ctx context.Context, lease state.WorkspaceAttachmentRecord) (state.WorkspaceAttachmentRecord, error) {
	return engine.lifecycle.CheckpointWorkspaceAttachment(ctx, lifecycle.WorkspaceAttachmentUpdate{Record: lease.Clone(), ExpectedRevision: lease.Revision})
}

// ensureWorkspacePin durably records permission before any pin mutation and
// checks the backend's exact realized receipt before allowing rootfs preparation.
func (engine *Engine) ensureWorkspacePin(ctx context.Context, pair domain.ContainerAttempt) error {
	backend, err := engine.workspaceBackendFor(pair)
	if err != nil {
		return err
	}
	lease, create, err := engine.workspaceAttachment(ctx, pair)
	if err != nil {
		return err
	}
	if _, err := engine.workspaceBindingFor(ctx, lease.Owner, pair); err != nil {
		return err
	}
	if lease.EffectsStarted && lease.Kernel == nil {
		return state.ErrWorkspaceKernelUnknown
	}
	plan, err := workspacePinPlan(lease, create)
	if err != nil {
		return err
	}
	if lease.Kernel == nil {
		intent, err := backend.PlanPin(ctx, plan.Clone())
		if err != nil {
			return err
		}
		if err := (provider.WorkspacePinRequest{Plan: plan, Intent: intent}).Validate(); err != nil {
			return err
		}
		lease.EffectsStarted = true
		lease.Kernel = &state.WorkspaceAttachmentKernelJournal{SchemaVersion: 1, PinIntent: &intent}
		lease, err = engine.checkpointWorkspace(ctx, lease)
		if err != nil {
			return err
		}
	}
	request := provider.WorkspacePinRequest{Plan: plan, Intent: *lease.Kernel.PinIntent}
	if lease.Kernel.CleanupIntent != nil {
		return errors.New("Workspace pin acquisition is fenced by cleanup")
	}
	if lease.Pin != nil {
		observed, err := backend.InspectPin(ctx, request.Clone())
		if err != nil {
			return err
		}
		return validateWorkspaceObservedReceipt(observed, *lease.Pin)
	}
	receipt, err := backend.EnsurePin(ctx, request.Clone())
	if err != nil {
		return err
	}
	if err := provider.ValidateWorkspaceKernelReceipt(receipt, request, ownership.KindWorkspaceNamespacePin); err != nil {
		return err
	}
	lease.Pin = receiptPointer(receipt)
	_, err = engine.checkpointWorkspace(ctx, lease)
	return err
}

// workspaceObjectPath projects the actual Linux statx device encoding, retaining
// the original mount/inode facts supplied independently by the PID1 ACK.
func workspaceObjectPath(object isolation.RootfsViewObjectIdentity) ownership.WorkspacePathIdentity {
	major, minor := uint64(object.DeviceMajor), uint64(object.DeviceMinor)
	device := (major&0xfff)<<8 | (major&0xfffff000)<<32 | (minor & 0xff) | (minor&0xffffff00)<<12
	return ownership.WorkspacePathIdentity{Device: device, Inode: object.Inode, MountID: object.MountID}
}

// ensureWorkspaceMount binds actual rootfs evidence into a durable mount intent,
// then checkpoints verified attachment separately; unknown effects stay occupied.
func (engine *Engine) ensureWorkspaceMount(ctx context.Context, pair domain.ContainerAttempt, receipts []ownership.Receipt, actual provider.WorkspaceRootfsObservation) error {
	backend, err := engine.workspaceBackendFor(pair)
	if err != nil {
		return err
	}
	lease, create, err := engine.workspaceAttachment(ctx, pair)
	if err != nil {
		return err
	}
	if lease.Kernel == nil || lease.Kernel.PinIntent == nil || lease.Pin == nil || lease.Kernel.CleanupIntent != nil {
		return errors.New("Workspace mount lacks an open pinned lease")
	}
	plan, err := workspacePinPlan(lease, create)
	if err != nil {
		return err
	}
	pin := provider.WorkspacePinRequest{Plan: plan, Intent: *lease.Kernel.PinIntent}
	root, err := receiptByKind(receipts, ownership.KindRootfsMount)
	if err != nil {
		return err
	}
	b, _ := lease.BindingDigest()
	p, _ := pin.Intent.EvidenceDigest()
	pr, _ := ownership.EvidenceDigest(*lease.Pin)
	s, _ := lease.Source.EvidenceDigest()
	r, _ := ownership.EvidenceDigest(root)
	intent := ownership.WorkspaceMountIntent{SchemaVersion: 1, BindingSHA256: b, PinIntentSHA256: p, PinReceiptSHA256: pr, SourceSHA256: s, RootfsReceiptSHA256: r, Root: workspaceObjectPath(actual.Actual.Root), TargetDirectory: workspaceObjectPath(actual.Actual.Target), Target: lease.Target, Mode: lease.Mode}
	request := provider.WorkspaceMountRequest{Pin: pin, PinReceipt: lease.Pin.Clone(), Intent: intent, Rootfs: root, Evidence: actual.Actual.Clone()}
	if err := request.Validate(); err != nil {
		return err
	}
	if lease.Kernel.MountIntent == nil {
		lease.Kernel.MountIntent = &intent
		lease, err = engine.checkpointWorkspace(ctx, lease)
		if err != nil {
			return err
		}
	} else if *lease.Kernel.MountIntent != intent {
		return errors.New("Workspace rootfs readback changed after mount permission")
	}
	if lease.Mount != nil {
		observed, err := backend.InspectMount(ctx, request.Clone())
		if err != nil {
			return err
		}
		return validateWorkspaceObservedReceipt(observed, *lease.Mount)
	}
	receipt, err := backend.EnsureMount(ctx, request.Clone())
	if err != nil {
		return err
	}
	if err := provider.ValidateWorkspaceKernelReceipt(receipt, pin, ownership.KindWorkspaceMount); err != nil {
		return err
	}
	lease.Mount = receiptPointer(receipt)
	lease.State = state.WorkspaceLeaseAttached
	_, err = engine.checkpointWorkspace(ctx, lease)
	return err
}

// validateWorkspaceObservedReceipt refuses absence, unknown and a different
// self-consistent backend receipt instead of treating a matching path as ownership.
func validateWorkspaceObservedReceipt(observed provider.WorkspaceKernelObservation, expected ownership.Receipt) error {
	if observed.Presence != provider.PresencePresent || observed.Receipt == nil || !reflect.DeepEqual(*observed.Receipt, expected) {
		return errors.New("Workspace backend did not verify the exact retained receipt")
	}
	return observed.Receipt.Validate()
}

// cleanupWorkspaceAttachment fences acquisition before quiescence and persists
// mount absence, pin absence and final release in three separate transactions.
// Only after release may the ordinary namespace/rootfs inverses run.
func (engine *Engine) cleanupWorkspaceAttachment(ctx context.Context, operationID operation.OperationID, containerID domain.ContainerID, cancelled *provider.ExecutorActorReference) error {
	pair, err := engine.lifecycle.GetContainer(ctx, containerID)
	if err != nil {
		return err
	}
	if pair.Container.Spec.Workspace == nil {
		return nil
	}
	lease, create, err := engine.workspaceAttachment(ctx, pair)
	if err != nil {
		return err
	}
	if lease.State == state.WorkspaceLeaseReleased {
		return nil
	}
	lease, err = engine.lifecycle.BeginWorkspaceAttachmentCleanup(ctx, lifecycle.WorkspaceAttachmentCleanupRequest{OperationID: operationID, ContainerID: containerID, AttemptID: pair.Attempt.ID})
	if err != nil {
		return err
	}
	binding, _ := lease.BindingDigest()
	if !lease.EffectsStarted {
		lease.Release = &state.WorkspaceAttachmentReleaseProof{OperationID: operationID, BindingSHA256: binding}
		lease.State = state.WorkspaceLeaseReleased
		_, err = engine.checkpointWorkspace(ctx, lease)
		return err
	}
	backend, err := engine.workspaceBackendFor(pair)
	if err != nil {
		return err
	}
	if lease.Kernel == nil || lease.Kernel.CleanupIntent == nil {
		return state.ErrWorkspaceKernelUnknown
	}
	plan, err := workspacePinPlan(lease, create)
	if err != nil {
		return err
	}
	cleanup := provider.WorkspaceCleanupRequest{Pin: provider.WorkspacePinRequest{Plan: plan, Intent: *lease.Kernel.PinIntent}, PinReceipt: lease.Pin, MountIntent: lease.Kernel.MountIntent, MountReceipt: lease.Mount, Intent: *lease.Kernel.CleanupIntent}
	if err := cleanup.Validate(); err != nil {
		return err
	}
	// Terminating init is deliberately not a legacy namespace/rootfs release.
	// The backend independently proves exact cgroup quiescence before unmount.
	if lease.Kernel.MountAbsent == nil {
		if err := engine.quiesceWorkspaceInit(ctx, operationID, create, plan.Init, cancelled); err != nil {
			return err
		}
		proof, err := backend.RemoveMount(ctx, cleanup.Clone())
		if err != nil {
			return err
		}
		lease.Kernel.MountAbsent = &proof
		lease, err = engine.checkpointWorkspace(ctx, lease)
		if err != nil {
			return err
		}
	}
	if lease.Kernel.PinAbsent == nil {
		proof, err := backend.RemovePin(ctx, provider.WorkspaceUnpinRequest{Cleanup: cleanup.Clone(), MountAbsent: *lease.Kernel.MountAbsent})
		if err != nil {
			return err
		}
		lease.Kernel.PinAbsent = &proof
		lease, err = engine.checkpointWorkspace(ctx, lease)
		if err != nil {
			return err
		}
	}
	m, _ := lease.Kernel.MountAbsent.EvidenceDigest()
	p, _ := lease.Kernel.PinAbsent.EvidenceDigest()
	lease.Release = &state.WorkspaceAttachmentReleaseProof{OperationID: operationID, BindingSHA256: binding, MountAbsentSHA256: m, PinAbsentSHA256: p}
	lease.State = state.WorkspaceLeaseReleased
	_, err = engine.checkpointWorkspace(ctx, lease)
	return err
}

// quiesceWorkspaceInit stops the original init for rollback and ordinary
// cleanup. Executor Delete retires it first and must present that operation's
// durable absence proof before the Workspace backend may inspect quiescence.
func (engine *Engine) quiesceWorkspaceInit(ctx context.Context, id operation.OperationID, create state.OperationRecord, init ownership.Receipt, cancelled *provider.ExecutorActorReference) error {
	if id == create.Operation.ID || !ownership.IsExecutorReceiptJournal(create.Receipts) {
		stopped, err := engine.cleanupReceipt(ctx, init.Clone(), id, cancelled)
		if err != nil {
			return err
		}
		return stopped.Validate()
	}
	return engine.store.View(ctx, func(reader state.Reader) error {
		op, err := reader.GetOperation(id)
		if err != nil {
			return err
		}
		pair, err := reader.GetContainerAttempt(domain.ContainerID(create.Operation.Target.ID))
		if err != nil {
			return err
		}
		return verifyWorkspaceInitRelease(op, create, pair, init)
	})
}

// verifyWorkspaceInitRelease verifies both projections of the same init and the
// stopped Attempt's current owner without sending another actor request.
func verifyWorkspaceInitRelease(op, create state.OperationRecord, pair state.ContainerAttemptRecord, init ownership.Receipt) error {
	release := releaseByKind(op.Releases, ownership.KindInitProcess)
	if op.Operation.Type != operation.TypeDelete || op.Operation.Stage != operation.StageTeardown || release == nil || release.CleanupOperationID != op.Operation.ID {
		return errors.New("Executor Workspace cleanup requires this Delete's init release")
	}
	if err := release.Validate(); err != nil {
		return err
	}
	original, err := ownership.WorkspaceAcquisitionReceipt(release.Resource)
	if err != nil || !reflect.DeepEqual(original, init) {
		return errors.Join(errors.New("Executor Workspace init differs from released acquisition"), err)
	}
	if _, err := executorCleanupRequest(op, create, pair, release.Resource, nil); err != nil {
		return err
	}
	after := provider.ResourceObservation{Presence: provider.PresenceAbsent, Verified: true}
	for _, disposition := range []provider.CleanupDisposition{provider.CleanupRemoved, provider.CleanupAlreadyAbsent} {
		observation := provider.CleanupObservation{Disposition: disposition, After: after}
		expected, err := observation.Release(op.Operation.ID, release.Resource)
		if err != nil {
			return err
		}
		if release.EvidenceSHA256 == expected.EvidenceSHA256 {
			return nil
		}
	}
	return errors.New("Executor Workspace init release lacks verified absence evidence")
}
