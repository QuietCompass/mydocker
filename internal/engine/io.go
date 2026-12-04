package engine

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// ioRequest loads the original durable intent and full public source graph;
// adopted receipts are normalized only by the shared original-digest function.
func (engine *Engine) ioRequest(ctx context.Context, pair domain.ContainerAttempt, receipts []ownership.Receipt) (provider.IOAdmissionRequest, error) {
	if pair.Container.Spec.Limits.IO == nil {
		return provider.IOAdmissionRequest{}, errors.New("I/O admission requested for legacy Attempt")
	}
	var record state.ContainerAttemptRecord
	var executor *provider.ExecutorIOBinding
	if err := engine.store.View(ctx, func(reader state.Reader) error {
		var err error
		record, err = reader.GetContainerAttempt(pair.Container.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(record.ContainerAttempt.Container.Spec, pair.Container.Spec) || record.ContainerAttempt.Attempt.ID != pair.Attempt.ID {
			return errors.New("I/O request changed its retained Attempt intent")
		}
		if pair.Container.Spec.Process.Executor != nil {
			if record.CreateBinding == nil {
				return errors.New("Executor I/O lacks original create provenance")
			}
			create, err := reader.GetOperation(record.CreateBinding.CreateOperationID)
			if err != nil {
				return err
			}
			executor, err = executorIOFromOriginal(record, create, receipts)
			return err
		}
		return nil
	}); err != nil {
		return provider.IOAdmissionRequest{}, err
	}
	request := provider.IOAdmissionRequest{Executor: executor, SandboxID: pair.Container.SandboxID, AttemptID: pair.Attempt.ID, Policy: *pair.Container.Spec.Limits.IO.Clone(), Existing: record.IOIntent}
	var err error
	request.Init, err = receiptByKind(receipts, ownership.KindInitProcess)
	if err != nil {
		return request, err
	}
	request.Owner = request.Init.Owner
	request.MountNamespace, err = receiptByKind(receipts, ownership.KindMountNamespace)
	if err != nil {
		return request, err
	}
	request.Cgroup, err = receiptByKind(receipts, ownership.KindAttemptCgroup)
	if err != nil {
		return request, err
	}
	request.Rootfs, err = receiptByKind(receipts, ownership.KindRootfsMount)
	if err != nil {
		return request, err
	}
	request.Storage.Owner = request.Owner
	request.Storage.AttemptID = request.AttemptID
	request.Storage.Snapshot, err = receiptByKind(receipts, ownership.KindSnapshot)
	if err != nil {
		return request, err
	}
	request.Storage.Overlay, err = receiptByKind(receipts, ownership.KindOverlayMount)
	if err != nil {
		return request, err
	}
	if pair.Container.Spec.Workspace != nil {
		lease, create, err := engine.workspaceAttachment(ctx, pair)
		if err != nil {
			return request, err
		}
		if lease.State != state.WorkspaceLeaseAttached || lease.Kernel == nil || lease.Kernel.CleanupIntent != nil {
			return request, errors.New("I/O requires original fully attached Workspace")
		}
		workspace, err := workspaceRetainedMountRequest(lease, create)
		if err != nil {
			return request, err
		}
		request.Workspace = &workspace
	}
	return request, request.Validate()
}

// completeIOCreate appends exactly one final receipt after an atomic pre-effect
// intent. After that intent any uncertain result remains active/unknown: this
// function never clears it, supplies missing rows or retries the write path.
func (engine *Engine) completeIOCreate(ctx context.Context, pair domain.ContainerAttempt, progress lifecycle.OperationProgress) (lifecycle.OperationProgress, error) {
	if pair.Container.Spec.Limits.IO == nil {
		return progress, nil
	}
	admission, err := engine.ioProviderFor(pair)
	if err != nil {
		return progress, err
	}
	prefix, err := imageIOPrefixLength(pair, progress.Receipts)
	if err != nil {
		return progress, err
	}
	request, err := engine.ioRequest(ctx, pair, progress.Receipts)
	if err != nil {
		return progress, err
	}
	if len(progress.Receipts) == prefix+1 {
		if request.Existing == nil {
			return progress, errors.New("I/O receipt has no original intent")
		}
		if err := provider.ValidateIOAdmissionReceipt(progress.Receipts[prefix], *request.Existing); err != nil {
			return progress, err
		}
		return progress, admission.VerifyIO(ctx, request)
	}
	if len(progress.Receipts) != prefix {
		return progress, errors.New("I/O admission requires complete original image receipt prefix")
	}
	started := engine.beginMeasurement()
	receipt, err := admission.AdmitIO(ctx, request, func(intent ownership.IOIntent) error {
		latest, err := engine.lifecycle.GetOperationProgress(ctx, progress.Operation.ID)
		if err != nil {
			return err
		}
		_, err = engine.lifecycle.CheckpointOperation(ctx, lifecycle.CheckpointRequest{OperationID: latest.Operation.ID, Target: latest.Operation.Target, Fingerprint: latest.Operation.Fingerprint, Stage: operation.StageAttachCgroup, IOIntent: &intent, OOMBaseline: latest.OOMBaseline, Rollback: latest.Rollback, Receipts: latest.Receipts, Releases: latest.Releases, OccurredAt: engine.diagnosticNow(), Details: map[string]string{"io": "intent-before-effect"}})
		return err
	})
	if err != nil {
		return progress, err
	}
	return engine.checkpointReceipt(ctx, progress.Operation.ID, progress.Operation.Target, progress.Operation.Fingerprint, operation.StageAdmitIO, receipt, engine.finishMeasurement(started))
}

// verifyContainerIO prevents Start or recovery from accepting a saved policy as
// enforcement. The real provider must re-read every original before release.
func (engine *Engine) verifyContainerIO(ctx context.Context, id domain.ContainerID) error {
	pair, err := engine.lifecycle.GetContainer(ctx, id)
	if err != nil {
		return err
	}
	if pair.Container.Spec.Limits.IO == nil {
		return nil
	}
	admission, err := engine.ioProviderFor(pair)
	if err != nil {
		return err
	}
	inventory, err := engine.containerInventory(ctx, id)
	if err != nil {
		return err
	}
	request, err := engine.ioRequest(ctx, pair, inventory)
	if err != nil {
		return err
	}
	if request.Existing == nil {
		return errors.New("I/O policy has no durable admitted source set")
	}
	receipt, err := receiptByKind(inventory, ownership.KindIOAdmission)
	if err != nil {
		return err
	}
	if err := provider.ValidateIOAdmissionReceipt(receipt, *request.Existing); err != nil {
		return err
	}
	return admission.VerifyIO(ctx, request)
}

// inspectIOReceipt returns absence only after the original cgroup is verified
// absent. A live admission needs every original source and the same shim seal.
func (engine *Engine) inspectIOReceipt(ctx context.Context, receipt ownership.Receipt) (provider.ResourceObservation, error) {
	return engine.inspectIOReceiptMode(ctx, receipt, false)
}

// inspectIOReceiptMode keeps lifetime observation separate from live enforcement.
// Cleanup and a captured terminal outcome may outlive the live shim seal; neither
// permits Start or a new I/O write, and the original cgroup remains authoritative.
func (engine *Engine) inspectIOReceiptMode(ctx context.Context, receipt ownership.Receipt, cleanup bool) (provider.ResourceObservation, error) {
	var record state.ContainerAttemptRecord
	var inventory []ownership.Receipt
	err := engine.store.View(ctx, func(reader state.Reader) error {
		var err error
		record, err = reader.GetContainerAttempt(domain.ContainerID(receipt.Owner.Target.ID))
		if err != nil {
			return err
		}
		inventory = cloneReceipts(record.HostResources)
		if len(inventory) == 0 {
			create, readErr := reader.GetOperation(receipt.Owner.OperationID)
			if readErr != nil {
				return readErr
			}
			inventory = cloneReceipts(create.Receipts)
		}
		return nil
	})
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	if record.IOIntent == nil {
		return provider.ResourceObservation{}, errors.New("I/O receipt lost its durable intent")
	}
	if err := provider.ValidateIOAdmissionReceipt(receipt, *record.IOIntent); err != nil {
		return provider.ResourceObservation{}, err
	}
	cgroup, err := receiptByKind(inventory, ownership.KindAttemptCgroup)
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	digest, err := ownership.OriginalReceiptDigest(cgroup)
	if err != nil || digest != record.IOIntent.CgroupReceiptSHA256 {
		return provider.ResourceObservation{}, errors.New("I/O cgroup original receipt differs")
	}
	owner, err := engine.ioCgroupOwnerFor(ctx, cgroup)
	if err != nil {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "original I/O cgroup owner unavailable"}, nil
	}
	observed, err := owner.ObserveIOCgroup(ctx, provider.IOCgroupRequest{Intent: record.IOIntent.Clone(), Cgroup: cgroup})
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	if err := observed.Validate(); err != nil {
		return provider.ResourceObservation{}, err
	}
	if observed.Presence == provider.PresenceAbsent {
		return provider.ResourceObservation{Presence: provider.PresenceAbsent, Verified: true}, nil
	}
	if observed.Presence != provider.PresencePresent {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "I/O original cgroup is unknown"}, nil
	}
	if cleanup {
		return provider.ResourceObservation{Presence: provider.PresencePresent, Verified: true, EvidenceSHA256: receipt.EvidenceSHA256}, nil
	}
	terminal, err := engine.ioTerminalLifetime(ctx, record, inventory)
	if err != nil {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "I/O terminal lifetime lacks trustworthy original evidence"}, nil
	}
	if terminal {
		// The supervisor callback cannot turn a replaced or removed cgroup into
		// the original lifetime. Recheck it after observing terminal evidence.
		last, err := owner.ObserveIOCgroup(ctx, provider.IOCgroupRequest{Intent: record.IOIntent.Clone(), Cgroup: cgroup})
		if err != nil {
			return provider.ResourceObservation{}, err
		}
		if err := last.Validate(); err != nil {
			return provider.ResourceObservation{}, err
		}
		if last.Presence != provider.PresencePresent {
			return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "I/O original cgroup changed during terminal observation"}, nil
		}
		if err := engine.ioLifetimeSnapshotCurrent(ctx, record); err != nil {
			return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "I/O terminal lifetime snapshot changed"}, nil
		}
		return provider.ResourceObservation{Presence: provider.PresencePresent, Verified: true, EvidenceSHA256: receipt.EvidenceSHA256}, nil
	}
	admission, err := engine.ioProviderFor(record.ContainerAttempt)
	if err != nil {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "I/O provider unavailable"}, nil
	}
	request, err := engine.ioRequest(ctx, record.ContainerAttempt, inventory)
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	if err := admission.VerifyIO(ctx, request); err != nil {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "I/O original epoch/source/controls/seal could not be verified"}, nil
	}
	return provider.ResourceObservation{Presence: provider.PresencePresent, Verified: true, EvidenceSHA256: receipt.EvidenceSHA256}, nil
}

// ioTerminalLifetime recognizes only a captured durable outcome or a validated
// terminal observation from the original init receipt. It does not record an
// outcome or assert that a live workload still has valid source/limit bindings.
// Recovery must independently observe and commit a still-Running Attempt later.
func (engine *Engine) ioTerminalLifetime(ctx context.Context, record state.ContainerAttemptRecord, inventory []ownership.Receipt) (bool, error) {
	pair := record.ContainerAttempt
	if err := pair.Validate(); err != nil {
		return false, err
	}
	if pair.Attempt.Phase != domain.AttemptRunning && pair.Attempt.Phase != domain.AttemptStopped {
		return false, nil
	}
	process, err := receiptByKind(inventory, ownership.KindInitProcess)
	if err != nil {
		return false, err
	}
	digest, err := ownership.OriginalReceiptDigest(process)
	if err != nil || record.IOIntent == nil || digest != record.IOIntent.InitReceiptSHA256 {
		return false, errors.New("I/O terminal init differs from admitted original")
	}
	if pair.Attempt.Phase == domain.AttemptStopped {
		return pair.Attempt.Outcome.Presence == domain.OutcomeCaptured, nil
	}
	observed, err := engine.observeAttempt(ctx, provider.OwnedReceiptRequest{Owner: process.Owner, Receipt: process})
	if err != nil {
		return false, err
	}
	if err := observed.Validate(); err != nil {
		return false, err
	}
	if !observed.Terminal {
		return false, nil
	}
	if observed.StartFailed || observed.Outcome.Presence != domain.OutcomeCaptured {
		return false, errors.New("I/O terminal lifetime cannot infer completion from unknown outcome")
	}
	return true, ctx.Err()
}

// ioLifetimeSnapshotCurrent prevents a provider callback from authorizing
// terminal lifetime against an aggregate that changed during the observation.
func (engine *Engine) ioLifetimeSnapshotCurrent(ctx context.Context, expected state.ContainerAttemptRecord) error {
	return engine.store.View(ctx, func(reader state.Reader) error {
		current, err := reader.GetContainerAttempt(expected.ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		before, err := ownership.EvidenceDigest(expected)
		if err != nil {
			return err
		}
		after, err := ownership.EvidenceDigest(current)
		if err != nil {
			return err
		}
		if current.Revision != expected.Revision || before != after {
			return state.ErrRevisionConflict
		}
		return nil
	})
}

// cleanupIOReceipt never writes unlimited or deletes a cgroup. It records the
// end of this effect only after the separate original cgroup owner proved absent.
func (engine *Engine) cleanupIOReceipt(ctx context.Context, receipt ownership.Receipt) (provider.CleanupObservation, error) {
	observed, err := engine.inspectIOReceiptMode(ctx, receipt, true)
	if err != nil {
		return provider.CleanupObservation{}, err
	}
	if observed.Presence != provider.PresenceAbsent {
		return provider.CleanupObservation{}, errors.New("I/O controls must remain until original cgroup absent")
	}
	return provider.CleanupObservation{Disposition: provider.CleanupAlreadyAbsent, After: observed}, nil
}

// ioSafeRollbackOrder retains reverse dependencies for all actual resources,
// then marks I/O absent last because those controls must survive every process
// and filesystem cleanup until the original cgroup owner has removed its inode.
func ioSafeRollbackOrder(records []rollback.Record) []int {
	order := make([]int, 0, len(records))
	deferred := []int{}
	for index := len(records) - 1; index >= 0; index-- {
		if records[index].Descriptor.Action == string(ownership.ActionReleaseIO) {
			deferred = append(deferred, index)
		} else {
			order = append(order, index)
		}
	}
	return append(order, deferred...)
}

// discoverPendingIOIntents observes an irreversible admission even before its
// final receipt exists. Missing rows or a lost live seal become sticky unknown;
// recovery cannot fall through to another controller write or synthesize a seal.
func (engine *Engine) discoverPendingIOIntents(ctx context.Context, snapshot recoverySnapshot, plan *RecoveryPlan) error {
	creates := make(map[operation.OperationID]state.OperationRecord)
	for _, record := range snapshot.operations {
		creates[record.Operation.ID] = record
	}
	for _, record := range snapshot.containers {
		if record.IOIntent == nil || record.CreateBinding == nil {
			continue
		}
		create, found := creates[record.CreateBinding.CreateOperationID]
		if !found || !create.Operation.State.Active() || create.Operation.Stage == operation.StageRollback {
			continue
		}
		admitted := false
		for _, receipt := range create.Receipts {
			if receipt.Kind == ownership.KindIOAdmission {
				admitted = true
			}
		}
		if admitted {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		request, err := engine.ioRequest(ctx, record.ContainerAttempt, create.Receipts)
		if err == nil {
			var admission provider.IOAdmission
			admission, err = engine.ioProviderFor(record.ContainerAttempt)
			if err == nil {
				err = admission.VerifyIO(ctx, request)
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			plan.Issues = append(plan.Issues, RecoveryIssue{Target: create.Operation.Target, Kind: ownership.KindIOAdmission, Presence: provider.PresenceUnknown, Reason: "pre-effect I/O intent has no verified complete same-epoch seal", AttemptID: record.ContainerAttempt.Attempt.ID})
		}
	}
	return nil
}

// ioCgroupRequest loads immutable actual cleanup authority if admission reached
// its durable effect fence. Earlier creates retain the existing cgroup owner.
func (engine *Engine) ioCgroupRequest(ctx context.Context, receipt ownership.Receipt) (*provider.IOCgroupRequest, error) {
	var result *provider.IOCgroupRequest
	err := engine.store.View(ctx, func(reader state.Reader) error {
		record, err := reader.GetContainerAttempt(domain.ContainerID(receipt.Owner.Target.ID))
		if err != nil {
			return err
		}
		if record.IOIntent == nil {
			return nil
		}
		value := provider.IOCgroupRequest{Intent: record.IOIntent.Clone(), Cgroup: receipt.Clone()}
		if err := value.Validate(); err != nil {
			return err
		}
		result = &value
		return nil
	})
	return result, err
}

// inspectAttemptCgroup keeps legacy controller checks and adds actual immutable
// directory identity once I/O may have written; either disagreement is unknown.
func (engine *Engine) inspectAttemptCgroup(ctx context.Context, receipt ownership.Receipt) (provider.ResourceObservation, error) {
	request, err := engine.ioCgroupRequest(ctx, receipt)
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	actor, owned, err := engine.executorRuntimeForReceipt(ctx, receipt)
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	var legacy provider.ResourceObservation
	if owned {
		legacy, err = actor.InspectResource(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
	} else {
		legacy, err = engine.providers.Cgroup.InspectAttemptCgroup(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
	}
	if request == nil || err != nil {
		return legacy, err
	}
	owner, err := engine.ioCgroupOwnerFor(ctx, receipt)
	if err != nil {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "original I/O cgroup owner unavailable"}, nil
	}
	original, err := owner.ObserveIOCgroup(ctx, *request)
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	if original.Presence == provider.PresenceUnknown {
		return original, nil
	}
	if original.Presence != legacy.Presence {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "I/O original cgroup and logical presence disagree"}, nil
	}
	return legacy, nil
}

// removeAttemptCgroup routes I/O teardown through its original inode guard,
// including rollback after a partial effect; no live init is needed to remove
// an empty original, and no replacement is accepted by logical name alone.
func (engine *Engine) removeAttemptCgroup(ctx context.Context, receipt ownership.Receipt, id operation.OperationID, cancelled *provider.ExecutorActorReference) (provider.CleanupObservation, error) {
	request, err := engine.ioCgroupRequest(ctx, receipt)
	if err != nil {
		return provider.CleanupObservation{}, err
	}
	if request == nil {
		actor, owned, err := engine.executorRuntimeForReceipt(ctx, receipt)
		if err != nil {
			return provider.CleanupObservation{}, err
		}
		if owned {
			return engine.removeExecutorResource(ctx, actor, id, receipt, cancelled)
		}
		return engine.providers.Cgroup.RemoveAttemptCgroup(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
	}
	owner, err := engine.ioCgroupOwnerFor(ctx, receipt)
	if err != nil {
		return provider.CleanupObservation{}, err
	}
	return owner.RemoveIOCgroup(ctx, *request)
}

// ManagedOCIIOAvailable reports complete public wiring only. Actual source,
// device, kernel and gate admission remains mandatory for each new Attempt.
func (engine *Engine) ManagedOCIIOAvailable() bool {
	if engine == nil || engine.providers.IO == nil || engine.providers.Filesystem == nil {
		return false
	}
	_, ok := engine.providers.IO.(provider.IOCgroupOwner)
	return ok
}
