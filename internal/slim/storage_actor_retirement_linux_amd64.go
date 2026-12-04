//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/bundle"
	"mydocker/internal/mount"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

// storageActorRetirement binds one admitted cleanup operation and the complete
// real order of its effects to the original live actor. There is no restore
// constructor; a journal record is never a substitute for its held capability.
type storageActorRetirement struct {
	cleanup        snapshot.QuotaCleanupRequest
	observed       shim.Observation
	pivot          storageActorPivot
	retired        storageActorFrame
	unmounted      mount.QuotaNamespaceUnmount
	removed        map[ownership.Kind]bool
	authority      storagequota.RetirementAuthority
	cgroupRemoved  bool
	preQuotaClosed bool
	beforeFinalize bool
	gatedStep      int
}

// storageActorRuntimeClosure is produced after all wrapper handlers drain.
// Both the terminal/gated state and actual pivot come from the original PID1.
type storageActorRuntimeClosure struct {
	Pivot       storageActorPivot `json:"pivot"`
	Observation shim.Observation  `json:"observation"`
}

// storageActorCleanupOrder names the private resource dependencies of an
// originally finalized attempt. The common cgroup remains daemon-owned.
var storageActorCleanupOrder = [...]ownership.Kind{ownership.KindInitProcess, ownership.KindRootfsMount, ownership.KindBundle, ownership.KindOverlayMount, ownership.KindMountNamespacePin, ownership.KindMountNamespace, ownership.KindPIDNamespace, ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate}

// originalCleanupReceipt matches adopted or pending resource identities
// against the exact publication produced by this attempt, including the
// Builder's independent hash vocabulary rather than the actor-specific digest.
func (attempt *storageActorAttempt) originalCleanupReceipt(claim ownership.Receipt) error {
	var original ownership.Receipt
	switch claim.Kind {
	case ownership.KindInitProcess:
		original = attempt.init
	case ownership.KindRootfsMount:
		original = attempt.finalReceipt
	case ownership.KindBundle:
		original = attempt.bundleResult.Receipt
	case ownership.KindOverlayMount, ownership.KindSnapshot:
		if attempt.source == nil {
			return errors.New("actor cleanup lacks original source")
		}
		attempt.source.mu.Lock()
		if claim.Kind == ownership.KindOverlayMount {
			original = attempt.source.overlayReceipt
		} else {
			original = attempt.source.snapshotReceipt
		}
		attempt.source.mu.Unlock()
	case ownership.KindMountNamespacePin:
		original = attempt.pinReceipt
	case ownership.KindMountNamespace, ownership.KindPIDNamespace:
		original = attempt.namespaces[claim.Kind]
	case ownership.KindStreams:
		original = attempt.birth.Streams
	case ownership.KindStartGate:
		original = attempt.birth.Gate
	default:
		return errors.New("actor cleanup resource unsupported")
	}
	if claim.Adopted {
		var err error
		original, err = original.Adopt()
		if err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(original, claim) {
		return errors.New("actor cleanup resource differs from retained acquisition")
	}
	return nil
}

// removeResource binds a public cleanup to its original create or independent
// delete. An exact replay reads its completed phase. Any partial effect fences
// all subsequent mutation and retains the original objects for diagnosis.
// Each finalized removal requires the historical configuration until the last gate closes.
func (attempt *storageActorAttempt) removeResource(ctx context.Context, server *storageActorServer, request providerapi.ExecutorCleanupRequest) (_ providerapi.CleanupObservation, resultErr error) {
	var zero providerapi.CleanupObservation
	if ctx == nil || ctx.Err() != nil || server == nil || attempt == nil {
		return zero, errors.New("actor cleanup unavailable")
	}
	if err := request.Validate(); err != nil {
		return zero, err
	}
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	if request.Reference != attempt.reference || attempt.unknown != nil {
		return zero, errors.Join(errors.New("actor cleanup reference unavailable"), attempt.unknown)
	}
	receipt := request.Resource.Receipt
	if err := attempt.originalCleanupReceipt(receipt); err != nil {
		return zero, err
	}
	if request.Operation.Type == operation.TypeCreate && (attempt.cancelFence == nil || !reflect.DeepEqual(attempt.cancelFence.CreateOperation, request.Operation)) || request.Operation.Type == operation.TypeDelete && attempt.cancelFence != nil {
		return zero, errors.New("actor cleanup rollback/delete ownership differs")
	}
	q := snapshot.QuotaCleanupRequest{Preparation: snapshot.QuotaRequest{Key: attempt.birth.Owner.Token, ParentChainID: attempt.birth.ParentChainID, AttemptID: attempt.birth.AttemptID, Reservation: attempt.reservation}, OperationID: request.Operation.ID, Type: request.Operation.Type, Fingerprint: request.Operation.Fingerprint}
	if request.Operation.Type == operation.TypeCreate && attempt.reservation.ProjectID == 0 && attempt.source == nil && attempt.snapshotRequestSHA256 == "" {
		return attempt.removeBeforeQuota(ctx, request, q)
	}
	if err := q.Validate(); err != nil {
		return zero, err
	}
	if attempt.retirement != nil && attempt.retirement.cleanup != q {
		return zero, errors.New("actor cleanup operation changed")
	}
	if request.Operation.Type == operation.TypeCreate && !attempt.rootMetadataStarted && attempt.source != nil && attempt.child != nil && !attempt.child.finalized {
		return attempt.removeBeforeFinalize(ctx, server, request, q)
	}
	if attempt.child == nil || !attempt.child.finalized || attempt.rootMetadata == nil || attempt.rootExposure == nil || attempt.finalReceipt.EvidenceSHA256 == "" {
		return zero, errors.New("actor cleanup lacks finalized original")
	}
	gone := providerapi.ResourceObservation{Presence: providerapi.PresenceAbsent, Verified: true}
	retirement := attempt.retirement
	if retirement != nil && retirement.removed[receipt.Kind] {
		return providerapi.CleanupObservation{Disposition: providerapi.CleanupAlreadyAbsent, After: gone}, nil
	}
	for _, kind := range storageActorCleanupOrder {
		if kind == receipt.Kind {
			break
		}
		if retirement == nil || !retirement.removed[kind] {
			return zero, errors.New("actor cleanup predecessor still active")
		}
	}
	if err := attempt.verifyFinalConfiguration(); err != nil {
		attempt.unknown = err
		return zero, err
	}
	if retirement == nil {
		observed, err := attempt.inspectForRetirement(ctx)
		if err != nil {
			return zero, err
		}
		if observed.State != shim.StateTerminal && observed.State != shim.StatePrepared {
			return zero, errors.New("actor cleanup requires gated or terminal original")
		}
		retirement = &storageActorRetirement{cleanup: q, observed: observed, removed: make(map[ownership.Kind]bool)}
		attempt.retirement = retirement
	}
	defer func() {
		if resultErr != nil {
			attempt.unknown = errors.Join(attempt.unknown, resultErr)
		}
	}()
	if err := attempt.journal.append(ctx, &attempt.reference, "remove-before", request); err != nil {
		return zero, err
	}
	switch receipt.Kind {
	case ownership.KindInitProcess:
		resultErr = attempt.closeFinalRuntime(ctx)
	case ownership.KindRootfsMount:
		if !retirement.pivot.Closed || !attempt.child.closed || !attempt.child.anchor.Released() || (attempt.workspaceData != nil && attempt.workspacePinAbsent == nil) {
			resultErr = errors.New("actor runtime projections or PID1 not closed")
		}
	case ownership.KindBundle:
		resultErr = attempt.removeActorBundle(ctx, server.builder)
	case ownership.KindOverlayMount:
		resultErr = attempt.removeFinalOverlay(ctx)
	case ownership.KindMountNamespacePin:
		resultErr = attempt.removeFinalPin(ctx)
	case ownership.KindMountNamespace, ownership.KindPIDNamespace:
		if attempt.namespaceHandles[receipt.Kind] != nil || !retirement.removed[ownership.KindMountNamespacePin] {
			resultErr = errors.New("actor retained namespace not closed")
		}
	case ownership.KindSnapshot:
		resultErr = attempt.retireFinalQuota(ctx, server.snapshotter)
	case ownership.KindStreams, ownership.KindStartGate:
		resultErr = attempt.removeFinalArtifact(ctx, receipt.Kind)
	default:
		return zero, errors.New("actor unsupported cleanup phase")
	}
	if resultErr != nil {
		return zero, resultErr
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "remove-closed", request); err != nil {
		return zero, err
	}
	retirement.removed[receipt.Kind] = true
	return providerapi.CleanupObservation{Disposition: providerapi.CleanupRemoved, After: gone}, nil
}

// removeActorBundle compares the original Builder publication and verifies
// actual absence on removal under the actor's existing cleanup lock.
func (attempt *storageActorAttempt) removeActorBundle(ctx context.Context, builder *bundle.Builder) error {
	if builder == nil {
		return errors.New("actor Bundle builder unavailable")
	}
	var original bundle.Bundle
	if err := strictjson.Decode(attempt.bundleResult.Bundle, &original); err != nil {
		return err
	}
	current, err := builder.Get(ctx, attempt.birth.AttemptID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(original, current) {
		return errors.New("actor original Bundle publication changed")
	}
	if err := builder.Remove(ctx, attempt.birth.AttemptID, bundle.RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: current.ChecksumSHA256}); err != nil {
		return err
	}
	_, err = builder.Get(ctx, attempt.birth.AttemptID)
	if !errors.Is(err, bundle.ErrNotFound) {
		return errors.Join(errors.New("actor Bundle absence unconfirmed"), err)
	}
	return nil
}

// inspectForRetirement obtains the original gate/terminal state before freezing
// new actions. An active command is rejected without starting a cleanup.
func (attempt *storageActorAttempt) inspectForRetirement(ctx context.Context) (shim.Observation, error) {
	var zero shim.Observation
	child := attempt.child
	child.mu.Lock()
	defer child.mu.Unlock()
	if !child.finalized || child.closed || child.uncertain != nil {
		return zero, errors.New("actor finalized original unavailable")
	}
	request := shim.ControlRequest{SchemaVersion: shim.SchemaVersion, Owner: attempt.birth.Owner, RequestID: "retire-inspect", Action: shim.ActionInspect}
	frame, err := child.exchangeLocked(ctx, "control", "controlled", request)
	if err != nil {
		return zero, err
	}
	var reply shim.ControlResponse
	if err := strictjson.Decode(frame.Payload, &reply); err != nil {
		return zero, err
	}
	if err := storageActorReplyMatches(frame, child.binding, child.sequence-1, "controlled", reply); err != nil {
		return zero, err
	}
	if err := reply.Validate(); err != nil {
		return zero, err
	}
	if reply.RequestID != request.RequestID || reply.Observation == nil || reply.Error != nil {
		return zero, errors.New("actor final observation unavailable")
	}
	o := *reply.Observation
	if o.Owner != attempt.birth.Owner || o.Mode != shim.ModeInit || o.AttemptID != attempt.birth.AttemptID || o.SandboxID != attempt.birth.SandboxID || string(o.ContainerID) != attempt.birth.Owner.Target.ID || o.WrapperEvidence != attempt.finalReceipt.Attributes["wrapper_evidence_sha256"] || !reflect.DeepEqual(o.Rootfs, &attempt.finalObservation.Rootfs) {
		return zero, errors.New("actor cleanup observation differs from original wrapper")
	}
	return o, nil
}

// closeFinalRuntime freezes the original pin, then requires the actual PID1's
// two normal closure replies, pipe EOFs, zero exit, sole wait and every Close.
// It removes only the reaped attempt's AppArmor namespace and spool contents.
func (attempt *storageActorAttempt) closeFinalRuntime(ctx context.Context) error {
	state, child, pin := attempt.retirement, attempt.child, attempt.pinOwner
	if pin == nil || pin.pin == nil || pin.child != child || attempt.applicationSpool == nil || attempt.apparmor == nil || attempt.inputs == nil {
		return errors.New("actor final runtime lacks original owners")
	}
	pin.mu.Lock()
	defer pin.mu.Unlock()
	if pin.uncertain != nil {
		return pin.uncertain
	}
	if err := pin.pin.freezePrincipal(ctx, nil, nil, pin, state.cleanup.OperationID); err != nil {
		return err
	}
	child.mu.Lock()
	defer child.mu.Unlock()
	if !child.finalized || child.closed || child.uncertain != nil || child.anchor == nil {
		return errors.New("actor final runtime cannot be closed")
	}
	if err := attempt.inputs.verify(ctx, child.anchor.Identity().PID); err != nil {
		return err
	}
	closed, err := child.exchangeLocked(ctx, "close-runtime", "runtime-closed", nil)
	if err != nil {
		return err
	}
	var closure storageActorRuntimeClosure
	if err := strictjson.Decode(closed.Payload, &closure); err != nil {
		return err
	}
	if err := storageActorReplyMatches(closed, child.binding, child.sequence-1, "runtime-closed", closure); err != nil {
		return err
	}
	if err := closure.Observation.Validate(); err != nil {
		return err
	}
	if !reflect.DeepEqual(closure.Observation, state.observed) {
		return errors.New("actor wrapper state changed during final closure")
	}
	state.pivot = closure.Pivot
	var born storageActorNewbornObservation
	if err := strictjson.Decode(child.ready.Payload, &born); err != nil {
		return err
	}
	p := state.pivot
	if !p.ForwardAttempted || !p.ForwardComplete || !p.ReverseAttempted || !p.ReverseComplete || !p.Closed || p.OwnedFDs == 0 || p.ClosedFDs != p.OwnedFDs || p.Overlay != storageActorSnapshotIdentity(attempt.rootMetadata.Root) || p.OldRootAnchor != storageActorSnapshotIdentity(attempt.rootMetadata.Anchors[3]) || born.Scratch.Target != p.Bare || p.Namespace != born.Namespaces["mnt"] || p.Initial.Device != born.Root.Device || p.Initial.Inode != born.Root.Inode || p.Initial.MountID != born.Root.MountID {
		return errors.New("actor closed pivot differs from original roots")
	}
	before, err := parseStorageActorPivotRows([]byte(p.BeforeMountInfo))
	if err != nil {
		return err
	}
	if err := addStorageActorWorkspaceRow(before, attempt.workspaceSeal, p.Overlay.MountID, true); err != nil {
		return err
	}
	if err := verifyStorageActorPivotRows(before, []byte(p.RestoredMountInfo)); err != nil {
		return err
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "runtime-reversed", p); err != nil {
		return err
	}
	state.retired, err = child.exchangeLocked(ctx, "retire-runtime", "retired", nil)
	if err != nil {
		return err
	}
	seq := child.sequence - 1
	check := func() error {
		if !child.finalized || child.cancelAttempted || !state.pivot.Closed || !state.pivot.ReverseComplete {
			return errors.New("actor final runtime reap predecessor changed")
		}
		return storageActorReplyMatches(state.retired, child.binding, seq, "retired", nil)
	}
	if err := check(); err != nil {
		return err
	}
	if err := child.reapNormal(ctx, check); err != nil {
		return err
	}
	if err := attempt.inputs.verify(ctx, 0); err != nil {
		return err
	}
	if err := attempt.apparmor.Close(); err != nil {
		return err
	}
	if err := attempt.removeRetiredSpool(ctx); err != nil {
		return err
	}
	return attempt.journal.append(ctx, &attempt.reference, "runtime-reaped", struct {
		Frame    storageActorFrame       `json:"frame"`
		Evidence storageActorChildRecord `json:"child"`
	}{state.retired, child.recordLocked()})
}

// removeRetiredSpool requires the original terminal chain before opening an
// application-written graph for bounded, identity-checked disposal.
func (attempt *storageActorAttempt) removeRetiredSpool(ctx context.Context) (resultErr error) {
	child, owner := attempt.child, attempt.applicationSpool
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.child != child || child.applicationSpool != owner || !owner.borrowed || !owner.ready || owner.unknown != nil || !child.closed || !child.finalized || child.uncertain != nil || child.anchor == nil || !child.anchor.Released() || !child.outputEOF || !child.diagnosticEOF || child.diagnosticError != "" || len(child.diagnosticPrefix) != 0 || child.pidfd != -1 || child.process != nil || child.input != nil || child.output != nil || child.diagnostic != nil {
		return errors.New("actor spool final closure unproven")
	}
	if err := storageActorReplyMatches(attempt.retirement.retired, child.binding, child.sequence-1, "retired", nil); err != nil {
		return err
	}
	defer func() { owner.unknown = errors.Join(owner.unknown, resultErr) }()
	if err := owner.verifyLocked(); err != nil {
		return err
	}
	graph, err := captureStorageActorSpoolGraph(owner.leaf, owner.record.Leaf, owner.record.Policy, owner.ops)
	if err != nil {
		if graph != nil {
			err = errors.Join(err, graph.close())
		}
		return err
	}
	if err := graph.removeContents(); err != nil {
		return errors.Join(err, graph.close())
	}
	if err := graph.close(); err != nil {
		return err
	}
	return owner.removeEmptyLocked(ctx)
}
