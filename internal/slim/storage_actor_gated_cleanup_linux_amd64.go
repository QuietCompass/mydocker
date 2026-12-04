//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
)

// hasStoppedSource admits the unique outcome returned after all creator FDs
// closed without mounting. The source has settled under the acquisition fence.
func (a *storageActorAttempt) hasStoppedSource() bool {
	s := a.source
	return s != nil && s.stopping && !s.accepted && s.failure == nil && s.stoppedSource.ClosedBeforeMount(s.stoppedOutcome) && s.exposure == nil && s.completion == (snapshot.QuotaNamespaceCompletion{}) && s.checkpoint.Prepared.Authority.Reservation == a.reservation
}

// bindGatedSource joins the settled source with its same-instance pin owner
// before the first inverse. Changed or lost preparation never implies absence.
func (a *storageActorAttempt) bindGatedSource(q snapshot.QuotaCleanupRequest) error {
	s := a.source
	if a.rootMetadataStarted || a.rootMetadata != nil || a.finalReceipt.EvidenceSHA256 != "" || a.child == nil || a.child.finalized || s == nil || a.pinOwner == nil || s.owner != a.pinOwner || a.pinOwner.pin == nil || a.pinOwner.pin != a.rawPin || a.pinOwner.child != a.child || !a.pinOwner.sourceStarted || !a.allocatorOriginal.Matches(a.reservation) {
		return errors.New("actor gated rollback lacks pre-finalization originals")
	}
	select {
	case <-s.done:
	default:
		return errors.New("actor gated rollback source still live")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopping || s.failure != nil || s.checkpoint.Key != q.Preparation.Key || s.checkpoint.ParentChainID != q.Preparation.ParentChainID || s.checkpoint.Prepared.Authority.Reservation != q.Preparation.Reservation || s.snapshotReceipt.EvidenceSHA256 == "" {
		return errors.New("actor gated rollback source checkpoint differs")
	}
	if a.hasStoppedSource() {
		if a.bundleRequestSHA256 != "" || s.overlayReceipt.EvidenceSHA256 != "" {
			return errors.New("never-mounted actor has unexpected publication")
		}
		return nil
	}
	e, c := s.exposure, s.completion
	if !s.accepted || s.stoppedOutcome != nil || e == nil || c.PreparedSHA256 != e.Checksum || c.Checksum == "" || e.Owner.Namespace != a.rawPin.intent.Namespace || e.Owner.Init != a.rawPin.intent.Init || e.Owner.Root != a.rawPin.intent.Root || e.Authority.Reservation != a.reservation || e.Target != storageActorRootfsTarget || e.Sources != s.checkpoint.Sources || s.overlayReceipt.Attributes["overlay_checksum"] != c.Checksum || (a.bundleRequestSHA256 == "") != (len(a.bundleResult.Bundle) == 0) {
		return errors.New("actor gated rollback lacks original completed overlay")
	}
	a.rootExposure, a.rootCompletion = e, c
	return nil
}

// removeBeforeFinalize advances through real pre-finalization effects in the
// shared inverse order. A lost acquisition reply can leave an additional real
// source or Bundle; its own original is removed before its predecessors.
func (a *storageActorAttempt) removeBeforeFinalize(ctx context.Context, server *storageActorServer, req providerapi.ExecutorCleanupRequest, q snapshot.QuotaCleanupRequest) (_ providerapi.CleanupObservation, resultErr error) {
	var zero providerapi.CleanupObservation
	cancel := a.cancelFence
	if cancel == nil || a.cancelResult.Phase != "acquisition-closed" || !reflect.DeepEqual(cancel.CreateOperation, req.Operation) {
		return zero, errors.New("actor gated rollback lacks closed create")
	}
	want := req.Resource.Receipt.Kind
	claimed := map[ownership.Kind]bool{}
	for _, r := range cancel.Receipts {
		claimed[r.Kind] = true
	}
	if !claimed[ownership.KindMountNamespacePin] || !claimed[want] || claimed[ownership.KindRootfsMount] {
		return zero, errors.New("actor gated rollback receipt prefix differs")
	}
	state := a.retirement
	if state != nil && (!state.beforeFinalize || state.cleanup != q) {
		return zero, errors.New("actor gated rollback operation changed")
	}
	if state != nil && state.removed[want] {
		return providerapi.CleanupObservation{Disposition: providerapi.CleanupAlreadyAbsent, After: absentObservation()}, nil
	}
	for _, k := range storageActorCleanupOrder {
		if k == want {
			break
		}
		if claimed[k] && (state == nil || !state.removed[k]) {
			return zero, errors.New("actor gated rollback predecessor still held")
		}
	}
	if state == nil {
		if err := a.bindGatedSource(q); err != nil {
			return zero, err
		}
		state = &storageActorRetirement{cleanup: q, beforeFinalize: true, removed: map[ownership.Kind]bool{}}
		a.retirement = state
	}
	defer func() {
		if resultErr != nil {
			a.unknown = errors.Join(a.unknown, resultErr)
		}
	}()
	if err := a.journal.append(ctx, &a.reference, "gated-remove-before", req); err != nil {
		return zero, err
	}
	for state.gatedStep < len(storageActorCleanupOrder) {
		k := storageActorCleanupOrder[state.gatedStep]
		if err := a.removeGatedStep(ctx, server, k); err != nil {
			return zero, err
		}
		state.gatedStep++
		if k != want {
			continue
		}
		if err := a.journal.append(ctx, &a.reference, "gated-remove-closed", req); err != nil {
			return zero, err
		}
		state.removed[k] = true
		return providerapi.CleanupObservation{Disposition: providerapi.CleanupRemoved, After: absentObservation()}, nil
	}
	return zero, errors.New("actor gated rollback advanced past requested resource")
}

// removeGatedStep releases only a positively held original at its dependency
// frontier. Stages that never started perform no mutation or publication.
func (a *storageActorAttempt) removeGatedStep(ctx context.Context, server *storageActorServer, kind ownership.Kind) error {
	switch kind {
	case ownership.KindInitProcess:
		if err := a.verifyGatedNewborn(ctx); err != nil {
			return err
		}
		o := a.pinOwner
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.uncertain != nil {
			return o.uncertain
		}
		if err := o.pin.freezePrincipal(ctx, nil, nil, o, a.retirement.cleanup.OperationID); err != nil {
			return err
		}
		var overlay *snapshot.QuotaNamespaceCompletion
		if a.rootExposure != nil {
			overlay = &a.rootCompletion
		}
		if err := a.child.cancelGated(ctx, overlay); err != nil {
			return err
		}
		if err := a.inputs.verify(ctx, 0); err != nil {
			return err
		}
		if err := a.apparmor.Close(); err != nil {
			return err
		}
		return a.journal.append(ctx, &a.reference, "runtime-reaped", a.child.record())
	case ownership.KindRootfsMount:
		if a.rootMetadataStarted || a.rootMetadata != nil || a.child.finalized {
			return errors.New("gated cleanup unexpectedly reached finalized view")
		}
	case ownership.KindBundle:
		if a.bundleRequestSHA256 != "" {
			return a.removeActorBundle(ctx, server.builder)
		}
	case ownership.KindOverlayMount:
		if a.rootExposure != nil {
			return a.removeFinalOverlay(ctx)
		}
		if !a.hasStoppedSource() {
			return errors.New("actor lost never-mounted source outcome")
		}
	case ownership.KindMountNamespacePin:
		return a.removeFinalPin(ctx)
	case ownership.KindMountNamespace, ownership.KindPIDNamespace:
		if a.namespaceHandles[kind] != nil || a.pinMount == nil || !a.pinMount.released {
			return errors.New("actor gated namespace still held")
		}
	case ownership.KindSnapshot:
		return a.retireFinalQuota(ctx, server.snapshotter)
	case ownership.KindStreams, ownership.KindStartGate:
		if a.retirement.authority.Validate() != nil {
			return errors.New("actor gated quota retirement unresolved")
		}
		return a.removeFinalArtifact(ctx, kind)
	default:
		return errors.New("actor gated cleanup has unsupported effect")
	}
	return nil
}
