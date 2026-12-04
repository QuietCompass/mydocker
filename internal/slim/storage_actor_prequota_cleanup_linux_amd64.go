//go:build linux && amd64

package slim

import (
	"context"
	"errors"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
)

// removeBeforeQuota rolls back only the stages acknowledged (or actually born
// but not returned) before the Snapshot allocator request. It never turns a
// missing quota capability into permission to delete storage.
func (attempt *storageActorAttempt) removeBeforeQuota(ctx context.Context, request providerapi.ExecutorCleanupRequest, q snapshot.QuotaCleanupRequest) (_ providerapi.CleanupObservation, resultErr error) {
	var zero providerapi.CleanupObservation
	cancel := attempt.cancelFence
	if cancel == nil || attempt.cancelResult.Phase != "acquisition-closed" || cancel.CreateOperation.ID != q.OperationID || attempt.reservation.ProjectID != 0 || attempt.source != nil || attempt.snapshotRequestSHA256 != "" || attempt.rootMetadataStarted || attempt.rootMetadata != nil || attempt.finalReceipt.EvidenceSHA256 != "" || attempt.child != nil && attempt.child.finalized {
		return zero, errors.New("actor pre-quota rollback lacks original closed acquisition")
	}
	wanted := request.Resource.Receipt.Kind
	claimed := false
	for _, r := range cancel.Receipts {
		switch r.Kind {
		case ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindInitProcess, ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindMountNamespacePin:
		default:
			return zero, errors.New("actor pre-quota rollback contains later resource")
		}
		if r.Kind == wanted {
			claimed = true
		}
	}
	if !claimed {
		return zero, errors.New("actor rollback resource absent from original cancel fence")
	}
	state := attempt.retirement
	if state != nil && state.cleanup != q {
		return zero, errors.New("actor pre-quota rollback identity changed")
	}
	gone := absentObservation()
	if state != nil && state.removed[wanted] {
		return providerapi.CleanupObservation{Disposition: providerapi.CleanupAlreadyAbsent, After: gone}, nil
	}
	for _, prior := range storageActorCleanupOrder {
		if prior == wanted {
			break
		}
		for _, receipt := range cancel.Receipts {
			if receipt.Kind == prior && (state == nil || !state.removed[prior]) {
				return zero, errors.New("actor pre-quota rollback predecessor still held")
			}
		}
	}
	if state == nil {
		state = &storageActorRetirement{cleanup: q, removed: make(map[ownership.Kind]bool)}
		attempt.retirement = state
	}
	defer func() {
		if resultErr != nil {
			attempt.unknown = errors.Join(attempt.unknown, resultErr)
		}
	}()
	if err := attempt.journal.append(ctx, &attempt.reference, "prequota-remove-before", request); err != nil {
		return zero, err
	}
	if !state.preQuotaClosed {
		if err := attempt.closePreQuotaOriginals(ctx); err != nil {
			return zero, err
		}
		if err := attempt.journal.append(ctx, &attempt.reference, "prequota-originals-closed", q.OperationID); err != nil {
			return zero, err
		}
		state.preQuotaClosed = true
	}
	switch wanted {
	case ownership.KindStartGate, ownership.KindStreams:
		if err := attempt.removeFinalArtifact(ctx, wanted); err != nil {
			return zero, err
		}
	case ownership.KindInitProcess, ownership.KindMountNamespacePin, ownership.KindMountNamespace, ownership.KindPIDNamespace:
	default:
		return zero, errors.New("actor pre-quota rollback kind unavailable")
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "prequota-remove-closed", request); err != nil {
		return zero, err
	}
	state.removed[wanted] = true
	return providerapi.CleanupObservation{Disposition: providerapi.CleanupRemoved, After: gone}, nil
}

// closePreQuotaOriginals settles any real newborn response lost between two
// create checkpoints, including its sole wait and optional original pin. When
// cancellation won registration before birth, the only effects to acquire are
// the independently created Gate and Streams under the configured runtime root.
func (attempt *storageActorAttempt) closePreQuotaOriginals(ctx context.Context) error {
	if attempt.child == nil {
		if attempt.apparmor != nil || attempt.inputs != nil || attempt.applicationSpool != nil || attempt.pinOwner != nil || attempt.rawPin != nil || len(attempt.namespaces) != 0 || len(attempt.namespaceHandles) != 0 || attempt.process != nil || attempt.init.EvidenceSHA256 != "" {
			return errors.New("actor pre-birth cancellation has unresolved originals")
		}
		if attempt.artifacts == nil {
			var err error
			attempt.artifacts, err = openStorageActorArtifacts(attempt.runtimeRoot, attempt.birth)
			if err != nil {
				return err
			}
		}
		return attempt.artifacts.verify()
	}
	if attempt.inputs == nil || attempt.apparmor == nil || attempt.artifacts == nil || attempt.child.uncertain != nil || (attempt.rawPin != nil) != (attempt.pinOwner != nil) {
		return errors.New("actor pre-quota child original missing")
	}
	if attempt.pinOwner != nil {
		owner := attempt.pinOwner
		owner.mu.Lock()
		defer owner.mu.Unlock()
		if owner.uncertain != nil || owner.pin != attempt.rawPin || owner.child != attempt.child || owner.sourceStarted {
			return errors.New("actor pre-quota pin has unresolved acquisition")
		}
		if err := owner.pin.freezePrincipal(ctx, nil, nil, owner, attempt.retirement.cleanup.OperationID); err != nil {
			return err
		}
	}
	if err := attempt.child.cancelNewborn(ctx); err != nil {
		return err
	}
	if !attempt.child.closed || !attempt.child.cancelAttempted || attempt.child.anchor == nil || !attempt.child.anchor.Released() || !attempt.child.outputEOF || !attempt.child.diagnosticEOF || attempt.child.diagnosticError != "" {
		return errors.New("actor pre-quota child has no original terminal closure")
	}
	if err := storageActorReplyMatches(attempt.child.cancelled, attempt.child.binding, 1, "cancelled", nil); err != nil {
		return err
	}
	if err := attempt.inputs.verify(ctx, 0); err != nil {
		return err
	}
	if err := attempt.apparmor.Close(); err != nil {
		return err
	}
	if attempt.pinOwner != nil {
		return attempt.removeFinalPin(ctx)
	}
	for _, kind := range []ownership.Kind{ownership.KindMountNamespace, ownership.KindPIDNamespace} {
		if handle := attempt.namespaceHandles[kind]; handle != nil {
			delete(attempt.namespaceHandles, kind)
			if err := handle.Close(); err != nil {
				return err
			}
		}
	}
	if attempt.process != nil {
		p := attempt.process
		attempt.process = nil
		if err := p.Close(); err != nil {
			return err
		}
	}
	return ctx.Err()
}
