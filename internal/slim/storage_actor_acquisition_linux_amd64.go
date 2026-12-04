//go:build linux && amd64

package slim

import (
	"context"
	"errors"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
)

// beginAcquisition reserves only the filesystem creator's incomplete callback
// window. It does not restrict other already-prepared live Attempts and never
// keeps the registry mutex held while a client checkpoints Snapshot/Overlay.
func (server *storageActorServer) beginAcquisition(attempt *storageActorAttempt) error {
	if server == nil || attempt == nil {
		return errors.New("actor acquisition requires its live owner")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.unknown != nil {
		return errors.Join(errors.New("actor filesystem owner unknown"), server.unknown)
	}
	if server.acquiring != nil {
		return errors.New("actor filesystem acquisition is busy")
	}
	server.acquiring = attempt
	return nil
}

// endAcquisition releases the exact in-memory serialization slot only after
// its producer stack returned. Unknown allocation/source effects remain on the
// Attempt and Manager; freeing this mutex slot cannot retire those resources.
func (server *storageActorServer) endAcquisition(attempt *storageActorAttempt) {
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.acquiring != attempt {
		server.unknown = errors.Join(server.unknown, errors.New("actor acquisition owner changed"))
		return
	}
	server.acquiring = nil
}

// ensureSnapshot invokes ReserveFresh and the real synchronous source creator
// once. The before-effect record includes the original allocator incarnation;
// a lost reserve response is permanently unknown even if later inventory finds
// an allocation. Transport retries only wait on the original continuation.
func (server *storageActorServer) ensureSnapshot(request providerapi.ExecutorSnapshotRequest) (ownership.Receipt, error) {
	attempt, err := server.lookupReference(request.Reference)
	if err != nil {
		return ownership.Receipt{}, err
	}
	attempt.mu.Lock()
	if attempt.cancelFence != nil {
		attempt.mu.Unlock()
		return ownership.Receipt{}, errors.New("actor acquisition fenced by cancellation")
	}
	if err := request.ValidateFor(attempt.reference.Incarnation, attempt.birth); err != nil {
		attempt.mu.Unlock()
		return ownership.Receipt{}, err
	}
	if err := requireStorageActorReceipt(request.Pin, attempt.pinReceipt); err != nil {
		attempt.mu.Unlock()
		return ownership.Receipt{}, err
	}
	if attempt.unknown != nil {
		err := attempt.unknown
		attempt.mu.Unlock()
		return ownership.Receipt{}, errors.Join(errors.New("actor source original unknown"), err)
	}
	if attempt.source != nil {
		source := attempt.source
		attempt.mu.Unlock()
		return source.awaitPrepared(server.ctx)
	}
	if attempt.snapshotRequestSHA256 != "" || attempt.pinOwner == nil || server.manager == nil || server.snapshotter == nil {
		attempt.mu.Unlock()
		return ownership.Receipt{}, errors.New("actor source has no fresh original producer")
	}
	if err := server.beginAcquisition(attempt); err != nil {
		attempt.mu.Unlock()
		return ownership.Receipt{}, err
	}
	err = attempt.startSource(server.ctx, server.manager, server.snapshotter, request)
	source := attempt.source
	if err != nil {
		attempt.unknown = errors.Join(attempt.unknown, err)
		if attempt.apparmor != nil {
			attempt.apparmor.Taint(err)
		}
	}
	attempt.mu.Unlock()
	if err != nil {
		server.endAcquisition(attempt)
		return ownership.Receipt{}, err
	}
	go server.finishSource(attempt, source)
	return source.awaitPrepared(server.ctx)
}

// startSource runs under the actual Attempt lock and the creator reservation.
// It records the original Manager before its irreversible fresh reservation,
// preserving returned partial evidence on every failure instead of replaying.
func (attempt *storageActorAttempt) startSource(ctx context.Context, manager *storagequota.Manager, store *snapshot.FileSnapshotter, request providerapi.ExecutorSnapshotRequest) error {
	digest, err := ownership.EvidenceDigest(request)
	if err != nil {
		return err
	}
	attempt.snapshotRequestSHA256 = digest
	if err := attempt.verifyGatedNewborn(ctx); err != nil {
		return err
	}
	owner := attempt.pinOwner
	owner.mu.Lock()
	if owner.uncertain != nil || owner.pin == nil || owner.sourceStarted {
		owner.mu.Unlock()
		return errors.New("actor source principal unavailable")
	}
	pin := owner.pin
	pin.mu.Lock()
	err = errors.Join(pin.verifyRecords(ctx), pin.observePin(ctx))
	intent := pin.intent.Quota
	pin.mu.Unlock()
	owner.mu.Unlock()
	if err != nil {
		return err
	}
	attempt.allocatorOriginal, err = manager.ObserveOriginal(ctx)
	if err != nil {
		return err
	}
	if attempt.allocatorOriginal != attempt.journal.origin.Manager {
		return errors.New("actor allocator differs from its original filesystem incarnation")
	}
	if attempt.allocatorOriginal.Epoch.Device == attempt.journal.identity.Device {
		return errors.New("actor control and quota source filesystem alias")
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "source-reserve-before", struct {
		RequestSHA256 string                        `json:"request_sha256"`
		Original      storagequota.ManagerOriginal  `json:"original"`
		Intent        storagequota.AllocationIntent `json:"intent"`
	}{digest, attempt.allocatorOriginal, intent}); err != nil {
		return err
	}
	attempt.reservation, err = manager.ReserveFresh(ctx, intent, attempt.allocatorOriginal)
	if err != nil {
		return err
	}
	if !attempt.allocatorOriginal.Matches(attempt.reservation) || attempt.reservation.Intent != intent {
		return errors.New("actor fresh reservation changed allocator original")
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "source-reserved", attempt.reservation); err != nil {
		return err
	}
	quotaRequest := snapshot.QuotaRequest{Key: attempt.birth.Owner.Token, ParentChainID: attempt.birth.ParentChainID, AttemptID: attempt.birth.AttemptID, Reservation: attempt.reservation}
	attempt.source, err = startStorageActorSource(ctx, owner, store, quotaRequest)
	return err
}

// finishSource observes the exact callback's return before freeing the creator
// slot. A failed source remains unknown and cannot be retried by a later RPC.
func (server *storageActorServer) finishSource(attempt *storageActorAttempt, source *storageActorSourceContinuation) {
	<-source.done
	source.mu.Lock()
	failure := source.failure
	source.mu.Unlock()
	attempt.mu.Lock()
	if failure != nil {
		attempt.unknown = errors.Join(attempt.unknown, failure)
		if attempt.apparmor != nil {
			attempt.apparmor.Taint(failure)
		}
	}
	attempt.mu.Unlock()
	server.endAcquisition(attempt)
}

// verifyGatedNewborn checks actual clone liveness and original cgroup without
// consuming a wait. It is valid only before finalization opens command birth.
func (attempt *storageActorAttempt) verifyGatedNewborn(ctx context.Context) error {
	if attempt.child == nil || attempt.inputs == nil {
		return errors.New("actor newborn originals unavailable")
	}
	child := attempt.child
	child.mu.Lock()
	defer child.mu.Unlock()
	if child.anchor == nil || child.uncertain != nil || child.closed || child.finalized || child.cancelAttempted || child.sequence != 1 {
		return errors.New("actor newborn gate changed")
	}
	if _, ended, err := child.anchor.ObserveExit(ctx); err != nil || ended {
		return errors.Join(errors.New("actor original newborn ended"), err)
	}
	if err := attempt.inputs.verify(ctx, child.anchor.Identity().PID); err != nil {
		return err
	}
	if _, ended, err := child.anchor.ObserveExit(ctx); err != nil || ended {
		return errors.Join(errors.New("actor newborn changed during verification"), err)
	}
	return nil
}
