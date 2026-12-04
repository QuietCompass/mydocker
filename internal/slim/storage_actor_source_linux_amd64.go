//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"sync"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
)

// storageActorSourceContinuation owns a single synchronous creator callback
// across the daemon's Snapshot and Overlay checkpoints. Only its own goroutine
// touches the source; transport callers send typed requests, never capabilities.
// Actor death loses this object, so a persistent record cannot restart it.
type storageActorSourceContinuation struct {
	mu              sync.Mutex
	owner           *storageActorPinOwner
	prepared        chan struct{}
	done            chan struct{}
	steps           chan providerapi.ExecutorOverlayRequest
	stop            chan struct{}
	stopping        bool
	checkpoint      snapshot.QuotaNamespaceSourceCheckpoint
	livePreparation *snapshot.QuotaNamespaceSource
	snapshotReceipt ownership.Receipt
	overlayReceipt  ownership.Receipt
	completion      snapshot.QuotaNamespaceCompletion
	exposure        *snapshot.QuotaNamespaceExposure
	stoppedSource   *snapshot.QuotaNamespaceSource
	stoppedOutcome  error
	accepted        bool
	requestSHA256   string
	failure         error
}

// startStorageActorSource enters a fresh creator once under the original actor
// pin owner. Its context is the actor lifetime, not a socket/request lifetime;
// disconnecting after submission cannot cancel or recreate source ownership.
func startStorageActorSource(ctx context.Context, owner *storageActorPinOwner, store *snapshot.FileSnapshotter, request snapshot.QuotaRequest) (*storageActorSourceContinuation, error) {
	if ctx == nil || ctx.Err() != nil || owner == nil || store == nil || request.Validate() != nil {
		return nil, errors.New("actor source acquisition incomplete")
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.sourceStarted || owner.uncertain != nil || owner.pin == nil || request.Reservation.Intent != owner.pin.intent.Quota || request.ParentChainID != owner.birth.ParentChainID || request.Key != owner.birth.Owner.Token {
		return nil, errors.New("actor source acquisition conflicts with original birth")
	}
	owner.sourceStarted = true
	continuation := &storageActorSourceContinuation{owner: owner, prepared: make(chan struct{}), done: make(chan struct{}), steps: make(chan providerapi.ExecutorOverlayRequest, 1), stop: make(chan struct{})}
	if err := owner.journal.append(ctx, &owner.reference, "source-enter", request); err != nil {
		owner.uncertain = errors.Join(owner.uncertain, err)
		return nil, err
	}
	go continuation.run(ctx, store, request)
	return continuation, nil
}

// run keeps preparation, waiting and the real mount consumer on one callback
// stack, then publishes Overlay only after creator restoration and every FD
// Close. Its pending callbacks intentionally serialize this creator's next fresh
// acquisition; completed Attempts do not hold the creator gate.
func (continuation *storageActorSourceContinuation) run(ctx context.Context, store *snapshot.FileSnapshotter, request snapshot.QuotaRequest) {
	owner := continuation.owner
	preparedPublished := false
	var actualSource *snapshot.QuotaNamespaceSource
	complete, err := store.WithNewQuotaNamespaceSource(ctx, request, func(source *snapshot.QuotaNamespaceSource) error {
		actualSource = source
		checkpoint, err := source.PreparationCheckpoint(ctx)
		if err != nil {
			return err
		}
		receipt, err := newStorageActorReceipt(owner.reference, ownership.ProviderFilesystem, ownership.KindSnapshot, "namespace-executor-v1", map[string]string{"snapshot_key": request.Key, "image_digest": owner.birth.ImageDigest, "parent_chain_id": request.ParentChainID}, checkpoint)
		if err != nil {
			return err
		}
		if err := owner.journal.append(ctx, &owner.reference, "snapshot-prepared", struct {
			Receipt    ownership.Receipt                       `json:"receipt"`
			Checkpoint snapshot.QuotaNamespaceSourceCheckpoint `json:"checkpoint"`
		}{receipt, checkpoint}); err != nil {
			return err
		}
		continuation.mu.Lock()
		continuation.livePreparation = source
		continuation.checkpoint = checkpoint
		continuation.snapshotReceipt = receipt
		continuation.mu.Unlock()
		defer func() {
			continuation.mu.Lock()
			continuation.livePreparation = nil
			continuation.mu.Unlock()
		}()
		preparedPublished = true
		close(continuation.prepared)
		var step providerapi.ExecutorOverlayRequest
		select {
		case step = <-continuation.steps:
		case <-continuation.stop:
			return source.StopBeforeMount(ctx, checkpoint)
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := step.ValidateFor(owner.reference.Incarnation, owner.birth); err != nil {
			return err
		}
		if err := requireStorageActorReceipt(step.Snapshot, receipt); err != nil {
			return err
		}
		return owner.mountSource(ctx, source, storageActorRootfsTarget)
	})
	if actualSource.ClosedBeforeMount(err) {
		continuation.mu.Lock()
		continuation.stoppedSource, continuation.stoppedOutcome = actualSource, err
		continuation.mu.Unlock()
		err = owner.journal.append(ctx, &owner.reference, "source-closed-before-mount", continuation.checkpoint)
	} else if err == nil {
		receipt, receiptErr := newStorageActorReceipt(owner.reference, ownership.ProviderFilesystem, ownership.KindOverlayMount, "namespace-executor-v1", map[string]string{"snapshot_key": request.Key, "snapshot_evidence_sha256": continuation.snapshotReceipt.EvidenceSHA256, "overlay_checksum": complete.Checksum}, complete)
		var exposure *snapshot.QuotaNamespaceExposure
		if receiptErr == nil {
			exposure, receiptErr = actualSource.CompletedExposure(complete)
		}
		err = receiptErr
		if err == nil {
			err = owner.journal.append(ctx, &owner.reference, "overlay-complete", struct {
				Receipt    ownership.Receipt                 `json:"receipt"`
				Completion snapshot.QuotaNamespaceCompletion `json:"completion"`
			}{receipt, complete})
		}
		if err == nil {
			continuation.mu.Lock()
			continuation.overlayReceipt = receipt
			continuation.completion = complete
			continuation.exposure = exposure
			continuation.mu.Unlock()
		}
	}
	if err != nil {
		owner.mu.Lock()
		owner.uncertain = errors.Join(owner.uncertain, err)
		owner.mu.Unlock()
	}
	continuation.mu.Lock()
	continuation.failure = err
	continuation.mu.Unlock()
	if !preparedPublished {
		close(continuation.prepared)
	}
	close(continuation.done)
}

// awaitPrepared reports the original preparation receipt once it is durable.
// A transport cancellation stops only this wait; the actor retains the callback
// and a same-operation retry receives exactly the same receipt or failure.
func (continuation *storageActorSourceContinuation) awaitPrepared(ctx context.Context) (ownership.Receipt, error) {
	if continuation == nil || ctx == nil {
		return ownership.Receipt{}, errors.New("actor source continuation unavailable")
	}
	select {
	case <-continuation.prepared:
	case <-ctx.Done():
		return ownership.Receipt{}, ctx.Err()
	}
	continuation.mu.Lock()
	defer continuation.mu.Unlock()
	if continuation.failure != nil || continuation.snapshotReceipt.EvidenceSHA256 == "" {
		return ownership.Receipt{}, errors.Join(errors.New("actor source preparation unknown"), continuation.failure)
	}
	return continuation.snapshotReceipt.Clone(), nil
}

// ensureOverlay sends at most one original command into the retained callback.
// Exact retries wait for its immutable result; a changed request never triggers
// another mount, and response loss cannot reconstruct the consumed capability.
func (continuation *storageActorSourceContinuation) ensureOverlay(ctx context.Context, request providerapi.ExecutorOverlayRequest) (ownership.Receipt, error) {
	if continuation == nil || ctx == nil || ctx.Err() != nil {
		return ownership.Receipt{}, errors.New("actor overlay context unavailable")
	}
	owner := continuation.owner
	request.Snapshot = request.Snapshot.Clone()
	if err := request.ValidateFor(owner.reference.Incarnation, owner.birth); err != nil {
		return ownership.Receipt{}, err
	}
	digest, err := ownership.EvidenceDigest(request)
	if err != nil {
		return ownership.Receipt{}, err
	}
	continuation.mu.Lock()
	if continuation.stopping {
		err = errors.New("actor source acquisition is settling")
	} else if continuation.failure != nil {
		err = continuation.failure
	} else if requireStorageActorReceipt(request.Snapshot, continuation.snapshotReceipt) != nil {
		err = errors.New("actor overlay does not consume the original prepared receipt")
	} else if continuation.accepted && continuation.requestSHA256 != digest {
		err = errors.New("actor overlay request fingerprint changed")
	} else if !continuation.accepted {
		continuation.accepted = true
		continuation.requestSHA256 = digest
		continuation.steps <- request
	}
	continuation.mu.Unlock()
	if err != nil {
		return ownership.Receipt{}, err
	}
	select {
	case <-continuation.done:
	case <-ctx.Done():
		return ownership.Receipt{}, ctx.Err()
	}
	continuation.mu.Lock()
	defer continuation.mu.Unlock()
	if continuation.failure != nil || continuation.overlayReceipt.EvidenceSHA256 == "" {
		return ownership.Receipt{}, errors.Join(errors.New("actor overlay completion unknown"), continuation.failure)
	}
	return continuation.overlayReceipt.Clone(), nil
}

// settle stops a not-yet-admitted mount or joins the already admitted mount.
// The original callback must finish all reads and closes before this returns.
func (continuation *storageActorSourceContinuation) settle(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || continuation == nil || continuation.stop == nil || continuation.done == nil {
		return errors.New("actor source settlement unavailable")
	}
	continuation.mu.Lock()
	if !continuation.stopping {
		continuation.stopping = true
		if !continuation.accepted {
			close(continuation.stop)
		}
	}
	continuation.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-continuation.done:
		continuation.mu.Lock()
		defer continuation.mu.Unlock()
		return continuation.failure
	}
}
