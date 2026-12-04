//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"
	"sync"

	"mydocker/internal/ownership"
	"mydocker/internal/snapshot"
)

// storageActorQuotaFence lends only the active RemoveNamespaceQuota call a
// view of this actor's completed closure. Its detached data cannot reopen a
// namespace or authorize a second retirement after the call has returned.
type storageActorQuotaFence struct {
	mu                       sync.Mutex
	attempt                  *storageActorAttempt
	release                  snapshot.QuotaNamespaceRelease
	active, acquired, closed bool
	closeErr                 error
}

// retireFinalQuota joins the three actual actor journal checkpoints before
// consuming the original creator's distinct actor-rootfs deletion/retirement.
func (attempt *storageActorAttempt) retireFinalQuota(ctx context.Context, store *snapshot.FileSnapshotter) error {
	if store == nil || attempt.retirement == nil || attempt.source == nil {
		return errors.New("actor quota retirement lacks original creator")
	}
	state := attempt.retirement
	release := snapshot.QuotaNamespaceRelease{Request: state.cleanup, BootID: attempt.journal.origin.BootID}
	switch {
	case attempt.rootMetadata != nil && attempt.rootExposure != nil && !state.beforeFinalize:
		original := *attempt.rootMetadata
		release.SchemaVersion, release.ActorRootfs = 3, &original
	case state.beforeFinalize && attempt.rootExposure != nil && attempt.rootMetadata == nil:
		release.SchemaVersion = 1
	case state.beforeFinalize && attempt.hasStoppedSource():
		original := attempt.source.checkpoint
		digest, err := original.EvidenceChecksum()
		if err != nil {
			return err
		}
		release.SchemaVersion, release.StoppedSource, release.PreparedSHA256 = 4, &original, digest
	default:
		return errors.New("actor quota retirement source profile differs")
	}
	if attempt.rootExposure != nil {
		release.PreparedSHA256 = attempt.rootExposure.Checksum
		release.CompleteSHA256 = attempt.rootCompletion.Checksum
	}

	journal := attempt.journal
	journal.mu.Lock()
	err := journal.verifyLocked(ctx)
	if err == nil {
		for _, r := range journal.records {
			if r.Scope == nil || *r.Scope != attempt.reference {
				continue
			}
			var dest *string
			switch r.Phase {
			case "newborn-receipt":
				dest = &release.OwnerBirthSHA256
			case "runtime-reaped":
				dest = &release.ChildClosedSHA256
			case "namespace-released":
				dest = &release.ReleasedSHA256
			default:
				continue
			}
			if *dest != "" {
				err = errors.New("actor quota retirement has duplicate predecessor")
				break
			}
			*dest = r.Checksum
		}
	}
	journal.mu.Unlock()
	if err != nil {
		return err
	}
	if !validDigest(release.OwnerBirthSHA256) || !validDigest(release.ChildClosedSHA256) || !validDigest(release.ReleasedSHA256) {
		return errors.New("actor quota retirement missing durable original predecessor")
	}
	fence := &storageActorQuotaFence{attempt: attempt, release: release, active: true}
	if release.StoppedSource != nil {
		state.authority, err = store.RemoveStoppedNamespaceQuota(ctx, state.cleanup, attempt.source.stoppedOutcome, fence)
	} else {
		state.authority, err = store.RemoveNamespaceQuota(ctx, state.cleanup, fence)
	}
	fence.mu.Lock()
	fence.active = false
	confirmed := fence.acquired && fence.closed && fence.closeErr == nil
	fence.mu.Unlock()
	if err != nil || !confirmed || state.authority.Validate() != nil || state.authority.Reservation != attempt.reservation {
		return errors.Join(errors.New("actor quota retirement authority unconfirmed"), err)
	}
	return journal.append(ctx, &attempt.reference, "quota-retired", state.authority)
}

// AcquireNamespace accepts only the snapshot creator's exact original release
// call while the actor holds its cleanup operation lock across the whole lease.
func (f *storageActorQuotaFence) AcquireNamespace(ctx context.Context, request snapshot.QuotaCleanupRequest, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion) (snapshot.QuotaNamespaceCleanupLease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.active || f.acquired || f.closed || f.attempt == nil || f.attempt.rootExposure == nil || request != f.release.Request || !reflect.DeepEqual(prepared, *f.attempt.rootExposure) || complete != f.attempt.rootCompletion {
		return nil, errors.New("actor quota lease differs from held originals")
	}
	f.acquired = true
	if _, err := f.verifyLocked(ctx); err != nil {
		return nil, err
	}
	return f, nil
}

// AcquireStoppedNamespace admits only the original actor's never-mounted
// checkpoint under the same closed source and gated-child lifecycle fence.
func (f *storageActorQuotaFence) AcquireStoppedNamespace(ctx context.Context, request snapshot.QuotaCleanupRequest, checkpoint snapshot.QuotaNamespaceSourceCheckpoint) (snapshot.QuotaNamespaceCleanupLease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.active || f.acquired || f.closed || f.attempt == nil || f.release.StoppedSource == nil || request != f.release.Request || !f.attempt.hasStoppedSource() || checkpoint != *f.release.StoppedSource || checkpoint != f.attempt.source.checkpoint {
		return nil, errors.New("stopped quota lease differs from held creator")
	}
	f.acquired = true
	if _, err := f.verifyLocked(ctx); err != nil {
		return nil, err
	}
	return f, nil
}

// verifyLocked checks the held source continuation, final frame, sole reap,
// namespace/owner closes, durable journal and actual empty cgroup on every use.
func (f *storageActorQuotaFence) verifyLocked(ctx context.Context) (snapshot.QuotaNamespaceRelease, error) {
	var zero snapshot.QuotaNamespaceRelease
	if !f.active || !f.acquired || f.closed || f.attempt == nil || ctx == nil || ctx.Err() != nil {
		return zero, errors.New("actor quota lease no longer active")
	}
	a := f.attempt
	c, s := a.child, a.retirement
	if a.unknown != nil || c == nil || c.anchor == nil || c.uncertain != nil || !c.closed || !c.anchor.Released() || !c.outputEOF || !c.diagnosticEOF || c.diagnosticError != "" || len(c.diagnosticPrefix) != 0 || c.input != nil || c.output != nil || c.process != nil || c.diagnostic != nil || c.pidfd != -1 || s == nil || s.unmounted.CompleteSHA256 != a.rootCompletion.Checksum ||
		!s.removed[ownership.KindMountNamespacePin] || a.process != nil || len(a.namespaceHandles) != 0 || a.source == nil || a.pinOwner == nil || a.pinOwner.uncertain != nil || a.pinOwner.pin == nil || !a.pinOwner.pin.frozen || a.pinOwner.pin.tainted {
		return zero, errors.New("actor quota lease lost original closure")
	}
	if s.beforeFinalize {
		if a.cancelFence == nil || c.finalized || !c.cancelAttempted || c.sequence != 2 || c.verifyGatedCancellation() != nil || a.rootMetadataStarted {
			return zero, errors.New("actor quota lease lost original gated closure")
		}
		if (c.gatedOverlay == nil) != a.hasStoppedSource() || c.gatedOverlay != nil && *c.gatedOverlay != a.rootCompletion {
			return zero, errors.New("actor quota lease gated overlay differs")
		}
	} else if !s.pivot.Closed || storageActorReplyMatches(s.retired, c.binding, c.sequence-1, "retired", nil) != nil {
		return zero, errors.New("actor quota lease lost original finalized closure")
	}
	select {
	case <-a.source.done:
	default:
		return zero, errors.New("actor quota source still active")
	}
	a.source.mu.Lock()
	complete, err := a.source.completion, a.source.failure
	a.source.mu.Unlock()
	if err != nil || complete != a.rootCompletion {
		return zero, errors.Join(errors.New("actor quota original source changed"), err)
	}
	if err := a.journal.verify(ctx); err != nil {
		return zero, err
	}
	if err := a.inputs.verify(ctx, 0); err != nil {
		return zero, err
	}
	value := f.release
	if value.ActorRootfs != nil {
		meta := *value.ActorRootfs
		value.ActorRootfs = &meta
	}
	if value.StoppedSource != nil {
		checkpoint := *value.StoppedSource
		value.StoppedSource = &checkpoint
	}
	return value, nil
}

// Verify rechecks this live actor's originals and detaches returned metadata.
func (f *storageActorQuotaFence) Verify(ctx context.Context) (snapshot.QuotaNamespaceRelease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.verifyLocked(ctx)
}

// Close consumes this single lease and retains any failed final observation.
func (f *storageActorQuotaFence) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return f.closeErr
	}
	_, f.closeErr = f.verifyLocked(context.Background())
	f.closed = true
	return f.closeErr
}
