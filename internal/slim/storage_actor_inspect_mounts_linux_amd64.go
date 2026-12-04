//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"
	"runtime"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

// storageActorViewInspection contains the PID1's observations under the same
// pivot and the original private control pipe that delivered the initial ACK.
type storageActorViewInspection struct {
	Root      quotaPinIdentity             `json:"root"`
	View      isolation.RootfsViewEvidence `json:"view"`
	DNS       ownership.IODNSOrigin        `json:"dns"`
	Uncertain bool                         `json:"uncertain,omitempty"`
}

// inspectCurrentView rechecks held and named process-root objects and the
// currently installed projections on the original locked PID1 thread.
func (live *storageActorFinalRuntime) inspectCurrentView(ctx context.Context) storageActorViewInspection {
	unknown := storageActorViewInspection{Uncertain: true}
	if live == nil || live.pivot == nil || live.pivot.verifyHeld(ctx) != nil {
		return unknown
	}
	root := live.pivot.evidence.Overlay
	if err := live.pivot.verifyRoot(ctx, root); err != nil {
		return unknown
	}
	view, err := live.PrepareRootfsView(live.request)
	if err != nil {
		return unknown
	}
	dns, err := live.dns.Observe()
	if err != nil || live.pivot.verifyRoot(ctx, root) != nil {
		return unknown
	}
	return storageActorViewInspection{Root: root, View: view, DNS: dns}
}

// inspectFinalView asks the same live PID1 for current values and checks them
// against the exact birth, published configuration, post-metadata overlay and
// acknowledged projections.
func (a *storageActorAttempt) inspectFinalView(ctx context.Context) error {
	if err := a.verifyFinalConfiguration(); err != nil {
		return err
	}
	c := a.child
	if c == nil || a.rootMetadata == nil || a.finalObservation.Rootfs.RootfsView == nil {
		return errors.New("actor view lacks original finalization")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.finalized || c.closed || c.uncertain != nil {
		return errors.New("actor view original PID1 unavailable")
	}
	frame, err := c.exchangeLocked(ctx, "inspect-view", "view-inspected", nil)
	if err != nil {
		return err
	}
	var actual storageActorViewInspection
	if err := strictjson.Decode(frame.Payload, &actual); err != nil {
		return err
	}
	if err := storageActorReplyMatches(frame, c.binding, c.sequence-1, "view-inspected", actual); err != nil {
		return err
	}
	if actual.Uncertain || actual.Root != storageActorSnapshotIdentity(a.rootMetadata.Root) || !reflect.DeepEqual(actual.View, *a.finalObservation.Rootfs.RootfsView) || actual.DNS != a.finalObservation.DNS {
		return errors.New("actor PID1 view differs from original")
	}
	return nil
}

// inspectMount uses PID1 after pivot and the original pinned namespace before
// pivot or after reverse pivot. A matching remove checkpoint alone proves
// neither absence of the mount nor closure of the original child.
func (a *storageActorAttempt) inspectMount(ctx context.Context, kind ownership.Kind) (bool, error) {
	if a.child == nil || a.source == nil {
		return false, errors.New("actor mount originals unavailable")
	}
	a.source.mu.Lock()
	completion, exposure := a.source.completion, a.source.exposure
	a.source.mu.Unlock()
	if completion.Checksum == "" {
		return false, errors.New("actor mount original completion unavailable")
	}
	r := a.retirement
	if r != nil && r.pivot.Closed && r.pivot.ReverseComplete {
		live, err := a.inspectPID1(ctx)
		if err != nil || live {
			return false, errors.Join(errors.New("actor reversed runtime has no final reap"), err)
		}
		if kind == ownership.KindRootfsMount {
			return false, nil
		}
	} else if a.finalReceipt.EvidenceSHA256 != "" {
		err := a.inspectFinalView(ctx)
		return err == nil, err
	} else if kind == ownership.KindRootfsMount {
		return false, errors.New("original rootfs view unavailable")
	}
	removed := r != nil && r.removed[ownership.KindOverlayMount]
	if removed {
		if a.rootExposure == nil || r.unmounted.CompleteSHA256 != completion.Checksum || r.unmounted.Bare != a.rootExposure.BareTarget {
			return false, errors.New("overlay original unmount observation unavailable")
		}
		if r.removed[ownership.KindMountNamespacePin] {
			return a.inspectPin(ctx, true)
		}
	}
	var born storageActorNewbornObservation
	if err := strictjson.Decode(a.child.ready.Payload, &born); err != nil {
		return false, err
	}
	pin := a.rawPin
	if pin == nil || a.pinOwner == nil || pin != a.pinOwner.pin || a.pinOwner.child != a.child {
		return false, errors.New("original overlay namespace pin unavailable")
	}
	pin.mu.Lock()
	defer pin.mu.Unlock()
	if pin.actor != a.pinOwner || pin.reopened || pin.tainted || pin.root == nil || len(pin.records) == 0 {
		return false, errors.New("original overlay namespace pin changed")
	}
	if err := pin.verifyRecords(ctx); err != nil {
		return false, err
	}
	if pin.frozen {
		if r == nil {
			return false, errors.New("original frozen namespace context unavailable")
		}
		if _, err := a.frozenPin(ctx); err != nil {
			return false, err
		}
	}
	if err := pin.observePin(ctx); err != nil {
		return false, err
	}
	if a.rootMetadata != nil {
		if a.rootExposure == nil || a.rootMetadata.ValidateFor(*a.rootExposure, completion, a.reservation) != nil {
			return false, errors.New("actor overlay metadata differs")
		}
		completion.Mount.Identity = a.rootMetadata.Root
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var observationErr error
	err := pin.withPin(ctx, false, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
		if removed {
			observationErr = inspectRemovedActorOverlay(ctx, session, completion)
		} else {
			observationErr = session.WithRoot(ctx, born.Root, func(root int) error {
				view, err := newStorageActorBorrowedMountView(session, born, exposure, completion)
				if err != nil {
					return err
				}
				return verifyStorageActorBundleView(ctx, view, root, born.Scratch, completion)
			})
		}
		// The owner still verifies restoration and all temporary closes even
		// when the read did not conclusively identify the original.
		return nil
	})
	if err := errors.Join(err, observationErr); err != nil {
		return false, err
	}
	return !removed, nil
}

// inspectRemovedActorOverlay checks the actual inventory in the original
// namespace for the removed mount and any replacement at its original target.
func inspectRemovedActorOverlay(ctx context.Context, session *isolation.BorrowedMountSession, original snapshot.QuotaNamespaceCompletion) error {
	raw, err := session.ReadMountInfo(ctx)
	if err != nil {
		return err
	}
	rows, err := parseQuotaPinMounts(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.ID == original.Mount.Identity.MountID || row.Target == original.Mount.Target {
			return errors.New("removed overlay mount or target still present")
		}
	}
	return nil
}

// inspectSnapshot reads the live prepared source during its synchronous
// callback. After all callback FDs close it checks the creator's current
// directory graph and allocation against the original source checkpoint.
func (a *storageActorAttempt) inspectSnapshot(ctx context.Context, store *snapshot.FileSnapshotter, removed bool) (bool, error) {
	c := a.source
	if c == nil || c.owner == nil || c.owner != a.pinOwner || store == nil {
		return false, errors.New("actor snapshot creator unavailable")
	}
	c.mu.Lock()
	checkpoint, live, failure := c.checkpoint, c.livePreparation, c.failure
	transition := c.accepted || c.stopping
	c.mu.Unlock()
	if failure != nil || checkpoint.Origin.Reservation != a.reservation {
		return false, errors.Join(errors.New("actor snapshot source differs from original"), failure)
	}
	select {
	case <-c.done:
		var retired *storagequota.RetirementAuthority
		if removed {
			retired = &a.retirement.authority
		}
		return store.InspectActorQuota(ctx, checkpoint, retired)
	default:
		if transition || removed || live == nil {
			return false, errors.New("actor snapshot creator is settling")
		}
		actual, err := live.InspectPreparation(ctx)
		if err != nil || !reflect.DeepEqual(actual, checkpoint) {
			return false, errors.Join(errors.New("live snapshot source differs"), err)
		}
		return true, nil
	}
}
