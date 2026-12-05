//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/strictjson"
	"mydocker/internal/workspace"
)

// frozenPin requires the same v3 pin, operation and unique PID1 reap for
// either teardown stage. Callers serialize with attempt.mu and pin.mu.
func (attempt *storageActorAttempt) frozenPin(ctx context.Context) (*quotaNamespacePin, error) {
	owner := attempt.pinOwner
	if owner == nil || owner.child != attempt.child || owner.uncertain != nil || owner.pin == nil || attempt.child == nil || attempt.child.uncertain != nil || !attempt.child.closed || attempt.child.anchor == nil || !attempt.child.anchor.Released() {
		return nil, errors.New("actor cleanup lost frozen pin/child originals")
	}
	pin := owner.pin
	if pin.intent.Version != quotaActorPinIntentVersion || pin.actor != owner || pin.reopened || !pin.frozen || pin.tainted || len(pin.records) == 0 || pin.records[len(pin.records)-1].Phase != "frozen" || pin.records[len(pin.records)-1].FreezeOperation != attempt.retirement.cleanup.OperationID {
		return nil, errors.New("actor namespace cleanup operation differs")
	}
	if err := pin.verifyRecords(ctx); err != nil {
		return nil, err
	}
	return pin, pin.observePin(ctx)
}

// removeFinalOverlay checks any Workspace loan in the original actor namespace
// before borrowing the frozen pin to unmount the overlay. The session uses
// host proc and thread originals throughout, including after the target's PID1
// has exited and the private proc mount no longer exposes current host tasks.
func (attempt *storageActorAttempt) removeFinalOverlay(ctx context.Context) (resultErr error) {
	// Workspace operations borrow the source before taking pin.mu. The caller's
	// attempt lock keeps this holder fixed while ObserveReturn reads the source.
	returnErr := attempt.verifyWorkspaceReturn(ctx)
	pin := attempt.pinOwner.pin
	pin.mu.Lock()
	defer pin.mu.Unlock()
	defer func() {
		if resultErr != nil {
			pin.tainted = true
		}
	}()
	if returnErr != nil {
		return returnErr
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, err := attempt.frozenPin(ctx); err != nil {
		return err
	}
	if err := attempt.inputs.verify(ctx, 0); err != nil {
		return err
	}
	var born storageActorNewbornObservation
	if err := strictjson.Decode(attempt.child.ready.Payload, &born); err != nil {
		return err
	}
	err := pin.withPin(ctx, false, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
		view, err := newStorageActorBorrowedMountView(session, born, attempt.rootExposure, attempt.rootCompletion)
		if err != nil {
			return err
		}
		raw, err := view.ReadMountInfo(ctx)
		if err != nil {
			return err
		}
		var evidence mount.QuotaNamespaceUnmount
		if attempt.rootMetadata == nil {
			c := attempt.child
			if !attempt.retirement.beforeFinalize || c.finalized || c.gatedOverlay == nil || *c.gatedOverlay != attempt.rootCompletion || c.verifyGatedCancellation() != nil {
				return errors.New("actor unmount lacks original gated-overlay closure")
			}
			if err := validateStorageActorBundleInventory(raw, born.Scratch, attempt.rootCompletion); err != nil {
				return err
			}
			if err := session.WithRoot(ctx, born.Root, func(root int) error {
				return verifyStorageActorBundleView(ctx, view, root, born.Scratch, attempt.rootCompletion)
			}); err != nil {
				return err
			}
			evidence, err = mount.UnmountQuotaNamespace(ctx, session, *attempt.rootExposure, attempt.rootCompletion)
		} else {
			if err := attempt.verifyOverlayUnmountInventory(raw); err != nil {
				return err
			}
			var unmountErr error
			evidence, unmountErr = mount.UnmountQuotaNamespaceActorRootfs(ctx, session, *attempt.rootExposure, attempt.rootCompletion, *attempt.rootMetadata)
			if unmountErr != nil {
				return unmountErr
			}
		}
		if err != nil {
			return err
		}
		if evidence.Bare != attempt.rootExposure.BareTarget {
			return errors.New("actor normal overlay unmount did not expose original bare target")
		}
		attempt.retirement.unmounted = evidence
		return session.WithRoot(ctx, born.Root, func(root int) error { return retireStorageActorManagementMounts(ctx, session, view, root, born) })
	})
	if err != nil {
		return err
	}
	if err := attempt.inputs.verify(ctx, 0); err != nil {
		return err
	}
	return attempt.journal.append(ctx, &attempt.reference, "overlay-unmounted", attempt.retirement.unmounted)
}

// verifyWorkspaceReturn rereads the original registered holder before an overlay
// unmount. Planning alone creates no loan. A published pin, mount or seal must
// still have its original holder, even after its descriptor has been closed.
func (attempt *storageActorAttempt) verifyWorkspaceReturn(ctx context.Context) error {
	if attempt.workspaceData == nil {
		if attempt.workspacePinReceipt == nil && attempt.workspacePinAbsent == nil && attempt.workspaceMount == nil && attempt.workspaceMountReceipt == nil && attempt.workspaceSeal == nil {
			return nil
		}
		return errors.New("Workspace retirement lost its original data holder")
	}
	if attempt.workspacePin == nil || attempt.workspacePinAbsent == nil || attempt.retirement == nil {
		return errors.New("Workspace retirement lacks its original pin return")
	}
	original, err := attempt.workspaceData.ObserveReturn(ctx, attempt.workspacePin.Plan.Binding)
	if err != nil {
		return err
	}
	return attempt.matchWorkspaceReturn(original)
}

// matchWorkspaceReturn joins the source owner's verified return to the actor's
// delete or rollback. A sealed mount has a known intent and both receipts;
// an interrupted installation can have an authorized, unsealed mount.
func (attempt *storageActorAttempt) matchWorkspaceReturn(original workspace.QuotaWorkspaceReturn) error {
	pin := attempt.workspacePin
	pinDigest, err := pin.Intent.EvidenceDigest()
	if err != nil {
		return err
	}
	if original.Pin != *attempt.workspacePinAbsent || original.Intent.OperationID != attempt.retirement.cleanup.OperationID || original.Intent.PinIntentSHA256 != pinDigest {
		return errors.New("Workspace return differs from the original cleanup or pin")
	}
	if original.Pin.ObservationBootID != pin.Intent.BootID || original.Pin.HostMountNamespace != pin.Intent.HostMountNamespace || original.Pin.PinRoot != pin.Intent.PinRoot || original.Mount.TargetMountNamespace != pin.Intent.TargetMountNamespace {
		return errors.New("Workspace return differs from the original boot, pin root or namespace")
	}
	if attempt.workspaceSeal != nil {
		if attempt.workspaceMount == nil || attempt.workspaceMountReceipt == nil || attempt.workspacePinReceipt == nil || original.Mount.Method != ownership.WorkspaceMountNamespaceReadback || attempt.workspaceSeal.Projection.BindingSHA256 != pin.Intent.BindingSHA256 {
			return errors.New("sealed Workspace lacks its original mount receipts or namespace readback")
		}
		cleanup := provider.WorkspaceCleanupRequest{
			Pin: *pin, PinReceipt: attempt.workspacePinReceipt, Intent: original.Intent,
			MountIntent: &attempt.workspaceMount.Intent, MountReceipt: attempt.workspaceMountReceipt,
		}
		return (provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: original.Mount}).Validate()
	}
	if attempt.workspaceMount != nil || attempt.workspaceMountReceipt != nil {
		return errors.New("unsealed Workspace has sealed mount records")
	}
	switch original.Mount.Method {
	case ownership.WorkspaceMountNeverAuthorized:
		if original.Intent.MountIntentSHA256 != "" {
			return errors.New("Workspace already authorized its mount")
		}
	case ownership.WorkspaceMountNamespaceReadback:
		if original.Intent.MountIntentSHA256 == "" {
			return errors.New("Workspace namespace proof lacks original mount authorization")
		}
	default:
		return errors.New("unsealed Workspace lacks same-boot mount absence")
	}
	return nil
}

// verifyOverlayUnmountInventory gates the normal overlay unmount on the
// complete pre-pivot mount table. The optional lease's single mount was
// present at reverse pivot and must have been independently removed since.
func (attempt *storageActorAttempt) verifyOverlayUnmountInventory(raw []byte) error {
	pivot := attempt.retirement.pivot
	if attempt.workspaceSeal != nil && attempt.workspacePinAbsent == nil {
		return errors.New("overlay cleanup lacks original Workspace retirement")
	}
	before, err := parseStorageActorPivotRows([]byte(pivot.BeforeMountInfo))
	if err != nil {
		return err
	}
	if err := verifyStorageActorPivotRows(before, raw); err != nil {
		return err
	}
	if err := addStorageActorWorkspaceRow(before, attempt.workspaceSeal, pivot.Overlay.MountID, true); err != nil {
		return err
	}
	return verifyStorageActorPivotRows(before, []byte(pivot.RestoredMountInfo))
}

// retireStorageActorManagementMounts removes the original scratch and private
// proc normally using the retained management-root/session capabilities. It
// checks the complete inventory and observes the underlying named originals.
func retireStorageActorManagementMounts(ctx context.Context, session *isolation.BorrowedMountSession, view *storageActorBorrowedMountView, root int, born storageActorNewbornObservation) error {
	scratch := systemStorageActorScratch()
	scratch.namespaces = func() (map[string]uint64, error) {
		actual, err := session.Observe(ctx)
		return map[string]uint64{"mnt": actual.Namespace.Inode}, err
	}
	scratch.mounts = func() ([]byte, error) { return view.ReadMountInfo(ctx) }
	scratch.open = func(name string) (*os.File, error) {
		if name != "/tmp" && name != "/proc" {
			return nil, errors.New("actor cleanup only accepts fixed management anchors")
		}
		fd, err := unix.Openat2(root, strings.TrimPrefix(name, "/"), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_DIRECTORY, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), "actor-original-management-anchor"), nil
	}
	if err := removeStorageActorScratch(ctx, born.Namespaces["mnt"], born.Scratch, scratch); err != nil {
		return err
	}
	proc := born.Proc
	if err := validateStorageActorProc(proc); err != nil {
		return err
	}
	verify := func(expected quotaPinIdentity, table string) error {
		raw, err := view.ReadMountInfo(ctx)
		if err != nil {
			return err
		}
		want, err := parseStorageActorPivotRows([]byte(table))
		if err != nil {
			return err
		}
		if err := verifyStorageActorPivotRows(want, raw); err != nil {
			return err
		}
		file, err := scratch.open("/proc")
		if err != nil {
			return err
		}
		actual, readErr := readQuotaPinIdentity(file)
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || actual != expected {
			return errors.Join(errors.New("actor management proc identity differs"), readErr, closeErr)
		}
		return nil
	}
	if err := verify(proc.Mounted, proc.MountInfo); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Unmount("/proc", 0); err != nil {
		return err
	}
	return verify(proc.Before, proc.BeforeMountInfo)
}

// removeFinalPin closes the original PID and mount handles before unpinning
// the exact recorded namespace. Any late close or changed inventory leaves the
// pin frozen and precludes quota retirement.
func (attempt *storageActorAttempt) removeFinalPin(ctx context.Context) (resultErr error) {
	pin := attempt.pinOwner.pin
	pin.mu.Lock()
	defer pin.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if resultErr != nil {
			pin.tainted = true
		}
	}()
	if _, err := attempt.frozenPin(ctx); err != nil {
		return err
	}
	if attempt.rootExposure == nil {
		c := attempt.child
		noAllocation := attempt.source == nil && attempt.snapshotRequestSHA256 == "" && attempt.reservation.ProjectID == 0
		if (!noAllocation && !attempt.hasStoppedSource()) || attempt.rootMetadata != nil || c.finalized || !c.cancelAttempted ||
			storageActorReplyMatches(c.cancelled, c.binding, 1, "cancelled", nil) != nil {
			return errors.New("actor unpin lacks original gated cancellation")
		}
	} else if attempt.retirement.unmounted.CompleteSHA256 != attempt.rootCompletion.Checksum || attempt.retirement.unmounted.Bare != attempt.rootExposure.BareTarget {
		return errors.New("actor unpin lacks original overlay absence")
	}
	for _, kind := range []ownership.Kind{ownership.KindMountNamespace, ownership.KindPIDNamespace} {
		handle := attempt.namespaceHandles[kind]
		if handle == nil {
			return errors.New("actor unpin lost original namespace handle")
		}
		delete(attempt.namespaceHandles, kind)
		if err := handle.Close(); err != nil {
			return err
		}
	}
	if attempt.process == nil {
		return errors.New("actor unpin lost original process handle")
	}
	process := attempt.process
	attempt.process = nil
	if err := process.Close(); err != nil {
		return err
	}
	before, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return err
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "unpin-before", string(before)); err != nil {
		return err
	}
	if err := pin.observePin(ctx); err != nil {
		return err
	}
	again, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil || !bytes.Equal(before, again) {
		return errors.Join(errors.New("actor host inventory changed before unpin"), err)
	}
	path := filepath.Join(pin.path, quotaPinLeaf)
	if err := unix.Unmount(path, 0); err != nil {
		return err
	}
	after, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return err
	}
	if err := quotaChildlessPinRemoved(before, after, path, pin.records[0].Tree.MountID); err != nil {
		return err
	}
	bare, err := pin.openLeaf(quotaPinLeaf)
	if err != nil {
		return err
	}
	actual, readErr := pin.ops.identity(bare)
	closeErr := pin.ops.close(bare)
	if readErr != nil || closeErr != nil || actual != pin.records[0].Leaf {
		return errors.Join(errors.New("actor unpin did not restore original bare leaf"), readErr, closeErr)
	}
	if err := attempt.inputs.verify(ctx, 0); err != nil {
		return err
	}
	if err := attempt.detachPinMount(ctx, pin); err != nil {
		return err
	}
	return attempt.journal.append(ctx, &attempt.reference, "namespace-released", struct {
		Before, After string
		Leaf          quotaPinIdentity
	}{string(before), string(after), actual})
}

// removeFinalArtifact independently verifies the held and named Gate or Streams
// inode before unlink. Log and terminal records keep their established retention.
func (attempt *storageActorAttempt) removeFinalArtifact(ctx context.Context, kind ownership.Kind) error {
	owned := attempt.artifacts
	if owned == nil || owned.owner == nil || owned.unknown != nil {
		return errors.New("actor final artifact originals unavailable")
	}
	index := 0
	if kind == ownership.KindStreams {
		index = 1
	}
	rec := owned.records[index]
	if rec.Owner != attempt.birth.Owner || rec.Kind != kind || owned.files[index] == nil {
		return errors.New("actor final artifact binding differs")
	}
	parent, err := readQuotaPinIdentity(owned.owner)
	if err != nil || parent != owned.ownerID {
		return errors.Join(errors.New("actor final private directory changed"), err)
	}
	namedParent, err := openQuotaPinRoot(owned.paths.OwnerRoot)
	if err != nil {
		return err
	}
	parentID, readParentErr := readQuotaPinIdentity(namedParent)
	closeParentErr := namedParent.Close()
	if readParentErr != nil || closeParentErr != nil || parentID != parent {
		return errors.Join(errors.New("actor final private directory name changed"), readParentErr, closeParentErr)
	}
	record, err := readStorageActorArtifact(owned.files[index], owned.identities[index], parent)
	if err != nil || record != rec {
		return errors.Join(errors.New("actor final held artifact changed"), err)
	}
	name := localIDFor(kind) + ".json"
	named, err := openStorageActorSpoolChild(owned.owner, name, false)
	if err != nil {
		return err
	}
	actual, readErr := readStorageActorArtifact(named, owned.identities[index], parent)
	closeErr := named.Close()
	if readErr != nil || closeErr != nil || actual != rec {
		return errors.Join(errors.New("actor final named artifact changed"), readErr, closeErr)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(owned.owner.Fd()), name, 0); err != nil {
		return err
	}
	if err := owned.owner.Sync(); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(int(owned.owner.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.Join(errors.New("actor final artifact absence unconfirmed"), err)
	}
	file := owned.files[index]
	owned.files[index] = nil
	if err := file.Close(); err != nil {
		return err
	}
	if kind == ownership.KindStartGate {
		result := owned.close()
		if attempt.inputs != nil {
			result = errors.Join(result, attempt.inputs.closeGroup())
		}
		if attempt.pinOwner != nil && attempt.pinOwner.pin != nil {
			result = errors.Join(result, attempt.pinOwner.pin.close())
		}
		return result
	}
	return nil
}
