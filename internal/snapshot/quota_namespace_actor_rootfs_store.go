package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/storagequota"
)

// quotaActorRootfsOps keeps ordinary read/Close injection separate from the
// production metadata gate. It cannot replace the concrete quota Manager.
type quotaActorRootfsOps struct {
	identity   func(*os.File) (QuotaNamespaceFileIdentity, error)
	attributes func(*os.File) ([28]byte, error)
	close      func(*os.File) error
}

// readQuotaActorProjectAttributes retains the actual ext4 fsxattr response;
// neither a caller's requested project nor an old snapshot record substitutes.
func readQuotaActorProjectAttributes(file *os.File) (raw [28]byte, resultErr error) {
	if file == nil {
		return raw, ErrConflict
	}
	value, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), 0x801c581f, uintptr(unsafe.Pointer(&raw[0])))
	if errno != 0 || value != 0 {
		return raw, errors.Join(ErrConflict, errno)
	}
	return raw, nil
}

// readNamespaceActorRootfs recognizes only this disjoint actor metadata prefix.
// A partial record is retained read-only and cannot initialize a live creator.
func readNamespaceActorRootfs(control *stableControl) error {
	var intent QuotaNamespaceActorRootfsIntent
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-actor-rootfs-intent.json"), &intent); err == nil {
		if control.Quota.NamespaceRootfsIntent != nil || control.Quota.NamespacePrepared == nil || control.Quota.NamespaceComplete == nil || intent.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete) != nil {
			return ErrCorrupt
		}
		control.Quota.NamespaceActorRootfsIntent = &intent
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var ready QuotaNamespaceActorRootfs
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-actor-rootfs-ready.json"), &ready); err == nil {
		if control.Quota.NamespaceActorRootfsIntent == nil || ready.Intent != intent || ready.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete, *control.Intent.Quota) != nil {
			return ErrCorrupt
		}
		control.Quota.NamespaceActorRootfsReady = &ready
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// WithQuotaNamespaceActorRootfs consumes this fresh creator's transition window
// before dependency reads, persists intent before metadata effects, and keeps
// the original host upper open across the actual borrowed-namespace action.
// The callback cannot fill the host upper fields. Every Close and final readback
// must succeed before ready publication; unknown transitions cannot be retried.
func (snapshotter *FileSnapshotter) WithQuotaNamespaceActorRootfs(ctx context.Context, request QuotaRequest, action func(QuotaNamespaceActorRootfsIntent, QuotaNamespaceExposure, QuotaNamespaceCompletion) (QuotaNamespaceActorRootfs, error)) (QuotaNamespaceActorRootfs, error) {
	return snapshotter.withQuotaNamespaceActorRootfs(ctx, request, action, quotaActorRootfsOps{identity: ReadQuotaNamespaceFileIdentity, attributes: readQuotaActorProjectAttributes, close: func(file *os.File) error { return file.Close() }}, snapshotter.readStableControl)
}

// withQuotaNamespaceActorRootfs exercises the real durable gate with injectable
// read/close boundaries. Caller errors never restore consumed admission.
func (snapshotter *FileSnapshotter) withQuotaNamespaceActorRootfs(ctx context.Context, request QuotaRequest, action func(QuotaNamespaceActorRootfsIntent, QuotaNamespaceExposure, QuotaNamespaceCompletion) (QuotaNamespaceActorRootfs, error), ops quotaActorRootfsOps, readControl func(context.Context, string) (*stableControl, error)) (result QuotaNamespaceActorRootfs, resultErr error) {
	if snapshotter == nil || contextError(ctx) != nil || request.Validate() != nil || action == nil || ops.identity == nil || ops.attributes == nil || ops.close == nil || readControl == nil {
		return result, ErrConflict
	}
	manager, ok := snapshotter.quotaManager.(QuotaPublicationManager)
	if !ok {
		return result, ErrConflict
	}
	unlock := snapshotter.lock(request.Key)
	defer unlock()
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	born := snapshotter.namespaceBorn[request.Key]
	if born == "" {
		return result, ErrConflict
	}
	delete(snapshotter.namespaceBorn, request.Key)
	defer func() {
		if resultErr != nil {
			result = QuotaNamespaceActorRootfs{}
		}
	}()
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return result, err
	}
	control, err := readControl(ctx, request.Key)
	if err != nil {
		return result, err
	}
	if !namespaceQuotaIntent(control) || !quotaCreationRequestMatches(control, request) || control.Quota.NamespacePrepared == nil || control.Quota.NamespaceComplete == nil || control.Quota.NamespaceRootfsIntent != nil || control.Quota.NamespaceActorRootfsIntent != nil || control.Quota.NamespaceDelete != nil || born != control.Quota.NamespaceComplete.Checksum {
		return result, ErrConflict
	}
	if err := snapshotter.validateQuotaCreationWithObserver(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	prepared, complete := *cloneNamespaceExposure(control.Quota.NamespacePrepared), *control.Quota.NamespaceComplete
	intent, err := NewQuotaNamespaceActorRootfsIntent(prepared, complete)
	if err != nil {
		return result, err
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return result, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	if err := witness.write(snapshotter, control, "namespace-actor-rootfs-intent.json", intent); err != nil {
		return result, err
	}
	control.Quota.NamespaceActorRootfsIntent = &intent
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	err = snapshotter.withNamespaceRootfsGraphClosing(ctx, control, false, ops.close, func(parent *os.File, leaves []*os.File) error {
		if len(leaves) != 2 {
			return ErrCorrupt
		}
		var actualLimits storagequota.LimitObservation
		verify := func(expectedMode uint32) error {
			for i, file := range leaves {
				if err := iobinding.VerifyNamedDirectory(parent, stableDirectoryName(i+1), file); err != nil {
					return err
				}
				actual, err := ops.identity(file)
				want := prepared.Sources[i+1]
				if i == 0 {
					want.Mode = unix.S_IFDIR | expectedMode
				}
				if err != nil || actual != want {
					return errors.Join(ErrConflict, err)
				}
			}
			limits, err := manager.InspectDirectories(ctx, control.Quota.Prepared.Authority, parent, leaves)
			if err != nil || limits.Reservation != request.Reservation {
				return errors.Join(ErrConflict, err)
			}
			actualLimits = limits
			return witness.verify(control)
		}
		if err := verify(0700); err != nil {
			return err
		}
		value, err := action(intent, *cloneNamespaceExposure(&prepared), complete)
		if err != nil {
			return err
		}
		if value.Intent != intent || value.Upper != (QuotaNamespaceFileIdentity{}) || value.UpperAttributes != ([28]byte{}) || value.Limits != (storagequota.LimitObservation{}) || value.Checksum != "" || value.ValidateBorrowedFor(prepared, complete, request.Reservation) != nil {
			return ErrConflict
		}
		if err := verify(0755); err != nil {
			return err
		}
		value.Upper, err = ops.identity(leaves[0])
		if err != nil {
			return err
		}
		value.UpperAttributes, err = ops.attributes(leaves[0])
		if err != nil {
			return err
		}
		value.Limits = actualLimits
		result, err = SealQuotaNamespaceActorRootfs(value, prepared, complete, request.Reservation)
		return err
	})
	if err != nil {
		return result, err
	}
	// The graph's owned parent/upper/work and named-check FDs have all closed.
	if err := witness.verify(control); err != nil {
		return result, err
	}
	if err := witness.write(snapshotter, control, "namespace-actor-rootfs-ready.json", result); err != nil {
		return result, err
	}
	value := result
	control.Quota.NamespaceActorRootfsReady = &value
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if err := snapshotter.validateNamespaceActorRootfs(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	snapshotter.namespaceBorn[request.Key] = complete.Checksum
	return result, nil
}

// validateNamespaceActorRootfs preserves partial metadata for diagnosis while
// checking the actual allocator graph. It never restores same-instance rights.
func (snapshotter *FileSnapshotter) validateNamespaceActorRootfs(ctx context.Context, control *stableControl, observer QuotaObserver) error {
	if control.Quota.NamespaceActorRootfsIntent == nil || control.Quota.NamespaceRootfsIntent != nil {
		return ErrCorrupt
	}
	if _, err := snapshotter.resolveParent(ctx, control.Intent.ParentChainID); err != nil {
		return err
	}
	return snapshotter.withNamespaceRootfsGraph(ctx, control, control.Quota.NamespaceActorRootfsReady != nil, func(parent *os.File, leaves []*os.File) error {
		return snapshotter.verifyQuotaGraphWithObserver(ctx, control, parent, leaves, observer)
	})
}
