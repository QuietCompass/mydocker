package snapshot

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

// readNamespaceRootfs retains the disjoint metadata prefix before deletion.
// Partial intent is readable but never grants replay, activation or release.
func readNamespaceRootfs(control *stableControl) error {
	var intent QuotaNamespaceRootfsIntent
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-rootfs-intent.json"), &intent); err == nil {
		if control.Quota.NamespacePrepared == nil || control.Quota.NamespaceComplete == nil || intent.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete) != nil {
			return ErrCorrupt
		}
		control.Quota.NamespaceRootfsIntent = &intent
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var ready QuotaNamespaceRuntimeRootfs
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-rootfs-ready.json"), &ready); err == nil {
		if control.Quota.NamespaceRootfsIntent == nil || ready.Intent != intent || ready.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete, *control.Intent.Quota) != nil {
			return ErrCorrupt
		}
		control.Quota.NamespaceRootfsReady = &ready
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// WithQuotaNamespaceFixedRootfs holds this fresh source's original creator lock
// across a single synchronous trusted borrowed-session metadata action. It
// persists intent before effects, consumes admission on every uncertain return,
// and restores only same-instance cleanup eligibility after complete Close and
// readback. Its result is evidence; only the concrete external owner can release
// references. Old v3/v4/v5 records cannot acquire this fresh transition on reopen.
func (snapshotter *FileSnapshotter) WithQuotaNamespaceFixedRootfs(ctx context.Context, request QuotaRequest, action func(QuotaNamespaceRootfsIntent) (QuotaNamespaceRuntimeRootfs, error)) (result QuotaNamespaceRuntimeRootfs, resultErr error) {
	return snapshotter.withQuotaNamespaceFixedRootfs(ctx, request, action, func(file *os.File) error { return file.Close() })
}

// withQuotaNamespaceFixedRootfs keeps deterministic temporary-Close injection
// separate from the concrete production entry and consumes all uncertainty.
func (snapshotter *FileSnapshotter) withQuotaNamespaceFixedRootfs(ctx context.Context, request QuotaRequest, action func(QuotaNamespaceRootfsIntent) (QuotaNamespaceRuntimeRootfs, error), closeFile func(*os.File) error) (result QuotaNamespaceRuntimeRootfs, resultErr error) {
	return snapshotter.withQuotaNamespaceFixedRootfsOriginal(ctx, request, action, closeFile, snapshotter.readStableControl)
}

// withQuotaNamespaceFixedRootfsOriginal keeps the original-read boundary injectable
// for response-loss tests. Its held same-instance birth is consumed before any
// dependency observation; restoring control bytes can never reopen that window.
func (snapshotter *FileSnapshotter) withQuotaNamespaceFixedRootfsOriginal(ctx context.Context, request QuotaRequest, action func(QuotaNamespaceRootfsIntent) (QuotaNamespaceRuntimeRootfs, error), closeFile func(*os.File) error, readControl func(context.Context, string) (*stableControl, error)) (result QuotaNamespaceRuntimeRootfs, resultErr error) {
	if snapshotter == nil || contextError(ctx) != nil || request.Validate() != nil || action == nil || closeFile == nil || readControl == nil {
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
	defer func() {
		if resultErr != nil {
			result = QuotaNamespaceRuntimeRootfs{}
		}
	}()
	if err := snapshotter.validateQuotaCreationWithObserver(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	intent, err := NewQuotaNamespaceRootfsIntent(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete)
	if err != nil {
		return result, err
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return result, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	if err := witness.write(snapshotter, control, "namespace-rootfs-intent.json", intent); err != nil {
		return result, err
	}
	control.Quota.NamespaceRootfsIntent = &intent
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	result, err = action(intent)
	if err != nil {
		return result, err
	}
	if err := result.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete, request.Reservation); err != nil {
		return result, err
	}
	if err := witness.verify(control); err != nil {
		return result, err
	}
	if err := snapshotter.withNamespaceRootfsGraphClosing(ctx, control, true, closeFile, func(parent *os.File, leaves []*os.File) error {
		limits, err := manager.InspectDirectories(ctx, control.Quota.Prepared.Authority, parent, leaves)
		if err != nil || limits.Reservation != request.Reservation {
			return errors.Join(ErrConflict, err)
		}
		return nil
	}); err != nil {
		return result, err
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return result, err
	}
	if err := witness.write(snapshotter, control, "namespace-rootfs-ready.json", result); err != nil {
		return result, err
	}
	value := result
	control.Quota.NamespaceRootfsReady = &value
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if err := snapshotter.validateNamespaceRootfs(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	snapshotter.namespaceBorn[request.Key] = control.Quota.NamespaceComplete.Checksum
	return result, nil
}

// withNamespaceRootfsGraph observes only the original parent/upper/work graph.
// A partial metadata intent permits the two defined upper modes for diagnosis;
// completion requires 0755. UID/GID, every inode and work/parent 0700 stay exact.
// All temporary FD closes finish before its caller may publish a ready record.
func (snapshotter *FileSnapshotter) withNamespaceRootfsGraph(ctx context.Context, control *stableControl, requireReadyMode bool, action func(*os.File, []*os.File) error) (resultErr error) {
	return snapshotter.withNamespaceRootfsGraphClosing(ctx, control, requireReadyMode, func(file *os.File) error { return file.Close() }, action)
}

// withNamespaceRootfsGraphClosing verifies both names before and after the action
// and consumes every owned data FD through the caller's concrete Close boundary.
func (snapshotter *FileSnapshotter) withNamespaceRootfsGraphClosing(ctx context.Context, control *stableControl, requireReadyMode bool, closeFile func(*os.File) error, action func(*os.File, []*os.File) error) (resultErr error) {
	if (control.Quota.NamespaceRootfsIntent == nil && control.Quota.NamespaceActorRootfsIntent == nil) || control.Quota.Prepared == nil || control.Quota.NamespaceComplete == nil {
		return ErrCorrupt
	}
	stage, published := snapshotter.stablePaths(control)
	if err := stablePathAbsent(published); err != nil {
		return err
	}
	parent, err := openRootAccessDirectory(stage)
	if err != nil {
		return err
	}
	files := []*os.File{parent}
	defer func() {
		for i := len(files) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, closeFile(files[i]))
		}
	}()
	for _, name := range []string{"upper", "work"} {
		fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if err != nil {
			return err
		}
		files = append(files, os.NewFile(uintptr(fd), filepath.Join(stage, name)))
	}
	verify := func() error {
		if err := contextError(ctx); err != nil {
			return err
		}
		birth := control.Quota.Fresh[0]
		if birth == nil {
			return ErrCorrupt
		}
		names, err := recoveryDirectoryNames(stage, 2, &DirectoryIdentity{Name: ".", Device: birth.Directory.Device, Inode: birth.Directory.Identity.Inode})
		if err != nil || len(names) != 2 || names[0] != "upper" || names[1] != "work" {
			return errors.Join(ErrCorrupt, err)
		}
		for i, file := range files {
			var held, named unix.Stat_t
			if err := unix.Fstat(int(file.Fd()), &held); err != nil {
				return err
			}
			var err error
			if i == 0 {
				err = unix.Lstat(stage, &named)
			} else {
				err = unix.Fstatat(int(parent.Fd()), stableDirectoryName(i), &named, unix.AT_SYMLINK_NOFOLLOW)
			}
			if err != nil {
				return err
			}
			modeOK := held.Mode == unix.S_IFDIR|0700
			if i == 1 {
				modeOK = held.Mode == unix.S_IFDIR|0755 || !requireReadyMode && modeOK
			}
			birth := control.Quota.Fresh[i]
			if birth == nil || !modeOK || held.Dev != birth.Directory.Device || held.Ino != birth.Directory.Identity.Inode || held.Uid != uint32(os.Geteuid()) || held.Gid != uint32(os.Getegid()) || held.Dev != named.Dev || held.Ino != named.Ino || held.Mode != named.Mode || held.Uid != named.Uid || held.Gid != named.Gid {
				return ErrCorrupt
			}
		}
		return snapshotter.verifyQuotaOriginals(ctx, control)
	}
	if err := verify(); err != nil {
		return err
	}
	if err := action(parent, files[1:]); err != nil {
		return err
	}
	return verify()
}

// validateNamespaceRootfs preserves metadata unknown prefixes during read-only
// discovery and checks the exact original allocator graph. It never resumes the
// transition or changes a source's same-instance eligibility map.
func (snapshotter *FileSnapshotter) validateNamespaceRootfs(ctx context.Context, control *stableControl, observer QuotaObserver) error {
	if _, err := snapshotter.resolveParent(ctx, control.Intent.ParentChainID); err != nil {
		return err
	}
	return snapshotter.withNamespaceRootfsGraph(ctx, control, control.Quota.NamespaceRootfsReady != nil, func(parent *os.File, leaves []*os.File) error {
		return snapshotter.verifyQuotaGraphWithObserver(ctx, control, parent, leaves, observer)
	})
}

// quotaRuntimeRootfsCleanupMatches keeps the live lease tied to the exact new
// durable ready record; neither a forged value nor an old release can upgrade it.
func quotaRuntimeRootfsCleanupMatches(control *stableControl, refs QuotaNamespaceRelease) bool {
	if refs.SchemaVersion == 3 || refs.ActorRootfs != nil || control.Quota.NamespaceActorRootfsIntent != nil || control.Quota.NamespaceActorRootfsReady != nil {
		return refs.SchemaVersion == 3 && refs.RuntimeRootfs == nil && refs.ActorRootfs != nil && control.Quota.NamespaceRootfsIntent == nil && control.Quota.NamespaceRootfsReady == nil && control.Quota.NamespaceActorRootfsIntent != nil && control.Quota.NamespaceActorRootfsReady != nil && *control.Quota.NamespaceActorRootfsIntent == refs.ActorRootfs.Intent && *control.Quota.NamespaceActorRootfsReady == *refs.ActorRootfs
	}
	if refs.SchemaVersion == 1 {
		return control.Quota.NamespaceRootfsIntent == nil && control.Quota.NamespaceRootfsReady == nil && refs.RuntimeRootfs == nil
	}
	return refs.SchemaVersion == 2 && control.Quota.NamespaceRootfsIntent != nil && control.Quota.NamespaceRootfsReady != nil && refs.RuntimeRootfs != nil && *refs.RuntimeRootfs == *control.Quota.NamespaceRootfsReady
}
