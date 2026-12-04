//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
)

// ExecutorDNS owns the fixed resolv.conf bind in an already pivoted Executor
// view. It borrows the held overlay and runtime directory; its own descriptors
// and original bare inode survive until an ordinary identity-checked unmount.
type ExecutorDNS struct {
	root, runtimeDir, etc, bare, source *os.File
	rootID, etcID, bareID               iobinding.ObjectIdentity
	origin                              ownership.IODNSOrigin
	ready, closeAttempted               bool
	failure                             error
}

// validateExecutorDNSRequest requires the actor's explicit private view before
// any DNS effect. Full version validation retains the Workspace lease, bundle
// and I/O policy when the request carries either optional binding.
func validateExecutorDNSRequest(request RootfsRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	base := request.ioBase()
	if base.RootfsView == nil || (base.SchemaVersion != RootfsViewRequestVersion && base.SchemaVersion != WorkspaceRootfsRequestVersion) {
		return errors.New("Executor DNS requires an explicit rootfs view")
	}
	return nil
}

// PrepareExecutorDNS binds one generated source from the original private
// runtime directory onto an existing protected image file. Its namespace-local
// directory is borrowed only to open and bind the same generated inode. A
// partial owner cannot be promoted to a successful preparation.
func PrepareExecutorDNS(root, runtimeDir, namespaceDir *os.File, join ownership.IORuntimeJoin, request RootfsRequest) (owner *ExecutorDNS, resultErr error) {
	owner = &ExecutorDNS{root: root, runtimeDir: runtimeDir}
	defer func() { owner.failure = errors.Join(owner.failure, resultErr) }()
	if root == nil || runtimeDir == nil || namespaceDir == nil || join.Validate() != nil || os.Getpid() != 1 || os.Geteuid() != 0 {
		return owner, errors.New("Executor DNS requires actual PID1 original view")
	}
	if err := validateExecutorDNSRequest(request); err != nil {
		return owner, fmt.Errorf("validate Executor DNS request: %w", err)
	}
	var err error
	owner.rootID, err = executorDNSOverlayIdentity(root)
	if err != nil {
		return owner, fmt.Errorf("observe overlay root: %w", err)
	}
	if owner.rootID.Mode != unix.S_IFDIR|0755 || owner.rootID.UID != 0 || owner.rootID.GID != 0 {
		return owner, errors.New("Executor DNS root differs from protected image")
	}
	owner.etc, err = executorDNSChild(root, "etc", true, true)
	if err != nil {
		return owner, fmt.Errorf("open fixed etc directory: %w", err)
	}
	owner.etcID, err = executorDNSOverlayIdentity(owner.etc)
	if err != nil {
		return owner, fmt.Errorf("observe fixed etc directory: %w", err)
	}
	if !executorDNSBareObject(owner.etcID, owner.rootID, unix.S_IFDIR) {
		return owner, errors.New("Executor DNS image directory is writable or outside overlay")
	}
	owner.bare, err = executorDNSChild(owner.etc, "resolv.conf", false, true)
	if err != nil {
		return owner, fmt.Errorf("open fixed resolver file: %w", err)
	}
	owner.bareID, err = executorDNSOverlayIdentity(owner.bare)
	if err != nil {
		return owner, fmt.Errorf("observe fixed resolver file: %w", err)
	}
	if !executorDNSBareObject(owner.bareID, owner.rootID, unix.S_IFREG) {
		return owner, fmt.Errorf("DNS fixed image file differs: root=%+v file=%+v", owner.rootID, owner.bareID)
	}
	preparer := NewPID1RootfsPreparer(int(runtimeDir.Fd()))
	if err := preparer.RequireIOEvidence(); err != nil {
		return owner, fmt.Errorf("require DNS evidence: %w", err)
	}
	fd, err := createDNSMountSource(int(runtimeDir.Fd()), request.DNS)
	if err != nil {
		return owner, fmt.Errorf("create original DNS source: %w", err)
	}
	owner.source = os.NewFile(uintptr(fd), "executor-dns-original")
	if err := preparer.captureIODNSOriginal(fd); err != nil {
		return owner, fmt.Errorf("capture original DNS inode: %w", err)
	}
	if err := bindExecutorDNSAlias(namespaceDir, owner.bare, join, *preparer.ioDNS); err != nil {
		return owner, fmt.Errorf("attach original DNS file: %w", err)
	}
	if err := preparer.captureIODNSTarget(); err != nil {
		return owner, fmt.Errorf("seal mounted resolver file: %w", err)
	}
	owner.origin, err = preparer.IOSourceEvidence()
	if err != nil {
		return owner, fmt.Errorf("read DNS preparation evidence: %w", err)
	}
	// Unlink before capturing the final mount inventory. The source FD then
	// remains a stable, unnamed inode for checks throughout the command lifetime.
	if err := removeDNSMountSource(int(runtimeDir.Fd()), fd); err != nil {
		return owner, fmt.Errorf("unlink original DNS source: %w", err)
	}
	if err := runtimeDir.Sync(); err != nil {
		return owner, fmt.Errorf("sync original runtime directory: %w", err)
	}
	owner.ready = true
	_, err = owner.Observe()
	return owner, err
}

// executorDNSChild opens one literal checked component below a retained parent.
// Only the fixed post-bind target is ever allowed to cross a mount boundary.
func executorDNSChild(parent *os.File, name string, directory, sameMount bool) (*os.File, error) {
	flags := uint64(unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC)
	if directory {
		flags |= unix.O_DIRECTORY
	}
	resolve := uint64(unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	if sameMount {
		resolve |= unix.RESOLVE_NO_XDEV
	}
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: flags, Resolve: resolve})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "executor-dns-inode"), nil
}

// executorDNSOverlayIdentity requires the held object to belong to OverlayFS
// even when xino=off makes a regular file report a backing layer's st_dev.
func executorDNSOverlayIdentity(file *os.File) (iobinding.ObjectIdentity, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return iobinding.ObjectIdentity{}, err
	}
	if fs.Type != unix.OVERLAYFS_SUPER_MAGIC {
		return iobinding.ObjectIdentity{}, errors.New("DNS image object does not belong to OverlayFS")
	}
	return iobinding.ReadObjectIdentity(file)
}

// executorDNSBareObject checks both mount IDs for a protected OverlayFS slot.
// A directory shares the root device. A regular file may use a per-layer device;
// its actual device and inode are retained together for all subsequent readbacks.
func executorDNSBareObject(value, root iobinding.ObjectIdentity, kind uint32) bool {
	return root.Device != 0 && value.Device != 0 && root.Inode != 0 && value.Inode != 0 &&
		(root.Device != value.Device || root.Inode != value.Inode) &&
		(kind == unix.S_IFREG || kind == unix.S_IFDIR && value.Device == root.Device) &&
		root.MountID != 0 && value.MountID == root.MountID && root.UniqueMountID != 0 && value.UniqueMountID == root.UniqueMountID &&
		value.Mode&unix.S_IFMT == kind && value.Mode&0022 == 0 && value.UID == 0 && value.GID == 0
}

// bindExecutorDNSAlias borrows the verified namespace-local directory only for
// this bind. It opens the single generated filename below the held directory,
// joins it to the live source, and closes it before returning to the caller.
func bindExecutorDNSAlias(directory, target *os.File, join ownership.IORuntimeJoin, original ownership.IODNSOrigin) (resultErr error) {
	dir, err := iobinding.ReadObjectIdentity(directory)
	if err != nil || ioOwnedObject(dir) != join.HostAlias {
		return errors.Join(errors.New("DNS namespace-local directory changed"), err)
	}
	file, err := executorDNSChild(directory, dnsMountSourceName, false, true)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	id, gen, err := iobinding.ReadRegularFile(file)
	if err != nil {
		return err
	}
	if err := verifyExecutorDNSAlias(join, original, ioOwnedObject(id), gen); err != nil {
		return err
	}
	return executorFileControl(file, func(s uintptr) error {
		return executorFileControl(target, func(t uintptr) error {
			return unix.Mount(fmt.Sprintf("/proc/thread-self/fd/%d", s), fmt.Sprintf("/proc/thread-self/fd/%d", t), "", unix.MS_BIND, "")
		})
	})
}

// verifyExecutorDNSAlias requires the generated ext4 inode and generation in
// both original directories, leaving the runtime and published DNS IDs intact.
func verifyExecutorDNSAlias(join ownership.IORuntimeJoin, original ownership.IODNSOrigin, alias ownership.IOObjectIdentity, generation uint32) error {
	if join.Validate() != nil || join.Original != original.RuntimeDirectory || alias.MountID != join.HostAlias.MountID ||
		alias.UniqueMountID != join.HostAlias.UniqueMountID || generation != original.Generation {
		return errors.New("DNS original directory, alias mount or generation differs")
	}
	copy := original
	copy.Target = alias
	return copy.Validate()
}

// Observe compares the borrowed root and both actual source/target inodes,
// generations and final flags without changing the view or adopting any names.
func (owner *ExecutorDNS) Observe() (_ ownership.IODNSOrigin, resultErr error) {
	if owner == nil || !owner.ready || owner.closeAttempted || owner.failure != nil {
		return ownership.IODNSOrigin{}, errors.New("Executor DNS original unavailable")
	}
	defer func() { owner.failure = errors.Join(owner.failure, resultErr) }()
	for _, pair := range []struct {
		file *os.File
		id   iobinding.ObjectIdentity
	}{{owner.root, owner.rootID}, {owner.etc, owner.etcID}, {owner.bare, owner.bareID}} {
		id, err := iobinding.ReadObjectIdentity(pair.file)
		if err != nil || id != pair.id {
			return ownership.IODNSOrigin{}, errors.Join(errors.New("Executor DNS held image original changed"), err)
		}
	}
	actualDir, err := iobinding.ReadObjectIdentity(owner.runtimeDir)
	if err != nil || ioOwnedObject(actualDir) != owner.origin.RuntimeDirectory {
		return ownership.IODNSOrigin{}, errors.Join(errors.New("Executor DNS private owner changed"), err)
	}
	etc, err := executorDNSChild(owner.root, "etc", true, true)
	if err != nil {
		return ownership.IODNSOrigin{}, err
	}
	named, readErr := iobinding.ReadObjectIdentity(etc)
	closeErr := etc.Close()
	if readErr != nil || closeErr != nil || named != owner.etcID {
		return ownership.IODNSOrigin{}, errors.Join(errors.New("Executor DNS named image directory changed"), readErr, closeErr)
	}
	file, err := executorDNSChild(owner.etc, "resolv.conf", false, false)
	if err != nil {
		return ownership.IODNSOrigin{}, err
	}
	id, gen, readErr := iobinding.ReadRegularFile(file)
	var fs unix.Statfs_t
	flagErr := unix.Fstatfs(int(file.Fd()), &fs)
	closeErr = file.Close()
	required := int64(unix.ST_RDONLY | unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC)
	if readErr != nil || flagErr != nil || closeErr != nil || gen != owner.origin.Generation || ioOwnedObject(id) != owner.origin.Target || fs.Flags&required != required {
		return ownership.IODNSOrigin{}, errors.Join(errors.New("Executor DNS mounted target changed"), readErr, flagErr, closeErr)
	}
	source, gen, err := iobinding.ReadRegularFile(owner.source)
	if err != nil || ioOwnedObject(source) != owner.origin.Source || gen != owner.origin.Generation {
		return ownership.IODNSOrigin{}, errors.Join(errors.New("Executor DNS source changed"), err)
	}
	return owner.origin, owner.origin.Validate()
}

// ObservePrivateDevpts lends the original resolver target only during a devpts
// readback. Its source and target receipts, ext4 generation and both mount IDs
// must match before and after the inventory read. A partial view is never used.
func (owner *ExecutorDNS) ObservePrivateDevpts(plan rootfsview.Plan, namespace uint64) (isolation.RootfsViewEvidence, error) {
	var view isolation.RootfsViewEvidence
	err := owner.withOriginalTarget(func(file *os.File) error {
		var err error
		view, err = isolation.ObservePrivateDevptsWithDNS(plan, namespace, file)
		return err
	})
	if err != nil {
		return isolation.RootfsViewEvidence{}, err
	}
	return view, nil
}

// PrepareWorkspaceTarget lends the same verified resolver to the external
// PID1's fixed Workspace preparation. No descriptor or partial ACK is exported.
func (owner *ExecutorDNS) PrepareWorkspaceTarget(ctx context.Context, helper *isolation.LockedHelper, overlay *os.File, binding string) (isolation.WorkspaceRootfsEvidence, error) {
	var target isolation.WorkspaceRootfsEvidence
	err := owner.withOriginalTarget(func(file *os.File) error {
		var err error
		target, err = helper.PrepareExecutorWorkspaceTarget(ctx, overlay, file, binding)
		return err
	})
	if err != nil {
		return isolation.WorkspaceRootfsEvidence{}, err
	}
	return target, nil
}

// withOriginalTarget authenticates the source, target and generation around
// a single PID1 inventory operation. The held target closes before returning.
func (owner *ExecutorDNS) withOriginalTarget(observe func(*os.File) error) (resultErr error) {
	origin, err := owner.Observe()
	if err != nil {
		return err
	}
	file, err := executorDNSChild(owner.etc, "resolv.conf", false, false)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	id, gen, err := iobinding.ReadRegularFile(file)
	if err != nil || ioOwnedObject(id) != origin.Target || gen != origin.Generation {
		return errors.Join(errors.New("PID1 DNS target differs from original"), err)
	}
	if err := observe(file); err != nil {
		return err
	}
	after, err := owner.Observe()
	if err != nil || after != origin {
		return errors.Join(errors.New("PID1 DNS original changed during inventory"), err)
	}
	return nil
}

// Close removes the verified ordinary bind and confirms the original bare inode
// reappears. Partial effects or a late close remain sticky across repeated calls.
func (owner *ExecutorDNS) Close() (resultErr error) {
	if owner == nil {
		return nil
	}
	if owner.closeAttempted {
		return owner.failure
	}
	if _, err := owner.Observe(); err != nil {
		return err
	}
	owner.closeAttempted = true
	defer func() { owner.failure = errors.Join(owner.failure, resultErr) }()
	if err := unix.Unmount(fmt.Sprintf("/proc/thread-self/fd/%d/resolv.conf", owner.etc.Fd()), 0); err != nil {
		return err
	}
	named, err := executorDNSChild(owner.etc, "resolv.conf", false, true)
	if err != nil {
		return err
	}
	id, readErr := iobinding.ReadObjectIdentity(named)
	closeErr := named.Close()
	if readErr != nil || closeErr != nil || id != owner.bareID {
		return errors.Join(errors.New("Executor DNS bare original was not restored"), readErr, closeErr)
	}
	for _, slot := range []**os.File{&owner.source, &owner.bare, &owner.etc} {
		file := *slot
		*slot = nil
		resultErr = errors.Join(resultErr, file.Close())
	}
	return resultErr
}
