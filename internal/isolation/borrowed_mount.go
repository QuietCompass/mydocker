package isolation

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"syscall"
)

const maximumBorrowedMountInfoBytes = 8 << 20
const borrowedProcFSMagic = 0x9fa0

// mountInfoIO isolates the finite open/read/close sequence for syscall-fault
// fixtures without invoking procfs, namespaces or mount operations on the host.
type mountInfoIO struct {
	open     func(int) (int, error)
	validate func(int) error
	read     func(int, []byte) (int, error)
	close    func(int) error
}

// readBorrowedMountInfo retries only interrupted reads, bounds allocation before
// each read and clears all bytes on any open, validation, read or close error.
func readBorrowedMountInfo(ctx context.Context, taskFD, limit int, ops mountInfoIO) (payload []byte, resultErr error) {
	if err := validateContext(ctx); err != nil {
		return nil, err
	}
	if taskFD < 0 || limit <= 0 || limit > maximumBorrowedMountInfoBytes || ops.open == nil || ops.validate == nil || ops.read == nil || ops.close == nil {
		return nil, fmt.Errorf("invalid mount inventory I/O contract")
	}
	fd, err := ops.open(taskFD)
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, ops.close(fd), ctx.Err())
		if resultErr != nil {
			payload = nil
		}
	}()
	if err := ops.validate(fd); err != nil {
		return nil, err
	}
	buffer := make([]byte, 32768)
	for {
		if err := validateContext(ctx); err != nil {
			return nil, err
		}
		remaining := limit + 1 - len(payload)
		if remaining < len(buffer) {
			buffer = buffer[:remaining]
		}
		n, err := ops.read(fd, buffer)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n < 0 || n > len(buffer) {
			return nil, fmt.Errorf("mount inventory read returned invalid length")
		}
		if n == 0 {
			return payload, nil
		}
		payload = append(payload, buffer[:n]...)
		if len(payload) > limit {
			return nil, fmt.Errorf("mount inventory exceeds %d bytes", limit)
		}
	}
}

// MountNamespaceIdentity is live nsfs identity supplied by an outer owner or
// durable pin verifier. It does not prove ownership or survive a host reboot.
type MountNamespaceIdentity struct {
	Device uint64
	Inode  uint64
}

// MountRootIdentity binds a namespace root to independently verified rootfs
// evidence. Callers must not manufacture expected values from this session's
// own readback; mount IDs are live, same-boot evidence only.
type MountRootIdentity struct {
	Device  uint64
	Inode   uint64
	MountID uint64
}

// BorrowedMountObservation is same-thread live evidence for a synchronous
// namespace operation. It neither grants pin ownership nor closes references.
type BorrowedMountObservation struct {
	Namespace MountNamespaceIdentity `json:"namespace"`
	Root      MountRootIdentity      `json:"root"`
	ThreadID  int                    `json:"thread_id"`
}

// borrowedMountOps keeps mount-session procfs and filesystem-context operations
// separate from legacy Ops; all mutations run on a disposable LockedHelper.
type borrowedMountOps interface {
	mountNamespaceType(int) (int, error)
	openMountProcThread(int, int) (int, error)
	openMountProcNamespace(int) (int, error)
	readMountProcInfo(context.Context, int, int) ([]byte, error)
	openMountFSLocation(bool) (int, error)
	restoreMountFS(int, int) error
	mountDirectoryMountID(int) (uint64, error)
}

// mountSessionDirectoryIdentity distinguishes identical inodes exposed through
// different mounts; all fields are live evidence, never cross-boot authority.
type mountSessionDirectoryIdentity struct {
	FileInfo
	MountID uint64
}

// BorrowedMountSession lends the target namespace root and fresh mount inventory
// only during its callback on one locked thread. No method grants owner authority.
type BorrowedMountSession struct {
	helper        *LockedHelper
	ops           Ops
	mountOps      borrowedMountOps
	procFD        int
	procIdentity  mountSessionDirectoryIdentity
	rootFD        int
	rootIdentity  mountSessionDirectoryIdentity
	namespace     MountNamespaceIdentity
	active        bool
	fdPathsActive bool
	fdPathsErr    error
}

// RunBorrowedMountNamespaceSession enters an externally authorized mount nsfs
// FD without requiring its original process to remain live. The caller retains
// the borrowed FD and must serialize owner mutation for the complete call.
// Linux 6.8 setns resets root/cwd; this helper unshares CLONE_FS, verifies through
// a retained host proc directory, restores the original root/cwd, closes every
// private descriptor and discards the changed OS thread even on successful restore.
func RunBorrowedMountNamespaceSession(ctx context.Context, ops Ops, namespaceFD int, expected MountNamespaceIdentity, action func(context.Context, *BorrowedMountSession) error) error {
	return runBorrowedMountNamespaceSession(ctx, ops, runtimeThreadLocker{}, namespaceFD, expected, action)
}

// runBorrowedMountNamespaceSession injects thread pinning for deterministic tests
// and rejects malformed or canceled requests before any host observation.
func runBorrowedMountNamespaceSession(ctx context.Context, ops Ops, locker osThreadLocker, namespaceFD int, expected MountNamespaceIdentity, action func(context.Context, *BorrowedMountSession) error) (result error) {
	if err := validateContext(ctx); err != nil {
		return err
	}
	if err := requireOps(ops); err != nil {
		return err
	}
	mountOps, ok := ops.(borrowedMountOps)
	if !ok || namespaceFD < 0 || expected.Device == 0 || expected.Inode == 0 || action == nil {
		return fmt.Errorf("borrowed mount session requires operations, exact namespace identity and an action")
	}
	if err := verifyBorrowedMountIdentity(ops, mountOps, namespaceFD, expected); err != nil {
		return err
	}
	ownedFD, err := ops.Dup(namespaceFD)
	if err != nil {
		return fmt.Errorf("duplicate borrowed mount namespace: %w", err)
	}
	defer func() { result = errors.Join(result, ops.Close(ownedFD), ctx.Err()) }()
	if err := verifyBorrowedMountIdentity(ops, mountOps, ownedFD, expected); err != nil {
		return err
	}
	return runLockedHelper(ctx, ops, locker, func(helper *LockedHelper) error {
		return runBorrowedMountAction(ctx, helper, ops, mountOps, namespaceFD, ownedFD, expected, action)
	})
}

// runBorrowedMountAction captures host context before entry and keeps cleanup
// independent of caller cancellation or callback panic; it never reads target /proc.
func runBorrowedMountAction(ctx context.Context, helper *LockedHelper, ops Ops, mountOps borrowedMountOps, borrowedFD, ownedFD int, expected MountNamespaceIdentity, action func(context.Context, *BorrowedMountSession) error) (result error) {
	session := &BorrowedMountSession{helper: helper, ops: ops, mountOps: mountOps, procFD: -1, rootFD: -1, namespace: expected}
	originalFD, originalRootFD, originalCWDFD := -1, -1, -1
	var originalNS MountNamespaceIdentity
	var originalRoot, originalCWD mountSessionDirectoryIdentity
	entryAttempted := false
	defer func() {
		session.active = false
		if session.rootFD >= 0 {
			result = errors.Join(result, ops.Close(session.rootFD))
			session.rootFD = -1
		}
		if entryAttempted {
			restoreErr := verifyBorrowedMountIdentity(ops, mountOps, originalFD, originalNS)
			if restoreErr == nil {
				flag, flagErr := namespaceCloneFlag(NamespaceMount)
				restoreErr = flagErr
				if restoreErr == nil {
					restoreErr = helper.setns(originalFD, flag)
				}
				if restoreErr == nil {
					restoreErr = session.verifyCurrentNamespace(originalNS)
				}
			}
			if restoreErr == nil {
				restoreErr = errors.Join(verifyMountDirectory(ops, originalRootFD, originalRoot), verifyMountDirectory(ops, originalCWDFD, originalCWD))
				if restoreErr == nil {
					restoreErr = mountOps.restoreMountFS(originalRootFD, originalCWDFD)
				}
				if restoreErr == nil {
					restoreErr = errors.Join(verifyMountFSLocation(ops, mountOps, true, originalRoot), verifyMountFSLocation(ops, mountOps, false, originalCWD))
				}
			}
			if restoreErr != nil {
				result = errors.Join(result, fmt.Errorf("restore borrowed mount session: %w", restoreErr))
			}
		}
		for _, fd := range []int{originalFD, originalCWDFD, originalRootFD, session.procFD} {
			if fd >= 0 {
				result = errors.Join(result, ops.Close(fd))
			}
		}
		result = errors.Join(result, ctx.Err())
	}()
	if err := validateContext(ctx); err != nil {
		return err
	}
	var err error
	session.procFD, err = mountOps.openMountProcThread(ops.ProcessID(), helper.threadID)
	if err != nil {
		return fmt.Errorf("retain host proc thread directory: %w", err)
	}
	session.procIdentity, err = mountDirectoryIdentity(ops, session.procFD)
	if err != nil {
		return err
	}
	if err := session.verifyProc(); err != nil {
		return err
	}
	originalFD, err = mountOps.openMountProcNamespace(session.procFD)
	if err != nil {
		return fmt.Errorf("open original mount namespace: %w", err)
	}
	originalNS, err = borrowedMountIdentity(ops, mountOps, originalFD)
	if err != nil {
		return err
	}
	if originalNS == expected {
		return fmt.Errorf("%w: borrowed target is the original mount namespace", ErrUnsafeIdentity)
	}
	originalRootFD, err = mountOps.openMountFSLocation(true)
	if err != nil {
		return err
	}
	originalRoot, err = mountDirectoryIdentity(ops, originalRootFD)
	if err != nil {
		return err
	}
	originalCWDFD, err = mountOps.openMountFSLocation(false)
	if err != nil {
		return err
	}
	originalCWD, err = mountDirectoryIdentity(ops, originalCWDFD)
	if err != nil {
		return err
	}
	if err := verifyBorrowedMountIdentity(ops, mountOps, ownedFD, expected); err != nil {
		return err
	}
	if err := validateContext(ctx); err != nil {
		return err
	}
	if err := helper.ensurePrivateFS(); err != nil {
		return err
	}
	if err := errors.Join(verifyMountFSLocation(ops, mountOps, true, originalRoot), verifyMountFSLocation(ops, mountOps, false, originalCWD)); err != nil {
		return fmt.Errorf("filesystem context changed before mount namespace entry: %w", err)
	}
	flag, err := namespaceCloneFlag(NamespaceMount)
	if err != nil {
		return err
	}
	entryAttempted = true
	if err := helper.setns(ownedFD, flag); err != nil {
		return fmt.Errorf("join borrowed mount namespace: %w", err)
	}
	if err := session.verifyCurrentNamespace(expected); err != nil {
		return err
	}
	session.rootFD, err = mountOps.openMountFSLocation(true)
	if err != nil {
		return err
	}
	session.rootIdentity, err = mountDirectoryIdentity(ops, session.rootFD)
	if err != nil {
		return err
	}
	if err := verifyMountFSLocation(ops, mountOps, false, session.rootIdentity); err != nil {
		return fmt.Errorf("mount setns did not reset cwd to namespace root: %w", err)
	}
	session.active = true
	if err := session.verify(ctx); err != nil {
		return err
	}
	actionErr := runHelperAction(helper, func(*LockedHelper) error { return action(ctx, session) })
	return errors.Join(actionErr, session.verify(context.Background()), verifyBorrowedMountIdentity(ops, mountOps, ownedFD, expected), verifyBorrowedMountIdentity(ops, mountOps, borrowedFD, expected), ctx.Err())
}

// ReadMountInfo opens a fresh inventory through the retained host task directory
// after namespace entry, then checks bounded complete framing and unique mount IDs.
// The caller must validate its own target, source, flags and mount-tree expectations.
func (session *BorrowedMountSession) ReadMountInfo(ctx context.Context) ([]byte, error) {
	if err := session.verify(ctx); err != nil {
		return nil, err
	}
	payload, err := session.mountOps.readMountProcInfo(ctx, session.procFD, maximumBorrowedMountInfoBytes)
	if err != nil {
		return nil, err
	}
	if err := validateBorrowedMountInfo(payload); err != nil {
		return nil, err
	}
	if err := session.verify(ctx); err != nil {
		return nil, err
	}
	return payload, nil
}

// Observe reopens the current thread's namespace and filesystem locations before
// returning their identities. A saved observation cannot authorize a later call;
// consumers must retain this live session and recheck after their effects.
func (session *BorrowedMountSession) Observe(ctx context.Context) (BorrowedMountObservation, error) {
	if err := session.verify(ctx); err != nil {
		return BorrowedMountObservation{}, err
	}
	return BorrowedMountObservation{Namespace: session.namespace,
		Root:     MountRootIdentity{Device: session.rootIdentity.Dev, Inode: session.rootIdentity.Ino, MountID: session.rootIdentity.MountID},
		ThreadID: session.helper.threadID}, nil
}

// WithRoot compares independent rootfs evidence before lending a private root
// FD to this callback. The callback must not close, retain or transfer the FD.
// Root, cwd, namespace, thread and descriptor identities are rechecked afterward.
func (session *BorrowedMountSession) WithRoot(ctx context.Context, expected MountRootIdentity, action func(int) error) (result error) {
	if action == nil {
		return fmt.Errorf("borrowed root requires an action")
	}
	if err := session.verify(ctx); err != nil {
		return err
	}
	if expected.Device == 0 || expected.Inode == 0 || expected.MountID == 0 || expected.Device != session.rootIdentity.Dev || expected.Inode != session.rootIdentity.Ino || expected.MountID != session.rootIdentity.MountID {
		return fmt.Errorf("%w: namespace root differs from independent rootfs evidence", ErrUnsafeIdentity)
	}
	fd, err := session.ops.Dup(session.rootFD)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, session.ops.Close(fd), ctx.Err()) }()
	if err := verifyMountDirectory(session.ops, fd, session.rootIdentity); err != nil {
		return err
	}
	actionErr := runHelperAction(session.helper, func(*LockedHelper) error { return action(fd) })
	return errors.Join(actionErr, verifyMountDirectory(session.ops, fd, session.rootIdentity), session.verify(context.Background()), ctx.Err())
}

// verify confines borrowed capabilities to the live helper and unchanged root,
// cwd, namespace and host proc directory; it cannot substitute for owner locking.
func (session *BorrowedMountSession) verify(ctx context.Context) error {
	if err := validateContext(ctx); err != nil {
		return err
	}
	if session == nil || !session.active {
		return ErrClosed
	}
	if err := session.helper.checkThread(); err != nil {
		return err
	}
	if session.fdPathsActive {
		session.fdPathsErr = errors.Join(session.fdPathsErr, errors.New("borrowed FD path action reentered its mount session"))
		return session.fdPathsErr
	}
	if session.fdPathsErr != nil {
		return session.fdPathsErr
	}
	return errors.Join(session.verifyCurrentNamespace(session.namespace), verifyMountDirectory(session.ops, session.rootFD, session.rootIdentity), verifyMountFSLocation(session.ops, session.mountOps, true, session.rootIdentity), verifyMountFSLocation(session.ops, session.mountOps, false, session.rootIdentity))
}

// verifyProc rejects replaced or non-procfs retained task descriptors before a
// fixed descriptor-relative ns or inventory open can inspect another authority.
func (session *BorrowedMountSession) verifyProc() error {
	if err := verifyMountDirectory(session.ops, session.procFD, session.procIdentity); err != nil {
		return err
	}
	filesystem, err := session.ops.FstatFS(session.procFD)
	if err != nil {
		return err
	}
	if filesystem.Type != borrowedProcFSMagic {
		return fmt.Errorf("%w: retained host task directory is not procfs", ErrUnsafeIdentity)
	}
	return nil
}

// verifyCurrentNamespace opens the current thread's ns file afresh through host
// proc, never through the newly entered namespace's potentially absent /proc.
func (session *BorrowedMountSession) verifyCurrentNamespace(expected MountNamespaceIdentity) error {
	if err := session.verifyProc(); err != nil {
		return err
	}
	fd, err := session.mountOps.openMountProcNamespace(session.procFD)
	if err != nil {
		return err
	}
	return errors.Join(verifyBorrowedMountIdentity(session.ops, session.mountOps, fd, expected), session.ops.Close(fd))
}

// borrowedMountIdentity checks descriptor-local nsfs magic, ioctl namespace type
// and positive device/inode without /proc/fd symlinks or numeric process authority.
func borrowedMountIdentity(ops Ops, mountOps borrowedMountOps, fd int) (MountNamespaceIdentity, error) {
	stat, err := ops.Fstat(fd)
	if err != nil {
		return MountNamespaceIdentity{}, err
	}
	filesystem, err := ops.FstatFS(fd)
	if err != nil {
		return MountNamespaceIdentity{}, err
	}
	kind, err := mountOps.mountNamespaceType(fd)
	if err != nil {
		return MountNamespaceIdentity{}, err
	}
	flag, err := namespaceCloneFlag(NamespaceMount)
	if err != nil {
		return MountNamespaceIdentity{}, err
	}
	if !stat.IsRegular() || stat.Dev == 0 || stat.Ino == 0 || filesystem.Type != NamespaceFSMagic || kind != flag {
		return MountNamespaceIdentity{}, fmt.Errorf("%w: descriptor is not exact mount nsfs identity", ErrUnsafeIdentity)
	}
	return MountNamespaceIdentity{Device: stat.Dev, Inode: stat.Ino}, nil
}

// verifyBorrowedMountIdentity rejects replacement of borrowed or private nsfs FDs.
func verifyBorrowedMountIdentity(ops Ops, mountOps borrowedMountOps, fd int, expected MountNamespaceIdentity) error {
	actual, err := borrowedMountIdentity(ops, mountOps, fd)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("%w: mount namespace descriptor identity changed", ErrUnsafeIdentity)
	}
	return nil
}

// mountDirectoryIdentity accepts only positive directory identity for retained
// root/cwd/proc handles; permissions belong to the outer resource policy.
func mountDirectoryIdentity(ops Ops, fd int) (mountSessionDirectoryIdentity, error) {
	stat, err := ops.Fstat(fd)
	if err != nil {
		return mountSessionDirectoryIdentity{}, err
	}
	if !stat.IsDirectory() || stat.Dev == 0 || stat.Ino == 0 {
		return mountSessionDirectoryIdentity{}, fmt.Errorf("%w: mount session directory identity is invalid", ErrUnsafeIdentity)
	}
	mountID, err := ops.(borrowedMountOps).mountDirectoryMountID(fd)
	if err != nil {
		return mountSessionDirectoryIdentity{}, err
	}
	if mountID == 0 {
		return mountSessionDirectoryIdentity{}, fmt.Errorf("%w: mount session directory omits mount ID", ErrUnsafeIdentity)
	}
	return mountSessionDirectoryIdentity{FileInfo: stat, MountID: mountID}, nil
}

// verifyMountDirectory compares stable object identity, ignoring mutable modes.
func verifyMountDirectory(ops Ops, fd int, expected mountSessionDirectoryIdentity) error {
	actual, err := mountDirectoryIdentity(ops, fd)
	if err != nil {
		return err
	}
	if actual.Dev != expected.Dev || actual.Ino != expected.Ino || actual.MountID != expected.MountID {
		return fmt.Errorf("%w: mount session directory was replaced", ErrUnsafeIdentity)
	}
	return nil
}

// verifyMountFSLocation reopens root or cwd and joins descriptor-close failure
// with the identity check, so a successful stat alone cannot publish success.
func verifyMountFSLocation(ops Ops, mountOps borrowedMountOps, root bool, expected mountSessionDirectoryIdentity) error {
	fd, err := mountOps.openMountFSLocation(root)
	if err != nil {
		return err
	}
	return errors.Join(verifyMountDirectory(ops, fd, expected), ops.Close(fd))
}

// validateBorrowedMountInfo rejects truncated, excessive and duplicate-ID
// inventories while permitting kernel nsfs roots such as mnt:[123] rather than
// wrongly requiring every filesystem root field to be an absolute pathname.
func validateBorrowedMountInfo(payload []byte) error {
	if len(payload) == 0 || len(payload) > maximumBorrowedMountInfoBytes || payload[len(payload)-1] != '\n' || strings.ContainsRune(string(payload), '\x00') {
		return fmt.Errorf("mount inventory is empty, oversized or incomplete")
	}
	seen := make(map[uint64]bool)
	rootFound := false
	for _, line := range strings.Split(string(payload[:len(payload)-1]), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return fmt.Errorf("mount inventory record is incomplete")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 || strconv.FormatUint(id, 10) != fields[0] || seen[id] {
			return fmt.Errorf("mount inventory identity is malformed or duplicated")
		}
		seen[id] = true
		parent, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || parent == 0 || strconv.FormatUint(parent, 10) != fields[1] {
			return fmt.Errorf("mount inventory parent is malformed")
		}
		device := strings.Split(fields[2], ":")
		if len(device) != 2 {
			return fmt.Errorf("mount inventory device is malformed")
		}
		for _, part := range device {
			number, err := strconv.ParseUint(part, 10, 32)
			if err != nil || strconv.FormatUint(number, 10) != part {
				return fmt.Errorf("mount inventory device is malformed")
			}
		}
		separator := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				separator = i
				break
			}
		}
		if separator < 6 || len(fields) != separator+4 {
			return fmt.Errorf("mount inventory separator is malformed")
		}
		if _, err := decodeViewMountField(fields[3]); err != nil {
			return err
		}
		target, err := decodeViewMountField(fields[4])
		if err != nil || !strings.HasPrefix(target, "/") {
			return fmt.Errorf("mount inventory target is malformed")
		}
		if target == "/" {
			rootFound = true
		}
	}
	if !rootFound {
		return fmt.Errorf("mount inventory omits the namespace root")
	}
	return nil
}
