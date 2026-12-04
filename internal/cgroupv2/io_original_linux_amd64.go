//go:build linux && amd64

package cgroupv2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
)

// originalIOOps is a private fault seam for the original-object cleanup
// protocol. It deliberately exposes no controller write or recursive removal.
type originalIOOps struct {
	boot      func() (string, error)
	open      func(string) (DirectoryHandle, error)
	child     func(DirectoryHandle, string) (DirectoryHandle, error)
	identity  func(DirectoryHandle) (IOControlIdentity, error)
	read      func(DirectoryHandle, string) ([]byte, error)
	inventory func(DirectoryHandle) error
	remove    func(DirectoryHandle, string) error
}

// ObserveOriginalIO observes the named cgroup against its recorded boot, inode
// and both mount IDs. Live members are permitted. Absence is accepted only on
// an authenticated cgroup mount; a present path from another boot is unknown.
// The caller must hold its lifecycle owner lock against concurrent mutations.
func (m *Manager) ObserveOriginalIO(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, boot string, identity IOControlIdentity) (bool, error) {
	return m.originalCgroup(ctx, sandbox, attempt, boot, nil, identity, false, nativeOriginalIOOps())
}

// RemoveOriginalIO removes only the original empty leaf through a retained
// parent FD, without weakening any limits. It confirms absence after normal
// rmdir; any error, including close failure, leaves cleanup unconfirmed. The
// caller must retain its lifecycle lock through this entire synchronous call.
func (m *Manager) RemoveOriginalIO(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, boot string, identity IOControlIdentity) (bool, error) {
	return m.originalCgroup(ctx, sandbox, attempt, boot, nil, identity, true, nativeOriginalIOOps())
}

// RemoveOriginalAttempt removes the original empty leaf under the exact parent
// captured at Executor birth. The caller serializes teardown. A missing parent
// or a different boot cannot confirm this same-instance operation.
func (m *Manager) RemoveOriginalAttempt(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, boot string, parent, leaf IOControlIdentity) (bool, error) {
	return m.originalCgroup(ctx, sandbox, attempt, boot, &parent, leaf, true, nativeOriginalIOOps())
}

// ObserveOriginalAttempt reopens the original parent for read-only verification
// of a completed removal, including a same-operation transport replay.
func (m *Manager) ObserveOriginalAttempt(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, boot string, parent, leaf IOControlIdentity) (bool, error) {
	return m.originalCgroup(ctx, sandbox, attempt, boot, &parent, leaf, false, nativeOriginalIOOps())
}

// ConfirmRetiredAttemptAbsent verifies a completed Delete against the original
// manager root and Sandbox parent under the actor's recovery lock. A missing
// parent is permitted after Sandbox teardown. This observation never removes a name.
func (m *Manager) ConfirmRetiredAttemptAbsent(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, boot string, root, parent IOControlIdentity) error {
	path, err := m.AttemptPath(sandbox, attempt)
	if err != nil {
		return err
	}
	return confirmRetiredAttemptAbsent(ctx, path, boot, root, parent, nativeOriginalIOOps())
}

// confirmRetiredAttemptAbsent anchors both lookups to birth-time cgroup2
// identities. A reappearing parent, changed mount or boot, or failed close
// invalidates absence even when the leaf name is missing.
func confirmRetiredAttemptAbsent(ctx context.Context, path, boot string, rootID, parentID IOControlIdentity, ops originalIOOps) (resultErr error) {
	if ctx == nil || !validOriginalIOBoot(boot) || rootID.Inode == 0 || parentID.Inode == 0 ||
		rootID.Inode == parentID.Inode || rootID.MountID == 0 || rootID.UniqueMountID == 0 || !sameOriginalIOMount(rootID, parentID) {
		return errors.New("incomplete original cgroup retirement identities")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	parentPath := filepath.Dir(path)
	rootPath := filepath.Dir(parentPath)
	root, err := ops.open(rootPath)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	if err := verifyOriginalIOParent(ctx, ops, root, rootPath, rootID, boot); err != nil {
		return err
	}
	parentName := filepath.Base(parentPath)
	parent, err := ops.child(root, parentName)
	if errors.Is(err, os.ErrNotExist) {
		return confirmOriginalIOAbsent(ctx, ops, root, rootPath, rootID, parentName, boot)
	}
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	if err := verifyOriginalIOParent(ctx, ops, parent, parentPath, parentID, boot); err != nil {
		return err
	}
	if err := confirmOriginalIOAbsent(ctx, ops, parent, parentPath, parentID, filepath.Base(path), boot); err != nil {
		return err
	}
	return verifyOriginalIOParent(ctx, ops, root, rootPath, rootID, boot)
}

// originalCgroup keeps the original leaf and parent open across observation and
// removal. Same-boot absence must still match the original mount identity;
// unmounting or shadowing that mount is not evidence of cgroup destruction.
func (m *Manager) originalCgroup(ctx context.Context, sandbox domain.SandboxID, attempt domain.AttemptID, boot string, birthParent *IOControlIdentity, expected IOControlIdentity, remove bool, ops originalIOOps) (present bool, resultErr error) {
	if ctx == nil || m == nil {
		return false, errors.New("original I/O owner and context are required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	path, err := m.AttemptPath(sandbox, attempt)
	if err != nil {
		return false, err
	}
	if !validOriginalIOBoot(boot) || expected.Device == 0 || expected.Inode == 0 || expected.MountID == 0 || expected.UniqueMountID == 0 || expected.Mode&unix.S_IFMT != unix.S_IFDIR || expected.UID != 0 {
		return false, errors.New("original I/O identity is incomplete")
	}
	currentBoot, err := ops.boot()
	if err != nil || !validOriginalIOBoot(currentBoot) {
		return false, errors.Join(errors.New("current I/O boot identity unavailable"), err)
	}
	parentPath := filepath.Dir(path)
	ancestorPath := parentPath
	var parent DirectoryHandle
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		parent, err = ops.open(ancestorPath)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) || ancestorPath == "/" {
			return false, err
		}
		ancestorPath = filepath.Dir(ancestorPath)
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	parentIdentity, err := ops.identity(parent)
	if err != nil {
		return false, err
	}
	if birthParent != nil && (currentBoot != boot || ancestorPath != parentPath || parentIdentity != *birthParent) {
		return false, errors.New("original Attempt cgroup parent or boot changed")
	}
	if currentBoot == boot && !sameOriginalIOMount(parentIdentity, expected) {
		return false, errors.New("original I/O cgroup mount was replaced or hidden")
	}
	if ancestorPath != parentPath {
		// Reopen the complete name without symlinks while the authenticated
		// ancestor remains held; a missing intermediate component is absence.
		named, openErr := ops.open(path)
		if openErr == nil {
			return true, errors.Join(errors.New("I/O path appeared during absence observation"), named.Close())
		}
		if !errors.Is(openErr, os.ErrNotExist) {
			return false, openErr
		}
		return false, verifyOriginalIOParent(ctx, ops, parent, ancestorPath, parentIdentity, currentBoot)
	}
	leafName := filepath.Base(path)
	leaf, err := ops.child(parent, leafName)
	if errors.Is(err, os.ErrNotExist) {
		return false, confirmOriginalIOAbsent(ctx, ops, parent, parentPath, parentIdentity, leafName, currentBoot)
	}
	if err != nil {
		return false, err
	}
	present = true
	defer func() { resultErr = errors.Join(resultErr, leaf.Close()) }()
	if currentBoot != boot {
		return true, errors.New("I/O path belongs to another boot; removal is forbidden")
	}
	actual, err := ops.identity(leaf)
	if err != nil || actual != expected {
		return true, errors.Join(errors.New("I/O path does not name the original cgroup"), err)
	}
	if err := ops.inventory(leaf); err != nil {
		return true, err
	}
	groupType, err := ops.read(leaf, "cgroup.type")
	if err != nil || strings.TrimSpace(string(groupType)) != "domain" {
		return true, errors.Join(errors.New("original I/O cgroup is not a domain"), err)
	}
	members, err := ops.read(leaf, "cgroup.procs")
	if err != nil {
		return true, err
	}
	if remove && len(strings.TrimSpace(string(members))) != 0 {
		return true, ErrPopulated
	}
	if err := verifyOriginalIOParent(ctx, ops, parent, parentPath, parentIdentity, currentBoot); err != nil {
		return true, err
	}
	named, err := ops.child(parent, leafName)
	if err != nil {
		return true, err
	}
	namedIdentity, identityErr := ops.identity(named)
	if err := errors.Join(identityErr, named.Close()); err != nil || namedIdentity != expected {
		return true, errors.Join(errors.New("original I/O leaf name changed"), err)
	}
	actual, err = ops.identity(leaf)
	if err != nil || actual != expected {
		return true, errors.Join(errors.New("retained original I/O leaf changed"), err)
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if !remove {
		return true, nil
	}
	if err := ops.remove(parent, leafName); err != nil {
		return true, err
	}
	return true, confirmOriginalIOAbsent(ctx, ops, parent, parentPath, parentIdentity, leafName, currentBoot)
}

// sameOriginalIOMount compares the kernel filesystem and both mount epochs;
// an inode on another view cannot justify either removal or same-boot absence.
func sameOriginalIOMount(a, b IOControlIdentity) bool {
	return a.Device == b.Device && a.MountID == b.MountID && a.UniqueMountID == b.UniqueMountID
}

// validOriginalIOBoot accepts only the canonical Linux boot UUID, avoiding
// whitespace aliases and preventing a missing identity from implying reboot.
func validOriginalIOBoot(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if char != '-' {
				return false
			}
		} else if !strings.ContainsRune("0123456789abcdef", char) {
			return false
		}
	}
	return true
}

// verifyOriginalIOParent checks retained and named parent identities plus the
// boot on both sides of a named reopen, with every newly acquired FD closed.
func verifyOriginalIOParent(ctx context.Context, ops originalIOOps, parent DirectoryHandle, path string, expected IOControlIdentity, boot string) (resultErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	beforeBoot, err := ops.boot()
	if err != nil || beforeBoot != boot {
		return errors.Join(errors.New("I/O boot changed during original-object observation"), err)
	}
	actual, err := ops.identity(parent)
	if err != nil || actual != expected {
		return errors.Join(errors.New("original I/O parent FD changed"), err)
	}
	named, err := ops.open(path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	identity, err := ops.identity(named)
	if err != nil || identity != expected {
		return errors.Join(errors.New("original I/O parent name changed"), err)
	}
	afterBoot, err := ops.boot()
	if err != nil || afterBoot != boot {
		return errors.Join(errors.New("I/O boot changed after original-object observation"), err)
	}
	return ctx.Err()
}

// confirmOriginalIOAbsent refuses a replacement name and requires the parent
// and boot to remain original after the absence observation.
func confirmOriginalIOAbsent(ctx context.Context, ops originalIOOps, parent DirectoryHandle, path string, identity IOControlIdentity, name, boot string) error {
	named, err := ops.child(parent, name)
	if err == nil {
		return errors.Join(errors.New("I/O cgroup path is still present or was replaced"), named.Close())
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return verifyOriginalIOParent(ctx, ops, parent, path, identity, boot)
}

// nativeOriginalIOOps uses only constrained opens, bounded reads and one
// fd-relative non-recursive rmdir on the real cgroup2 filesystem.
func nativeOriginalIOOps() originalIOOps {
	return originalIOOps{
		boot: readOriginalIOBoot,
		open: func(path string) (DirectoryHandle, error) {
			return openOriginalIOAt(unix.AT_FDCWD, path, false)
		},
		child: func(parent DirectoryHandle, name string) (DirectoryHandle, error) {
			return openOriginalIOAt(int(parent.Fd()), name, true)
		},
		identity: func(file DirectoryHandle) (IOControlIdentity, error) {
			return readIOControlIdentity(int(file.Fd()))
		},
		read: func(file DirectoryHandle, name string) ([]byte, error) {
			return (&GatedIO{directory: file}).read(name)
		},
		inventory: inspectOriginalIOInventory,
		remove: func(parent DirectoryHandle, name string) error {
			return unix.Unlinkat(int(parent.Fd()), name, unix.AT_REMOVEDIR)
		},
	}
}

// openOriginalIOAt refuses symlink traversal and confines child lookup to its
// already authenticated mount. Absolute owner roots may cross into cgroup2.
func openOriginalIOAt(parent int, name string, beneath bool) (DirectoryHandle, error) {
	resolve := uint64(unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	if beneath {
		resolve |= unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV
	}
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW, Resolve: resolve})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "original-io-cgroup"), nil
}

// readOriginalIOBoot reads a bounded kernel UUID without following symlinks
// and preserves read/close errors instead of treating them as a new boot.
func readOriginalIOBoot() (_ string, resultErr error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, "/proc/sys/kernel/random/boot_id", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return "", err
	}
	file := os.NewFile(uintptr(fd), "original-io-boot")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	raw, err := io.ReadAll(io.LimitReader(file, 65))
	if err != nil || len(raw) > 64 {
		return "", errors.Join(errors.New("I/O boot identity exceeds its read bound"), err)
	}
	boot := strings.TrimSuffix(string(raw), "\n")
	if !validOriginalIOBoot(boot) {
		return "", errors.New("kernel I/O boot UUID is malformed")
	}
	return boot, nil
}

// inspectOriginalIOInventory reads at most 1025 entries, refusing child
// cgroups, symlinks or overflow without traversing any descendant.
func inspectOriginalIOInventory(directory DirectoryHandle) (resultErr error) {
	fd, err := unix.Openat2(int(directory.Fd()), ".", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "original-io-inventory")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	entries, err := file.ReadDir(1025)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries) > 1024 {
		return errors.New("original I/O cgroup inventory exceeds 1024 entries")
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("original I/O cgroup contains unexpected child %q: %w", entry.Name(), ErrBusy)
		}
	}
	return nil
}
