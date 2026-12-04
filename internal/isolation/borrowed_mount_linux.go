//go:build linux

package isolation

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// mountNamespaceType asks nsfs directly; no procfs pathname needs to remain
// visible after setns has changed the caller's filesystem root.
func (systemOps) mountNamespaceType(fd int) (int, error) {
	return unix.IoctlRetInt(fd, unix.NS_GET_NSTYPE)
}

// openMountProcThread captures this helper's fixed host task directory before
// entry. All path components are trusted constants/numeric current identities;
// procfs magic and no-symlink resolution prevent an image-supplied proc stand-in.
func (ops systemOps) openMountProcThread(pid, tid int) (fd int, resultErr error) {
	if pid <= 0 || tid <= 0 || pid != ops.ProcessID() || tid != ops.ThreadID() {
		return -1, ErrUnsafeIdentity
	}
	procFD, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	fd = -1
	defer func() {
		resultErr = errors.Join(resultErr, unix.Close(procFD))
		if resultErr != nil && fd >= 0 {
			resultErr = errors.Join(resultErr, unix.Close(fd))
			fd = -1
		}
	}()
	filesystem, err := ops.FstatFS(procFD)
	if err != nil {
		return -1, err
	}
	if filesystem.Type != borrowedProcFSMagic {
		return -1, ErrUnsafeIdentity
	}
	return unix.Openat2(procFD, fmt.Sprintf("%d/task/%d", pid, tid), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
}

// openMountProcNamespace follows only the kernel's fixed ns/mnt magic link
// beneath the verified task directory; the returned FD is checked with nsfs ioctl.
func (systemOps) openMountProcNamespace(taskFD int) (fd int, resultErr error) {
	nsFD, err := unix.Openat(taskFD, "ns", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	fd = -1
	defer func() {
		resultErr = errors.Join(resultErr, unix.Close(nsFD))
		if resultErr != nil && fd >= 0 {
			resultErr = errors.Join(resultErr, unix.Close(fd))
			fd = -1
		}
	}()
	return unix.Openat(nsFD, "mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
}

// readMountProcInfo opens mountinfo only after entry, because Linux captures the
// task namespace and root when opening the file. It reads at most limit+1 bytes,
// closes its FD on every path and never creates, syncs or modifies any file.
func (systemOps) readMountProcInfo(ctx context.Context, taskFD, limit int) ([]byte, error) {
	return readBorrowedMountInfo(ctx, taskFD, limit, mountInfoIO{
		open: func(directoryFD int) (int, error) {
			return unix.Openat(directoryFD, "mountinfo", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		},
		validate: validateMountInfoFile, read: unix.Read, close: unix.Close,
	})
}

// validateMountInfoFile accepts only a procfs regular file before the bounded
// reader consumes any bytes from the fixed descriptor-relative mountinfo open.
func validateMountInfoFile(fd int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(fd, &filesystem); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || filesystem.Type != borrowedProcFSMagic {
		return ErrUnsafeIdentity
	}
	return nil
}

// openMountFSLocation captures only the current root or cwd as a private O_PATH
// descriptor, with no caller-controlled pathname or procfs dependency.
func (systemOps) openMountFSLocation(root bool) (int, error) {
	path := "."
	if root {
		path = "/"
	}
	return unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}

// restoreMountFS restores the exact saved root/cwd on the unshared helper fs
// context after original mount-namespace restoration, never on a daemon thread.
func (systemOps) restoreMountFS(rootFD, cwdFD int) error {
	if err := unix.Fchdir(rootFD); err != nil {
		return err
	}
	rootErr := unix.Chroot(".")
	return errors.Join(rootErr, unix.Fchdir(cwdFD))
}

// mountDirectoryMountID requires descriptor-local statx mount identity and
// cross-checks its inode/device/type with fstat before root/cwd restoration.
func (ops systemOps) mountDirectoryMountID(fd int) (uint64, error) {
	const required = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_MNT_ID
	var stat unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, required, &stat); err != nil {
		return 0, err
	}
	actual, err := ops.Fstat(fd)
	if err != nil {
		return 0, err
	}
	if stat.Mask&required != required || stat.Mnt_id == 0 || stat.Ino != actual.Ino || stat.Mode&unix.S_IFMT != unix.S_IFDIR || unix.Mkdev(stat.Dev_major, stat.Dev_minor) != actual.Dev {
		return 0, ErrUnsafeIdentity
	}
	return stat.Mnt_id, nil
}
