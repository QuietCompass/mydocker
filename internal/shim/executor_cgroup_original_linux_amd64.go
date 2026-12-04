//go:build linux && amd64

package shim

import (
	"errors"
	"os"
	"path"
	"runtime"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
)

// ExecutorCgroupOriginal binds the trusted PID1's clone-time Attempt directory
// to its sealed host-side identity. The path compares proc membership only.
// This descriptor is private to the supervisor and is never an ExtraFile of E.
type ExecutorCgroupOriginal struct {
	File     *os.File
	Identity iobinding.ObjectIdentity
	HostPath string
}

// verify reads the held object's filesystem, both mount IDs and close-on-exec
// flag, and requires the named membership already read from the parent thread.
func (original ExecutorCgroupOriginal) verify(membership string) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if original.File == nil {
		return stat, errors.New("original Attempt cgroup descriptor is absent")
	}
	defer runtime.KeepAlive(original.File)
	current, err := iobinding.ReadObjectIdentity(original.File)
	if err != nil {
		return stat, err
	}
	fd := int(original.File.Fd())
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return stat, err
	}
	if err := unix.Fstat(fd, &stat); err != nil {
		return stat, err
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return stat, err
	}
	if !original.matches(membership, current, fs.Type, flags) || uint64(stat.Dev) != current.Device || stat.Ino != current.Inode || stat.Mode != current.Mode || stat.Uid != current.UID || stat.Gid != current.GID {
		return stat, errors.New("original Attempt cgroup identity, membership or descriptor flags changed")
	}
	return stat, nil
}

// matches enforces equality with the actor's sealed directory, mount and
// membership facts. No comparison term is used for a filesystem lookup.
func (original ExecutorCgroupOriginal) matches(membership string, current iobinding.ObjectIdentity, magic int64, flags int) bool {
	return path.IsAbs(membership) && membership != "/" && path.Clean(membership) == membership &&
		original.HostPath == "/sys/fs/cgroup"+membership && magic == unix.CGROUP2_SUPER_MAGIC &&
		current.MountID != 0 && current.UniqueMountID != 0 && current.Device != 0 && current.Inode != 0 &&
		current.Mode&unix.S_IFMT == unix.S_IFDIR && current == original.Identity && flags&unix.FD_CLOEXEC != 0
}
