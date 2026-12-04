//go:build linux

package isolation

import (
	"errors"

	"golang.org/x/sys/unix"
)

// symlinkAt creates only a caller-validated fixed link beneath a retained
// private directory FD; EEXIST is preserved rather than replacing any object.
func (systemOps) symlinkAt(target string, directoryFD int, name string) error {
	return unix.Symlinkat(target, directoryFD, name)
}

// readViewObject cross-checks mandatory statx fields and filesystem identity
// using the same O_PATH descriptor, without reopening a possibly replaced path.
func (systemOps) readViewObject(fd int) (RootfsViewObjectIdentity, error) {
	const required = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_INO | unix.STATX_MNT_ID
	var stat unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, required, &stat); err != nil {
		return RootfsViewObjectIdentity{}, err
	}
	if stat.Mask&required != required || stat.Mnt_id == 0 || stat.Ino == 0 {
		return RootfsViewObjectIdentity{}, errors.New("rootfs view statx omitted required object or mount identity")
	}
	var identity unix.Stat_t
	if err := unix.Fstat(fd, &identity); err != nil {
		return RootfsViewObjectIdentity{}, err
	}
	if identity.Dev != unix.Mkdev(stat.Dev_major, stat.Dev_minor) || identity.Ino != stat.Ino || identity.Mode != uint32(stat.Mode) || identity.Uid != stat.Uid || identity.Gid != stat.Gid || identity.Rdev != unix.Mkdev(stat.Rdev_major, stat.Rdev_minor) {
		return RootfsViewObjectIdentity{}, errors.New("rootfs view fstat and statx identity differ")
	}
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(fd, &filesystem); err != nil {
		return RootfsViewObjectIdentity{}, err
	}
	return RootfsViewObjectIdentity{MountID: stat.Mnt_id, DeviceMajor: stat.Dev_major, DeviceMinor: stat.Dev_minor,
		Inode: stat.Ino, Mode: uint32(stat.Mode), UID: stat.Uid, GID: stat.Gid, RDeviceMajor: stat.Rdev_major,
		RDeviceMinor: stat.Rdev_minor, FilesystemMagic: int64(filesystem.Type)}, nil
}

// privateDevptsMountFlags makes atime semantics explicit alongside the fixed
// nosuid/noexec policy; nodev would prevent opening the devpts devices.
func privateDevptsMountFlags() uintptr {
	return unix.MS_NOSUID | unix.MS_NOEXEC | unix.MS_RELATIME
}
