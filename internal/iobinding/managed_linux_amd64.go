//go:build linux && amd64

package iobinding

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ObjectIdentity binds one retained filesystem object to both kernel mount
// identifiers. It is evidence, never permission to reopen an arbitrary path.
type ObjectIdentity struct {
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
}

// ReadObjectIdentity observes one original FD twice using statx; ordinary and
// unique mount IDs must both be present, and the object may not change between
// the calls. The caller retains the FD and the storage lifecycle lock.
func ReadObjectIdentity(file *os.File) (ObjectIdentity, error) {
	return readObjectIdentity(file, unix.Statx)
}

// readObjectIdentity keeps only the three statx reads injectable for ordinary
// identity-drift tests; production always uses the actual descriptor syscalls.
func readObjectIdentity(file *os.File, statx func(int, string, int, int, *unix.Statx_t) error) (ObjectIdentity, error) {
	if file == nil || file.Fd() == ^uintptr(0) || statx == nil {
		return ObjectIdentity{}, errors.New("I/O source descriptor is closed")
	}
	var first, unique, last unix.Statx_t
	flags := unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT
	mask := unix.STATX_INO | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_MNT_ID
	if err := statx(int(file.Fd()), "", flags, mask, &first); err != nil {
		return ObjectIdentity{}, err
	}
	if err := statx(int(file.Fd()), "", flags, mask|unix.STATX_MNT_ID_UNIQUE, &unique); err != nil {
		return ObjectIdentity{}, err
	}
	if err := statx(int(file.Fd()), "", flags, mask, &last); err != nil {
		return ObjectIdentity{}, err
	}
	required := uint32(mask)
	common := required &^ uint32(unix.STATX_MNT_ID)
	if first.Mask&required != required || last.Mask&required != required || unique.Mask&common != common || unique.Mask&uint32(unix.STATX_MNT_ID_UNIQUE) == 0 || first.Mnt_id == 0 || unique.Mnt_id == 0 || first.Ino == 0 {
		return ObjectIdentity{}, errors.New("I/O source lacks complete statx mount identity")
	}
	object := func(s unix.Statx_t) ObjectIdentity {
		return ObjectIdentity{Device: unix.Mkdev(s.Dev_major, s.Dev_minor), Inode: s.Ino, MountID: s.Mnt_id, Mode: uint32(s.Mode), UID: s.Uid, GID: s.Gid}
	}
	a, b, c := object(first), object(unique), object(last)
	b.MountID = a.MountID
	if a != b || a != c {
		return ObjectIdentity{}, errors.New("I/O source object changed during statx observation")
	}
	a.UniqueMountID = unique.Mnt_id
	return a, nil
}

// VerifyPrivateRoot refuses replacement of the configured owner root while a
// source callback is active, including same-path and same-device replacement.
func VerifyPrivateRoot(path string, original *os.File) (resultErr error) {
	want, err := ReadObjectIdentity(original)
	if err != nil {
		return err
	}
	reopened, err := OpenPrivateRoot(path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, reopened.Close()) }()
	actual, err := ReadObjectIdentity(reopened)
	if err != nil {
		return err
	}
	if actual != want {
		return errors.New("I/O owner root was replaced")
	}
	return nil
}

// OpenPrivateRoot opens a configured storage-owner root without following any
// path component and requires its existing private mode and current owner.
// It does not infer descendant filesystem membership from this directory.
func OpenPrivateRoot(path string) (_ *os.File, resultErr error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("I/O owner root must be a clean non-root absolute path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		closeErr := unix.Close(fd)
		fd = -1
		if err := errors.Join(openErr, closeErr); err != nil {
			if openErr == nil {
				err = errors.Join(err, unix.Close(next))
			}
			return nil, err
		}
		fd = next
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, file.Close())
		}
	}()
	identity, err := ReadObjectIdentity(file)
	if err != nil {
		return nil, err
	}
	if identity.Mode != unix.S_IFDIR|0o700 || identity.UID != uint32(os.Geteuid()) {
		return nil, errors.New("I/O owner root must be an existing private owner directory")
	}
	return file, nil
}

// OpenDirectoryBeneath opens a source relative to the storage owner's retained
// root. NO_XDEV rejects bind mounts as well as different-device mounts; the
// returned original is owned by the caller and must never enter a workload.
func OpenDirectoryBeneath(root *os.File, relative string) (*os.File, error) {
	if root == nil || root.Fd() == ^uintptr(0) || relative == "" || filepath.IsAbs(relative) || filepath.Clean(relative) != relative || relative == ".." || strings.HasPrefix(relative, "../") {
		return nil, errors.New("I/O source requires an original root and a safe relative path")
	}
	how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV}
	fd, err := unix.Openat2(int(root.Fd()), relative, how)
	if err != nil {
		return nil, fmt.Errorf("open I/O source beneath its original mount: %w", err)
	}
	return os.NewFile(uintptr(fd), relative), nil
}

// VerifyNamedDirectory compares a fresh constrained reopen with the retained
// original. It rejects replacements even on the same filesystem or mount.
func VerifyNamedDirectory(root *os.File, relative string, original *os.File) (resultErr error) {
	want, err := ReadObjectIdentity(original)
	if err != nil {
		return err
	}
	reopened, err := OpenDirectoryBeneath(root, relative)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, reopened.Close()) }()
	actual, err := ReadObjectIdentity(reopened)
	if err != nil {
		return err
	}
	if want != actual {
		return errors.New("I/O source pathname no longer names its original object")
	}
	return nil
}
