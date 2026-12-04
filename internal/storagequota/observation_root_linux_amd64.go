//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// observationRootIdentity compares live named and retained directories during
// the final pathname fence. It supplements, never replaces, the full UUID,
// generation and boot/unique-mount verification already required by verifyRoot.
type observationRootIdentity struct {
	Device, Inode, MountID uint64
	Mode, UID, GID         uint32
}

// verifyObservationRootPath preserves the configured no-follow root binding
// after all quota/identity callbacks and control-file closes. Only native path
// and descriptor stat reads follow the final owned-FD Close; there is no ioctl,
// quota configuration read, sync, repair or authority adoption in this fence.
func (m *Manager) verifyObservationRootPath(ctx context.Context) error {
	return withQuotaFD(ctx, m.root, func(fd int) error {
		original, err := readObservationRootIdentity(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
		if err != nil {
			return err
		}
		named, err := openQuotaRoot(m.path)
		if err != nil {
			return err
		}
		observed, readErr := readObservationRootIdentity(int(named.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
		closeErr := m.files.close(named)
		if err := errors.Join(readErr, closeErr); err != nil {
			return err
		}
		if observed != original {
			return fmt.Errorf("%w: final named quota root differs from retained root", ErrUnknown)
		}
		// A Close failure is already fatal. On success, check native names
		// again so a Close callback cannot replace the path after its read.
		for path := m.path; path != "/"; path = filepath.Dir(path) {
			var stat unix.Stat_t
			if err := unix.Lstat(path, &stat); err != nil {
				return err
			}
			if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
				return fmt.Errorf("%w: final quota root path contains a non-directory", ErrUnknown)
			}
		}
		observed, err = readObservationRootIdentity(unix.AT_FDCWD, m.path, unix.AT_SYMLINK_NOFOLLOW)
		if err != nil {
			return err
		}
		confirmed, err := readObservationRootIdentity(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
		if err != nil {
			return err
		}
		if observed != original || confirmed != original {
			return fmt.Errorf("%w: quota root changed after final directory reads", ErrUnknown)
		}
		return ctx.Err()
	})
}

// readObservationRootIdentity cross-checks native stat/statx fields on one live
// reference. Mount IDs here compare simultaneously retained objects, not a
// persistent mount incarnation; the earlier strong epoch check remains required.
func readObservationRootIdentity(fd int, path string, flags int) (observationRootIdentity, error) {
	var stat unix.Stat_t
	var err error
	if path == "" {
		err = unix.Fstat(fd, &stat)
	} else {
		err = unix.Fstatat(fd, path, &stat, unix.AT_SYMLINK_NOFOLLOW)
	}
	if err != nil {
		return observationRootIdentity{}, err
	}
	if stat.Mode != unix.S_IFDIR|0o700 || stat.Uid != uint32(os.Geteuid()) || stat.Dev == 0 || stat.Ino == 0 || stat.Nlink == 0 {
		return observationRootIdentity{}, fmt.Errorf("%w: final quota root is not a linked private directory", ErrUnknown)
	}
	var extended unix.Statx_t
	if err := unix.Statx(fd, path, flags, storageIdentityStatxMask, &extended); err != nil {
		return observationRootIdentity{}, err
	}
	if extended.Mask&storageIdentityStatxMask != storageIdentityStatxMask || extended.Mnt_id == 0 || extended.Ino != stat.Ino || extended.Mode != uint16(stat.Mode) || extended.Uid != stat.Uid || extended.Gid != stat.Gid || extended.Nlink == 0 || unix.Mkdev(extended.Dev_major, extended.Dev_minor) != uint64(stat.Dev) {
		return observationRootIdentity{}, fmt.Errorf("%w: final quota root stat observations disagree", ErrUnknown)
	}
	return observationRootIdentity{Device: uint64(stat.Dev), Inode: stat.Ino, MountID: extended.Mnt_id, Mode: stat.Mode, UID: stat.Uid, GID: stat.Gid}, nil
}
