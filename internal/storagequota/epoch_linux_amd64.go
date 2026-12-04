//go:build linux && amd64

package storagequota

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const (
	storageEpochBootPath = "/proc/sys/kernel/random/boot_id"
	storageEpochStatMask = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_INO | unix.STATX_NLINK
)

// storageEpochKernel injects every identity and boot read while production uses
// only read-only descriptor operations. It never calls quota or directory ioctls.
type storageEpochKernel struct {
	flags    func(int) (int, error)
	fstat    func(int, *unix.Stat_t) error
	statx    func(int, string, int, int, *unix.Statx_t) error
	openBoot func(string) (io.ReadCloser, error)
}

// storageEpochSample retains directory facts across both statx requests and both
// samples; changing link counts or timestamps is not a new directory identity.
type storageEpochSample struct {
	epoch quotaMountEpoch
	inode uint64
	mode  uint32
	uid   uint32
	gid   uint32
}

// readManagerEpoch borrows a readable directory FD and observes both Linux 6.8
// mount-ID vocabularies inside an unchanged boot. The manager must separately
// compare Device/MountID with directoryIdentity and retain its own Close errors.
func readManagerEpoch(file *os.File) (quotaMountEpoch, error) {
	return readStorageEpochWithKernel(file, storageEpochKernel{
		flags: storageEpochDescriptorFlags, fstat: unix.Fstat, statx: unix.Statx,
		openBoot: openStorageEpochBoot,
	})
}

// storageEpochDescriptorFlags verifies the borrowed descriptor's access mode;
// neither F_GETFL nor any other epoch operation changes its flags or ownership.
func storageEpochDescriptorFlags(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
}

// openStorageEpochBoot opens only the fixed proc boot-ID file without following
// a final symlink. Its reader is owned and closed by readStorageEpochBoot.
func openStorageEpochBoot(path string) (io.ReadCloser, error) {
	if path != storageEpochBootPath {
		return nil, errors.New("quota epoch boot path differs from the fixed proc source")
	}
	return os.OpenFile(path, os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}

// readStorageEpochWithKernel holds the caller's FD reference through all reads.
// Missing fields, read/Close errors or drift return no partial epoch authority.
func readStorageEpochWithKernel(file *os.File, kernel storageEpochKernel) (quotaMountEpoch, error) {
	if file == nil {
		return quotaMountEpoch{}, errors.New("quota epoch directory descriptor is required")
	}
	if kernel.flags == nil || kernel.fstat == nil || kernel.statx == nil || kernel.openBoot == nil {
		return quotaMountEpoch{}, errors.New("quota epoch read adapter is incomplete")
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return quotaMountEpoch{}, fmt.Errorf("quota epoch descriptor: %w", err)
	}
	var result quotaMountEpoch
	var readErr error
	controlErr := connection.Control(func(fd uintptr) {
		bootBefore, err := readStorageEpochBoot(kernel.openBoot)
		if err != nil {
			readErr = err
			return
		}
		before, err := readStorageEpochSample(int(fd), kernel)
		if err != nil {
			readErr = err
			return
		}
		after, err := readStorageEpochSample(int(fd), kernel)
		if err != nil {
			readErr = err
			return
		}
		bootAfter, err := readStorageEpochBoot(kernel.openBoot)
		if err != nil {
			readErr = err
			return
		}
		if bootBefore != bootAfter || before != after {
			readErr = errors.New("quota boot, mount or directory identity changed during epoch readback")
			return
		}
		result = before.epoch
		result.BootID = bootBefore
	})
	if err := errors.Join(readErr, controlErr); err != nil {
		return quotaMountEpoch{}, fmt.Errorf("read quota mount epoch: %w", err)
	}
	return result, nil
}

// readStorageEpochSample makes separate ordinary and unique mount-ID requests:
// their Mnt_id slots have different meanings and must never be interchanged.
func readStorageEpochSample(fd int, kernel storageEpochKernel) (storageEpochSample, error) {
	flags, err := kernel.flags(fd)
	if err != nil {
		return storageEpochSample{}, err
	}
	if flags&unix.O_PATH != 0 || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return storageEpochSample{}, errors.New("quota epoch requires a readable read-only directory descriptor")
	}
	var stat unix.Stat_t
	if err := kernel.fstat(fd, &stat); err != nil {
		return storageEpochSample{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&^uint32(0xffff) != 0 || stat.Dev == 0 || stat.Ino == 0 || stat.Nlink == 0 {
		return storageEpochSample{}, errors.New("quota epoch descriptor lacks a linked directory identity")
	}
	var ordinary, unique unix.Statx_t
	for _, query := range []struct {
		mask  int
		other uint32
		out   *unix.Statx_t
	}{
		{storageEpochStatMask | unix.STATX_MNT_ID, unix.STATX_MNT_ID_UNIQUE, &ordinary},
		{storageEpochStatMask | unix.STATX_MNT_ID_UNIQUE, unix.STATX_MNT_ID, &unique},
	} {
		if err := kernel.statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, query.mask, query.out); err != nil {
			return storageEpochSample{}, err
		}
		x := query.out
		if x.Mask&uint32(query.mask) != uint32(query.mask) || x.Mask&query.other != 0 || x.Mnt_id == 0 || x.Nlink == 0 {
			return storageEpochSample{}, errors.New("quota epoch statx lacks unambiguous required identity fields")
		}
		if x.Ino != stat.Ino || x.Mode != uint16(stat.Mode) || x.Uid != stat.Uid || x.Gid != stat.Gid || unix.Mkdev(x.Dev_major, x.Dev_minor) != uint64(stat.Dev) {
			return storageEpochSample{}, errors.New("quota epoch stat and statx directory identities differ")
		}
	}
	return storageEpochSample{
		epoch: quotaMountEpoch{Device: uint64(stat.Dev), MountID: ordinary.Mnt_id, UniqueMountID: unique.Mnt_id},
		inode: stat.Ino, mode: stat.Mode, uid: stat.Uid, gid: stat.Gid,
	}, nil
}

// readStorageEpochBoot requires one complete canonical UUID plus exactly one
// newline, reading at most one excess byte and retaining any owned Close error.
func readStorageEpochBoot(open func(string) (io.ReadCloser, error)) (boot string, resultErr error) {
	if open == nil {
		return "", errors.New("quota epoch boot reader is missing")
	}
	file, err := open(storageEpochBootPath)
	if err != nil {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
		return "", err
	}
	if file == nil {
		return "", errors.New("quota epoch boot reader returned no file")
	}
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			boot = ""
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(file, 38))
	if err != nil {
		return "", err
	}
	if len(raw) != 37 || raw[36] != '\n' {
		return "", errors.New("quota epoch boot ID is not a complete newline-terminated UUID")
	}
	nonzero := false
	for i, char := range raw[:36] {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if char != '-' {
				return "", errors.New("quota epoch boot ID has invalid UUID separators")
			}
			continue
		}
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return "", errors.New("quota epoch boot ID is not canonical lowercase hexadecimal")
		}
		nonzero = nonzero || char != '0'
	}
	if !nonzero {
		return "", errors.New("quota epoch boot ID is zero")
	}
	return string(raw[:36]), nil
}
