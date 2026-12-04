//go:build linux && amd64

package storagequota

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// GETFSUUID encodes the eight-byte header, not the full 24-byte UUID buffer.
	storageIdentityGetUUID uint32 = 0x8008662c
	// Native amd64 GETVERSION encodes sizeof(long), but ext4 writes four bytes.
	storageIdentityGetGeneration uint32 = 0x80086603
	storageIdentityStatxMask            = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_INO | unix.STATX_NLINK | unix.STATX_MNT_ID
)

// directoryIdentity records a full ext4 UUID/inode/generation and current live
// mount/device observations. MountID is STATX_MNT_ID, not a unique or cross-boot
// ID; zero generation is valid. These facts alone never establish tree ownership.
type directoryIdentity struct {
	FilesystemUUID string
	Inode          uint64
	Generation     uint32
	Device         uint64
	MountID        uint64
	UID            uint32
	GID            uint32
	Mode           uint32
}

// storageIdentityKernel replaces every stat, descriptor-flags and ioctl read in
// ordinary tests. Production callers retain responsibility for safe path opening.
type storageIdentityKernel struct {
	fstat   func(int, *unix.Stat_t) error
	statx   func(int, string, int, int, *unix.Statx_t) error
	fstatfs func(int, *unix.Statfs_t) error
	flags   func(int) (int, error)
	ioctl   func(int, uint32, []byte) (uintptr, error)
}

// readDirectoryIdentity borrows one readable directory FD through two exact
// readbacks without opening paths or changing metadata. The manager must bind
// these observations to its original journal and check its own later Close errors.
func readDirectoryIdentity(file *os.File) (directoryIdentity, error) {
	return readStorageIdentityWithKernel(file, storageIdentityKernel{
		fstat: unix.Fstat, statx: unix.Statx, fstatfs: unix.Fstatfs,
		flags: storageIdentityDescriptorFlags, ioctl: storageIdentityNativeIoctl,
	})
}

// storageIdentityDescriptorFlags excludes O_PATH and writable descriptors before
// any stat/ioctl sequence; F_GETFL does not change the borrowed descriptor.
func storageIdentityDescriptorFlags(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
}

// validateStorageIdentityIoctl permits only zero-initialized read buffers for
// the two fixed ext4 commands, including GETFSUUID's length negotiation header.
func validateStorageIdentityIoctl(command uint32, payload []byte) error {
	switch command {
	case storageIdentityGetUUID:
		if len(payload) == 8 && zeroBytes(payload) {
			return nil
		}
		if len(payload) == 24 && binary.LittleEndian.Uint32(payload[:4]) == 16 && zeroBytes(payload[4:]) {
			return nil
		}
	case storageIdentityGetGeneration:
		if len(payload) == 4 && zeroBytes(payload) {
			return nil
		}
	}
	return errors.New("storage directory identity ioctl command or buffer differs from fixed ext4 ABI")
}

// storageIdentityNativeIoctl issues no generic ioctl: only validated identity
// reads reach the kernel, with the Go pointer converted in the syscall arguments.
func storageIdentityNativeIoctl(fd int, command uint32, payload []byte) (uintptr, error) {
	if err := validateStorageIdentityIoctl(command, payload); err != nil {
		return 0, err
	}
	result, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(command), uintptr(unsafe.Pointer(&payload[0])))
	runtime.KeepAlive(payload)
	if errno != 0 {
		return result, errno
	}
	return result, nil
}

// callStorageIdentityIoctl validates the same ABI before injected calls and
// rejects nonzero raw returns, so partial buffers never become identity evidence.
func callStorageIdentityIoctl(fd int, command uint32, payload []byte, call func(int, uint32, []byte) (uintptr, error)) error {
	if err := validateStorageIdentityIoctl(command, payload); err != nil {
		return err
	}
	if call == nil {
		return errors.New("storage directory identity ioctl adapter is missing")
	}
	result, err := call(fd, command, payload)
	if err != nil {
		return err
	}
	if result != 0 {
		return errors.New("storage directory identity ioctl returned a nonzero result")
	}
	return nil
}

// readStorageIdentityWithKernel keeps the os.File descriptor reference held
// across both observations. Contents, link-count changes and timestamps are not
// identity; any required read failure or identity drift returns a zero result.
func readStorageIdentityWithKernel(file *os.File, kernel storageIdentityKernel) (directoryIdentity, error) {
	if file == nil {
		return directoryIdentity{}, errors.New("storage directory descriptor is required")
	}
	if kernel.fstat == nil || kernel.statx == nil || kernel.fstatfs == nil || kernel.flags == nil || kernel.ioctl == nil {
		return directoryIdentity{}, errors.New("storage directory identity adapter is incomplete")
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return directoryIdentity{}, fmt.Errorf("storage directory descriptor: %w", err)
	}
	var result directoryIdentity
	var readErr error
	controlErr := connection.Control(func(fd uintptr) {
		flags, err := kernel.flags(int(fd))
		if err != nil {
			readErr = fmt.Errorf("storage directory descriptor flags: %w", err)
			return
		}
		if flags&unix.O_PATH != 0 || flags&unix.O_ACCMODE != unix.O_RDONLY {
			readErr = errors.New("storage identity requires a readable, read-only directory descriptor")
			return
		}
		before, err := readStorageIdentityOnce(int(fd), kernel)
		if err != nil {
			readErr = err
			return
		}
		after, err := readStorageIdentityOnce(int(fd), kernel)
		if err != nil {
			readErr = err
			return
		}
		if before != after {
			readErr = errors.New("storage directory identity changed during readback")
			return
		}
		result = before
	})
	if err := errors.Join(readErr, controlErr); err != nil {
		return directoryIdentity{}, fmt.Errorf("read storage directory identity: %w", err)
	}
	return result, nil
}

// readStorageIdentityOnce cross-checks descriptor stat APIs and the UUID fsid
// fold before returning inode generation. No error is classified as absence.
func readStorageIdentityOnce(fd int, kernel storageIdentityKernel) (directoryIdentity, error) {
	var stat unix.Stat_t
	if err := kernel.fstat(fd, &stat); err != nil {
		return directoryIdentity{}, fmt.Errorf("storage directory fstat: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&^uint32(0xffff) != 0 || stat.Ino == 0 || stat.Nlink == 0 || stat.Dev == 0 {
		return directoryIdentity{}, errors.New("storage descriptor lacks a linked directory identity")
	}
	var extended unix.Statx_t
	if err := kernel.statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, storageIdentityStatxMask, &extended); err != nil {
		return directoryIdentity{}, fmt.Errorf("storage directory statx: %w", err)
	}
	if extended.Mask&storageIdentityStatxMask != storageIdentityStatxMask || extended.Mnt_id == 0 || extended.Nlink == 0 {
		return directoryIdentity{}, errors.New("storage directory statx lacks required identity fields")
	}
	if extended.Ino != stat.Ino || extended.Mode != uint16(stat.Mode) || extended.Uid != stat.Uid || extended.Gid != stat.Gid || unix.Mkdev(extended.Dev_major, extended.Dev_minor) != uint64(stat.Dev) {
		return directoryIdentity{}, errors.New("storage directory fstat and statx identities differ")
	}
	var filesystem unix.Statfs_t
	if err := kernel.fstatfs(fd, &filesystem); err != nil {
		return directoryIdentity{}, fmt.Errorf("storage directory fstatfs: %w", err)
	}
	if filesystem.Type != unix.EXT4_SUPER_MAGIC {
		return directoryIdentity{}, errors.New("storage directory requires ext4 filesystem readback")
	}
	uuid, err := readStorageIdentityUUID(fd, kernel.ioctl)
	if err != nil {
		return directoryIdentity{}, err
	}
	folded := binary.LittleEndian.Uint64(uuid[:8]) ^ binary.LittleEndian.Uint64(uuid[8:])
	if uint32(filesystem.Fsid.Val[0]) != uint32(folded) || uint32(filesystem.Fsid.Val[1]) != uint32(folded>>32) {
		return directoryIdentity{}, errors.New("storage ext4 UUID and filesystem stat identity differ")
	}
	var generation [4]byte
	if err := callStorageIdentityIoctl(fd, storageIdentityGetGeneration, generation[:], kernel.ioctl); err != nil {
		return directoryIdentity{}, fmt.Errorf("storage ext4 inode generation: %w", err)
	}
	return directoryIdentity{
		FilesystemUUID: hex.EncodeToString(uuid[:]), Inode: stat.Ino,
		Generation: binary.LittleEndian.Uint32(generation[:]), Device: uint64(stat.Dev),
		MountID: extended.Mnt_id, UID: stat.Uid, GID: stat.Gid, Mode: stat.Mode,
	}, nil
}

// readStorageIdentityUUID negotiates exactly 16 UUID bytes with ext4's eight-byte
// header; malformed/empty readback never falls back to device number or fsid.
func readStorageIdentityUUID(fd int, ioctl func(int, uint32, []byte) (uintptr, error)) ([16]byte, error) {
	var header [8]byte
	if err := callStorageIdentityIoctl(fd, storageIdentityGetUUID, header[:], ioctl); err != nil {
		return [16]byte{}, fmt.Errorf("storage ext4 UUID length: %w", err)
	}
	if binary.LittleEndian.Uint32(header[:4]) != 16 || binary.LittleEndian.Uint32(header[4:]) != 0 {
		return [16]byte{}, errors.New("storage ext4 UUID length or flags differ")
	}
	var payload [24]byte
	binary.LittleEndian.PutUint32(payload[:4], 16)
	if err := callStorageIdentityIoctl(fd, storageIdentityGetUUID, payload[:], ioctl); err != nil {
		return [16]byte{}, fmt.Errorf("storage ext4 UUID bytes: %w", err)
	}
	if binary.LittleEndian.Uint32(payload[:4]) != 16 || binary.LittleEndian.Uint32(payload[4:8]) != 0 {
		return [16]byte{}, errors.New("storage ext4 UUID response length or flags differ")
	}
	var uuid [16]byte
	copy(uuid[:], payload[8:])
	if uuid == ([16]byte{}) {
		return [16]byte{}, errors.New("storage ext4 UUID is empty")
	}
	return uuid, nil
}
