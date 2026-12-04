//go:build linux

package workspace

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
)

const (
	// Linux 6.8 ext4 uses an eight-byte flexible-array header for GETFSUUID.
	// The actual UUID buffer is 24 bytes; encoding sizeof(buffer) is incorrect.
	// ABI: https://raw.githubusercontent.com/torvalds/linux/v6.8/include/uapi/linux/ext4.h
	ext4GetFilesystemUUID = 0x8008662c
	// The amd64 command encodes sizeof(long), but ext4 writes only a uint32.
	ext4GetInodeGeneration = 0x80086603
	directoryStatxMask     = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_INO | unix.STATX_NLINK | unix.STATX_MNT_ID
)

// directoryIdentity separates cross-boot filesystem/inode authority from live mount and device observations; Mode includes S_IFDIR.
type directoryIdentity struct {
	FilesystemUUID string
	Stable         ownership.WorkspaceDirectoryIdentity
	Device         uint64
	MountID        uint64
	UID            uint32
	GID            uint32
	Mode           uint32
}

// directoryIdentityKernel keeps all readback operations injectable so ordinary tests never need an ext4 filesystem or real ioctl.
type directoryIdentityKernel struct {
	fstat   func(int, *unix.Stat_t) error
	statx   func(int, string, int, int, *unix.Statx_t) error
	fstatfs func(int, *unix.Statfs_t) error
	flags   func(int) (int, error)
	ioctl   func(int, uint, []byte) error
}

// readDirectoryIdentity reads Linux 6.8 amd64 ext4 identity from a caller-owned directory FD without opening paths, changing bytes or claiming pathname ownership; callers retain responsibility for safe open, durability and Close errors.
func readDirectoryIdentity(file *os.File) (directoryIdentity, error) {
	if runtime.GOARCH != "amd64" {
		return directoryIdentity{}, errors.New("workspace ext4 identity requires Linux amd64")
	}
	return readDirectoryIdentityWithKernel(file, directoryIdentityKernel{
		fstat: unix.Fstat, statx: unix.Statx, fstatfs: unix.Fstatfs,
		flags: directoryDescriptorFlags, ioctl: directoryIdentityIoctl,
	})
}

// directoryDescriptorFlags reads descriptor access mode so O_PATH and writable handles cannot enter the identity-only contract.
func directoryDescriptorFlags(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
}

// directoryIdentityIoctl issues only the two fixed ext4 read commands with their exact buffer sizes; errno or an unexpected return value yields no evidence.
func directoryIdentityIoctl(fd int, request uint, buffer []byte) error {
	if runtime.GOARCH != "amd64" {
		return errors.New("workspace ext4 identity ioctl requires Linux amd64")
	}
	if (request != ext4GetFilesystemUUID || (len(buffer) != 8 && len(buffer) != 24)) && (request != ext4GetInodeGeneration || len(buffer) != 4) {
		return errors.New("workspace identity ioctl command or buffer differs")
	}
	if request == ext4GetFilesystemUUID {
		length := binary.LittleEndian.Uint32(buffer[:4])
		if binary.LittleEndian.Uint32(buffer[4:8]) != 0 || (len(buffer) == 8 && length != 0) || (len(buffer) == 24 && length != 16) {
			return errors.New("workspace identity ioctl UUID header exceeds its buffer contract")
		}
	}
	result, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(request), uintptr(unsafe.Pointer(&buffer[0])))
	runtime.KeepAlive(buffer)
	if errno != 0 {
		return errno
	}
	if result != 0 {
		return errors.New("workspace identity ioctl returned a nonzero result")
	}
	return nil
}

// readDirectoryIdentityWithKernel holds os.File's descriptor reference across two exact readbacks; mutable directory contents and timestamps are deliberately excluded from identity.
func readDirectoryIdentityWithKernel(file *os.File, kernel directoryIdentityKernel) (directoryIdentity, error) {
	if file == nil {
		return directoryIdentity{}, errors.New("workspace directory descriptor is required")
	}
	if kernel.fstat == nil || kernel.statx == nil || kernel.fstatfs == nil || kernel.flags == nil || kernel.ioctl == nil {
		return directoryIdentity{}, errors.New("workspace directory identity kernel is incomplete")
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return directoryIdentity{}, fmt.Errorf("workspace directory descriptor: %w", err)
	}
	var result directoryIdentity
	var readErr error
	controlErr := connection.Control(func(fd uintptr) {
		flags, err := kernel.flags(int(fd))
		if err != nil {
			readErr = fmt.Errorf("workspace directory flags: %w", err)
			return
		}
		if flags&unix.O_PATH != 0 || flags&unix.O_ACCMODE != unix.O_RDONLY {
			readErr = errors.New("workspace identity requires a readable, read-only directory descriptor")
			return
		}
		before, err := readDirectoryIdentityOnce(int(fd), kernel)
		if err != nil {
			readErr = err
			return
		}
		after, err := readDirectoryIdentityOnce(int(fd), kernel)
		if err != nil {
			readErr = err
			return
		}
		if before != after {
			readErr = errors.New("workspace directory identity changed during readback")
			return
		}
		result = before
	})
	if err := errors.Join(readErr, controlErr); err != nil {
		return directoryIdentity{}, fmt.Errorf("read workspace directory identity: %w", err)
	}
	return result, nil
}

// readDirectoryIdentityOnce cross-checks descriptor stat APIs before reading ext4 UUID and inode generation; no generic error is treated as absence or permission to adopt storage.
func readDirectoryIdentityOnce(fd int, kernel directoryIdentityKernel) (directoryIdentity, error) {
	var stat unix.Stat_t
	if err := kernel.fstat(fd, &stat); err != nil {
		return directoryIdentity{}, fmt.Errorf("workspace directory fstat: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Ino == 0 || stat.Nlink == 0 || stat.Dev == 0 {
		return directoryIdentity{}, errors.New("workspace descriptor lacks a linked directory identity")
	}
	var extended unix.Statx_t
	if err := kernel.statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, directoryStatxMask, &extended); err != nil {
		return directoryIdentity{}, fmt.Errorf("workspace directory statx: %w", err)
	}
	if extended.Mask&directoryStatxMask != directoryStatxMask || extended.Mnt_id == 0 || extended.Nlink == 0 {
		return directoryIdentity{}, errors.New("workspace directory statx lacks required identity fields")
	}
	if extended.Ino != stat.Ino || extended.Mode != uint16(stat.Mode) || extended.Uid != stat.Uid || extended.Gid != stat.Gid || unix.Mkdev(extended.Dev_major, extended.Dev_minor) != uint64(stat.Dev) {
		return directoryIdentity{}, errors.New("workspace directory fstat and statx identities differ")
	}
	var filesystem unix.Statfs_t
	if err := kernel.fstatfs(fd, &filesystem); err != nil {
		return directoryIdentity{}, fmt.Errorf("workspace directory fstatfs: %w", err)
	}
	if filesystem.Type != unix.EXT4_SUPER_MAGIC {
		return directoryIdentity{}, errors.New("workspace directory requires ext4 filesystem readback")
	}
	uuid, err := readExt4DirectoryUUID(fd, kernel.ioctl)
	if err != nil {
		return directoryIdentity{}, err
	}
	// ext4's f_fsid is a 64-bit XOR fold, used only as a consistency check;
	// the persistent authority retains all 16 UUID bytes instead.
	folded := binary.LittleEndian.Uint64(uuid[:8]) ^ binary.LittleEndian.Uint64(uuid[8:])
	if uint32(filesystem.Fsid.Val[0]) != uint32(folded) || uint32(filesystem.Fsid.Val[1]) != uint32(folded>>32) {
		return directoryIdentity{}, errors.New("workspace ext4 UUID and filesystem stat identity differ")
	}
	var generation [4]byte
	if err := kernel.ioctl(fd, ext4GetInodeGeneration, generation[:]); err != nil {
		return directoryIdentity{}, fmt.Errorf("workspace ext4 inode generation: %w", err)
	}
	return directoryIdentity{
		FilesystemUUID: hex.EncodeToString(uuid[:]),
		Stable: ownership.WorkspaceDirectoryIdentity{
			Inode: stat.Ino, Generation: binary.LittleEndian.Uint32(generation[:]),
		},
		Device: uint64(stat.Dev), MountID: extended.Mnt_id,
		UID: stat.Uid, GID: stat.Gid, Mode: uint32(stat.Mode),
	}, nil
}

// readExt4DirectoryUUID negotiates the fixed 16-byte UUID through ext4's eight-byte flexible-array header and rejects malformed readback instead of falling back to device or folded fsid.
func readExt4DirectoryUUID(fd int, ioctl func(int, uint, []byte) error) ([16]byte, error) {
	var header [8]byte
	if err := ioctl(fd, ext4GetFilesystemUUID, header[:]); err != nil {
		return [16]byte{}, fmt.Errorf("workspace ext4 UUID length: %w", err)
	}
	if binary.LittleEndian.Uint32(header[:4]) != 16 || binary.LittleEndian.Uint32(header[4:]) != 0 {
		return [16]byte{}, errors.New("workspace ext4 UUID length or flags differ")
	}
	var payload [24]byte
	binary.LittleEndian.PutUint32(payload[:4], 16)
	if err := ioctl(fd, ext4GetFilesystemUUID, payload[:]); err != nil {
		return [16]byte{}, fmt.Errorf("workspace ext4 UUID bytes: %w", err)
	}
	if binary.LittleEndian.Uint32(payload[:4]) != 16 || binary.LittleEndian.Uint32(payload[4:8]) != 0 {
		return [16]byte{}, errors.New("workspace ext4 UUID response length or flags differ")
	}
	var uuid [16]byte
	copy(uuid[:], payload[8:])
	if uuid == ([16]byte{}) {
		return [16]byte{}, errors.New("workspace ext4 UUID is empty")
	}
	return uuid, nil
}
