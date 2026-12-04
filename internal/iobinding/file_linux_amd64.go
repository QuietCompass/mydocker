//go:build linux && amd64

package iobinding

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ReadRegularFile observes an ext4 regular inode's actual generation between
// two same-FD statx observations. It supports the already-unlinked DNS bind
// target; no pathname, writable effect or guessed generation is used.
func ReadRegularFile(file *os.File) (ObjectIdentity, uint32, error) {
	return readRegularFile(file, ReadObjectIdentity, func(fd int) (uint32, error) {
		var filesystem unix.Statfs_t
		if err := unix.Fstatfs(fd, &filesystem); err != nil {
			return 0, err
		}
		if filesystem.Type != unix.EXT4_SUPER_MAGIC {
			return 0, errors.New("managed I/O regular source requires ext4")
		}
		var raw [4]byte
		// Native amd64 FS_IOC_GETVERSION encodes sizeof(long); ext4 returns u32.
		result, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(0x80086603), uintptr(unsafe.Pointer(&raw[0])))
		runtime.KeepAlive(raw)
		if errno != 0 {
			return 0, errno
		}
		if result != 0 {
			return 0, errors.New("ext4 generation ioctl returned nonzero")
		}
		return binary.LittleEndian.Uint32(raw[:]), nil
	})
}

// readRegularFile keeps file-generation read faults independently injectable
// for ordinary tests without issuing any ioctl or mount operation.
func readRegularFile(file *os.File, identity func(*os.File) (ObjectIdentity, error), generation func(int) (uint32, error)) (ObjectIdentity, uint32, error) {
	if file == nil || file.Fd() == ^uintptr(0) || identity == nil || generation == nil {
		return ObjectIdentity{}, 0, errors.New("regular I/O source is not retained")
	}
	before, err := identity(file)
	if err != nil {
		return ObjectIdentity{}, 0, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		return ObjectIdentity{}, 0, errors.New("I/O source is not a regular file")
	}
	first, err := generation(int(file.Fd()))
	if err != nil {
		return ObjectIdentity{}, 0, err
	}
	second, err := generation(int(file.Fd()))
	if err != nil {
		return ObjectIdentity{}, 0, err
	}
	after, err := identity(file)
	if err != nil {
		return ObjectIdentity{}, 0, err
	}
	if first != second || before != after {
		return ObjectIdentity{}, 0, errors.New("regular I/O source changed during observation")
	}
	return after, first, nil
}
