//go:build linux

package shim

import (
	"golang.org/x/sys/unix"
	"os"
)

// wallTimeIdentityFile preserves descriptor-level type and bounded-read checks
// while allowing fake descriptors to model ordinary clock identity tests.
type wallTimeIdentityFile interface {
	Fd() uintptr
	ReadAt([]byte, int64) (int, error)
	Close() error
}

// wallTimeClockOps isolates the explicit BOOTTIME and nsfs syscalls from the
// controller; no package-global mutable syscall replacements are used.
type wallTimeClockOps struct {
	open          func(string) (wallTimeIdentityFile, error)
	stat          func(int, *unix.Stat_t) error
	statfs        func(int, *unix.Statfs_t) error
	namespaceType func(int, uint) (int, error)
	gettime       func(int32, *unix.Timespec) error
	pid           func() int
}

// systemWallTimeClockOps maps the exact operations used by a real root PID1,
// retaining os.Open's close-on-exec behavior for every namespace/boot FD.
func systemWallTimeClockOps() wallTimeClockOps {
	return wallTimeClockOps{open: func(path string) (wallTimeIdentityFile, error) { return os.Open(path) }, stat: unix.Fstat, statfs: unix.Fstatfs, namespaceType: unix.IoctlRetInt, gettime: unix.ClockGettime, pid: os.Getpid}
}
