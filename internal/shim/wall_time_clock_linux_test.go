//go:build linux

package shim

import (
	"errors"
	"io"
	"math"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// wallTimeClockFile models a retained namespace or proc boot descriptor without opening host paths.
type wallTimeClockFile struct {
	k      *wallTimeClockKernel
	fd     int
	path   string
	closed bool
}

// Fd exposes a synthetic descriptor number used only by the injected operations.
func (f *wallTimeClockFile) Fd() uintptr { return uintptr(f.fd) }

// ReadAt enforces the fixed boot identity bound and can return partial/read failures.
func (f *wallTimeClockFile) ReadAt(dst []byte, off int64) (int, error) {
	if f.path != "/proc/sys/kernel/random/boot_id" || off != 0 {
		f.k.t.Fatal("unexpected clock read")
	}
	if f.k.fail == "read" {
		return 0, unix.EIO
	}
	raw := f.k.boot
	if f.k.fail == "oversize" {
		raw = strings.Repeat("a", 128)
	}
	n := copy(dst, raw)
	return n, io.EOF
}

// Close detects duplicate disposal and independently fails current or retained descriptor closure.
func (f *wallTimeClockFile) Close() error {
	if f.closed {
		f.k.t.Fatal("clock descriptor closed twice")
	}
	f.closed = true
	if f.k.fail == "close" || f.k.fail == "current-close" && f.fd > 2 {
		return unix.EIO
	}
	return nil
}

// wallTimeClockKernel provides a fixed actual namespace and explicit BOOTTIME, with independent identity drift injection.
type wallTimeClockKernel struct {
	t          *testing.T
	files      []*wallTimeClockFile
	fail, boot string
	pid        int
	sec, nsec  int64
	readClock  bool
}

// ops captures primitive arguments so tests verify independently observed identity rather than expected-value copying.
func (k *wallTimeClockKernel) ops() wallTimeClockOps {
	return wallTimeClockOps{
		open: func(path string) (wallTimeIdentityFile, error) {
			if path != "/proc/self/ns/time" && path != "/proc/sys/kernel/random/boot_id" {
				k.t.Fatal("unexpected open")
			}
			if k.fail == "open" || k.fail == "boot-open" && strings.Contains(path, "boot_id") {
				return nil, unix.EIO
			}
			f := &wallTimeClockFile{k: k, fd: len(k.files) + 1, path: path}
			k.files = append(k.files, f)
			return f, nil
		},
		stat: func(fd int, st *unix.Stat_t) error {
			if fd <= 0 || fd > len(k.files) {
				k.t.Fatal("invalid stat fd")
			}
			if k.fail == "stat" {
				return unix.EIO
			}
			st.Dev = 4
			st.Ino = 4026531834
			if k.fail == "identity" || k.fail == "after-identity" && k.readClock {
				st.Ino++
			}
			return nil
		},
		statfs: func(_ int, fs *unix.Statfs_t) error {
			if k.fail == "statfs" {
				return unix.EIO
			}
			fs.Type = unix.NSFS_MAGIC
			if k.fail == "not-nsfs" {
				fs.Type = unix.EXT4_SUPER_MAGIC
			}
			return nil
		},
		namespaceType: func(_ int, command uint) (int, error) {
			if command != unix.NS_GET_NSTYPE {
				k.t.Fatal("ns ioctl changed")
			}
			if k.fail == "ioctl" {
				return 0, unix.EIO
			}
			if k.fail == "wrong-type" {
				return unix.CLONE_NEWNS, nil
			}
			return unix.CLONE_NEWTIME, nil
		},
		gettime: func(clock int32, ts *unix.Timespec) error {
			if clock != unix.CLOCK_BOOTTIME {
				k.t.Fatal("wrong authoritative clock")
			}
			k.readClock = true
			if k.fail == "clock" {
				return unix.EIO
			}
			ts.Sec, ts.Nsec = k.sec, k.nsec
			return nil
		}, pid: func() int { return k.pid }}
}

// clockKernelFixture uses canonical fake nsfs and boot evidence with no host namespace or clock operations.
func clockKernelFixture(t *testing.T) *wallTimeClockKernel {
	t.Helper()
	return &wallTimeClockKernel{t: t, boot: "11111111-2222-3333-4444-555555555555\n", pid: 1, sec: 3, nsec: 7}
}

// TestWallTimeClockExactReadback checks the actual time namespace on both sides of the explicit kernel clock and closes every FD.
func TestWallTimeClockExactReadback(t *testing.T) {
	k := clockKernelFixture(t)
	c, err := newWallTimeClock(k.ops())
	if err != nil {
		t.Fatal(err)
	}
	now, err := c.Now()
	if err != nil || now != 3_000_000_007 || c.identity.TimeNamespaceInode != 4026531834 {
		t.Fatalf("read %d %v %+v", now, err, c.identity)
	}
	if c.Close() != nil || c.Close() != nil {
		t.Fatal("idempotent close")
	}
	for _, f := range k.files {
		if !f.closed {
			t.Fatalf("leaked fd %d", f.fd)
		}
	}
	if n, err := c.Now(); err == nil || n != 0 {
		t.Fatal("closed clock returned time")
	}
}

// TestWallTimeClockReadFailures prevents identity, invalid timespec, close and kernel errors from becoming successful timing facts.
func TestWallTimeClockReadFailures(t *testing.T) {
	for _, name := range []string{"open", "stat", "statfs", "not-nsfs", "ioctl", "wrong-type", "read", "oversize", "identity", "after-identity", "clock", "current-close", "pid", "negative-sec", "negative-nsec", "overflow", "nsec-range", "boot"} {
		t.Run(name, func(t *testing.T) {
			k := clockKernelFixture(t)
			c, err := newWallTimeClock(k.ops())
			if err != nil {
				t.Fatal(err)
			}
			k.readClock = false
			k.fail = name
			switch name {
			case "pid":
				k.pid = 2
			case "negative-sec":
				k.sec = -1
			case "negative-nsec":
				k.nsec = -1
			case "overflow":
				k.sec = math.MaxInt64
			case "nsec-range":
				k.nsec = 1_000_000_000
			case "boot":
				k.boot = "21111111-2222-3333-4444-555555555555\n"
			}
			if n, err := c.Now(); err == nil || n != 0 {
				t.Fatalf("unsafe clock %d %v", n, err)
			}
			_ = c.Close()
			for _, f := range k.files {
				if !f.closed {
					t.Fatalf("leaked fd %d", f.fd)
				}
			}
		})
	}
}

// TestWallTimeClockConstructionClosesPartialDescriptors verifies that no setup failure yields a controller clock or leaked FD.
func TestWallTimeClockConstructionClosesPartialDescriptors(t *testing.T) {
	for _, name := range []string{"open", "boot-open", "stat", "statfs", "ioctl", "read", "oversize", "wrong-type", "current-close"} {
		t.Run(name, func(t *testing.T) {
			k := clockKernelFixture(t)
			k.fail = name
			c, err := newWallTimeClock(k.ops())
			if err == nil || c != nil {
				t.Fatal("partial clock accepted")
			}
			for _, f := range k.files {
				if !f.closed {
					t.Fatalf("partial fd %d", f.fd)
				}
			}
		})
	}
	k := clockKernelFixture(t)
	c, err := newWallTimeClock(k.ops())
	if err != nil {
		t.Fatal(err)
	}
	k.fail = "close"
	if !errors.Is(c.Close(), unix.EIO) || !errors.Is(c.Close(), unix.EIO) {
		t.Fatal("lost close failure")
	}
}
