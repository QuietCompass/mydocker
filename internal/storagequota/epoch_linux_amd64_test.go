//go:build linux && amd64

package storagequota

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// storageEpochFixture supplies only synthetic boot/stat facts; its sole real
// resource is a borrowed ordinary temporary directory FD, never a native query.
type storageEpochFixture struct {
	t                *testing.T
	fd               int
	flags            int
	stat             unix.Stat_t
	ordinary, unique unix.Statx_t
	boot             string
	events           []string
	failAt           int
	opened, closed   int
	before           func(string)
}

// newStorageEpochFixture separates ordinary and unique IDs numerically and uses
// literal ABI masks so a swapped field or combined request fails the fixture.
func newStorageEpochFixture(t *testing.T) (*storageEpochFixture, *os.File) {
	t.Helper()
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Errorf("close borrowed fixture directory: %v", err)
		}
	})
	f := &storageEpochFixture{t: t, fd: int(file.Fd()), boot: "01234567-89ab-cdef-0123-456789abcdef\n"}
	f.stat = unix.Stat_t{Dev: 2049, Ino: 2, Mode: 0x41c0, Nlink: 2, Uid: 1000, Gid: 1001}
	f.ordinary = unix.Statx_t{Mask: 0x111f, Ino: 2, Mode: 0x41c0, Nlink: 2, Uid: 1000, Gid: 1001, Dev_major: 8, Dev_minor: 1, Mnt_id: 41}
	f.unique = f.ordinary
	f.unique.Mask = 0x411f
	f.unique.Mnt_id = 1<<32 + 79
	return f, file
}

// step records deterministic failures without calling a syscall; a drift hook
// can change only the synthetic readback that will follow this event.
func (f *storageEpochFixture) step(event string) error {
	f.events = append(f.events, event)
	if f.before != nil {
		f.before(event)
	}
	if len(f.events) == f.failAt {
		return unix.EIO
	}
	return nil
}

// checkFD fails immediately if any injected operation escapes the caller's
// original descriptor, including between ordinary and unique statx requests.
func (f *storageEpochFixture) checkFD(fd int) {
	f.t.Helper()
	if fd != f.fd {
		f.t.Fatalf("epoch escaped descriptor: got %d want %d", fd, f.fd)
	}
}

// kernel injects all boot, flags, stat and statx operations. No missing callback
// can fall back to a host boot read, native statx or ext4 identity ioctl.
func (f *storageEpochFixture) kernel() storageEpochKernel {
	return storageEpochKernel{
		flags: func(fd int) (int, error) {
			f.checkFD(fd)
			return f.flags, f.step("flags")
		},
		fstat: func(fd int, stat *unix.Stat_t) error {
			f.checkFD(fd)
			if err := f.step("fstat"); err != nil {
				return err
			}
			*stat = f.stat
			return nil
		},
		statx: func(fd int, path string, flags, mask int, stat *unix.Statx_t) error {
			f.checkFD(fd)
			if path != "" || flags != 0x1100 || (mask != 0x111f && mask != 0x411f) || *stat != (unix.Statx_t{}) {
				f.t.Fatalf("unexpected epoch statx input: path=%q flags=%#x mask=%#x out=%+v", path, flags, mask, stat)
			}
			if err := f.step(fmt.Sprintf("statx:%x", mask)); err != nil {
				return err
			}
			*stat = f.ordinary
			if mask == 0x411f {
				*stat = f.unique
			}
			return nil
		},
		openBoot: func(path string) (io.ReadCloser, error) {
			if path != "/proc/sys/kernel/random/boot_id" {
				f.t.Fatalf("unexpected boot source %q", path)
			}
			if err := f.step("boot-open"); err != nil {
				return nil, err
			}
			f.opened++
			return &storageEpochTestReader{reader: strings.NewReader(f.boot), read: func() error { return f.step("boot-read") }, close: func() error {
				f.closed++
				return f.step("boot-close")
			}}, nil
		},
	}
}

// storageEpochTestReader can fail reads and Close independently while tracking
// the exact bounded byte consumption of an untrusted boot-ID stream.
type storageEpochTestReader struct {
	reader     io.Reader
	read       func() error
	close      func() error
	bytes      int
	closeCount int
}

// Read permits a deterministic error before supplying bytes, otherwise exposing
// ordinary Reader/EOF semantics without consulting a real proc filesystem.
func (r *storageEpochTestReader) Read(payload []byte) (int, error) {
	if r.read != nil {
		if err := r.read(); err != nil {
			return 0, err
		}
	}
	n, err := r.reader.Read(payload)
	r.bytes += n
	return n, err
}

// Close records ownership release exactly once even when the injected close
// reports an error; this models os.File's nonreusable closed-descriptor contract.
func (r *storageEpochTestReader) Close() error {
	r.closeCount++
	if r.close != nil {
		return r.close()
	}
	return nil
}

// TestStorageManagerEpochDoubleReadback requires separate typed mount IDs, two
// complete directory samples and boot reads bracketing them, with caller FD alive.
func TestStorageManagerEpochDoubleReadback(t *testing.T) {
	f, file := newStorageEpochFixture(t)
	got, err := readStorageEpochWithKernel(file, f.kernel())
	want := quotaMountEpoch{BootID: strings.TrimSuffix(f.boot, "\n"), Device: 2049, MountID: 41, UniqueMountID: 1<<32 + 79}
	if err != nil || got != want {
		t.Fatalf("epoch=%+v err=%v", got, err)
	}
	boot := []string{"boot-open", "boot-read", "boot-read", "boot-close"}
	sample := []string{"flags", "fstat", "statx:111f", "statx:411f"}
	wantEvents := append(append(append(append([]string{}, boot...), sample...), sample...), boot...)
	if !reflect.DeepEqual(f.events, wantEvents) || f.opened != 2 || f.closed != 2 {
		t.Fatalf("epoch sampling/close order: %v opened=%d closed=%d", f.events, f.opened, f.closed)
	}
	connection, err := file.SyscallConn()
	if err != nil {
		t.Fatal("epoch closed caller file", err)
	}
	if err := connection.Control(func(fd uintptr) { f.checkFD(int(fd)) }); err != nil {
		t.Fatal("epoch invalidated caller descriptor", err)
	}
}

// TestStorageManagerEpochEveryReadFailure returns zero authority for every
// boot open/read/close and directory flags/stat/statx failure in either sample.
func TestStorageManagerEpochEveryReadFailure(t *testing.T) {
	baseline, file := newStorageEpochFixture(t)
	if _, err := readStorageEpochWithKernel(file, baseline.kernel()); err != nil {
		t.Fatal(err)
	}
	for i, event := range baseline.events {
		t.Run(fmt.Sprintf("%02d-%s", i+1, event), func(t *testing.T) {
			f, file := newStorageEpochFixture(t)
			f.failAt = i + 1
			got, err := readStorageEpochWithKernel(file, f.kernel())
			if !errors.Is(err, unix.EIO) || got != (quotaMountEpoch{}) || f.opened != f.closed {
				t.Fatalf("failure returned proof/leaked reader: epoch=%+v err=%v opened=%d closed=%d events=%v", got, err, f.opened, f.closed, f.events)
			}
		})
	}
}

// TestStorageManagerEpochMalformedIdentity rejects unreadable or non-directory
// inputs, absent fields, zero IDs, ambiguous masks and independent statx drift.
func TestStorageManagerEpochMalformedIdentity(t *testing.T) {
	cases := map[string]func(*storageEpochFixture){
		"opath":              func(f *storageEpochFixture) { f.flags = 0x200000 },
		"writable":           func(f *storageEpochFixture) { f.flags = 2 },
		"write-only":         func(f *storageEpochFixture) { f.flags = 1 },
		"regular":            func(f *storageEpochFixture) { f.stat.Mode = 0x81c0 },
		"mode-high-bits":     func(f *storageEpochFixture) { f.stat.Mode |= 1 << 16 },
		"unlinked":           func(f *storageEpochFixture) { f.stat.Nlink = 0 },
		"inode-zero":         func(f *storageEpochFixture) { f.stat.Ino = 0 },
		"device-zero":        func(f *storageEpochFixture) { f.stat.Dev = 0 },
		"ordinary-mask":      func(f *storageEpochFixture) { f.ordinary.Mask &^= 0x1000 },
		"unique-mask":        func(f *storageEpochFixture) { f.unique.Mask &^= 0x4000 },
		"ordinary-ambiguous": func(f *storageEpochFixture) { f.ordinary.Mask |= 0x4000 },
		"unique-ambiguous":   func(f *storageEpochFixture) { f.unique.Mask |= 0x1000 },
		"ordinary-zero":      func(f *storageEpochFixture) { f.ordinary.Mnt_id = 0 },
		"unique-zero":        func(f *storageEpochFixture) { f.unique.Mnt_id = 0 },
		"ordinary-unlinked":  func(f *storageEpochFixture) { f.ordinary.Nlink = 0 },
		"unique-unlinked":    func(f *storageEpochFixture) { f.unique.Nlink = 0 },
	}
	for _, which := range []string{"ordinary", "unique"} {
		for _, field := range []string{"inode", "mode", "uid", "gid", "device", "basic-mask"} {
			which, field := which, field
			cases[which+"-"+field] = func(f *storageEpochFixture) {
				x := &f.ordinary
				if which == "unique" {
					x = &f.unique
				}
				switch field {
				case "inode":
					x.Ino++
				case "mode":
					x.Mode++
				case "uid":
					x.Uid++
				case "gid":
					x.Gid++
				case "device":
					x.Dev_minor++
				case "basic-mask":
					x.Mask &^= 0x100
				}
			}
		}
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, file := newStorageEpochFixture(t)
			mutate(f)
			if got, err := readStorageEpochWithKernel(file, f.kernel()); err == nil || got != (quotaMountEpoch{}) || f.opened != f.closed {
				t.Fatalf("malformed readback accepted: %+v %v", got, err)
			}
		})
	}
}

// TestStorageManagerEpochDrift rejects internally consistent second samples
// that describe a different inode, owner, device, mount or boot; mutable data is allowed.
func TestStorageManagerEpochDrift(t *testing.T) {
	for _, field := range []string{"inode", "mode", "uid", "gid", "device", "ordinary", "unique", "boot", "mutable"} {
		t.Run(field, func(t *testing.T) {
			f, file := newStorageEpochFixture(t)
			seen := 0
			f.before = func(event string) {
				if event != "fstat" {
					return
				}
				seen++
				if seen != 2 {
					return
				}
				switch field {
				case "inode":
					f.stat.Ino++
					f.ordinary.Ino++
					f.unique.Ino++
				case "mode":
					f.stat.Mode++
					f.ordinary.Mode++
					f.unique.Mode++
				case "uid":
					f.stat.Uid++
					f.ordinary.Uid++
					f.unique.Uid++
				case "gid":
					f.stat.Gid++
					f.ordinary.Gid++
					f.unique.Gid++
				case "device":
					f.stat.Dev++
					f.ordinary.Dev_minor++
					f.unique.Dev_minor++
				case "ordinary":
					f.ordinary.Mnt_id++
				case "unique":
					f.unique.Mnt_id++
				case "boot":
					f.boot = "11234567-89ab-cdef-0123-456789abcdef\n"
				case "mutable":
					f.stat.Nlink++
					f.ordinary.Nlink++
					f.unique.Nlink++
					f.stat.Mtim.Sec++
					f.stat.Size++
				}
			}
			got, err := readStorageEpochWithKernel(file, f.kernel())
			if field == "mutable" {
				if err != nil || got.UniqueMountID == 0 {
					t.Fatalf("mutable content rejected: %+v %v", got, err)
				}
			} else if err == nil || got != (quotaMountEpoch{}) {
				t.Fatalf("epoch drift accepted: %+v %v", got, err)
			}
			if f.opened != f.closed {
				t.Fatal("boot descriptor leaked")
			}
		})
	}
}

// TestStorageManagerEpochBootGrammarAndClose requires exact bounded raw syntax
// and preserves both read and close failures without returning a UUID string.
func TestStorageManagerEpochBootGrammarAndClose(t *testing.T) {
	good := "01234567-89ab-cdef-0123-456789abcdef\n"
	for name, raw := range map[string]string{
		"valid": good, "missing-newline": strings.TrimSuffix(good, "\n"), "double-newline": good + "\n",
		"uppercase": strings.ToUpper(good), "zero": "00000000-0000-0000-0000-000000000000\n",
		"separator": strings.Replace(good, "-", "0", 1), "crlf": strings.TrimSuffix(good, "\n") + "\r\n",
		"space": " " + good, "nul": strings.Replace(good, "a", "\x00", 1), "hex": strings.Replace(good, "a", "g", 1),
		"empty": "", "oversize": good + strings.Repeat("x", 4096),
	} {
		t.Run(name, func(t *testing.T) {
			r := &storageEpochTestReader{reader: strings.NewReader(raw)}
			got, err := readStorageEpochBoot(func(string) (io.ReadCloser, error) { return r, nil })
			if name == "valid" {
				if err != nil || got != strings.TrimSuffix(good, "\n") {
					t.Fatalf("valid UUID failed: %q %v", got, err)
				}
			} else if err == nil || got != "" {
				t.Fatalf("bad UUID accepted: %q %v", got, err)
			}
			if r.bytes > 38 || r.closeCount != 1 {
				t.Fatalf("unbounded/unclosed boot read: bytes=%d closes=%d", r.bytes, r.closeCount)
			}
		})
	}
	readErr, closeErr := errors.New("boot read fault"), errors.New("boot close fault")
	r := &storageEpochTestReader{reader: strings.NewReader(good), read: func() error { return readErr }, close: func() error { return closeErr }}
	if got, err := readStorageEpochBoot(func(string) (io.ReadCloser, error) { return r, nil }); got != "" || !errors.Is(err, readErr) || !errors.Is(err, closeErr) || r.closeCount != 1 {
		t.Fatalf("combined failure lost: %q %v", got, err)
	}
	r = &storageEpochTestReader{reader: strings.NewReader(good), close: func() error { return closeErr }}
	if got, err := readStorageEpochBoot(func(string) (io.ReadCloser, error) { return r, readErr }); got != "" || !errors.Is(err, readErr) || !errors.Is(err, closeErr) || r.closeCount != 1 {
		t.Fatalf("open failure leaked reader: %q %v", got, err)
	}
}

// TestStorageManagerEpochRejectsUnavailableInputs checks nil/closed borrowed FDs,
// incomplete injection and unexpected boot sources before native operations.
func TestStorageManagerEpochRejectsUnavailableInputs(t *testing.T) {
	f, file := newStorageEpochFixture(t)
	if got, err := readManagerEpoch(nil); err == nil || got != (quotaMountEpoch{}) {
		t.Fatal("nil production input accepted")
	}
	for _, missing := range []string{"flags", "fstat", "statx", "boot"} {
		k := f.kernel()
		switch missing {
		case "flags":
			k.flags = nil
		case "fstat":
			k.fstat = nil
		case "statx":
			k.statx = nil
		case "boot":
			k.openBoot = nil
		}
		if got, err := readStorageEpochWithKernel(file, k); err == nil || got != (quotaMountEpoch{}) {
			t.Fatal("incomplete adapter accepted", missing)
		}
	}
	closed, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := readStorageEpochWithKernel(closed, f.kernel()); err == nil || got != (quotaMountEpoch{}) {
		t.Fatal("closed descriptor accepted")
	}
	if len(f.events) != 0 {
		t.Fatal("unavailable inputs invoked a read", f.events)
	}
	if _, err := openStorageEpochBoot("/unexpected"); err == nil {
		t.Fatal("foreign boot path accepted")
	}
	for _, open := range []func(string) (io.ReadCloser, error){nil, func(string) (io.ReadCloser, error) { return nil, nil }} {
		if got, err := readStorageEpochBoot(open); err == nil || got != "" {
			t.Fatal("missing boot source accepted")
		}
	}
}
