//go:build linux && amd64

package storagequota

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// storageIdentityFixture supplies synthetic ext4 facts while using only a
// harmless temporary directory FD; every stat, flag and ioctl call is injected.
type storageIdentityFixture struct {
	t          *testing.T
	fd         int
	stat       unix.Stat_t
	extended   unix.Statx_t
	filesystem unix.Statfs_t
	uuid       [16]byte
	generation uint32
	flags      int
	events     []string
	failAt     int
	nonzeroAt  int
	before     func(string)
	reply      func(uint32, []byte)
}

// newStorageIdentityFixture creates a borrowed ordinary FD and literal ABI
// facts without discovering host filesystem identity or invoking real ioctls.
func newStorageIdentityFixture(t *testing.T) (*storageIdentityFixture, *os.File) {
	t.Helper()
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Errorf("close fixture directory: %v", err)
		}
	})
	f := &storageIdentityFixture{t: t, fd: int(file.Fd()), generation: 23}
	f.stat = unix.Stat_t{Dev: 2049, Ino: 81, Mode: 0x41e8, Nlink: 2, Uid: 1000, Gid: 1001}
	f.extended = unix.Statx_t{Mask: 0x111f, Ino: 81, Mode: 0x41e8, Nlink: 2, Uid: 1000, Gid: 1001, Dev_major: 8, Dev_minor: 1, Mnt_id: 42}
	f.filesystem.Type = 0xef53
	f.setUUID([16]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	return f, file
}

// setUUID keeps the independently modeled fsid fold consistent when a test
// changes the full UUID; only the complete UUID is returned as identity.
func (f *storageIdentityFixture) setUUID(uuid [16]byte) {
	f.uuid = uuid
	folded := binary.LittleEndian.Uint64(uuid[:8]) ^ binary.LittleEndian.Uint64(uuid[8:])
	f.filesystem.Fsid.Val = [2]int32{int32(uint32(folded)), int32(uint32(folded >> 32))}
}

// step checks descriptor confinement and records deterministic read failures
// before any fake output is supplied to the implementation.
func (f *storageIdentityFixture) step(fd int, event string) error {
	f.t.Helper()
	if fd != f.fd {
		f.t.Fatalf("identity used descriptor %d, expected %d", fd, f.fd)
	}
	f.events = append(f.events, event)
	if f.before != nil {
		f.before(event)
	}
	if len(f.events) == f.failAt {
		return unix.EIO
	}
	return nil
}

// kernel injects all readback operations with literal syscall arguments; a
// fixture cannot accidentally fall through to a native stat/ioctl implementation.
func (f *storageIdentityFixture) kernel() storageIdentityKernel {
	return storageIdentityKernel{
		flags: func(fd int) (int, error) {
			return f.flags, f.step(fd, "flags")
		},
		fstat: func(fd int, stat *unix.Stat_t) error {
			if err := f.step(fd, "fstat"); err != nil {
				return err
			}
			*stat = f.stat
			return nil
		},
		statx: func(fd int, path string, flags, mask int, extended *unix.Statx_t) error {
			if path != "" || flags != 0x1100 || mask != 0x111f {
				f.t.Fatalf("unexpected statx arguments: %q %#x %#x", path, flags, mask)
			}
			if err := f.step(fd, "statx"); err != nil {
				return err
			}
			*extended = f.extended
			return nil
		},
		fstatfs: func(fd int, filesystem *unix.Statfs_t) error {
			if err := f.step(fd, "fstatfs"); err != nil {
				return err
			}
			*filesystem = f.filesystem
			return nil
		},
		ioctl: f.ioctl,
	}
}

// ioctl verifies the native header/generation input bytes independently of
// production constants and can return malformed data or a nonzero raw result.
func (f *storageIdentityFixture) ioctl(fd int, command uint32, payload []byte) (uintptr, error) {
	f.t.Helper()
	if err := f.step(fd, fmt.Sprintf("ioctl:%08x:%d", command, len(payload))); err != nil {
		return 0, err
	}
	if len(f.events) == f.nonzeroAt {
		return 1, nil
	}
	switch {
	case command == 0x8008662c && len(payload) == 8:
		if !bytes.Equal(payload, make([]byte, 8)) {
			f.t.Fatal("UUID length header was not zero initialized")
		}
		binary.LittleEndian.PutUint32(payload[:4], 16)
	case command == 0x8008662c && len(payload) == 24:
		expected := make([]byte, 24)
		expected[0] = 16
		if !bytes.Equal(payload, expected) {
			f.t.Fatalf("UUID payload header differs: %x", payload)
		}
		copy(payload[8:], f.uuid[:])
	case command == 0x80086603 && len(payload) == 4:
		if !bytes.Equal(payload, make([]byte, 4)) {
			f.t.Fatal("generation buffer was not zero initialized")
		}
		binary.LittleEndian.PutUint32(payload, f.generation)
	default:
		f.t.Fatalf("unreviewed identity ioctl %#x with %d bytes", command, len(payload))
	}
	if f.reply != nil {
		f.reply(command, payload)
	}
	return 0, nil
}

// TestStorageDirectoryIdentityDoubleReadback checks complete raw identity,
// exact command order and legitimate zero generation without any native read.
func TestStorageDirectoryIdentityDoubleReadback(t *testing.T) {
	for _, generation := range []uint32{0, 23, ^uint32(0)} {
		t.Run(fmt.Sprint(generation), func(t *testing.T) {
			f, file := newStorageIdentityFixture(t)
			f.generation = generation
			got, err := readStorageIdentityWithKernel(file, f.kernel())
			want := directoryIdentity{FilesystemUUID: "00112233445566778899aabbccddeeff", Inode: 81, Generation: generation, Device: 2049, MountID: 42, UID: 1000, GID: 1001, Mode: 0x41e8}
			if err != nil || got != want {
				t.Fatalf("identity=%+v err=%v", got, err)
			}
			pass := []string{"fstat", "statx", "fstatfs", "ioctl:8008662c:8", "ioctl:8008662c:24", "ioctl:80086603:4"}
			events := append([]string{"flags"}, pass...)
			events = append(events, pass...)
			if !reflect.DeepEqual(f.events, events) {
				t.Fatalf("readback order differs: %v", f.events)
			}
			if file.Fd() != uintptr(f.fd) {
				t.Fatal("identity helper closed or changed the borrowed descriptor")
			}
		})
	}
}

// TestStorageDirectoryIdentityEveryReadFailure stops at each injected read,
// including second-pass errors and nonzero ioctl returns, without partial proof.
func TestStorageDirectoryIdentityEveryReadFailure(t *testing.T) {
	for index := 1; index <= 13; index++ {
		t.Run(fmt.Sprintf("error-%d", index), func(t *testing.T) {
			f, file := newStorageIdentityFixture(t)
			f.failAt = index
			got, err := readStorageIdentityWithKernel(file, f.kernel())
			if !errors.Is(err, unix.EIO) || got != (directoryIdentity{}) || len(f.events) != index {
				t.Fatalf("identity=%+v err=%v events=%v", got, err, f.events)
			}
		})
	}
	for _, index := range []int{5, 6, 7, 11, 12, 13} {
		t.Run(fmt.Sprintf("nonzero-%d", index), func(t *testing.T) {
			f, file := newStorageIdentityFixture(t)
			f.nonzeroAt = index
			got, err := readStorageIdentityWithKernel(file, f.kernel())
			if err == nil || got != (directoryIdentity{}) || len(f.events) != index {
				t.Fatalf("nonzero raw return accepted: %+v %v %v", got, err, f.events)
			}
		})
	}
}

// TestStorageDirectoryIdentityRejectsMalformedReadback covers every required
// stat relationship, unsupported filesystem and both UUID response headers.
func TestStorageDirectoryIdentityRejectsMalformedReadback(t *testing.T) {
	cases := map[string]func(*storageIdentityFixture){
		"path-fd":        func(f *storageIdentityFixture) { f.flags = unix.O_PATH },
		"write-fd":       func(f *storageIdentityFixture) { f.flags = unix.O_WRONLY },
		"readwrite-fd":   func(f *storageIdentityFixture) { f.flags = unix.O_RDWR },
		"not-directory":  func(f *storageIdentityFixture) { f.stat.Mode = 0x81e8 },
		"mode-high-bits": func(f *storageIdentityFixture) { f.stat.Mode |= 1 << 20 },
		"zero-inode":     func(f *storageIdentityFixture) { f.stat.Ino = 0 },
		"zero-device":    func(f *storageIdentityFixture) { f.stat.Dev = 0 },
		"unlinked-stat":  func(f *storageIdentityFixture) { f.stat.Nlink = 0 },
		"unlinked-statx": func(f *storageIdentityFixture) { f.extended.Nlink = 0 },
		"zero-mount":     func(f *storageIdentityFixture) { f.extended.Mnt_id = 0 },
		"inode-mismatch": func(f *storageIdentityFixture) { f.extended.Ino++ },
		"mode-mismatch":  func(f *storageIdentityFixture) { f.extended.Mode++ },
		"uid-mismatch":   func(f *storageIdentityFixture) { f.extended.Uid++ },
		"gid-mismatch":   func(f *storageIdentityFixture) { f.extended.Gid++ },
		"dev-major":      func(f *storageIdentityFixture) { f.extended.Dev_major++ },
		"dev-minor":      func(f *storageIdentityFixture) { f.extended.Dev_minor++ },
		"not-ext4":       func(f *storageIdentityFixture) { f.filesystem.Type = 0x01021994 },
		"fsid-low":       func(f *storageIdentityFixture) { f.filesystem.Fsid.Val[0]++ },
		"fsid-high":      func(f *storageIdentityFixture) { f.filesystem.Fsid.Val[1]++ },
		"zero-uuid":      func(f *storageIdentityFixture) { f.setUUID([16]byte{}) },
	}
	for _, bit := range []uint32{1, 2, 4, 8, 16, 256, 4096} {
		bit := bit
		cases[fmt.Sprintf("missing-mask-%x", bit)] = func(f *storageIdentityFixture) { f.extended.Mask &^= bit }
	}
	for _, size := range []int{8, 24} {
		for _, offset := range []int{0, 4} {
			size, offset := size, offset
			cases[fmt.Sprintf("uuid-reply-%d-%d", size, offset)] = func(f *storageIdentityFixture) {
				f.reply = func(command uint32, payload []byte) {
					if command == 0x8008662c && len(payload) == size {
						payload[offset]++
					}
				}
			}
		}
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, file := newStorageIdentityFixture(t)
			mutate(f)
			got, err := readStorageIdentityWithKernel(file, f.kernel())
			if err == nil || got != (directoryIdentity{}) {
				t.Fatalf("malformed identity accepted: %+v %v", got, err)
			}
		})
	}
}

// TestStorageDirectoryIdentityDrift distinguishes stable identity changes from
// legitimate content/link-count/timestamp changes between the two readbacks.
func TestStorageDirectoryIdentityDrift(t *testing.T) {
	for _, field := range []string{"uuid", "inode", "generation", "device", "mount", "uid", "gid", "mode", "mutable"} {
		t.Run(field, func(t *testing.T) {
			f, file := newStorageIdentityFixture(t)
			reads := 0
			f.before = func(event string) {
				if event != "fstat" {
					return
				}
				reads++
				if reads != 2 {
					return
				}
				switch field {
				case "uuid":
					uuid := f.uuid
					uuid[0]++
					f.setUUID(uuid)
				case "inode":
					f.stat.Ino++
					f.extended.Ino++
				case "generation":
					f.generation++
				case "device":
					f.stat.Dev++
					f.extended.Dev_minor++
				case "mount":
					f.extended.Mnt_id++
				case "uid":
					f.stat.Uid++
					f.extended.Uid++
				case "gid":
					f.stat.Gid++
					f.extended.Gid++
				case "mode":
					f.stat.Mode++
					f.extended.Mode++
				case "mutable":
					f.stat.Nlink++
					f.extended.Nlink += 2
					f.stat.Size += 4096
					f.stat.Mtim.Sec++
					f.stat.Ctim.Sec++
					f.stat.Atim.Sec++
					f.filesystem.Bfree--
				}
			}
			got, err := readStorageIdentityWithKernel(file, f.kernel())
			if field == "mutable" {
				if err != nil || got.Inode != 81 || got.FilesystemUUID != hex.EncodeToString(f.uuid[:]) {
					t.Fatalf("mutable directory contents treated as identity drift: %+v %v", got, err)
				}
			} else if err == nil || got != (directoryIdentity{}) {
				t.Fatalf("identity drift accepted: %+v %v", got, err)
			}
		})
	}
}

// TestStorageDirectoryIdentityInputBoundary rejects nil/closed descriptors,
// missing injected operations and ioctl buffer mutations before any fake effect.
func TestStorageDirectoryIdentityInputBoundary(t *testing.T) {
	for _, kind := range []string{"nil", "closed", "flags", "fstat", "statx", "fstatfs", "ioctl"} {
		t.Run(kind, func(t *testing.T) {
			f, file := newStorageIdentityFixture(t)
			kernel := f.kernel()
			switch kind {
			case "nil":
				file = nil
			case "closed":
				closed, err := os.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := closed.Close(); err != nil {
					t.Fatal(err)
				}
				file = closed
			case "flags":
				kernel.flags = nil
			case "fstat":
				kernel.fstat = nil
			case "statx":
				kernel.statx = nil
			case "fstatfs":
				kernel.fstatfs = nil
			case "ioctl":
				kernel.ioctl = nil
			}
			got, err := readStorageIdentityWithKernel(file, kernel)
			if err == nil || got != (directoryIdentity{}) || len(f.events) != 0 {
				t.Fatalf("bad input reached identity adapter: %+v %v %v", got, err, f.events)
			}
		})
	}
	for _, command := range []uint32{0x8008662c, 0x80086603, 0x8018662c, 0x401c5820, 0} {
		for _, size := range []int{0, 4, 7, 8, 16, 23, 24, 25} {
			payload := make([]byte, size)
			if size == 24 {
				payload[0] = 16
			}
			valid := command == 0x8008662c && (size == 8 || size == 24) || command == 0x80086603 && size == 4
			if (validateStorageIdentityIoctl(command, payload) == nil) != valid {
				t.Fatalf("wrong ioctl input decision %#x/%d", command, size)
			}
			if !valid {
				called := false
				err := callStorageIdentityIoctl(123, command, payload, func(int, uint32, []byte) (uintptr, error) { called = true; return 0, nil })
				if err == nil || called {
					t.Fatal("bad ioctl reached injected effect")
				}
			}
		}
	}
	for _, size := range []int{8, 24} {
		for offset := 0; offset < size; offset++ {
			payload := make([]byte, size)
			if size == 24 {
				payload[0] = 16
			}
			payload[offset]++
			if validateStorageIdentityIoctl(0x8008662c, payload) == nil {
				t.Fatalf("mutated UUID input %d/%d accepted", size, offset)
			}
		}
	}
	for offset := 0; offset < 4; offset++ {
		payload := make([]byte, 4)
		payload[offset] = 1
		if validateStorageIdentityIoctl(0x80086603, payload) == nil {
			t.Fatal("nonzero generation input accepted")
		}
	}
}
