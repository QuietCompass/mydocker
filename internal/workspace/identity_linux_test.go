//go:build linux

package workspace

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
)

// fakeDirectoryIdentity supplies independent Linux ABI fixtures and never invokes a real ext4 ioctl.
type fakeDirectoryIdentity struct {
	t          *testing.T
	fd         int
	stat       unix.Stat_t
	extended   unix.Statx_t
	filesystem unix.Statfs_t
	uuid       [16]byte
	generation uint32
	flags      int
	steps      []string
	counts     map[string]int
	failAt     string
	failure    error
	before     func(string)
}

// newFakeDirectoryIdentity supplies a linked ext4 directory with a full binary UUID and a generation whose high bit is set.
func newFakeDirectoryIdentity(t *testing.T, file *os.File) *fakeDirectoryIdentity {
	t.Helper()
	fake := &fakeDirectoryIdentity{
		t: t, fd: int(file.Fd()), generation: 0xf1234567,
		uuid: [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 0x80, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7},
		stat: unix.Stat_t{Dev: unix.Mkdev(8, 17), Ino: 123456, Mode: unix.S_IFDIR | 0o750, Nlink: 2, Uid: 65532, Gid: 65531},
		extended: unix.Statx_t{
			Mask: 0x111f, Ino: 123456, Mode: unix.S_IFDIR | 0o750, Nlink: 2,
			Uid: 65532, Gid: 65531, Dev_major: 8, Dev_minor: 17, Mnt_id: 321,
		},
		filesystem: unix.Statfs_t{Type: 0xef53},
		counts:     make(map[string]int), failure: errors.New("injected identity read failure"),
	}
	// This independent golden is the XOR of the two little-endian UUID halves.
	fake.filesystem.Fsid.Val = [2]int32{-0x4f5f6f80, -0x0f1f2f40}
	return fake
}

// step records ordering and descriptor binding, then injects failures before any simulated readback.
func (fake *fakeDirectoryIdentity) step(fd int, operation string) error {
	fake.t.Helper()
	if fd != fake.fd {
		fake.t.Fatalf("readback used fd %d, want held fd %d", fd, fake.fd)
	}
	fake.counts[operation]++
	name := fmt.Sprintf("%s#%d", operation, fake.counts[operation])
	fake.steps = append(fake.steps, name)
	if fake.before != nil {
		fake.before(name)
	}
	if name == fake.failAt {
		return fake.failure
	}
	return nil
}

// kernel exposes deterministic descriptor operations while checking the statx and ioctl ABI passed by production code.
func (fake *fakeDirectoryIdentity) kernel() directoryIdentityKernel {
	return directoryIdentityKernel{
		flags: func(fd int) (int, error) {
			err := fake.step(fd, "flags")
			return fake.flags, err
		},
		fstat: func(fd int, stat *unix.Stat_t) error {
			if err := fake.step(fd, "fstat"); err != nil {
				return err
			}
			*stat = fake.stat
			return nil
		},
		statx: func(fd int, path string, flags, mask int, stat *unix.Statx_t) error {
			if path != "" || flags != unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW || mask != 0x111f {
				fake.t.Fatalf("statx is not the exact FD query: path=%q flags=%x mask=%x", path, flags, mask)
			}
			if err := fake.step(fd, "statx"); err != nil {
				return err
			}
			*stat = fake.extended
			return nil
		},
		fstatfs: func(fd int, stat *unix.Statfs_t) error {
			if err := fake.step(fd, "fstatfs"); err != nil {
				return err
			}
			*stat = fake.filesystem
			return nil
		},
		ioctl: fake.ioctl,
	}
}

// ioctl models ext4's length-only first UUID response and four-byte GETVERSION write, independent of the encoded command size.
func (fake *fakeDirectoryIdentity) ioctl(fd int, request uint, buffer []byte) error {
	switch request {
	case 0x8008662c:
		switch len(buffer) {
		case 8:
			if !reflect.DeepEqual(buffer, make([]byte, 8)) {
				fake.t.Fatalf("UUID length query must begin with zero len/flags: %x", buffer)
			}
			if err := fake.step(fd, "uuid-length"); err != nil {
				return err
			}
			binary.LittleEndian.PutUint32(buffer[:4], 16)
		case 24:
			if binary.LittleEndian.Uint32(buffer[:4]) != 16 || binary.LittleEndian.Uint32(buffer[4:8]) != 0 {
				fake.t.Fatalf("UUID read has incorrect header: %x", buffer[:8])
			}
			if err := fake.step(fd, "uuid-bytes"); err != nil {
				return err
			}
			copy(buffer[8:], fake.uuid[:])
		default:
			fake.t.Fatalf("UUID buffer length=%d, need header8 or header+UUID24", len(buffer))
		}
	case 0x80086603:
		if len(buffer) != 4 {
			fake.t.Fatalf("GETVERSION writes uint32 despite encoded size8, buffer=%d", len(buffer))
		}
		if err := fake.step(fd, "generation"); err != nil {
			return err
		}
		binary.LittleEndian.PutUint32(buffer, fake.generation)
	default:
		fake.t.Fatalf("unexpected identity ioctl %x", request)
	}
	return nil
}

// openIdentityTestDirectory opens an ordinary temporary directory whose real ext4 ioctls are never called.
func openIdentityTestDirectory(t *testing.T) *os.File {
	t.Helper()
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	return file
}

// TestDirectoryIdentityReadback checks full UUID bytes, unsigned generation, live identity, repeated readback and borrowed-FD ownership.
func TestDirectoryIdentityReadback(t *testing.T) {
	file := openIdentityTestDirectory(t)
	fake := newFakeDirectoryIdentity(t, file)
	got, err := readDirectoryIdentityWithKernel(file, fake.kernel())
	if err != nil {
		t.Fatal(err)
	}
	want := directoryIdentity{
		FilesystemUUID: "00010203040506078091a2b3c4d5e6f7",
		Stable:         ownership.WorkspaceDirectoryIdentity{Inode: 123456, Generation: 0xf1234567},
		Device:         unix.Mkdev(8, 17), MountID: 321, UID: 65532, GID: 65531, Mode: unix.S_IFDIR | 0o750,
	}
	if got != want {
		t.Fatalf("identity=%+v, want %+v", got, want)
	}
	wantSteps := []string{"flags#1", "fstat#1", "statx#1", "fstatfs#1", "uuid-length#1", "uuid-bytes#1", "generation#1", "fstat#2", "statx#2", "fstatfs#2", "uuid-length#2", "uuid-bytes#2", "generation#2"}
	if !reflect.DeepEqual(fake.steps, wantSteps) {
		t.Fatalf("readback order=%v", fake.steps)
	}
	if _, err := file.Stat(); err != nil {
		t.Fatalf("identity reader closed borrowed file: %v", err)
	}
}

// TestDirectoryIdentityGenerationAndReboot preserves valid zero/all-ones generations and excludes boot-local device and mount IDs from stable authority.
func TestDirectoryIdentityGenerationAndReboot(t *testing.T) {
	for _, generation := range []uint32{0, 0xffffffff} {
		t.Run(fmt.Sprintf("generation-%x", generation), func(t *testing.T) {
			file := openIdentityTestDirectory(t)
			fake := newFakeDirectoryIdentity(t, file)
			fake.generation = generation
			before, err := readDirectoryIdentityWithKernel(file, fake.kernel())
			if err != nil {
				t.Fatal(err)
			}
			fake.stat.Dev = unix.Mkdev(259, 3)
			fake.extended.Dev_major, fake.extended.Dev_minor, fake.extended.Mnt_id = 259, 3, 987
			after, err := readDirectoryIdentityWithKernel(file, fake.kernel())
			if err != nil {
				t.Fatal(err)
			}
			if before.Stable != after.Stable || before.FilesystemUUID != after.FilesystemUUID || before.Stable.Generation != generation || before.Device == after.Device || before.MountID == after.MountID {
				t.Fatalf("stable/live identities incorrectly mixed: before=%+v after=%+v", before, after)
			}
		})
	}
}

// TestDirectoryIdentityFailuresReturnNoEvidence injects each syscall-stage failure on either readback without losing its cause or returning partial identity.
func TestDirectoryIdentityFailuresReturnNoEvidence(t *testing.T) {
	stages := []string{"flags#1"}
	for pass := 1; pass <= 2; pass++ {
		for _, name := range []string{"fstat", "statx", "fstatfs", "uuid-length", "uuid-bytes", "generation"} {
			stages = append(stages, fmt.Sprintf("%s#%d", name, pass))
		}
	}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			file := openIdentityTestDirectory(t)
			fake := newFakeDirectoryIdentity(t, file)
			fake.failAt = stage
			got, err := readDirectoryIdentityWithKernel(file, fake.kernel())
			if !errors.Is(err, fake.failure) || got != (directoryIdentity{}) || fake.steps[len(fake.steps)-1] != stage {
				t.Fatalf("stage %s returned identity=%+v error=%v steps=%v", stage, got, err, fake.steps)
			}
		})
	}
}

// TestDirectoryIdentityRejectsMalformedReadback rejects unsupported filesystems, incomplete statx fields and contradictory descriptor identities before accepting evidence.
func TestDirectoryIdentityRejectsMalformedReadback(t *testing.T) {
	cases := map[string]func(*fakeDirectoryIdentity){
		"opath":                                func(f *fakeDirectoryIdentity) { f.flags = unix.O_PATH },
		"writable":                             func(f *fakeDirectoryIdentity) { f.flags = unix.O_RDWR },
		"regular":                              func(f *fakeDirectoryIdentity) { f.stat.Mode = unix.S_IFREG | 0o600 },
		"zero-inode":                           func(f *fakeDirectoryIdentity) { f.stat.Ino = 0 },
		"unlinked":                             func(f *fakeDirectoryIdentity) { f.stat.Nlink = 0 },
		"zero-device":                          func(f *fakeDirectoryIdentity) { f.stat.Dev = 0 },
		"missing-mask":                         func(f *fakeDirectoryIdentity) { f.extended.Mask &^= unix.STATX_MNT_ID },
		"missing-generation-independent-inode": func(f *fakeDirectoryIdentity) { f.extended.Mask &^= unix.STATX_INO },
		"zero-mount":                           func(f *fakeDirectoryIdentity) { f.extended.Mnt_id = 0 },
		"statx-unlinked":                       func(f *fakeDirectoryIdentity) { f.extended.Nlink = 0 },
		"inode-disagreement":                   func(f *fakeDirectoryIdentity) { f.extended.Ino++ },
		"device-disagreement":                  func(f *fakeDirectoryIdentity) { f.extended.Dev_minor++ },
		"mode-disagreement":                    func(f *fakeDirectoryIdentity) { f.extended.Mode ^= 1 },
		"uid-disagreement":                     func(f *fakeDirectoryIdentity) { f.extended.Uid++ },
		"gid-disagreement":                     func(f *fakeDirectoryIdentity) { f.extended.Gid++ },
		"not-ext4":                             func(f *fakeDirectoryIdentity) { f.filesystem.Type = unix.TMPFS_MAGIC },
		"empty-uuid":                           func(f *fakeDirectoryIdentity) { f.uuid = [16]byte{} },
		"folded-fsid-disagreement":             func(f *fakeDirectoryIdentity) { f.filesystem.Fsid.Val[0]++ },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			file := openIdentityTestDirectory(t)
			fake := newFakeDirectoryIdentity(t, file)
			mutate(fake)
			got, err := readDirectoryIdentityWithKernel(file, fake.kernel())
			if err == nil || got != (directoryIdentity{}) {
				t.Fatalf("malformed identity accepted: %+v, %v", got, err)
			}
		})
	}
}

// TestDirectoryIdentityRequiresEveryStatxField verifies that fabricated values cannot substitute for any requested identity field.
func TestDirectoryIdentityRequiresEveryStatxField(t *testing.T) {
	for _, bit := range []uint32{unix.STATX_TYPE, unix.STATX_MODE, unix.STATX_UID, unix.STATX_GID, unix.STATX_INO, unix.STATX_NLINK, unix.STATX_MNT_ID} {
		t.Run(fmt.Sprintf("mask-%x", bit), func(t *testing.T) {
			file := openIdentityTestDirectory(t)
			fake := newFakeDirectoryIdentity(t, file)
			fake.extended.Mask &^= bit
			got, err := readDirectoryIdentityWithKernel(file, fake.kernel())
			if err == nil || got != (directoryIdentity{}) || fake.counts["fstatfs"] != 0 {
				t.Fatalf("missing statx bit accepted or reached filesystem probe: %+v %v", got, err)
			}
		})
	}
}

// TestDirectoryIdentityRejectsDrift distinguishes source replacement and policy changes from normal directory contents changing between readbacks.
func TestDirectoryIdentityRejectsDrift(t *testing.T) {
	cases := map[string]func(*fakeDirectoryIdentity){
		"inode":      func(f *fakeDirectoryIdentity) { f.stat.Ino++; f.extended.Ino++ },
		"generation": func(f *fakeDirectoryIdentity) { f.generation++ },
		"mount":      func(f *fakeDirectoryIdentity) { f.extended.Mnt_id++ },
		"device":     func(f *fakeDirectoryIdentity) { f.stat.Dev = unix.Mkdev(8, 18); f.extended.Dev_minor = 18 },
		"mode":       func(f *fakeDirectoryIdentity) { f.stat.Mode ^= 1; f.extended.Mode ^= 1 },
		"uid":        func(f *fakeDirectoryIdentity) { f.stat.Uid++; f.extended.Uid++ },
		"gid":        func(f *fakeDirectoryIdentity) { f.stat.Gid++; f.extended.Gid++ },
		"uuid":       func(f *fakeDirectoryIdentity) { f.uuid[0] ^= 1; f.uuid[8] ^= 1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			file := openIdentityTestDirectory(t)
			fake := newFakeDirectoryIdentity(t, file)
			fake.before = func(stage string) {
				if stage == "fstat#2" {
					mutate(fake)
				}
			}
			got, err := readDirectoryIdentityWithKernel(file, fake.kernel())
			if err == nil || !strings.Contains(err.Error(), "changed during readback") || got != (directoryIdentity{}) {
				t.Fatalf("identity drift accepted: %+v %v", got, err)
			}
		})
	}
	t.Run("contents-are-mutable", func(t *testing.T) {
		file := openIdentityTestDirectory(t)
		fake := newFakeDirectoryIdentity(t, file)
		fake.before = func(stage string) {
			if stage == "fstat#2" {
				fake.stat.Nlink, fake.extended.Nlink = 17, 18
				fake.stat.Size = 8192
				fake.stat.Ctim.Sec++
				fake.stat.Mtim.Sec++
			}
		}
		if _, err := readDirectoryIdentityWithKernel(file, fake.kernel()); err != nil {
			t.Fatalf("normal directory content changes rejected: %v", err)
		}
	})
}

// TestExt4DirectoryUUIDMalformedNegotiation rejects unexpected sizes and flags in both phases, including zero-valued fields that must remain canonical.
func TestExt4DirectoryUUIDMalformedNegotiation(t *testing.T) {
	for _, phase := range []int{1, 2} {
		for _, field := range []string{"length-zero", "length-short", "length-long", "flags"} {
			t.Run(fmt.Sprintf("phase%d-%s", phase, field), func(t *testing.T) {
				file := openIdentityTestDirectory(t)
				fake := newFakeDirectoryIdentity(t, file)
				calls := 0
				ioctl := func(fd int, request uint, buffer []byte) error {
					if err := fake.ioctl(fd, request, buffer); err != nil {
						return err
					}
					calls++
					if calls == phase {
						switch field {
						case "length-zero":
							binary.LittleEndian.PutUint32(buffer[:4], 0)
						case "length-short":
							binary.LittleEndian.PutUint32(buffer[:4], 15)
						case "length-long":
							binary.LittleEndian.PutUint32(buffer[:4], 17)
						case "flags":
							binary.LittleEndian.PutUint32(buffer[4:8], 1)
						}
					}
					return nil
				}
				got, err := readExt4DirectoryUUID(fake.fd, ioctl)
				if err == nil || got != ([16]byte{}) || calls != phase {
					t.Fatalf("malformed UUID accepted: %x %v calls=%d", got, err, calls)
				}
			})
		}
	}
}

// TestDirectoryIdentityActualDescriptorTypes uses only ordinary fstat/fcntl on temporary handles and makes reaching any ext4 probe a test failure.
func TestDirectoryIdentityActualDescriptorTypes(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "regular")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("regular", filepath.Join(root, "symlink")); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		path  string
		flags int
	}{
		{"regular", path, unix.O_RDONLY},
		{"writable-regular", path, unix.O_RDWR},
		{"opath-directory", root, unix.O_PATH | unix.O_DIRECTORY},
		{"opath-symlink", filepath.Join(root, "symlink"), unix.O_PATH | unix.O_NOFOLLOW},
	} {
		t.Run(test.name, func(t *testing.T) {
			fd, err := unix.Open(test.path, test.flags|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			file := os.NewFile(uintptr(fd), test.path)
			defer func() {
				if err := file.Close(); err != nil {
					t.Error(err)
				}
			}()
			fake := newFakeDirectoryIdentity(t, file)
			kernel := fake.kernel()
			kernel.fstat, kernel.flags = unix.Fstat, directoryDescriptorFlags
			kernel.ioctl = func(int, uint, []byte) error { t.Fatal("real descriptor rejection reached ioctl seam"); return nil }
			got, err := readDirectoryIdentityWithKernel(file, kernel)
			if err == nil || got != (directoryIdentity{}) || len(fake.steps) != 0 {
				t.Fatalf("invalid actual descriptor accepted or reached probes: %+v %v %v", got, err, fake.steps)
			}
		})
	}
}

// TestDirectoryIdentityClosedAndNilDescriptors rejects invalid borrowed handles without reaching a kernel seam or closing unrelated reused descriptors.
func TestDirectoryIdentityClosedAndNilDescriptors(t *testing.T) {
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeDirectoryIdentity(t, file)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []*os.File{nil, file} {
		got, err := readDirectoryIdentityWithKernel(candidate, fake.kernel())
		if err == nil || got != (directoryIdentity{}) || len(fake.steps) != 0 {
			t.Fatalf("invalid handle reached readback: %+v %v %v", got, err, fake.steps)
		}
	}
}

// TestDirectoryIdentityIoctlRejectsOtherCommands ensures the production adapter cannot become an arbitrary ioctl or write path; rejected cases never enter the kernel.
func TestDirectoryIdentityIoctlRejectsOtherCommands(t *testing.T) {
	for _, test := range []struct {
		request uint
		size    int
	}{
		{0x40086604, 4}, {0x8018662c, 24}, {0x8008662c, 16}, {0x80086603, 8}, {0x80086603, 0},
	} {
		if err := directoryIdentityIoctl(-1, test.request, make([]byte, test.size)); err == nil {
			t.Fatalf("arbitrary ioctl accepted: request=%x size=%d", test.request, test.size)
		}
	}
}

// TestDirectoryIdentityIoctlRejectsUnsafeUUIDHeaders prevents a UUID length header from requesting writes beyond the supplied buffer; every case rejects before syscall.
func TestDirectoryIdentityIoctlRejectsUnsafeUUIDHeaders(t *testing.T) {
	for _, test := range []struct{ size, length, flags uint32 }{
		{8, 16, 0}, {8, 0, 1}, {24, 0, 0}, {24, 17, 0}, {24, 16, 1},
	} {
		buffer := make([]byte, test.size)
		binary.LittleEndian.PutUint32(buffer[:4], test.length)
		binary.LittleEndian.PutUint32(buffer[4:8], test.flags)
		if err := directoryIdentityIoctl(-1, 0x8008662c, buffer); err == nil {
			t.Fatalf("unsafe UUID ioctl header accepted: %+v", test)
		}
	}
}

// TestDirectoryIdentityPreservesKernelErrors keeps unsupported ABI, denied access and I/O failures distinct from absence and never falls back to the truncated fsid.
func TestDirectoryIdentityPreservesKernelErrors(t *testing.T) {
	for _, cause := range []error{unix.ENOTTY, unix.EACCES, unix.EIO, unix.EFAULT, unix.EINTR} {
		t.Run(cause.Error(), func(t *testing.T) {
			file := openIdentityTestDirectory(t)
			fake := newFakeDirectoryIdentity(t, file)
			fake.failAt, fake.failure = "uuid-length#1", cause
			got, err := readDirectoryIdentityWithKernel(file, fake.kernel())
			if !errors.Is(err, cause) || got != (directoryIdentity{}) || fake.counts["generation"] != 0 || fake.counts["fstat"] != 1 {
				t.Fatalf("kernel error became evidence or triggered fallback: %+v %v %v", got, err, fake.steps)
			}
		})
	}
}

// TestDirectoryIdentityIncompleteKernel rejects partially configured test/host adapters before using the borrowed descriptor.
func TestDirectoryIdentityIncompleteKernel(t *testing.T) {
	for _, omit := range []string{"fstat", "statx", "fstatfs", "flags", "ioctl"} {
		t.Run(omit, func(t *testing.T) {
			file := openIdentityTestDirectory(t)
			fake := newFakeDirectoryIdentity(t, file)
			kernel := fake.kernel()
			switch omit {
			case "fstat":
				kernel.fstat = nil
			case "statx":
				kernel.statx = nil
			case "fstatfs":
				kernel.fstatfs = nil
			case "flags":
				kernel.flags = nil
			case "ioctl":
				kernel.ioctl = nil
			}
			got, err := readDirectoryIdentityWithKernel(file, kernel)
			if err == nil || got != (directoryIdentity{}) || len(fake.steps) != 0 {
				t.Fatalf("incomplete kernel accepted: %+v %v %v", got, err, fake.steps)
			}
		})
	}
}
