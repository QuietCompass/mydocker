//go:build linux && amd64

package iobinding

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"testing"
)

// TestIOObjectOriginalReads keeps both mount IDs and every object field bound
// across all three reads; fake statx performs no privileged syscall.
func TestIOObjectOriginalReads(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "original-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	first := unix.Statx_t{Mask: unix.STATX_INO | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_MNT_ID, Ino: 2, Mnt_id: 3, Mode: unix.S_IFDIR | 0o700, Dev_major: 8, Dev_minor: 1}
	unique := first
	unique.Mask &^= unix.STATX_MNT_ID
	unique.Mask |= unix.STATX_MNT_ID_UNIQUE
	unique.Mnt_id = 4
	cases := map[string]func(*[3]unix.Statx_t){
		"ordinary mask": func(v *[3]unix.Statx_t) { v[0].Mask &^= unix.STATX_MNT_ID },
		"unique absent": func(v *[3]unix.Statx_t) { v[1].Mask &^= unix.STATX_MNT_ID_UNIQUE },
		"last mount":    func(v *[3]unix.Statx_t) { v[2].Mnt_id++ },
		"unique inode":  func(v *[3]unix.Statx_t) { v[1].Ino++ },
		"last inode":    func(v *[3]unix.Statx_t) { v[2].Ino++ },
		"device":        func(v *[3]unix.Statx_t) { v[1].Dev_minor++ },
		"mode":          func(v *[3]unix.Statx_t) { v[2].Mode++ },
		"uid":           func(v *[3]unix.Statx_t) { v[1].Uid++ },
		"gid":           func(v *[3]unix.Statx_t) { v[2].Gid++ },
		"zero unique":   func(v *[3]unix.Statx_t) { v[1].Mnt_id = 0 },
	}
	cases["original"] = func(*[3]unix.Statx_t) {}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			rows := [3]unix.Statx_t{first, unique, first}
			mutate(&rows)
			calls := 0
			got, err := readObjectIdentity(f, func(fd int, path string, flags, mask int, out *unix.Statx_t) error {
				if fd != int(f.Fd()) || path != "" || flags&unix.AT_EMPTY_PATH == 0 {
					t.Fatal("original descriptor not used")
				}
				*out = rows[calls]
				calls++
				return nil
			})
			if name == "original" {
				if err != nil || got.MountID != 3 || got.UniqueMountID != 4 {
					t.Fatal(got, err)
				}
			} else if err == nil {
				t.Fatal("drift accepted")
			}
		})
	}
	for fail := 1; fail <= 3; fail++ {
		calls := 0
		_, err := readObjectIdentity(f, func(_ int, _ string, _ int, _ int, out *unix.Statx_t) error {
			calls++
			if calls == fail {
				return errors.New("read failure")
			}
			*out = first
			return nil
		})
		if err == nil || calls != fail {
			t.Fatal("read failure not retained")
		}
	}
}

// TestIORegularGeneration proves a zero generation is observed, not defaulted,
// and neither a changed generation nor any object replacement can pass.
func TestIORegularGeneration(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "regular-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	original := ObjectIdentity{Device: 1, Inode: 2, MountID: 3, UniqueMountID: 4, Mode: unix.S_IFREG | 0o600}
	for _, kind := range []string{"original", "generation", "identity", "first generation fault", "second generation fault", "last stat fault", "directory"} {
		t.Run(kind, func(t *testing.T) {
			reads, gens := 0, 0
			got, generation, err := readRegularFile(f, func(*os.File) (ObjectIdentity, error) {
				reads++
				v := original
				if kind == "directory" {
					v.Mode = unix.S_IFDIR | 0o700
				}
				if reads == 2 && kind == "last stat fault" {
					return ObjectIdentity{}, errors.New("stat")
				}
				if reads == 2 && kind == "identity" {
					v.UniqueMountID++
				}
				return v, nil
			}, func(fd int) (uint32, error) {
				gens++
				if fd != int(f.Fd()) {
					t.Fatal("wrong FD")
				}
				if kind == "first generation fault" || kind == "second generation fault" && gens == 2 {
					return 0, errors.New("ioctl")
				}
				if gens == 2 && kind == "generation" {
					return 1, nil
				}
				return 0, nil
			})
			if kind == "original" {
				if err != nil || got != original || generation != 0 || gens != 2 || reads != 2 {
					t.Fatal(got, generation, err)
				}
			} else if err == nil {
				t.Fatal("unsafe observation accepted")
			}
		})
	}
}
