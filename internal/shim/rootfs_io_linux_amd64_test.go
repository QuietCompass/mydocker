//go:build linux && amd64

package shim

import (
	"errors"
	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
	"os"
	"testing"
)

// TestIODNSSealOriginalAndFailure verifies one fixed read-only effect between
// same-FD observations; injected operations never remount the ordinary host.
func TestIODNSSealOriginalAndFailure(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "dns-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	root := ownership.IOObjectIdentity{Device: 1, Inode: 2, MountID: 3, UniqueMountID: 4, Mode: 0o40700}
	source := root
	source.Inode = 5
	source.Mode = 0o100600
	target := iobinding.ObjectIdentity{Device: 1, Inode: 5, MountID: 6, UniqueMountID: 7, Mode: 0o100600}
	original := ownership.IODNSOrigin{RuntimeDirectory: root, Source: source, Generation: 0}
	for _, name := range []string{"original", "before inode", "before generation", "same source mount", "read failure", "remount failure", "after unique", "after generation", "flag failure", "writable", "missing noexec", "missing nosuid", "missing nodev"} {
		t.Run(name, func(t *testing.T) {
			reads, writes := 0, 0
			ops := ioDNSSealOps{
				read: func(got *os.File) (iobinding.ObjectIdentity, uint32, error) {
					if got != f {
						t.Fatal("substituted FD")
					}
					reads++
					v := target
					g := uint32(0)
					if name == "read failure" {
						return v, g, errors.New("read")
					}
					if reads == 1 && name == "before inode" {
						v.Inode++
					}
					if reads == 1 && name == "before generation" {
						g++
					}
					if name == "same source mount" {
						v.MountID = source.MountID
					}
					if reads == 2 && name == "after unique" {
						v.UniqueMountID++
					}
					if reads == 2 && name == "after generation" {
						g++
					}
					return v, g, nil
				},
				mount: func(fd int) error {
					if fd != int(f.Fd()) {
						t.Fatal("wrong effect FD")
					}
					writes++
					if name == "remount failure" {
						return errors.New("response lost")
					}
					return nil
				},
				flags: func(int) (int64, error) {
					flags := int64(unix.ST_RDONLY | unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC)
					switch name {
					case "flag failure":
						return 0, errors.New("flags")
					case "writable":
						flags &^= unix.ST_RDONLY
					case "missing noexec":
						flags &^= unix.ST_NOEXEC
					case "missing nosuid":
						flags &^= unix.ST_NOSUID
					case "missing nodev":
						flags &^= unix.ST_NODEV
					}
					return flags, nil
				},
			}
			got, err := sealIODNSTarget(f, original, ops)
			if name == "original" {
				if err != nil || got != target || reads != 2 || writes != 1 {
					t.Fatal(got, err, reads, writes)
				}
			} else if err == nil || got != (iobinding.ObjectIdentity{}) {
				t.Fatal("failed seal returned identity", got, err)
			}
			want := 1
			if name == "before inode" || name == "before generation" || name == "same source mount" || name == "read failure" {
				want = 0
			}
			if writes != want {
				t.Fatal("incorrect write count", writes, want)
			}
		})
	}
}
