//go:build linux && amd64

package slim

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestStorageActorNamedOriginalRejectsMountReplacementAndClose uses real
// nonblocking open/Close and temporary files. Only unavailable root/ext4 mount
// facts are injected; it does not claim native bind replacement qualification.
func TestStorageActorNamedOriginalRejectsMountReplacementAndClose(t *testing.T) {
	for _, fault := range []string{"valid", "mount", "unique-mount", "generation", "magic", "inode", "size", "mtime", "fifo", "close"} {
		t.Run(fault, func(t *testing.T) {
			path := t.TempDir()
			root, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			filePath := filepath.Join(path, "original")
			if err := os.WriteFile(filePath, []byte("original\n"), 0600); err != nil {
				t.Fatal(err)
			}
			original, err := os.Open(filePath)
			if err != nil {
				t.Fatal(err)
			}
			defer original.Close()
			var stat unix.Stat_t
			if err := unix.Fstat(int(original.Fd()), &stat); err != nil {
				t.Fatal(err)
			}
			expected := quotaPinIdentity{Device: uint64(stat.Dev), Inode: stat.Ino, MountID: 10, UniqueMountID: 100, Generation: 2, Mode: unix.S_IFREG | 0600, Magic: unix.EXT4_SUPER_MAGIC}
			if fault == "fifo" {
				if err := os.Remove(filePath); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(filePath, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var opened *os.File
			closes := 0
			ops := storageActorNamedFileOps{open: func(fd int, name string) (*os.File, error) {
				value, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if err != nil {
					return nil, err
				}
				opened = os.NewFile(uintptr(value), "named-test-original")
				return opened, nil
			}, identity: func(file *os.File) (quotaPinIdentity, error) {
				value := expected
				var actual unix.Stat_t
				if err := unix.Fstat(int(file.Fd()), &actual); err != nil {
					return value, err
				}
				value.Mode = actual.Mode
				value.Inode = actual.Ino
				switch fault {
				case "mount":
					value.MountID++
				case "unique-mount":
					value.UniqueMountID++
				case "generation":
					value.Generation++
				case "magic":
					value.Magic = unix.TMPFS_MAGIC
				case "inode":
					value.Inode++
				}
				return value, nil
			}, stat: func(file *os.File) (value unix.Stat_t, err error) {
				err = unix.Fstat(int(file.Fd()), &value)
				if fault == "size" {
					value.Size++
				}
				if fault == "mtime" {
					value.Mtim.Sec++
				}
				return value, err
			}, close: func(file *os.File) error {
				closes++
				err := file.Close()
				if fault == "close" {
					err = errors.Join(err, errors.New("named Close result lost"))
				}
				return err
			}}
			err = verifyStorageActorNamedFileWith(root, "original", expected, stat, ops)
			if (err == nil) != (fault == "valid") {
				t.Fatalf("%s result %v", fault, err)
			}
			if closes != 1 || opened == nil || opened.Fd() != ^uintptr(0) {
				t.Fatal("temporary named original not consumed exactly once")
			}
		})
	}
}
