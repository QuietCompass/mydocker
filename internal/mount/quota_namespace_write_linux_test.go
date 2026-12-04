//go:build linux && amd64

package mount

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"mydocker/internal/snapshot"
	"os"
	"testing"
)

// TestQuotaFixedWriteOriginalReadback proves only the exact fixed regular
// original and complete contents survive all descriptor and restore boundaries.
func TestQuotaFixedWriteOriginalReadback(t *testing.T) {
	for _, fault := range []string{"success", "metadata", "namespace", "root-open", "root-id", "data-open", "data-id", "file-open", "fifo", "zero-device", "changed-device", "size", "owner", "mount", "unique", "hardlink", "project", "read", "bytes", "changed-stat", "named-open", "named-stat", "named-close", "file-close", "data-close", "root-close", "restore-close", "session-changed"} {
		t.Run(fault, func(t *testing.T) {
			session, prepared, complete, _, metadata := fixedRootfsFixture(t)
			failure := errors.New("original read close unknown")
			makeFile := func() *os.File {
				file, err := os.CreateTemp(t.TempDir(), "write-read")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = file.Close() })
				return file
			}
			root, data, file, named := makeFile(), makeFile(), makeFile(), makeFile()
			if fault == "metadata" {
				metadata.Checksum = "wrong"
			}
			if fault == "namespace" {
				session.observation.Namespace.Inode++
			}
			if fault == "restore-close" {
				session.rootClose = failure
			}
			original := QuotaFixedWriteObservation{Device: metadata.Root.Device + 7, Inode: 99, MountID: metadata.Root.MountID, UniqueMountID: metadata.Root.UniqueMountID, Mode: unix.S_IFREG | 0600, UID: 65532, GID: 65532, Links: 1, Size: 4096}
			switch fault {
			case "zero-device":
				original.Device = 0
			case "fifo":
				original.Mode = unix.S_IFIFO | 0600
			case "size":
				original.Size++
			case "owner":
				original.UID = 0
			case "mount":
				original.MountID++
			case "unique":
				original.UniqueMountID++
			case "hardlink":
				original.Links++
			}
			opens, stats, reads := 0, 0, 0
			closed := map[*os.File]int{}
			ops := quotaFixedWriteOps{open: func(_ int, path string) (*os.File, error) {
				if path == "/workspace" {
					if fault == "root-open" {
						return nil, failure
					}
					return root, nil
				}
				if fault == "data-open" {
					return nil, failure
				}
				return data, nil
			}, identity: func(f *os.File) (snapshot.QuotaNamespaceFileIdentity, error) {
				id := metadata.Data
				if f == root {
					id = metadata.Root
				}
				if fault == "root-id" && f == root || fault == "data-id" && f == data {
					id.Inode++
				}
				return id, nil
			}, openFile: func(*os.File) (*os.File, error) {
				opens++
				if opens == 1 {
					if fault == "file-open" {
						return nil, failure
					}
					return file, nil
				}
				if fault == "named-open" {
					return nil, failure
				}
				return named, nil
			}, stat: func(f *os.File) (QuotaFixedWriteObservation, error) {
				stats++
				id := original
				if fault == "changed-device" && stats == 2 {
					id.Device++
				}
				if fault == "changed-stat" && stats == 2 || fault == "named-stat" && f == named {
					id.Inode++
				}
				return id, nil
			}, attributes: func(*os.File) ([28]byte, error) {
				var raw [28]byte
				project := prepared.Authority.Reservation.ProjectID
				if fault == "project" {
					project++
				}
				binary.LittleEndian.PutUint32(raw[12:16], project)
				return raw, nil
			}, read: func(*os.File) ([]byte, error) {
				reads++
				if fault == "read" {
					return nil, failure
				}
				raw := bytes.Repeat([]byte{0x5a}, 4096)
				if fault == "bytes" {
					raw[1] = 0
				}
				if fault == "session-changed" {
					session.observeFailure = true
				}
				return raw, nil
			}, close: func(f *os.File) error {
				closed[f]++
				err := f.Close()
				if fault == "root-close" && f == root || fault == "data-close" && f == data || fault == "file-close" && f == file || fault == "named-close" && f == named {
					return errors.Join(err, failure)
				}
				return err
			}}
			got, err := readQuotaNamespaceFixedWrite(context.Background(), session, prepared, complete, metadata, ops)
			if fault == "success" {
				if err != nil || got.RootfsSHA256 != metadata.Checksum || len(got.SHA256) != 64 || got.Device == metadata.Root.Device || got.Device != original.Device || reads != 1 || opens != 2 {
					t.Fatal(got, err)
				}
			} else if err == nil || got != (QuotaFixedWriteObservation{}) {
				t.Fatal("unknown fixed write was accepted", got, err)
			}
			for _, count := range closed {
				if count != 1 {
					t.Fatal("descriptor closed more than once")
				}
			}
			if fault == "fifo" || fault == "zero-device" || fault == "size" || fault == "owner" || fault == "mount" || fault == "unique" || fault == "hardlink" {
				if reads != 0 {
					t.Fatal("unsafe file read before type/identity checks")
				}
			}
		})
	}
}

// TestQuotaFixedPayloadExactEOF checks real ordinary bounded pread behavior
// without any overlay, namespace, ownership or quota syscalls.
func TestQuotaFixedPayloadExactEOF(t *testing.T) {
	for _, size := range []int{0, 4095, 4096, 4097, 8192} {
		file, err := os.CreateTemp(t.TempDir(), "payload")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(bytes.Repeat([]byte{0x5a}, size)); err != nil {
			t.Fatal(err)
		}
		raw, err := readQuotaFixedPayload(file)
		if closeErr := file.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if size == 4096 {
			if err != nil || len(raw) != 4096 {
				t.Fatal(size, err)
			}
		} else if err == nil {
			t.Fatal("nonexact payload passed", size)
		}
	}
}
