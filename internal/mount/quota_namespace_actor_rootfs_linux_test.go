//go:build linux && amd64

package mount

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/snapshot"
)

// actorRootfsMountFixture supplies independent borrowed-overlay and host-upper
// identities plus an unchanged private mount table; it performs no mount.
func actorRootfsMountFixture(t *testing.T) (*fakeQuotaMountSession, snapshot.QuotaNamespaceExposure, snapshot.QuotaNamespaceCompletion, snapshot.QuotaNamespaceActorRootfsIntent) {
	t.Helper()
	session, prepared, complete, _, _ := fixedRootfsFixture(t)
	prepared.Target = snapshot.QuotaNamespaceActorRootfsTarget
	complete.Mount.Target = prepared.Target
	complete.Mount.MountInfo = strings.Replace(complete.Mount.MountInfo, "/workspace", prepared.Target, 1)
	session.before = strings.Replace(session.before, "/workspace", prepared.Target, 1)
	prepared.Sources[1] = snapshot.QuotaNamespaceFileIdentity{Device: 8, Inode: 90, Generation: 7, MountID: 13, UniqueMountID: 113, Mode: unix.S_IFDIR | 0700, Magic: unix.EXT4_SUPER_MAGIC}
	intent, err := snapshot.NewQuotaNamespaceActorRootfsIntent(prepared, complete)
	if err != nil {
		t.Fatal(err)
	}
	return session, prepared, complete, intent
}

// TestQuotaActorRootfsMountFaults checks the real function's sole chmod and
// exact pre/post originals, full inventory, empty oldroot and every Close/restore
// outcome. All native operations are replaced with ordinary-file fault seams.
func TestQuotaActorRootfsMountFaults(t *testing.T) {
	for _, fault := range []string{"success", "wrong-session", "foreign-row", "open-root", "root-identity", "anchor-open", "anchor-writable", "control-mode", "oldroot-busy", "project", "chmod", "sync", "post-inventory", "post-identity", "named-close", "root-close", "anchor-close", "restore", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			session, prepared, complete, intent := actorRootfsMountFixture(t)
			failure := errors.New("actor metadata boundary unknown")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "wrong-session" {
				session.observation.Root.Inode++
			}
			if fault == "foreign-row" {
				complete.Mount.MountInfo += "different"
			}
			if fault == "restore" {
				session.rootClose = failure
			}
			paths := []string{"run", "run/mydocker-executor", "run/mydocker-executor/control", "run/mydocker-executor/control/oldroot"}
			files := map[*os.File]string{}
			closed := map[*os.File]bool{}
			held := map[*os.File]bool{}
			anchorCount := map[string]int{}
			mode := uint32(0700)
			effects := 0
			newFile := func(name string) *os.File {
				file, err := os.CreateTemp(t.TempDir(), "original")
				if err != nil {
					t.Fatal(err)
				}
				files[file] = name
				t.Cleanup(func() {
					if !closed[file] {
						_ = file.Close()
					}
				})
				return file
			}
			var rootFile *os.File
			var attrs [28]byte
			binary.LittleEndian.PutUint32(attrs[:4], 0x200)
			binary.LittleEndian.PutUint32(attrs[12:16], prepared.Authority.Reservation.ProjectID)
			ops := quotaActorRootfsMountOps{
				open: func(_ int, path string) (*os.File, error) {
					if fault == "open-root" {
						return nil, failure
					}
					if path != prepared.Target {
						t.Fatal("unexpected root path")
					}
					rootFile = newFile("root")
					held[rootFile] = true
					return rootFile, nil
				},
				anchor: func(root *os.File, path string) (*os.File, error) {
					if root != rootFile {
						t.Fatal("anchor lost original overlay")
					}
					if fault == "anchor-open" {
						return nil, failure
					}
					anchorCount[path]++
					file := newFile(path)
					if anchorCount[path] == 1 {
						held[file] = true
					}
					return file, nil
				},
				identity: func(file *os.File) (snapshot.QuotaNamespaceFileIdentity, error) {
					id := complete.Mount.Identity
					if files[file] == "root" {
						id.Mode = unix.S_IFDIR | mode
						if fault == "root-identity" || fault == "post-identity" && effects > 0 {
							id.Inode++
						}
						return id, nil
					}
					for i, path := range paths {
						if files[file] == path {
							id.Inode += uint64(i + 1)
							id.Mode = unix.S_IFDIR | 0755
							if i >= 2 {
								id.Mode = unix.S_IFDIR | 0700
							}
							if fault == "anchor-writable" && i == 0 {
								id.Mode |= 0020
							}
							if fault == "control-mode" && i == 2 {
								id.Mode = unix.S_IFDIR | 0755
							}
							return id, nil
						}
					}
					return id, errors.New("unknown fixture FD")
				},
				attributes: func(*os.File) ([28]byte, error) {
					if fault == "project" {
						return [28]byte{}, nil
					}
					return attrs, nil
				},
				empty: func(*os.File) error {
					if fault == "oldroot-busy" {
						return failure
					}
					return nil
				},
				chmod: func(fd int, value uint32) error {
					if fd != int(rootFile.Fd()) || value != 0755 {
						t.Fatal("effect not bound to original root")
					}
					effects++
					if fault == "chmod" {
						return failure
					}
					mode = value
					if fault == "post-inventory" {
						session.mounted = true
						session.after = strings.Replace(session.before, "/dev/root", "/dev/changed", 1)
					}
					if fault == "cancel" {
						cancel()
					}
					return nil
				},
				sync: func(*os.File) error {
					if fault == "sync" {
						return failure
					}
					return nil
				},
				close: func(file *os.File) error {
					if closed[file] {
						t.Fatal("retried closed FD")
					}
					closed[file] = true
					err := file.Close()
					if fault == "root-close" && file == rootFile || fault == "anchor-close" && held[file] && file != rootFile || fault == "named-close" && !held[file] {
						return errors.Join(err, failure)
					}
					return err
				},
			}
			got, err := prepareQuotaNamespaceActorRootfs(ctx, session, prepared, complete, intent, ops)
			if fault == "success" {
				if err != nil || effects != 1 || got.ValidateBorrowedFor(prepared, complete, prepared.Authority.Reservation) != nil || got.Upper != (snapshot.QuotaNamespaceFileIdentity{}) || got.Checksum != "" {
					t.Fatal("borrowed metadata result invented host authority", err)
				}
			} else if err == nil || got != (snapshot.QuotaNamespaceActorRootfs{}) {
				t.Fatal("unknown effect accepted", err)
			}
			if effects > 1 {
				t.Fatal("metadata retried")
			}
			for file := range files {
				if !closed[file] {
					t.Fatal("owned original was not closed")
				}
			}
		})
	}
}
