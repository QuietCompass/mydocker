//go:build linux && amd64

package mount

import (
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"os"
	"strings"
	"testing"
)

// fixedRootfsFixture models the actual two mounted identities and complete
// private inventory. Its descriptors are ordinary temporary files only.
func fixedRootfsFixture(t *testing.T) (*fakeQuotaMountSession, snapshot.QuotaNamespaceExposure, snapshot.QuotaNamespaceCompletion, snapshot.QuotaNamespaceRootfsIntent, snapshot.QuotaNamespaceRuntimeRootfs) {
	t.Helper()
	root := isolation.MountRootIdentity{Device: 8, Inode: 2, MountID: 1}
	ns := isolation.MountNamespaceIdentity{Device: 3, Inode: 4}
	row := "45 1 0:70 / /workspace rw,nosuid,nodev - overlay overlay rw,lowerdir=/proc/thread-self/fd/10,upperdir=/proc/thread-self/fd/11,workdir=/proc/thread-self/fd/12"
	session := &fakeQuotaMountSession{observation: isolation.BorrowedMountObservation{Namespace: ns, Root: root, ThreadID: 99}, before: "1 2 8:1 / / rw - ext4 /dev/root rw\n" + row + "\n"}
	prepared := snapshot.QuotaNamespaceExposure{SchemaVersion: 2, Checksum: strings.Repeat("a", 64), Borrowed: &snapshot.QuotaNamespaceBorrowedSources{}, Owner: snapshot.QuotaNamespaceOwnerOriginal{Namespace: ns, Root: root}, Target: "/workspace", Authority: storagequota.DirectoryAuthority{Reservation: storagequota.Reservation{ProjectID: 8192}}}
	complete := snapshot.QuotaNamespaceCompletion{SchemaVersion: 1, PreparedSHA256: prepared.Checksum, Checksum: strings.Repeat("b", 64), Mount: snapshot.QuotaNamespaceMount{Target: "/workspace", MountInfo: row, Identity: snapshot.QuotaNamespaceFileIdentity{Device: 70, Inode: 80, MountID: 45, UniqueMountID: 145, Mode: unix.S_IFDIR | 0700, Magic: unix.OVERLAYFS_SUPER_MAGIC}}}
	intent, err := snapshot.NewQuotaNamespaceRootfsIntent(prepared, complete)
	if err != nil {
		t.Fatal(err)
	}
	metadata := snapshot.QuotaNamespaceRuntimeRootfs{SchemaVersion: 1, Intent: intent, Root: complete.Mount.Identity, Data: complete.Mount.Identity, MountInfo: row}
	metadata.Root.Mode = unix.S_IFDIR | 0755
	metadata.Data.Inode++
	metadata.Data.UID = 65532
	metadata.Data.GID = 65532
	binary.LittleEndian.PutUint32(metadata.RootAttributes[:4], 0x200)
	binary.LittleEndian.PutUint32(metadata.RootAttributes[12:16], 8192)
	metadata.DataAttributes = metadata.RootAttributes
	metadata, err = snapshot.SealQuotaNamespaceRuntimeRootfs(metadata, prepared, complete, prepared.Authority.Reservation)
	if err != nil {
		t.Fatal(err)
	}
	return session, prepared, complete, intent, metadata
}

// TestQuotaFixedRootfsPreparationFaults checks the real operation order and every
// effect/observation/Close boundary; no privileged syscall is invoked by tests.
func TestQuotaFixedRootfsPreparationFaults(t *testing.T) {
	scenarios := []string{"success", "wrong-session", "old-version", "existing", "absent-unknown", "propagation", "foreign-row", "open-root", "root-identity", "mkdir", "open-data", "chown", "data-chmod", "data-sync", "root-chmod", "root-sync", "attributes", "data-identity", "named-open", "named-identity", "named-close", "data-close", "root-close", "restore-close", "changed-session", "cancel-after-effect"}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			session, prepared, complete, intent, want := fixedRootfsFixture(t)
			failure := errors.New("metadata response unknown")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			makeFile := func(name string) *os.File {
				file, err := os.CreateTemp(t.TempDir(), name)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = file.Close() })
				return file
			}
			root, data, named := makeFile("root"), makeFile("data"), makeFile("named")
			rootChanged := false
			effects := []string{}
			closes := map[*os.File]int{}
			if scenario == "wrong-session" {
				session.observation.Root.Inode++
			}
			if scenario == "old-version" {
				prepared.SchemaVersion = 1
			}
			if scenario == "propagation" {
				session.before = strings.Replace(session.before, "/ / rw -", "/ / rw shared:2 -", 1)
			}
			if scenario == "foreign-row" {
				complete.Mount.MountInfo += "wrong"
			}
			if scenario == "restore-close" {
				session.rootClose = failure
			}
			ops := quotaNamespaceRootfsOps{open: func(_ int, path string) (*os.File, error) {
				if path == "/workspace" {
					if scenario == "open-root" {
						return nil, failure
					}
					return root, nil
				}
				if scenario == "named-open" {
					return nil, failure
				}
				return named, nil
			}, absent: func(*os.File) error {
				if scenario == "existing" {
					return nil
				}
				if scenario == "absent-unknown" {
					return failure
				}
				return unix.ENOENT
			}, openData: func(*os.File) (*os.File, error) {
				if scenario == "open-data" {
					return nil, failure
				}
				return data, nil
			}, identity: func(file *os.File) (snapshot.QuotaNamespaceFileIdentity, error) {
				if file == root {
					if scenario == "root-identity" {
						return snapshot.QuotaNamespaceFileIdentity{}, failure
					}
					if rootChanged {
						return want.Root, nil
					}
					return complete.Mount.Identity, nil
				}
				id := want.Data
				if scenario == "data-identity" && file == data || scenario == "named-identity" && file == named {
					id.Inode++
				}
				return id, nil
			}, attributes: func(*os.File) ([28]byte, error) {
				if scenario == "attributes" {
					return [28]byte{}, failure
				}
				return want.RootAttributes, nil
			}, mkdir: func(_ int, name string, mode uint32) error {
				effects = append(effects, "mkdir")
				if name != "data" || mode != 0700 {
					t.Fatal("nonfixed metadata effect")
				}
				if scenario == "mkdir" {
					return failure
				}
				return nil
			}, chown: func(fd, uid, gid int) error {
				effects = append(effects, "chown")
				if fd != int(data.Fd()) || uid != 65532 || gid != 65532 {
					t.Fatal("owner changed")
				}
				if scenario == "chown" {
					return failure
				}
				return nil
			}, chmod: func(fd int, mode uint32) error {
				kind := "data-chmod"
				if fd == int(root.Fd()) {
					kind = "root-chmod"
					rootChanged = true
					if mode != 0755 {
						t.Fatal("wrong root mode")
					}
				} else if mode != 0700 {
					t.Fatal("wrong data mode")
				}
				effects = append(effects, kind)
				if scenario == kind {
					return failure
				}
				return nil
			}, sync: func(file *os.File) error {
				kind := "data-sync"
				if file == root {
					kind = "root-sync"
				}
				effects = append(effects, kind)
				if scenario == kind {
					return failure
				}
				if kind == "root-sync" {
					if scenario == "changed-session" {
						session.observeFailure = true
					}
					if scenario == "cancel-after-effect" {
						cancel()
					}
				}
				return nil
			}, close: func(file *os.File) error {
				closes[file]++
				err := file.Close()
				if scenario == "root-close" && file == root || scenario == "data-close" && file == data || scenario == "named-close" && file == named {
					return errors.Join(err, failure)
				}
				return err
			}}
			got, err := prepareQuotaNamespaceFixedRootfs(ctx, session, prepared, complete, intent, ops)
			if scenario == "success" {
				if err != nil || got != want || strings.Join(effects, ",") != "mkdir,chown,data-chmod,data-sync,root-chmod,root-sync" {
					t.Fatal(got, effects, err)
				}
			} else if err == nil || got != (snapshot.QuotaNamespaceRuntimeRootfs{}) {
				t.Fatal("metadata unknown published readiness", got, err)
			}
			for _, count := range closes {
				if count != 1 {
					t.Fatal("owned descriptor close repeated")
				}
			}
			if scenario == "existing" || scenario == "absent-unknown" || scenario == "root-identity" || scenario == "wrong-session" || scenario == "old-version" || scenario == "propagation" || scenario == "foreign-row" {
				if len(effects) != 0 {
					t.Fatal("effects before predecessor verification", effects)
				}
			}
		})
	}
}
