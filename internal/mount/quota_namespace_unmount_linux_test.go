//go:build linux && amd64

package mount

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
)

// TestQuotaNamespaceNormalUnmount checks exact identity, no self-held target FD,
// plain umount flags, complete inventory, and post-effect Close/restore failures.
func TestQuotaNamespaceNormalUnmount(t *testing.T) {
	for _, scenario := range []string{"success", "old-v1", "wrong-root", "absent", "descendant", "propagation", "row-replaced", "unique-id", "pre-close", "busy", "response-lost", "other-mount-change", "bare-replaced", "bare-close", "restore-close"} {
		t.Run(scenario, func(t *testing.T) {
			failure := errors.New("injected unmount uncertainty")
			root := isolation.MountRootIdentity{Device: 8, Inode: 2, MountID: 1}
			ns := isolation.MountNamespaceIdentity{Device: 3, Inode: 99}
			bare := snapshot.QuotaNamespaceFileIdentity{Device: 8, Inode: 9, MountID: 1, UniqueMountID: 101, Mode: unix.S_IFDIR | 0700, Magic: unix.EXT4_SUPER_MAGIC}
			overlay := bare
			overlay.Device = 40
			overlay.MountID = 41
			overlay.UniqueMountID = 141
			overlay.Magic = unix.OVERLAYFS_SUPER_MAGIC
			row := "41 1 0:40 / /target rw,nosuid,nodev - overlay overlay rw,lowerdir=/proc/thread-self/fd/10,upperdir=/proc/thread-self/fd/11,workdir=/proc/thread-self/fd/12"
			base := "1 2 0:8 / / rw - ext4 /dev/root rw\n"
			session := &fakeQuotaMountSession{observation: isolation.BorrowedMountObservation{Namespace: ns, Root: root, ThreadID: 42}, before: base + row + "\n", after: base}
			prepared := snapshot.QuotaNamespaceExposure{SchemaVersion: 2, Checksum: "prepared", Borrowed: &snapshot.QuotaNamespaceBorrowedSources{}, Owner: snapshot.QuotaNamespaceOwnerOriginal{Namespace: ns, Root: root}, Target: "/target", BareTarget: bare}
			complete := snapshot.QuotaNamespaceCompletion{SchemaVersion: 1, PreparedSHA256: "prepared", Checksum: "complete", Mount: snapshot.QuotaNamespaceMount{Target: "/target", Identity: overlay, MountInfo: row}}
			switch scenario {
			case "old-v1":
				prepared.SchemaVersion = 1
			case "wrong-root":
				session.observation.Root.Inode++
			case "absent":
				session.before = base
			case "descendant":
				session.before += "42 41 0:44 / /target/child rw - tmpfs none rw\n"
			case "propagation":
				session.before = strings.Replace(session.before, "/ / rw -", "/ / rw shared:2 -", 1)
			case "row-replaced":
				complete.Mount.MountInfo += "foreign"
			case "restore-close":
				session.rootClose = failure
			}
			calls := 0
			closed := 0
			opened := 0
			var files []*os.File
			ops := quotaNamespaceUnmountOps{
				open: func(int, string) (*os.File, error) {
					file, err := os.CreateTemp(t.TempDir(), "unmount-")
					if err == nil {
						files = append(files, file)
						opened++
					}
					return file, err
				},
				identity: func(file *os.File) (snapshot.QuotaNamespaceFileIdentity, error) {
					if _, err := file.Stat(); err != nil {
						return snapshot.QuotaNamespaceFileIdentity{}, err
					}
					if !session.mounted {
						id := overlay
						if scenario == "unique-id" {
							id.UniqueMountID++
						}
						return id, nil
					}
					id := bare
					if scenario == "bare-replaced" {
						id.Inode++
					}
					return id, nil
				},
				close: func(file *os.File) error {
					closed++
					err := file.Close()
					if scenario == "pre-close" && calls == 0 || scenario == "bare-close" && calls > 0 {
						return errors.Join(err, failure)
					}
					return err
				},
				unmount: func(path string, flags int) error {
					calls++
					if path != "/target" || flags != 0 || closed != opened {
						t.Fatal("unmount flags/path or retained self reference")
					}
					if scenario == "busy" {
						return unix.EBUSY
					}
					session.mounted = true
					if scenario == "other-mount-change" {
						session.after += "50 1 0:50 / /foreign rw - tmpfs none rw\n"
					}
					if scenario == "response-lost" {
						return failure
					}
					return nil
				},
			}
			result, err := unmountQuotaNamespace(context.Background(), session, prepared, complete, ops)
			for _, file := range files {
				if _, e := file.Stat(); e == nil {
					t.Fatal("unclosed temporary target")
				}
			}
			if scenario == "success" {
				if err != nil || calls != 1 || result.Bare != bare || result.Before != base+row+"\n" || result.After != base {
					t.Fatal(result, calls, err)
				}
				return
			}
			if err == nil || result != (QuotaNamespaceUnmount{}) {
				t.Fatalf("uncertain unmount passed: %#v %v", result, err)
			}
			if calls > 1 {
				t.Fatal("normal unmount retried")
			}
			if scenario == "pre-close" || scenario == "unique-id" {
				if calls != 0 {
					t.Fatal("effect followed unresolved original")
				}
			}
		})
	}
}
