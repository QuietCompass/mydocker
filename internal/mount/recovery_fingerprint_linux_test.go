//go:build linux

package mount

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestMountRecoveryFingerprintBindsOriginalInventory distinguishes original
// control inodes/raw bytes and valid new names while preserving mutable workload
// data and unrelated host mounts. All host effects are injected ordinary tests.
func TestMountRecoveryFingerprintBindsOriginalInventory(t *testing.T) {
	for _, change := range []string{"none", "intent-inode", "intent-whitespace", "target-inode", "new-valid-intent", "unrelated-mount", "workload-data"} {
		t.Run(change, func(t *testing.T) {
			host := newFakeHost()
			manager, root := testManager(t, host)
			spec := testOverlaySpec(t)
			if _, err := manager.MountRootfs(context.Background(), testOwner(t, "fingerprint"), "target", spec); err != nil {
				t.Fatal(err)
			}
			first, err := manager.RecoveryFingerprint(context.Background())
			if err != nil || len(first) != 64 {
				t.Fatalf("first fingerprint = %q %v", first, err)
			}
			mountCalls := 1
			path := filepath.Join(root, "intents", "target.json")
			switch change {
			case "intent-inode":
				replaceMountFingerprintFile(t, path)
			case "intent-whitespace":
				payload, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, append(payload, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			case "target-inode":
				path = manager.targetPath("target")
				if err := os.Rename(path, filepath.Join(t.TempDir(), "original-target")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "new-valid-intent":
				if _, err := manager.MountRootfs(context.Background(), testOwner(t, "additional"), "target-two", testOverlaySpec(t)); err != nil {
					t.Fatal(err)
				}
				mountCalls++
			case "unrelated-mount":
				host.mounts[root+"-unrelated"] = fakeMount{identity: MountIdentity{MountID: 900, DeviceMinor: 900}, filesystemType: "tmpfs", source: "tmpfs", mountOptions: "rw", superOptions: "rw"}
			case "workload-data":
				for _, dir := range []string{manager.targetPath("target"), spec.UpperDir} {
					if err := os.WriteFile(filepath.Join(dir, "workload-output"), []byte("ordinary mutable data"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			before := recoveryTree(t, root)
			second, err := manager.RecoveryFingerprint(context.Background())
			unchanged := change == "none" || change == "unrelated-mount" || change == "workload-data"
			if err != nil || (first == second) != unchanged {
				t.Fatalf("original=%q current=%q error=%v", first, second, err)
			}
			third, err := manager.RecoveryFingerprint(context.Background())
			if err != nil || second != third {
				t.Fatalf("unstable fingerprint: %q %q %v", second, third, err)
			}
			recoveryNoMutation(t, manager, host, before, mountCalls, 0)
			if got := openManagerFDs(t, root); got != 3 {
				t.Fatalf("fingerprint retained %d FDs, want original 3", got)
			}
		})
	}
}

// replaceMountFingerprintFile leaves the old inode alive outside managed storage
// while publishing identical bytes at a new inode through ordinary file calls.
func replaceMountFingerprintFile(t *testing.T, path string) {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(t.TempDir(), "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestMountRecoveryFingerprintRejectsUnknown never returns partial authority for
// foreign control names, nonregular intents, orphan targets or unproven mounts.
func TestMountRecoveryFingerprintRejectsUnknown(t *testing.T) {
	for _, change := range []string{"root", "intent-name", "intent-fifo", "orphan-target", "nested-mount", "semantic-intent"} {
		t.Run(change, func(t *testing.T) {
			host := newFakeHost()
			manager, root := testManager(t, host)
			if _, err := manager.MountRootfs(context.Background(), testOwner(t, "unknown"), "target", testOverlaySpec(t)); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "foreign")
			var err error
			switch change {
			case "intent-name":
				path = filepath.Join(root, "intents", "foreign")
			case "intent-fifo":
				path = filepath.Join(root, "intents", "fifo.json")
				err = unix.Mkfifo(path, 0600)
			case "orphan-target":
				err = os.Mkdir(filepath.Join(root, "targets", "orphan"), 0700)
			case "nested-mount":
				host.mounts[filepath.Join(root, "targets", "target", "nested")] = fakeMount{identity: MountIdentity{MountID: 900, DeviceMinor: 900}, filesystemType: "tmpfs", source: "tmpfs", mountOptions: "rw", superOptions: "rw"}
			case "semantic-intent":
				path = filepath.Join(root, "intents", "target.json")
			}
			if change == "root" || change == "intent-name" || change == "semantic-intent" {
				err = os.WriteFile(path, []byte("unknown"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := recoveryTree(t, root)
			if got, err := manager.RecoveryFingerprint(context.Background()); got != "" || err == nil {
				t.Fatalf("unknown graph accepted: %q %v", got, err)
			}
			recoveryNoMutation(t, manager, host, before, 1, 0)
			if openManagerFDs(t, root) != 3 {
				t.Fatal("unknown rejection leaked a reader")
			}
		})
	}
}

// fingerprintReadHost injects a single filesystem replacement at a mountinfo
// observation boundary without exposing a mutation hook in production code.
type fingerprintReadHost struct {
	*fakeHost
	reads   int
	trigger int
	hook    func()
}

// ReadMountInfo runs the requested one-shot read-boundary event before returning
// normal deterministic mount evidence; it performs no real mount syscall.
func (host *fingerprintReadHost) ReadMountInfo(ctx context.Context) ([]byte, error) {
	host.reads++
	if host.reads == host.trigger && host.hook != nil {
		host.hook()
	}
	return host.fakeHost.ReadMountInfo(ctx)
}

// TestMountRecoveryFingerprintRejectsChangeWithinAndBetweenRounds proves raw
// identity survives semantic validation and also the second complete observation.
func TestMountRecoveryFingerprintRejectsChangeWithinAndBetweenRounds(t *testing.T) {
	for _, boundary := range []string{"within-round", "between-rounds"} {
		t.Run(boundary, func(t *testing.T) {
			host := &fingerprintReadHost{fakeHost: newFakeHost()}
			manager, root := testManager(t, host)
			if _, err := manager.MountRootfs(context.Background(), testOwner(t, "rounds"), "target", testOverlaySpec(t)); err != nil {
				t.Fatal(err)
			}
			host.reads = 0
			if _, err := manager.recoveryFingerprintLocked(context.Background()); err != nil {
				t.Fatal(err)
			}
			host.trigger = host.reads + 1
			if boundary == "within-round" {
				host.trigger = host.reads
			}
			host.reads = 0
			host.hook = func() {
				replaceMountFingerprintFile(t, filepath.Join(root, "intents", "target.json"))
			}
			if got, err := manager.RecoveryFingerprint(context.Background()); got != "" || !errors.Is(err, ErrUnknownMount) {
				t.Fatalf("read-boundary replacement accepted: %q %v", got, err)
			}
			if openManagerFDs(t, root) != 3 {
				t.Fatal("round mismatch leaked a reader")
			}
		})
	}
}
