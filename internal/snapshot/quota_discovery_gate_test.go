//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

// TestQuotaDiscoveryGateSerializesReadersAndCreator exercises actual directory
// flock admission in both directions and keeps a second reader's lock alive
// when the first reader and its copied handle close.
func TestQuotaDiscoveryGateSerializesReadersAndCreator(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	ctx := context.Background()
	if _, err := f.snapshotter.PrepareQuota(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(f.snapshotter.intentRoot)
	before := recoveryTree(t, root)
	observations := 0
	f.manager.observe = func(string) { observations++ }
	reader, err := DiscoverSnapshotStore(ctx, root, f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
	if reader != nil {
		_ = reader.Close()
	}
	if reader != nil || !errors.Is(err, ErrConflict) || observations != 0 || !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatalf("live creator did not exclude independent data observation: reader=%v err=%v observations=%d", reader, err, observations)
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	first, err := DiscoverSnapshotStore(ctx, root, f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	second, err := DiscoverSnapshotStore(ctx, root, f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	copy := *first
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	creator, err := NewFileSnapshotterWithQuota(root, f.snapshotter.chains, f.manager)
	if creator != nil {
		_ = creator.Close()
	}
	if creator != nil || !errors.Is(err, ErrConflict) || !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatalf("closing one reader released a different reader's gate: creator=%v err=%v", creator, err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	creator, err = NewFileSnapshotterWithQuota(root, f.snapshotter.chains, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = creator.Close() })
	if err := copy.Close(); err != nil {
		t.Fatal(err)
	}
	competing, err := NewFileSnapshotterWithQuota(root, f.snapshotter.chains, f.manager)
	if competing != nil {
		_ = competing.Close()
	}
	if competing != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("old reader copy released the new creator's descriptor: %v", err)
	}
	if _, err := creator.InspectQuota(ctx, f.request); err != nil {
		t.Fatalf("reader close damaged the original borrowed allocator: %v", err)
	}
}

// TestQuotaDiscoveryGateProcessExclusion proves SH/EX exclusion uses the kernel
// root inode across processes rather than an in-process registry or object lock.
func TestQuotaDiscoveryGateProcessExclusion(t *testing.T) {
	if root := os.Getenv("MYDOCKER_SNAPSHOT_DISCOVERY_GATE_ROOT"); root != "" {
		chains := &fakeChainStore{}
		if os.Getenv("MYDOCKER_SNAPSHOT_DISCOVERY_GATE_ROLE") == "reader" {
			reader, err := DiscoverSnapshotStore(context.Background(), root, chains, nil)
			if reader != nil {
				_ = reader.Close()
			}
			if reader != nil || !errors.Is(err, ErrConflict) {
				t.Fatalf("subprocess reader entered an exclusive creator root: %v", err)
			}
		} else {
			creator, err := NewFileSnapshotterWithQuota(root, chains, &quotaCreatorManager{})
			if creator != nil {
				_ = creator.Close()
			}
			if creator != nil || !errors.Is(err, ErrConflict) {
				t.Fatalf("subprocess creator entered a shared discovery root: %v", err)
			}
		}
		return
	}
	for _, childRole := range []string{"reader", "creator"} {
		t.Run(childRole, func(t *testing.T) {
			_, chains, root := newTestSnapshotter(t)
			if childRole == "reader" {
				creator, err := NewFileSnapshotterWithQuota(root, chains, &quotaCreatorManager{})
				if err != nil {
					t.Fatal(err)
				}
				defer creator.Close()
			} else {
				reader, err := DiscoverSnapshotStore(context.Background(), root, chains, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer reader.Close()
			}
			before := recoveryTree(t, root)
			command := exec.Command(os.Args[0], "-test.run=^TestQuotaDiscoveryGateProcessExclusion$")
			command.Env = append(os.Environ(), "MYDOCKER_SNAPSHOT_DISCOVERY_GATE_ROOT="+root, "MYDOCKER_SNAPSHOT_DISCOVERY_GATE_ROLE="+childRole)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("subprocess exclusion failed: %v\n%s", err, output)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("rejected subprocess changed managed directory records")
			}
		})
	}
}

// TestQuotaDiscoveryGateKeepsRenamedOriginalLocked rejects drift from the
// retained root while an alias of that same inode remains locked until Close.
func TestQuotaDiscoveryGateKeepsRenamedOriginalLocked(t *testing.T) {
	_, chains, root := newTestSnapshotter(t)
	reader, err := DiscoverSnapshotStore(context.Background(), root, chains, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	alias := root + "-retained"
	if err := os.Rename(root, alias); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Rename(alias, root) })
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(root) })
	before := recoveryTree(t, alias)
	if report, err := reader.Discover(context.Background()); err == nil || report != (RecoverReport{}) {
		t.Fatalf("reader adopted a replacement root: %+v %v", report, err)
	}
	creator, err := NewFileSnapshotterWithQuota(alias, chains, &quotaCreatorManager{})
	if creator != nil {
		_ = creator.Close()
	}
	if creator != nil || !errors.Is(err, ErrConflict) || !reflect.DeepEqual(before, recoveryTree(t, alias)) {
		t.Fatalf("renamed original escaped its discovery lock: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	creator, err = NewFileSnapshotterWithQuota(alias, chains, &quotaCreatorManager{})
	if err != nil {
		t.Fatal(err)
	}
	if err := creator.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestQuotaDiscoveryGateFailedOpenReleasesOriginal checks partial construction
// closes the locked root even when a fixed child is missing; it creates no file.
func TestQuotaDiscoveryGateFailedOpenReleasesOriginal(t *testing.T) {
	_, chains, root := newTestSnapshotter(t)
	if err := os.Remove(filepath.Join(root, ".intents")); err != nil {
		t.Fatal(err)
	}
	before := recoveryTree(t, root)
	reader, err := DiscoverSnapshotStore(context.Background(), root, chains, nil)
	if reader != nil || err == nil || !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatalf("partial discovery changed managed layout: reader=%v err=%v", reader, err)
	}
	gate, err := openQuotaCreatorGate(root)
	if err != nil {
		t.Fatalf("failed discovery leaked its shared root lock: %v", err)
	}
	if err := gate.close(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatal("lock release created or modified managed records")
	}
}

// TestQuotaDiscoveryGateCloseWaitsForBorrowedDataFDs holds an actual observer
// callback inside a directory graph read and keeps creator admission blocked
// until that observation returns and all discovery-owned data FDs are closed.
func TestQuotaDiscoveryGateCloseWaitsForBorrowedDataFDs(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	ctx := context.Background()
	if _, err := f.snapshotter.PrepareQuota(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(f.snapshotter.intentRoot)
	reader, err := DiscoverSnapshotStore(ctx, root, f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	entered := make(chan struct{})
	release := make(chan struct{})
	blocked := false
	f.manager.observe = func(kind string) {
		if kind == "parent" && !blocked {
			blocked = true
			close(entered)
			<-release
		}
	}
	discovered := make(chan error, 1)
	go func() {
		_, err := reader.Discover(ctx)
		discovered <- err
	}()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- reader.Close() }()
	creator, admissionErr := NewFileSnapshotterWithQuota(root, f.snapshotter.chains, f.manager)
	if creator != nil {
		_ = creator.Close()
	}
	close(release)
	if err := <-discovered; err != nil {
		t.Fatal(err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if creator != nil || !errors.Is(admissionErr, ErrConflict) {
		t.Fatalf("Close released the root gate while data descriptors were borrowed: %v", admissionErr)
	}
	creator, err = NewFileSnapshotterWithQuota(root, f.snapshotter.chains, f.manager)
	if err != nil {
		t.Fatalf("completed observation and Close retained the old shared lock: %v", err)
	}
	if err := creator.Close(); err != nil {
		t.Fatal(err)
	}
}
