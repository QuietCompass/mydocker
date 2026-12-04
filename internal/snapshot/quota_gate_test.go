//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// quotaGateRoot makes an existing exact-private directory; the gate itself must
// never create this root or a persistent lockfile as a side effect of opening.
func quotaGateRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

// quotaGateEntries observes the complete ordinary directory inventory so failed
// admission can be checked for effects rather than only its returned error.
func quotaGateEntries(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// TestQuotaGateCompetingInstancesUseOriginalInode verifies real flock exclusion
// before initialization and through a renamed alias of the same original inode.
func TestQuotaGateCompetingInstancesUseOriginalInode(t *testing.T) {
	parent := quotaGateRoot(t)
	root := filepath.Join(parent, "original")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := openQuotaCreatorGate(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.close() })
	if names := quotaGateEntries(t, root); len(names) != 0 {
		t.Fatalf("opening a gate changed root: %v", names)
	}
	second, err := openQuotaCreatorGate(root)
	if second != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("second creator: gate=%v error=%v", second, err)
	}
	if names := quotaGateEntries(t, root); len(names) != 0 {
		t.Fatalf("rejected creator changed root: %v", names)
	}
	alias := filepath.Join(parent, "renamed-original")
	if err := os.Rename(root, alias); err != nil {
		t.Fatal(err)
	}
	second, err = openQuotaCreatorGate(alias)
	if second != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("same-inode alias escaped flock: gate=%v error=%v", second, err)
	}
	if err := first.verify(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("original named identity disappeared: %v", err)
	}
}

// TestQuotaGateProcessExclusion exercises the kernel lock from another process;
// parent and child communicate only through the path and actual directory lock.
func TestQuotaGateProcessExclusion(t *testing.T) {
	if root := os.Getenv("MYDOCKER_QUOTA_GATE_CHILD_ROOT"); root != "" {
		gate, err := openQuotaCreatorGate(root)
		if gate != nil || !errors.Is(err, ErrConflict) {
			if gate != nil {
				_ = gate.close()
			}
			t.Fatalf("subprocess acquired live creator root: %v", err)
		}
		return
	}
	root := quotaGateRoot(t)
	gate, err := openQuotaCreatorGate(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.close() })
	command := exec.Command(os.Args[0], "-test.run=^TestQuotaGateProcessExclusion$")
	command.Env = append(os.Environ(), "MYDOCKER_QUOTA_GATE_CHILD_ROOT="+root)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("flock child failed: %v\n%s", err, output)
	}
	if names := quotaGateEntries(t, root); len(names) != 0 {
		t.Fatalf("subprocess changed private root: %v", names)
	}
}

// TestQuotaGateRejectsUnsafeRootsWithoutEffects covers missing roots, unsafe
// permissions, non-directory objects and symlinks at every traversed boundary.
func TestQuotaGateRejectsUnsafeRootsWithoutEffects(t *testing.T) {
	for _, scenario := range []string{"missing", "file", "mode", "symlink-root", "symlink-ancestor", "unclean", "relative", "filesystem-root"} {
		t.Run(scenario, func(t *testing.T) {
			parent := quotaGateRoot(t)
			realRoot := filepath.Join(parent, "root")
			if err := os.Mkdir(realRoot, 0o700); err != nil {
				t.Fatal(err)
			}
			root := realRoot
			switch scenario {
			case "missing":
				root = filepath.Join(parent, "missing")
			case "file":
				root = filepath.Join(parent, "file")
				if err := os.WriteFile(root, []byte("retained"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(root, 0o755); err != nil {
					t.Fatal(err)
				}
			case "symlink-root":
				root = filepath.Join(parent, "link")
				if err := os.Symlink(realRoot, root); err != nil {
					t.Fatal(err)
				}
			case "symlink-ancestor":
				alias := filepath.Join(parent, "alias")
				if err := os.Symlink(parent, alias); err != nil {
					t.Fatal(err)
				}
				root = filepath.Join(alias, "root")
			case "unclean":
				root += "/."
			case "relative":
				root = "relative-quota-root"
			case "filesystem-root":
				root = "/"
			}
			before := quotaGateEntries(t, parent)
			gate, err := openQuotaCreatorGate(root)
			if gate != nil || err == nil {
				if gate != nil {
					_ = gate.close()
				}
				t.Fatalf("unsafe root accepted: gate=%v err=%v", gate, err)
			}
			if after := quotaGateEntries(t, parent); !reflect.DeepEqual(before, after) {
				t.Fatalf("failed open changed parent: before=%v after=%v", before, after)
			}
			if entries := quotaGateEntries(t, realRoot); len(entries) != 0 {
				t.Fatalf("failed gate open initialized children: %v", entries)
			}
		})
	}
}

// TestQuotaGateReplacementPermanentlyFencesCreator proves restoring an original
// path after observed replacement does not revive the old creator's authority.
func TestQuotaGateReplacementPermanentlyFencesCreator(t *testing.T) {
	parent := quotaGateRoot(t)
	root := filepath.Join(parent, "root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	gate, err := openQuotaCreatorGate(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.close() })
	original := filepath.Join(parent, "retained")
	if err := os.Rename(root, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := gate.initializeLayout(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("replacement reached mutation: %v", err)
	}
	for _, path := range []string{root, original} {
		if names := quotaGateEntries(t, path); len(names) != 0 {
			t.Fatalf("replacement failure changed %s: %v", path, names)
		}
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(original, root); err != nil {
		t.Fatal(err)
	}
	if err := gate.verify(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("restored name revived failed gate: %v", err)
	}
}

// TestQuotaGateLayoutUsesOnlyFixedPrivateDirectories verifies actual directory
// initialization and exact replay, with no persistent lockfile or mode repair.
func TestQuotaGateLayoutUsesOnlyFixedPrivateDirectories(t *testing.T) {
	root := quotaGateRoot(t)
	gate, err := openQuotaCreatorGate(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.close() })
	if err := gate.initializeLayout(); err != nil {
		t.Fatal(err)
	}
	want := []string{".intents", ".staging", "snapshots"}
	if names := quotaGateEntries(t, root); !reflect.DeepEqual(names, want) {
		t.Fatalf("unexpected initialized layout: %v", names)
	}
	originals := make(map[string]os.FileInfo)
	for _, name := range want {
		info, err := os.Lstat(filepath.Join(root, name))
		if err != nil || info == nil || info.Mode() != os.ModeDir|0o700 {
			t.Fatalf("unsafe fixed directory %s: %v %v", name, info, err)
		}
		originals[name] = info
	}
	if err := gate.initializeLayout(); err != nil {
		t.Fatal(err)
	}
	for _, name := range want {
		info, err := os.Lstat(filepath.Join(root, name))
		if err != nil || !os.SameFile(originals[name], info) {
			t.Fatalf("replay replaced %s: %v", name, err)
		}
	}
	if err := os.Chmod(filepath.Join(root, ".staging"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := gate.initializeLayout(); err == nil {
		t.Fatal("unsafe existing directory was accepted")
	}
	info, err := os.Stat(filepath.Join(root, ".staging"))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("unsafe mode was silently repaired: %v %v", info, err)
	}
}

// TestQuotaGateCloseCannotReleaseAnotherInstance covers ordinary and anomalous
// descriptor closure, permanent local fencing, and idempotent Close replay.
func TestQuotaGateCloseCannotReleaseAnotherInstance(t *testing.T) {
	for _, externallyClosed := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "already-closed"}[externallyClosed], func(t *testing.T) {
			root := quotaGateRoot(t)
			first, err := openQuotaCreatorGate(root)
			if err != nil {
				t.Fatal(err)
			}
			if externallyClosed {
				if err := first.file.Close(); err != nil {
					t.Fatal(err)
				}
				if err := first.verify(); err == nil {
					t.Fatal("closed root descriptor retained authority")
				}
			}
			closeErr := first.close()
			if externallyClosed != (closeErr != nil) {
				t.Fatalf("unexpected initial Close error: %v", closeErr)
			}
			second, err := openQuotaCreatorGate(root)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = second.close() })
			if again := first.close(); again != closeErr {
				t.Fatalf("Close replay changed original result: first=%v again=%v", closeErr, again)
			}
			if err := first.initializeLayout(); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("closed instance mutated: %v", err)
			}
			third, err := openQuotaCreatorGate(root)
			if third != nil || !errors.Is(err, ErrConflict) {
				t.Fatalf("old Close released replacement owner's lock: %v", err)
			}
		})
	}
}

// quotaGateBorrowedManager exposes a Close method solely to detect accidental
// ownership transfer; the creator must only borrow this allocator interface.
type quotaGateBorrowedManager struct {
	*quotaCreatorManager
	closeCalls int
}

// Close records an ownership violation if the snapshot creator calls it.
func (manager *quotaGateBorrowedManager) Close() error {
	manager.closeCalls++
	return nil
}

// TestQuotaGateSnapshotterCloseBorrowsManager verifies public construction uses
// the actual gate, Close is serialized with lifecycle use, and the caller's
// manager remains available when the same root is opened by its next creator.
func TestQuotaGateSnapshotterCloseBorrowsManager(t *testing.T) {
	fixture := newQuotaCreatorFixture(t)
	root := quotaGateRoot(t)
	manager := &quotaGateBorrowedManager{quotaCreatorManager: fixture.manager}
	snapshotter, err := NewFileSnapshotterWithQuota(root, fixture.snapshotter.chains, manager)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snapshotter.Close() })
	before := quotaGateEntries(t, root)
	competing, err := NewFileSnapshotterWithQuota(root, fixture.snapshotter.chains, manager)
	if competing != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("public second creator accepted: %v", err)
	}
	if after := quotaGateEntries(t, root); !reflect.DeepEqual(before, after) {
		t.Fatalf("competing constructor mutated root: %v -> %v", before, after)
	}
	snapshotter.lifecycle.Lock()
	locked := true
	defer func() {
		if locked {
			snapshotter.lifecycle.Unlock()
		}
	}()
	started := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		close(started)
		finished <- snapshotter.Close()
	}()
	<-started
	if err := snapshotter.verifyQuotaGate(); err != nil {
		t.Fatalf("Close crossed a live lifecycle lock: %v", err)
	}
	select {
	case err := <-finished:
		t.Fatalf("Close returned inside lifecycle operation: %v", err)
	default:
	}
	snapshotter.lifecycle.Unlock()
	locked = false
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotter.PrepareQuota(context.Background(), fixture.request); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed public creator accepted preparation: %v", err)
	}
	if manager.closeCalls != 0 {
		t.Fatalf("snapshot Close consumed borrowed manager %d times", manager.closeCalls)
	}
	if _, err := manager.InspectAllocation(context.Background(), fixture.request.Reservation); err != nil {
		t.Fatalf("borrowed manager became unavailable: %v", err)
	}
	reopened, err := NewFileSnapshotterWithQuota(root, fixture.snapshotter.chains, manager)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	var closers sync.WaitGroup
	for i := 0; i < 8; i++ {
		closers.Add(1)
		go func() {
			defer closers.Done()
			if err := snapshotter.Close(); err != nil {
				t.Errorf("concurrent repeated Close: %v", err)
			}
		}()
	}
	closers.Wait()
	if err := reopened.verifyQuotaGate(); err != nil {
		t.Fatalf("old repeated Close harmed new creator: %v", err)
	}
}

// TestQuotaGateConstructorFailureReleasesOnlyItsGate verifies public admission
// failures neither consume the borrowed allocator nor leak their real root lock,
// and symlink children are rejected without altering their external targets.
func TestQuotaGateConstructorFailureReleasesOnlyItsGate(t *testing.T) {
	fixture := newQuotaCreatorFixture(t)
	manager := &quotaGateBorrowedManager{quotaCreatorManager: fixture.manager}
	for _, scenario := range []string{"manager", "chains", "managed-symlink"} {
		t.Run(scenario, func(t *testing.T) {
			root := quotaGateRoot(t)
			chains := fixture.snapshotter.chains
			var borrowed QuotaManager = manager
			outside := quotaGateRoot(t)
			switch scenario {
			case "manager":
				borrowed = nil
			case "chains":
				chains = nil
			case "managed-symlink":
				if err := os.Symlink(outside, filepath.Join(root, "snapshots")); err != nil {
					t.Fatal(err)
				}
			}
			snapshotter, err := NewFileSnapshotterWithQuota(root, chains, borrowed)
			if snapshotter != nil || err == nil {
				if snapshotter != nil {
					_ = snapshotter.Close()
				}
				t.Fatalf("invalid quota construction succeeded: %v", err)
			}
			if manager.closeCalls != 0 {
				t.Fatalf("failed construction closed borrowed manager: %d", manager.closeCalls)
			}
			if names := quotaGateEntries(t, outside); len(names) != 0 {
				t.Fatalf("symlink target changed: %v", names)
			}
			if scenario == "managed-symlink" {
				if err := os.Remove(filepath.Join(root, "snapshots")); err != nil {
					t.Fatal(err)
				}
			} else if names := quotaGateEntries(t, root); len(names) != 0 {
				t.Fatalf("missing dependency caused initialization: %v", names)
			}
			reopened, err := NewFileSnapshotterWithQuota(root, fixture.snapshotter.chains, manager)
			if err != nil {
				t.Fatalf("failed constructor retained root flock: %v", err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
