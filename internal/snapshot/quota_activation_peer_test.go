//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// quotaActivationPeerLock checks the actual original directory's flock through
// a separately opened file description, without creating or synchronizing files.
func quotaActivationPeerLock(t *testing.T, root string, blocked bool) {
	t.Helper()
	for _, mode := range []int{unix.LOCK_SH, unix.LOCK_EX} {
		file, err := os.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		err = unix.Flock(int(file.Fd()), mode|unix.LOCK_NB)
		closeErr := file.Close()
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		if blocked && !errors.Is(err, unix.EWOULDBLOCK) || !blocked && err != nil {
			t.Fatalf("actual root flock mode=%d blocked=%v: %v", mode, blocked, err)
		}
	}
}

// quotaActivationPeerFixture writes real private quota controls and born data
// directories, then closes the old creator before opening the startup observer.
// Only native ext4/quota observations and manager provenance are injected here;
// storagequota's own tests cover the concrete ManagerDiscovery provenance check.
func quotaActivationPeerFixture(t *testing.T) (*quotaCreatorFixture, *QuotaDiscovery, string) {
	t.Helper()
	f := newQuotaCreatorFixture(t)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(f.snapshotter.intentRoot)
	discovery, err := discoverQuotaSnapshotStore(context.Background(), root, f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = discovery.Close() })
	return f, discovery, root
}

// TestQuotaActivationPeerExclusiveHandoffSameFD proves activation transfers the
// original locked file description without reopening it; copied startup handles
// cannot release the active creator's flock or close its borrowed quota manager.
func TestQuotaActivationPeerExclusiveHandoffSameFD(t *testing.T) {
	f, discovery, root := quotaActivationPeerFixture(t)
	before := recoveryTree(t, root)
	limits, labels := f.manager.limitsCalls, f.manager.labelCalls
	originals := discovery.state.roots
	originalFD := originals[0].file.Fd()
	copyHandle := *discovery
	quotaActivationPeerLock(t, root, true)
	checks := 0
	active, err := discovery.activate(context.Background(), f.manager, func(context.Context) error {
		checks++
		if originals[0].file.Fd() != originalFD {
			t.Fatal("startup released the original FD during provenance validation")
		}
		quotaActivationPeerLock(t, root, true)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = active.Close() })
	if checks == 0 || active.quotaGate.file != originals[0].file || active.quotaGate.file.Fd() != originalFD {
		t.Fatal("activation did not transfer the original exclusive file description")
	}
	for i := 1; i < len(originals); i++ {
		if originals[i].file.Fd() != ^uintptr(0) {
			t.Fatal("startup retained an owned child descriptor after handoff")
		}
	}
	if err := errors.Join(discovery.Close(), copyHandle.Close()); err != nil {
		t.Fatal(err)
	}
	quotaActivationPeerLock(t, root, true)
	if _, err := active.InspectQuota(context.Background(), f.request); err != nil {
		t.Fatalf("old discovery Close damaged the active creator: %v", err)
	}
	if !reflect.DeepEqual(before, recoveryTree(t, root)) || f.manager.limitsCalls != limits || f.manager.labelCalls != labels {
		t.Fatal("discovery or activation changed original storage or quota")
	}
	if err := active.Close(); err != nil {
		t.Fatal(err)
	}
	if originals[0].file.Fd() != ^uintptr(0) {
		t.Fatal("active Close leaked its transferred original descriptor")
	}
	quotaActivationPeerLock(t, root, false)
	if _, err := f.manager.InspectAllocation(context.Background(), f.request.Reservation); err != nil {
		t.Fatalf("creator Close consumed the borrowed manager: %v", err)
	}
}

// TestQuotaActivationPeerMissingLayoutDoesNotInitialize verifies the exclusive
// startup opener refuses every missing fixed child and releases its acquired root
// lock, preserving all existing bytes and identities without constructor repair.
func TestQuotaActivationPeerMissingLayoutDoesNotInitialize(t *testing.T) {
	for _, child := range []string{"snapshots", ".staging", ".intents"} {
		t.Run(child, func(t *testing.T) {
			_, chains, root := newTestSnapshotter(t)
			if err := os.Remove(filepath.Join(root, child)); err != nil {
				t.Fatal(err)
			}
			before := recoveryTree(t, root)
			discovery, err := discoverQuotaSnapshotStore(context.Background(), root, chains, &quotaCreatorManager{})
			if discovery != nil {
				_ = discovery.Close()
			}
			if err == nil || discovery != nil || !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatalf("startup repaired missing fixed layout: child=%s err=%v", child, err)
			}
			quotaActivationPeerLock(t, root, false)
		})
	}
}

// TestQuotaActivationPeerFailureConsumesAllOriginalFDs verifies cancellation,
// missing manager, failed provenance and a lost child FD return no creator,
// consume all startup-owned handles, and leave the borrowed manager untouched.
func TestQuotaActivationPeerFailureConsumesAllOriginalFDs(t *testing.T) {
	for _, failure := range []string{"cancelled", "nil-context", "nil-manager", "typed-nil-manager", "nil-verifier", "provenance", "closed-child", "late-closed-child"} {
		t.Run(failure, func(t *testing.T) {
			f, discovery, root := quotaActivationPeerFixture(t)
			before := recoveryTree(t, root)
			originals := discovery.state.roots
			ctx := context.Background()
			var manager QuotaManager = f.manager
			verify := func(context.Context) error { return nil }
			switch failure {
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "nil-context":
				ctx = nil
			case "nil-manager":
				manager = nil
			case "typed-nil-manager":
				var absent *quotaCreatorManager
				manager = absent
			case "provenance":
				verify = func(context.Context) error { return errors.New("foreign original manager") }
			case "nil-verifier":
				verify = nil
			case "closed-child":
				if err := originals[2].file.Close(); err != nil {
					t.Fatal(err)
				}
			case "late-closed-child":
				checks := 0
				verify = func(context.Context) error {
					checks++
					if checks == 2 {
						return originals[2].file.Close()
					}
					return nil
				}
			}
			active, err := discovery.activate(ctx, manager, verify)
			if active != nil {
				_ = active.Close()
			}
			if err == nil || active != nil {
				t.Fatalf("failed startup returned an active creator: failure=%s err=%v", failure, err)
			}
			for _, original := range originals {
				if original.file.Fd() != ^uintptr(0) {
					t.Fatal("failed activation leaked an original descriptor")
				}
			}
			if report, err := discovery.Discover(context.Background()); !errors.Is(err, os.ErrClosed) || report != (RecoverReport{}) {
				t.Fatalf("failed activation left a reusable discovery: %+v %v", report, err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("rejected activation changed original storage")
			}
			quotaActivationPeerLock(t, root, false)
			if _, err := f.manager.InspectAllocation(context.Background(), f.request.Reservation); err != nil {
				t.Fatalf("failed activation damaged the borrowed manager: %v", err)
			}
		})
	}
}

// quotaActivationPeerReplaceControl preserves exact bytes and mode while
// replacing an actual immutable control inode; the displaced original is kept
// outside the managed roots so rejection can be checked without test cleanup.
func quotaActivationPeerReplaceControl(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "original-control")
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, original.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Stat(path)
	if err != nil || os.SameFile(original, replacement) {
		t.Fatalf("test did not replace the actual original inode: %v", err)
	}
	return backup
}

// TestQuotaActivationPeerFinalProvenanceCallbackCannotReplaceOriginal checks
// the last manager-origin callback cannot replace either a same-byte control or
// only the locked root while all managed children retain their original inodes.
func TestQuotaActivationPeerFinalProvenanceCallbackCannotReplaceOriginal(t *testing.T) {
	for _, change := range []string{"control-inode", "root-inode"} {
		t.Run(change, func(t *testing.T) {
			f, discovery, root := quotaActivationPeerFixture(t)
			originalFD := discovery.state.roots[0].file
			checks := 0
			var after map[string]string
			active, err := discovery.activate(context.Background(), f.manager, func(context.Context) error {
				checks++
				quotaActivationPeerLock(t, root, true)
				if checks == 2 {
					if change == "control-inode" {
						path := filepath.Join(f.snapshotter.intentRoot, snapshotDirectoryName(f.request.Key), "intent.json")
						quotaActivationPeerReplaceControl(t, path)
					} else {
						quotaGatePeerReplaceRoot(t, f.snapshotter)
					}
					after = recoveryTree(t, root)
				}
				return nil
			})
			if active != nil {
				_ = active.Close()
			}
			if checks != 2 || after == nil || err == nil || active != nil {
				t.Fatalf("final provenance callback escaped original identity: change=%s checks=%d active=%v err=%v", change, checks, active, err)
			}
			if originalFD.Fd() != ^uintptr(0) || !reflect.DeepEqual(after, recoveryTree(t, root)) {
				t.Fatal("failed activation leaked its lock or changed the displaced graph")
			}
		})
	}
}

// TestQuotaActivationPeerLateSemanticCallbackKeepsEarlierOriginal ensures the
// final allocator observation cannot replace a previously checked generic
// control and still transfer a creator with a refreshed, apparently valid graph.
func TestQuotaActivationPeerLateSemanticCallbackKeepsEarlierOriginal(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	var key string
	for i := 0; i < 1024; i++ {
		candidate := fmt.Sprintf("activation-peer-generic-%d", i)
		if snapshotDirectoryName(candidate) < snapshotDirectoryName(f.request.Key) {
			key = candidate
			break
		}
	}
	if key == "" {
		t.Fatal("fixture failed to order the earlier generic control")
	}
	control := stableRecoveryIntentFixture(t, f.snapshotter, key)
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(f.snapshotter.intentRoot)
	parents := 0
	f.manager.observe = func(kind string) {
		if kind == "parent" {
			parents++
		}
	}
	discovery, err := discoverQuotaSnapshotStore(context.Background(), root, f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = discovery.Close() })
	before := parents
	if _, err := (&Discovery{state: discovery.state}).Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	perCall := parents - before
	if perCall < 2 {
		t.Fatal("fixture did not exercise the semantic observation passes")
	}
	trigger := parents + perCall
	var after map[string]string
	var displaced string
	f.manager.observe = func(kind string) {
		if kind != "parent" {
			return
		}
		parents++
		if parents == trigger {
			displaced = quotaActivationPeerReplaceControl(t, filepath.Join(control.Directory, "intent.json"))
			after = recoveryTree(t, root)
		}
	}
	active, err := discovery.activate(context.Background(), f.manager, func(context.Context) error { return nil })
	if active != nil {
		_ = active.Close()
	}
	if displaced == "" || err == nil || active != nil {
		t.Fatalf("late semantic callback adopted a replaced original: displaced=%q active=%v err=%v", displaced, active, err)
	}
	if _, err := os.Stat(displaced); err != nil {
		t.Fatalf("activation removed the displaced original: %v", err)
	}
	if !reflect.DeepEqual(after, recoveryTree(t, root)) {
		t.Fatal("rejected late semantic callback changed storage")
	}
}

// TestQuotaActivationPeerCloseWaitsForSemanticBorrow retains the startup EX
// lock while activation is inside a real directory observer; concurrent Close
// must wait and then leave the successfully transferred creator's lock intact.
func TestQuotaActivationPeerCloseWaitsForSemanticBorrow(t *testing.T) {
	f, discovery, root := quotaActivationPeerFixture(t)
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
	type activationResult struct {
		active *FileSnapshotter
		err    error
	}
	activated := make(chan activationResult, 1)
	go func() {
		active, err := discovery.activate(context.Background(), f.manager, func(context.Context) error { return nil })
		activated <- activationResult{active, err}
	}()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- discovery.Close() }()
	quotaActivationPeerLock(t, root, true)
	close(release)
	result := <-activated
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if result.err != nil || result.active == nil {
		t.Fatalf("concurrent Close prevented the owned handoff: %v", result.err)
	}
	t.Cleanup(func() { _ = result.active.Close() })
	quotaActivationPeerLock(t, root, true)
	if _, err := result.active.InspectQuota(context.Background(), f.request); err != nil {
		t.Fatalf("Close consumed the transferred creator: %v", err)
	}
}
