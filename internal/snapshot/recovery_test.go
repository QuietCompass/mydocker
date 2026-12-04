package snapshot

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

// recoveryTree records ordinary fixture bytes, identities and permissions to
// detect any discovery mutation without treating atime as durable metadata.
func recoveryTree(t *testing.T, root string) map[string]string {
	t.Helper()
	result := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		stat := info.Sys().(*syscall.Stat_t)
		var payload []byte
		if info.Mode().IsRegular() {
			payload, err = os.ReadFile(path)
			if err != nil {
				return err
			}
		}
		result[path] = fmt.Sprintf("%d:%d:%d:%d:%d:%x", stat.Dev, stat.Ino, stat.Mode, stat.Uid, stat.Gid, sha256.Sum256(payload))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// TestSnapshotDiscoveryPreservesCompleteInventory proves repeated discovery
// performs no sync, publish or deletion while ordinary recovery still cleans
// the original owner-proven legacy staging and retains published workload data.
func TestSnapshotDiscoveryPreservesCompleteInventory(t *testing.T) {
	s, _, root := newTestSnapshotter(t)
	published := prepareTestSnapshot(t, s)
	staging := createRecoverableStaging(t, s, "recovery-original")
	if err := os.WriteFile(filepath.Join(published.UpperDir, "payload"), []byte("retained data"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := recoveryTree(t, root)
	synchronize := s.syncDirectoryFn
	s.syncDirectoryFn = func(string) error { t.Fatal("discovery attempted sync"); return nil }
	s.publishFn = func(string, string) error { t.Fatal("discovery attempted publication"); return nil }
	for i := 0; i < 2; i++ {
		report, err := s.Discover(context.Background())
		if err != nil || report.RemovedStaging != 0 || report.SkippedStaging != 0 || report.VerifiedSnapshots != 1 {
			t.Fatalf("discovery: %+v %v", report, err)
		}
		if !reflect.DeepEqual(before, recoveryTree(t, root)) {
			t.Fatal("discovery changed original tree")
		}
	}
	s.syncDirectoryFn = synchronize
	report, err := s.Recover(context.Background())
	if err != nil || report.RemovedStaging != 1 {
		t.Fatalf("recover: %+v %v", report, err)
	}
	if _, err := os.Lstat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original staging remains: %v", err)
	}
	if _, err := s.Get(context.Background(), published.Key); err != nil {
		t.Fatal(err)
	}
}

// TestSnapshotRecoveryRejectsMixedUnknownGraph proves an unrelated valid stage
// survives every malformed sibling or published record, regardless of scan order.
func TestSnapshotRecoveryRejectsMixedUnknownGraph(t *testing.T) {
	for _, problem := range []string{"staging-name", "staging-owner", "published-owner", "published-mode", "parent-chain"} {
		t.Run(problem, func(t *testing.T) {
			s, chains, root := newTestSnapshotter(t)
			published := prepareTestSnapshot(t, s)
			createRecoverableStaging(t, s, "original-good")
			switch problem {
			case "staging-name":
				if err := os.Mkdir(filepath.Join(s.stagingRoot, "z-foreign"), 0o700); err != nil {
					t.Fatal(err)
				}
			case "staging-owner":
				bad := createRecoverableStaging(t, s, "damaged")
				if err := os.WriteFile(filepath.Join(bad, "owner.json"), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "published-owner":
				if err := os.Remove(filepath.Join(filepath.Dir(published.UpperDir), "owner.json")); err != nil {
					t.Fatal(err)
				}
			case "published-mode":
				if err := os.Chmod(published.UpperDir, 0o700); err != nil {
					t.Fatal(err)
				}
			case "parent-chain":
				chains.verifyErr = errors.New("lost immutable parent")
			}
			before := recoveryTree(t, root)
			s.syncDirectoryFn = func(string) error { t.Fatal("unknown graph attempted sync"); return nil }
			for _, operation := range []func(context.Context) (RecoverReport, error){s.Discover, s.Recover} {
				report, err := operation(context.Background())
				if err == nil || report.RemovedStaging != 0 {
					t.Fatalf("accepted mixed graph: %+v %v", report, err)
				}
				if !reflect.DeepEqual(before, recoveryTree(t, root)) {
					t.Fatal("unknown graph changed before complete validation")
				}
			}
		})
	}
}

// recoveryHookChains injects a deterministic change after an actual immutable
// parent verification, outside the snapshotter's managed filesystem methods.
type recoveryHookChains struct {
	ChainStore
	verifyCalls int
	afterVerify func(int)
}

// Verify preserves parent validation then exercises the late observation window.
func (chains *recoveryHookChains) Verify(ctx context.Context, id string) error {
	if err := chains.ChainStore.Verify(ctx, id); err != nil {
		return err
	}
	chains.verifyCalls++
	chains.afterVerify(chains.verifyCalls)
	return nil
}

// TestSnapshotRecoveryRejectsLateStageMutation replaces an already observed
// empty leaf or writes into it during published validation of the final scan;
// cleanup must recheck the selected stage and retain the injected object.
func TestSnapshotRecoveryRejectsLateStageMutation(t *testing.T) {
	for _, change := range []string{"replace", "write"} {
		t.Run(change, func(t *testing.T) {
			s, chains, _ := newTestSnapshotter(t)
			prepareTestSnapshot(t, s)
			stage := createRecoverableStaging(t, s, "original")
			upper := filepath.Join(stage, "upper")
			if err := os.Mkdir(upper, 0o700); err != nil {
				t.Fatal(err)
			}
			s.chains = &recoveryHookChains{ChainStore: chains, afterVerify: func(n int) {
				if n != 2 {
					return
				}
				if change == "replace" {
					if err := os.Rename(upper, filepath.Join(t.TempDir(), "original-upper")); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(upper, 0o700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(filepath.Join(upper, "foreign"), []byte("retain"), 0o600); err != nil {
					t.Fatal(err)
				}
			}}
			report, err := s.Recover(context.Background())
			if !errors.Is(err, ErrUnsafeStaging) || report.RemovedStaging != 0 {
				t.Fatalf("late mutation: %+v %v", report, err)
			}
			if _, err := os.Lstat(upper); err != nil {
				t.Fatalf("changed object removed: %v", err)
			}
		})
	}
}

// TestSnapshotRecoveryStopsAfterNewUnknownSibling proves a change during the
// first cleanup's sync prevents all later deletions and is not reported as success.
func TestSnapshotRecoveryStopsAfterNewUnknownSibling(t *testing.T) {
	s, _, _ := newTestSnapshotter(t)
	first := createRecoverableStaging(t, s, "one")
	second := createRecoverableStaging(t, s, "two")
	syncCalls := 0
	s.syncDirectoryFn = func(path string) error {
		syncCalls++
		if syncCalls == 1 {
			return os.Mkdir(filepath.Join(s.stagingRoot, "new-unknown"), 0o700)
		}
		return syncDirectory(path)
	}
	report, err := s.Recover(context.Background())
	if !errors.Is(err, ErrUnsafeStaging) || report.RemovedStaging != 1 {
		t.Fatalf("partial recovery: %+v %v", report, err)
	}
	remaining := 0
	for _, path := range []string{first, second} {
		if _, err := os.Lstat(path); err == nil {
			remaining++
		}
	}
	if remaining != 1 {
		t.Fatalf("remaining original stages: %d", remaining)
	}
}

// TestSnapshotRecoveryCancellationAndOverflow preserves complete fixtures when
// canceled and ensures bounded enumeration rejects an extra entry explicitly.
func TestSnapshotRecoveryCancellationAndOverflow(t *testing.T) {
	s, _, root := newTestSnapshotter(t)
	createRecoverableStaging(t, s, "retained")
	before := recoveryTree(t, root)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, operation := range []func(context.Context) (RecoverReport, error){s.Discover, s.Recover} {
		if report, err := operation(ctx); !errors.Is(err, context.Canceled) || report.RemovedStaging != 0 {
			t.Fatalf("canceled: %+v %v", report, err)
		}
	}
	if !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatal("cancellation changed tree")
	}
	for _, name := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(s.snapshotsRoot, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := recoveryDirectoryNames(s.snapshotsRoot, 1, nil); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("overflow: %v", err)
	}
}
