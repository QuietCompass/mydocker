//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/storagequota"
)

// quotaGatePeerReplaceRoot preserves all managed child inodes and bytes while
// replacing only the flock-owning root. Child-only inventories cannot detect
// this fault; the retained creator authority must reject it independently.
func quotaGatePeerReplaceRoot(t *testing.T, snapshotter *FileSnapshotter) {
	t.Helper()
	root := filepath.Dir(snapshotter.intentRoot)
	retained := filepath.Join(t.TempDir(), "old-creator-root")
	if err := os.Rename(root, retained); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"snapshots", ".staging", ".intents"} {
		if err := os.Rename(filepath.Join(retained, name), filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestQuotaGatePeerGenericMutationRejectsLateRootReplacement exercises real
// public generic mutation paths on a quota-owned instance. A chain observer
// swaps the creator root after entry admission while preserving every child;
// no later sync or legacy staging deletion may use the lost creator authority.
func TestQuotaGatePeerGenericMutationRejectsLateRootReplacement(t *testing.T) {
	for _, action := range []string{"prepare-retry", "remove-absent", "cancel-absent", "recover-staging"} {
		t.Run(action, func(t *testing.T) {
			fixture := newQuotaCreatorFixture(t)
			s := fixture.snapshotter
			published := prepareTestSnapshot(t, s)
			staging := createRecoverableStaging(t, s, "peer-gate-original")
			trigger := 1
			if action == "prepare-retry" {
				trigger = 2
			}
			replaced := false
			s.chains = &recoveryHookChains{ChainStore: s.chains, afterVerify: func(calls int) {
				if calls == trigger {
					quotaGatePeerReplaceRoot(t, s)
					replaced = true
				}
			}}
			syncCalls := 0
			s.syncDirectoryFn = func(path string) error {
				syncCalls++
				return syncDirectory(path)
			}
			var err error
			switch action {
			case "prepare-retry":
				_, err = s.Prepare(context.Background(), published.Key, published.ParentChainID, published.AttemptID)
			case "remove-absent":
				err = s.Remove(context.Background(), "peer-absent", MountStateAbsent)
			case "cancel-absent":
				err = s.Cancel(context.Background(), "peer-absent", published.ParentChainID, published.AttemptID, MountStateAbsent)
			case "recover-staging":
				_, err = s.Recover(context.Background())
			}
			if !replaced {
				t.Fatal("late root fault was not reached")
			}
			_, stageErr := os.Lstat(staging)
			if err == nil || syncCalls != 0 || stageErr != nil {
				t.Fatalf("lost creator root authorized mutation: action=%s error=%v sync_calls=%d staging_error=%v", action, err, syncCalls, stageErr)
			}
		})
	}
}

// TestQuotaGatePeerQuotaCompletionRequiresOriginalRoot rejects a root swap in
// the final allocator parent observation after the prepared record is durable;
// success must not return a preparation authority from a creator it has lost.
func TestQuotaGatePeerQuotaCompletionRequiresOriginalRoot(t *testing.T) {
	fixture := newQuotaCreatorFixture(t)
	s := fixture.snapshotter
	preparedParents := 0
	replaced := false
	fixture.manager.observe = func(kind string) {
		if fixture.manager.allocation.State == storagequota.AllocationDirectoriesPrepared && kind == "parent" {
			preparedParents++
			if preparedParents == 4 {
				quotaGatePeerReplaceRoot(t, s)
				replaced = true
			}
		}
	}
	result, err := s.PrepareQuota(context.Background(), fixture.request)
	if !replaced {
		t.Fatalf("final prepared parent observation not reached: observed=%d error=%v", preparedParents, err)
	}
	if err == nil || result != (QuotaPreparation{}) {
		t.Fatalf("lost root returned quota authority: result=%+v error=%v", result, err)
	}
}

// TestQuotaGatePeerClosedGenericOperationsHaveNoEffects checks every existing
// public generic writer after Close, with actual inventory comparison and
// separate synchronization, record-write and publication effect counters.
func TestQuotaGatePeerClosedGenericOperationsHaveNoEffects(t *testing.T) {
	for _, action := range []string{"prepare", "remove", "cancel", "recover"} {
		t.Run(action, func(t *testing.T) {
			fixture := newQuotaCreatorFixture(t)
			s := fixture.snapshotter
			published := prepareTestSnapshot(t, s)
			createRecoverableStaging(t, s, "peer-gate-close")
			root := filepath.Dir(s.intentRoot)
			before := recoveryTree(t, root)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			effects := 0
			s.syncDirectoryFn = func(string) error { effects++; return nil }
			s.stableWriteFn = func(string, any) error { effects++; return nil }
			s.publishFn = func(string, string) error { effects++; return nil }
			var err error
			switch action {
			case "prepare":
				_, err = s.Prepare(context.Background(), "peer-closed-new", published.ParentChainID, published.AttemptID)
			case "remove":
				err = s.Remove(context.Background(), published.Key, MountStateAbsent)
			case "cancel":
				err = s.Cancel(context.Background(), published.Key, published.ParentChainID, published.AttemptID, MountStateAbsent)
			case "recover":
				_, err = s.Recover(context.Background())
			}
			if !errors.Is(err, os.ErrClosed) || effects != 0 || !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatalf("closed creator caused effects: action=%s error=%v effects=%d", action, err, effects)
			}
		})
	}
}

// TestQuotaGatePeerStableSyncStopsAfterRootLoss swaps the root only after an
// authorized directory Sync has completed. A later Sync is a new effect and
// must recheck the creator gate rather than inheriting the first call's check.
func TestQuotaGatePeerStableSyncStopsAfterRootLoss(t *testing.T) {
	fixture := newQuotaCreatorFixture(t)
	s := fixture.snapshotter
	replaced := false
	afterLoss := 0
	s.syncDirectoryFn = func(path string) error {
		if replaced {
			afterLoss++
			return syncDirectory(path)
		}
		if err := syncDirectory(path); err != nil {
			return err
		}
		quotaGatePeerReplaceRoot(t, s)
		replaced = true
		return nil
	}
	result, err := s.PrepareQuota(context.Background(), fixture.request)
	if !replaced {
		t.Fatal("authorized first Sync was not reached")
	}
	if err == nil || result != (QuotaPreparation{}) || afterLoss != 0 {
		t.Fatalf("subsequent Sync used lost creator root: error=%v later_sync_calls=%d result=%+v", err, afterLoss, result)
	}
}

// TestQuotaGatePeerClosedReadOnlyEntriesCannotOpenData verifies a closed quota
// creator cannot reacquire data references through any public observation API
// while a later creator may have acquired the original exclusive root gate.
func TestQuotaGatePeerClosedReadOnlyEntriesCannotOpenData(t *testing.T) {
	fixture := newQuotaCreatorFixture(t)
	s := fixture.snapshotter
	published := prepareTestSnapshot(t, s)
	if _, err := s.PrepareQuota(context.Background(), fixture.request); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	observations := 0
	s.chains = &recoveryHookChains{ChainStore: s.chains, afterVerify: func(int) { observations++ }}
	fixture.manager.observe = func(string) { observations++ }
	for _, action := range []string{"inspect-quota", "get", "mounts", "usage", "discover", "get-cleanup"} {
		t.Run(action, func(t *testing.T) {
			var err error
			switch action {
			case "inspect-quota":
				_, err = s.InspectQuota(context.Background(), fixture.request)
			case "get":
				_, err = s.Get(context.Background(), published.Key)
			case "mounts":
				_, err = s.Mounts(context.Background(), published.Key)
			case "usage":
				_, err = s.Usage(context.Background(), published.Key)
			case "discover":
				_, err = s.Discover(context.Background())
			case "get-cleanup":
				_, err = s.GetForCleanup(context.Background(), published.Key)
			}
			if !errors.Is(err, os.ErrClosed) || observations != 0 {
				t.Fatalf("closed readonly entry reached data observation: action=%s error=%v observations=%d", action, err, observations)
			}
		})
	}
}

// TestQuotaGatePeerDeletionStopsAfterUnlinkLosesRoot verifies an actual first
// unlink may succeed before the injected root loss, but its callback cannot
// authorize another unlink or Sync and the remaining original upper is retained.
func TestQuotaGatePeerDeletionStopsAfterUnlinkLosesRoot(t *testing.T) {
	fixture := newQuotaCreatorFixture(t)
	s := fixture.snapshotter
	published := prepareTestSnapshot(t, s)
	replaced := false
	laterUnlinks, laterSyncs := 0, 0
	s.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
		if replaced {
			laterUnlinks++
		}
		if err := unix.Unlinkat(fd, name, flags); err != nil {
			return err
		}
		if !replaced {
			quotaGatePeerReplaceRoot(t, s)
			replaced = true
		}
		return nil
	}}
	s.syncDirectoryFn = func(path string) error {
		if replaced {
			laterSyncs++
		}
		return syncDirectory(path)
	}
	err := s.Remove(context.Background(), published.Key, MountStateAbsent)
	if !replaced || err == nil || laterUnlinks != 0 || laterSyncs != 0 {
		t.Fatalf("lost root continued cleanup: replaced=%t error=%v later_unlinks=%d later_syncs=%d", replaced, err, laterUnlinks, laterSyncs)
	}
	if _, err := os.Lstat(published.UpperDir); err != nil {
		t.Fatalf("original upper was removed after root loss: %v", err)
	}
}
