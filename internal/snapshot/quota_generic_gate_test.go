//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"testing"
)

// TestQuotaGenericGateOperationExcludesQuotaCreator uses a real chain callback
// to attempt a second creator while an existing generic operation owns data
// lifetime. Generic peers remain allowed, and quota admission succeeds afterward.
func TestQuotaGenericGateOperationExcludesQuotaCreator(t *testing.T) {
	fixture := newQuotaCreatorFixture(t)
	s, chains, root := newTestSnapshotter(t)
	attempted, acquired := false, false
	s.chains = &recoveryHookChains{ChainStore: chains, afterVerify: func(int) {
		if attempted {
			return
		}
		attempted = true
		peer, err := NewFileSnapshotter(root, chains)
		if err != nil || peer == nil {
			t.Fatalf("generic peer was excluded by another generic operation: %v", err)
		}
		quota, err := NewFileSnapshotterWithQuota(root, chains, fixture.manager)
		if err == nil {
			acquired = true
			if err := quota.Close(); err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, ErrConflict) {
			t.Fatalf("unexpected quota admission result: %v", err)
		}
	}}
	if _, err := s.Prepare(context.Background(), "generic-live", fixture.request.ParentChainID, fixture.request.AttemptID); err != nil {
		t.Fatal(err)
	}
	if !attempted || acquired {
		t.Fatalf("live generic operation did not exclude quota creator: attempted=%t acquired=%t", attempted, acquired)
	}
	quota, err := NewFileSnapshotterWithQuota(root, chains, fixture.manager)
	if err != nil {
		t.Fatalf("completed generic operation retained its lock: %v", err)
	}
	if err := quota.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestQuotaGenericGateExistingCreatorExcludesAllGenericAccess covers both a
// new generic constructor and every older generic instance's public operation;
// all must fail admission before opening data or running sync/publication seams.
func TestQuotaGenericGateExistingCreatorExcludesAllGenericAccess(t *testing.T) {
	for _, action := range []string{"constructor", "prepare", "get", "mounts", "usage", "remove", "cancel", "get-cleanup", "discover", "recover", "inspect-quota"} {
		t.Run(action, func(t *testing.T) {
			fixture := newQuotaCreatorFixture(t)
			s, chains, root := newTestSnapshotter(t)
			published := prepareTestSnapshot(t, s)
			createRecoverableStaging(t, s, "generic-old-stage")
			quota, err := NewFileSnapshotterWithQuota(root, chains, fixture.manager)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = quota.Close() })
			effects, observations := 0, 0
			s.syncDirectoryFn = func(string) error { effects++; return nil }
			s.stableWriteFn = func(string, any) error { effects++; return nil }
			s.publishFn = func(string, string) error { effects++; return nil }
			s.chains = &recoveryHookChains{ChainStore: chains, afterVerify: func(int) { observations++ }}
			switch action {
			case "constructor":
				_, err = newFileSnapshotter(root, chains, s.syncDirectoryFn, s.publishFn)
			case "prepare":
				_, err = s.Prepare(context.Background(), published.Key, published.ParentChainID, published.AttemptID)
			case "get":
				_, err = s.Get(context.Background(), published.Key)
			case "mounts":
				_, err = s.Mounts(context.Background(), published.Key)
			case "usage":
				_, err = s.Usage(context.Background(), published.Key)
			case "remove":
				err = s.Remove(context.Background(), published.Key, MountStateAbsent)
			case "cancel":
				err = s.Cancel(context.Background(), published.Key, published.ParentChainID, published.AttemptID, MountStateAbsent)
			case "get-cleanup":
				_, err = s.GetForCleanup(context.Background(), published.Key)
			case "discover":
				_, err = s.Discover(context.Background())
			case "recover":
				_, err = s.Recover(context.Background())
			case "inspect-quota":
				_, err = s.InspectQuota(context.Background(), fixture.request)
			}
			if !errors.Is(err, ErrConflict) || effects != 0 || observations != 0 {
				t.Fatalf("quota root did not fence generic operation: action=%s error=%v effects=%d observations=%d", action, err, effects, observations)
			}
		})
	}
}
