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
)

// TestQuotaExposureBirthLossNeverRecreatesHead checks the pre-intent birth
// boundaries. Partial controls stay unknown and no data or quota preparation
// begins; retries cannot invent never-exposed authority after either loss.
func TestQuotaExposureBirthLossNeverRecreatesHead(t *testing.T) {
	for _, boundary := range []string{"exposure-origin.json", "exposure-head.json"} {
		t.Run(boundary, func(t *testing.T) {
			f, manager, cleanup, fence := newPublishedQuotaFixture(t)
			lost := errors.New("birth response lost")
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == boundary {
					return lost
				}
				return nil
			}
			if _, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request); !errors.Is(err, lost) {
				t.Fatalf("birth fault: %v", err)
			}
			f.snapshotter.stableWriteFn = nil
			if _, err := f.snapshotter.PrepareExposureTrackedQuota(context.Background(), f.request); err == nil {
				t.Fatal("recreated partial birth")
			}
			if _, err := f.snapshotter.RemovePublishedQuota(context.Background(), cleanup, fence); err == nil || manager.retireCalls != 0 {
				t.Fatal("retired unknown birth")
			}
			names, err := os.ReadDir(f.snapshotter.stagingRoot)
			if err != nil || len(names) != 0 {
				t.Fatalf("data created before mandatory birth: %v", err)
			}
		})
	}
}

// TestQuotaExposurePersistsBeforePermissionAndSurvivesReopen verifies actual
// durable head replacement and exact replay with no native mount. Once exposure
// is recorded, an otherwise complete cleanup fence cannot authorize retirement.
func TestQuotaExposurePersistsBeforePermissionAndSurvivesReopen(t *testing.T) {
	f, manager, cleanup, fence := newPublishedQuotaFixture(t)
	ctx := context.Background()
	value, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	before, err := f.snapshotter.readStableControl(ctx, f.request.Key)
	if err != nil || requireNeverExposedQuota(before) != nil {
		t.Fatalf("missing initial head: %v", err)
	}
	if value.Quota.ExposureOriginSHA256 != before.Quota.ExposureOrigin.Checksum {
		t.Fatal("publication omitted birth origin")
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err != nil {
		t.Fatal(err)
	}
	after, err := f.snapshotter.readStableControl(ctx, f.request.Key)
	if err != nil || after.Quota.ExposureHead.State != quotaExposed || after.Quota.ExposureNext != nil || *after.Quota.ExposureOrigin != *before.Quota.ExposureOrigin {
		t.Fatalf("exposure not complete: %v", err)
	}
	digest, err := stableRecoveryControlDigest(after.Directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err != nil {
		t.Fatal(err)
	}
	replayed, err := stableRecoveryControlDigest(after.Directory)
	if err != nil || digest != replayed {
		t.Fatal("exposure replay changed originals")
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileSnapshotterWithQuota(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, manager)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	fence.snapshotter = reopened
	if _, err := reopened.Discover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.RemovePublishedQuota(ctx, cleanup, fence); err == nil || manager.retireCalls != 0 || fence.held {
		t.Fatal("exposed Snapshot retired")
	}
	if err := reopened.RecordQuotaMountExposure(ctx, *value.Quota); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(value.UpperDir); err != nil {
		t.Fatal("rejection removed upper")
	}
}

// TestQuotaExposurePendingResponseLossIsReadOnlyUntilExplicitRetry checks the
// next-record response-loss prefix. Discovery retains it, cleanup refuses it,
// and only the exact mount transition can durably complete the original next.
func TestQuotaExposurePendingResponseLossIsReadOnlyUntilExplicitRetry(t *testing.T) {
	f, manager, cleanup, fence := newPublishedQuotaFixture(t)
	ctx := context.Background()
	value, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	lost := errors.New("next response lost")
	f.snapshotter.stableWriteFn = func(path string, value any) error {
		if err := writeExclusiveJSON(path, value); err != nil {
			return err
		}
		if filepath.Base(path) == "exposure-next.json" {
			return lost
		}
		return nil
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); !errors.Is(err, lost) {
		t.Fatalf("next fault: %v", err)
	}
	f.snapshotter.stableWriteFn = nil
	control, err := f.snapshotter.readStableControl(ctx, f.request.Key)
	if err != nil || control.Quota.ExposureNext == nil || control.Quota.ExposureHead.State != quotaNeverExposed {
		t.Fatalf("pending original unavailable: %v", err)
	}
	before, _ := stableRecoveryControlDigest(control.Directory)
	if _, err := f.snapshotter.Discover(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := stableRecoveryControlDigest(control.Directory)
	if before != after {
		t.Fatal("discovery advanced next")
	}
	if _, err := f.snapshotter.RemovePublishedQuota(ctx, cleanup, fence); err == nil || manager.retireCalls != 0 {
		t.Fatal("pending exposure retired")
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err != nil {
		t.Fatal(err)
	}
	control, err = f.snapshotter.readStableControl(ctx, f.request.Key)
	if err != nil || control.Quota.ExposureNext != nil || control.Quota.ExposureHead.State != quotaExposed {
		t.Fatalf("explicit resume failed: %v", err)
	}
}

// TestQuotaExposureRenameDurabilityFailureGrantsNoPermission verifies that a
// completed rename with failed directory sync returns error and leaves terminal
// exposed authority; retry confirms durability without replacing the origin.
func TestQuotaExposureRenameDurabilityFailureGrantsNoPermission(t *testing.T) {
	f, manager, cleanup, fence := newPublishedQuotaFixture(t)
	ctx := context.Background()
	value, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	control, err := f.snapshotter.readStableControl(ctx, f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	base := f.snapshotter.syncDirectoryFn
	lost := errors.New("head directory sync failed")
	f.snapshotter.syncDirectoryFn = func(path string) error {
		if path == control.Directory {
			var head QuotaExposureHead
			if err := readStableJSON(filepath.Join(path, "exposure-head.json"), &head); err == nil && head.State == quotaExposed {
				return lost
			}
		}
		return base(path)
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err == nil {
		t.Fatalf("sync failure granted permission: %v", err)
	}
	f.snapshotter.syncDirectoryFn = base
	if _, err := f.snapshotter.RemovePublishedQuota(ctx, cleanup, fence); err == nil || manager.retireCalls != 0 {
		t.Fatal("rename response loss retired")
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err != nil {
		t.Fatal(err)
	}
}

// TestQuotaExposureFinalSyncRejectsEarlierOriginalReplacement changes an
// earlier immutable origin after the real head rename. Equal JSON on a new
// inode cannot become a refreshed successful baseline during later fsync calls.
func TestQuotaExposureFinalSyncRejectsEarlierOriginalReplacement(t *testing.T) {
	f, _, _, _ := newPublishedQuotaFixture(t)
	ctx := context.Background()
	value, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	control, err := f.snapshotter.readStableControl(ctx, f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	base := f.snapshotter.syncDirectoryFn
	changed := false
	f.snapshotter.syncDirectoryFn = func(path string) error {
		if path == control.Directory && !changed {
			var head QuotaExposureHead
			if err := readStableJSON(filepath.Join(path, "exposure-head.json"), &head); err == nil && head.State == quotaExposed {
				original := filepath.Join(path, "exposure-origin.json")
				// Keep the old inode allocated so a replacement cannot reuse it.
				old, err := os.Open(original)
				if err != nil {
					return err
				}
				defer old.Close()
				if err := os.Remove(original); err != nil {
					return err
				}
				if err := writeExclusiveJSON(original, *control.Quota.ExposureOrigin); err != nil {
					return err
				}
				changed = true
			}
		}
		return base(path)
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err == nil || !changed {
		t.Fatalf("late original replacement granted permission: %v", err)
	}
}

// TestQuotaExposureMissingOrChangedOriginalsFailClosed covers both never-used
// and exposed head loss, origin loss and a validly checksummed foreign head.
// Missing current state is never reconstructed from immutable birth evidence.
func TestQuotaExposureMissingOrChangedOriginalsFailClosed(t *testing.T) {
	for _, fault := range []string{"missing_initial", "missing_exposed", "missing_origin", "foreign_head", "null_head"} {
		t.Run(fault, func(t *testing.T) {
			f, manager, cleanup, fence := newPublishedQuotaFixture(t)
			ctx := context.Background()
			value, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request)
			if err != nil {
				t.Fatal(err)
			}
			control, err := f.snapshotter.readStableControl(ctx, f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "missing_exposed" {
				if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(control.Directory, "exposure-head.json")
			if fault == "missing_origin" {
				path = filepath.Join(control.Directory, "exposure-origin.json")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if fault == "foreign_head" {
				head := *control.Quota.ExposureHead
				head.OriginSHA256 = value.Quota.Checksum
				head.Checksum = ""
				head.Checksum, _ = checksumJSON(head)
				if err := writeExclusiveJSON(path, head); err != nil {
					t.Fatal(err)
				}
			} else if fault == "null_head" {
				if err := os.WriteFile(path, []byte("null\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.snapshotter.Discover(ctx); err == nil {
				t.Fatal("discovery accepted lost authority")
			}
			if _, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request); err == nil {
				t.Fatal("creator repaired lost authority")
			}
			if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err == nil {
				t.Fatal("mount permission repaired lost authority")
			}
			if _, err := f.snapshotter.RemovePublishedQuota(ctx, cleanup, fence); err == nil || manager.retireCalls != 0 {
				t.Fatal("lost authority retired")
			}
		})
	}
}

// TestQuotaExposureLegacyPublicationRemainsReadOnly preserves complete v3
// originals for exact inspection while rejecting creation, upgrades, exposure
// and retirement even when a caller supplies a live cleanup fixture.
func TestQuotaExposureLegacyPublicationRemainsReadOnly(t *testing.T) {
	f, manager, cleanup, fence := newPublishedQuotaFixture(t)
	ctx := context.Background()
	if _, err := f.snapshotter.PreparePublishedQuota(ctx, f.request); err == nil {
		t.Fatal("legacy entry created new v3")
	}
	value, err := f.snapshotter.preparePublishedQuotaVersion(ctx, f.request, publishedQuotaIntentVersion)
	if err != nil {
		t.Fatal(err)
	}
	control, err := f.snapshotter.readStableControl(ctx, f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := stableRecoveryControlDigest(control.Directory)
	replay, err := f.snapshotter.PreparePublishedQuota(ctx, f.request)
	if err != nil || !reflect.DeepEqual(value, replay) {
		t.Fatalf("legacy replay: %v", err)
	}
	if _, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request); err == nil {
		t.Fatal("legacy upgraded")
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err == nil {
		t.Fatal("legacy exposed")
	}
	if _, err := f.snapshotter.RemovePublishedQuota(ctx, cleanup, fence); err == nil || manager.retireCalls != 0 {
		t.Fatal("legacy retired")
	}
	after, _ := stableRecoveryControlDigest(control.Directory)
	if before != after {
		t.Fatal("legacy original changed")
	}
}

// TestQuotaExposureRenameRejectsSubstitutedNextInode injects a same-byte head
// replacement after the actual rename but before creatorEffect returns. The
// pending inode, not a newly sampled equivalent head, must retain authority.
func TestQuotaExposureRenameRejectsSubstitutedNextInode(t *testing.T) {
	f, _, _, _ := newPublishedQuotaFixture(t)
	ctx := context.Background()
	value, err := f.snapshotter.PrepareExposureTrackedQuota(ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	control, err := f.snapshotter.readStableControl(ctx, f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	injected := false
	f.snapshotter.exposureRenameFn = func(oldfd int, oldname string, newfd int, newname string) error {
		if err := unix.Renameat(oldfd, oldname, newfd, newname); err != nil {
			return err
		}
		path := filepath.Join(control.Directory, "exposure-head.json")
		old, err := os.Open(path)
		if err != nil {
			return err
		}
		defer old.Close()
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			return err
		}
		injected = true
		return nil
	}
	if err := f.snapshotter.RecordQuotaMountExposure(ctx, *value.Quota); err == nil || !injected {
		t.Fatalf("same-byte replacement head granted permission: injected=%t err=%v", injected, err)
	}
}
