//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/storagequota"
)

// quotaCancelPeerManager adds deterministic post-observation callbacks to the
// ordinary creator/retirement fixture. It does not replace its real directory
// checks, exact original graph comparison or borrowed-FD retirement assertion.
type quotaCancelPeerManager struct {
	*quotaCancelManager
	cleanupCalls    int
	afterCleanup    func(int)
	afterAllocation func(storagequota.Allocation)
}

// InspectAllocation keeps the original quota fixture's lookup and exposes only
// the creator's final path-absence checks after that synchronous observation.
func (manager *quotaCancelPeerManager) InspectAllocation(ctx context.Context, reservation storagequota.Reservation) (storagequota.Allocation, error) {
	allocation, err := manager.quotaCancelManager.InspectAllocation(ctx, reservation)
	if err == nil && manager.afterAllocation != nil {
		manager.afterAllocation(allocation)
	}
	return allocation, err
}

// InspectCleanupPrefix first checks the full real remaining fixture graph, then
// exposes the caller's post-observation original-control validation boundary.
func (manager *quotaCancelPeerManager) InspectCleanupPrefix(ctx context.Context, reservation storagequota.Reservation, original storagequota.CleanupDirectoryGraph, parent *os.File, leaves []*os.File) error {
	if err := manager.quotaCancelManager.InspectCleanupPrefix(ctx, reservation, original, parent, leaves); err != nil {
		return err
	}
	manager.cleanupCalls++
	if manager.afterCleanup != nil {
		manager.afterCleanup(manager.cleanupCalls)
	}
	return nil
}

// quotaCancelPeerFixture prepares actual private directories and original
// control files before installing the peer's post-observation fault boundary.
func quotaCancelPeerFixture(t *testing.T) (*quotaCreatorFixture, QuotaCancelRequest, *quotaCancelPeerManager, *stableControl) {
	t.Helper()
	fixture := newQuotaCreatorFixture(t)
	request, manager := quotaCancellationFixture(t, fixture)
	if _, err := fixture.snapshotter.PrepareQuota(context.Background(), fixture.request); err != nil {
		t.Fatal(err)
	}
	control, err := fixture.snapshotter.readStableControl(context.Background(), fixture.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	peer := &quotaCancelPeerManager{quotaCancelManager: manager}
	fixture.snapshotter.quotaManager = peer
	return fixture, request, peer, control
}

// TestQuotaCancelPeerSameByteOriginalReplacement targets the direct cleanup
// helper after the preceding global inventory has already finished. Replacing
// a creator original by the same bytes on a different inode must prevent the
// first rmdir, rather than becoming the next global scan's accepted baseline.
func TestQuotaCancelPeerSameByteOriginalReplacement(t *testing.T) {
	for _, name := range []string{"intent.json", "upper.json", "quota-delete.json"} {
		t.Run(name, func(t *testing.T) {
			fixture, request, manager, control := quotaCancelPeerFixture(t)
			snapshotter := fixture.snapshotter
			unlinks, fired := 0, false
			backup := filepath.Join(t.TempDir(), name)
			manager.afterCleanup = func(count int) {
				if count != 2 {
					return
				}
				fired = true
				path := filepath.Join(control.Directory, name)
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path, backup); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
				unlinks++
				return unix.Unlinkat(fd, name, flags)
			}}
			authority, err := snapshotter.CancelQuota(context.Background(), request)
			if !fired || err == nil || authority != (storagequota.RetirementAuthority{}) || unlinks != 0 || manager.retireCalls != 0 {
				t.Fatalf("same-byte original replacement authorized cleanup: fired=%t cleanup-calls=%d unlinks=%d retire-calls=%d authority=%+v err=%v", fired, manager.cleanupCalls, unlinks, manager.retireCalls, authority, err)
			}
		})
	}
}

// TestQuotaCancelPeerLostOriginalAfterObservation preserves the intact original
// directory graph when one birth record disappears after its quota observation;
// a previously successful global inventory cannot authorize the first rmdir.
func TestQuotaCancelPeerLostOriginalAfterObservation(t *testing.T) {
	fixture, request, manager, control := quotaCancelPeerFixture(t)
	unlinks, fired := 0, false
	manager.afterCleanup = func(count int) {
		if count == 2 {
			fired = true
			if err := os.Remove(filepath.Join(control.Directory, "upper.json")); err != nil {
				t.Fatal(err)
			}
		}
	}
	fixture.snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
		unlinks++
		return unix.Unlinkat(fd, name, flags)
	}}
	authority, err := fixture.snapshotter.CancelQuota(context.Background(), request)
	if !fired || err == nil || authority != (storagequota.RetirementAuthority{}) || unlinks != 0 || manager.retireCalls != 0 {
		t.Fatalf("lost original authorized cleanup: fired=%t unlinks=%d retire=%d err=%v", fired, unlinks, manager.retireCalls, err)
	}
}

// TestQuotaCancelPeerClosedDataMustPrecedeRetirement observes the real last
// parent removal response loss. Retry must keep the original delete graph and
// use the existing retirement fixture to prove all prior borrowed FDs closed.
func TestQuotaCancelPeerClosedDataMustPrecedeRetirement(t *testing.T) {
	fixture, request, manager, control := quotaCancelPeerFixture(t)
	snapshotter := fixture.snapshotter
	fired, unlinks := false, 0
	snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
		unlinks++
		if err := unix.Unlinkat(fd, name, flags); err != nil {
			return err
		}
		if name == control.Intent.StagingName {
			fired = true
			return unix.EIO
		}
		return nil
	}}
	authority, err := snapshotter.CancelQuota(context.Background(), request)
	if !fired || !errors.Is(err, unix.EIO) || authority != (storagequota.RetirementAuthority{}) || manager.retireCalls != 0 || unlinks != 3 {
		t.Fatalf("last rmdir response loss fixture: fired=%t unlinks=%d retire=%d err=%v", fired, unlinks, manager.retireCalls, err)
	}
	for _, file := range manager.inspected {
		if _, err := file.Stat(); err == nil || file.Fd() != ^uintptr(0) {
			t.Fatal("failed cancellation retained a borrowed data descriptor")
		}
	}
	snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(int, string, int) error {
		t.Fatal("absence retry repeated a removed directory unlink")
		return unix.EIO
	}}
	authority, err = snapshotter.CancelQuota(context.Background(), request)
	if err != nil || authority.Validate() != nil || manager.retireCalls != 1 {
		t.Fatalf("original no-data retry failed: retire=%d authority=%+v err=%v", manager.retireCalls, authority, err)
	}
}

// TestQuotaCancelPeerLatePublishedPathCannotReturnRetired inserts a real foreign
// published directory during the final allocation observation, after the first
// absence check and after the retired original has been written. A private-only
// cancellation must recheck both paths before returning retirement authority.
func TestQuotaCancelPeerLatePublishedPathCannotReturnRetired(t *testing.T) {
	fixture, request, manager, control := quotaCancelPeerFixture(t)
	_, published := fixture.snapshotter.stablePaths(control)
	fired := false
	manager.afterAllocation = func(allocation storagequota.Allocation) {
		if fired || allocation.State != storagequota.AllocationRetired {
			return
		}
		if _, err := os.Stat(filepath.Join(control.Directory, "quota-retired.json")); errors.Is(err, os.ErrNotExist) {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		fired = true
		if err := os.Mkdir(published, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	authority, err := fixture.snapshotter.CancelQuota(context.Background(), request)
	if !fired || err == nil || authority != (storagequota.RetirementAuthority{}) {
		t.Fatalf("late published path escaped final absence check: fired=%t authority=%+v err=%v", fired, authority, err)
	}
	if _, err := os.Stat(published); err != nil {
		t.Fatalf("foreign published directory was removed: %v", err)
	}
}

// TestQuotaCancelPeerLateAbsentCloseCannotPublishRemovalProof inserts a foreign
// published tree only when the final absence helper closes its staging-root FD.
// Successful Close is still followed by original path checks before durable
// removal evidence may assert that this private incarnation has no data paths.
func TestQuotaCancelPeerLateAbsentCloseCannotPublishRemovalProof(t *testing.T) {
	fixture, request, manager, control := quotaCancelPeerFixture(t)
	snapshotter := fixture.snapshotter
	_, published := snapshotter.stablePaths(control)
	rootCloses, fired := 0, false
	snapshotter.stableDeleteOps = &stableDeleteOps{close: func(file *os.File) error {
		isRoot := file.Name() == snapshotter.stagingRoot
		err := file.Close()
		if !isRoot {
			return err
		}
		rootCloses++
		if rootCloses == 4 {
			fired = true
			if err := os.Mkdir(published, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		return err
	}}
	authority, err := snapshotter.CancelQuota(context.Background(), request)
	_, removedErr := os.Stat(filepath.Join(control.Directory, "quota-removed.json"))
	if !fired || err == nil || authority != (storagequota.RetirementAuthority{}) || !errors.Is(removedErr, os.ErrNotExist) || manager.retireCalls != 0 {
		t.Fatalf("late absent-helper Close persisted unsupported removal proof: fired=%t root-closes=%d removal-stat=%v retire=%d authority=%+v err=%v", fired, rootCloses, removedErr, manager.retireCalls, authority, err)
	}
}

// TestQuotaCancelPeerLateStagingRootCloseReplacement swaps the managed staging
// directory only after the final absence helper closes its retained root. Both
// replacement and old empty root remain intact; cleanup must not publish proof.
func TestQuotaCancelPeerLateStagingRootCloseReplacement(t *testing.T) {
	fixture, request, manager, control := quotaCancelPeerFixture(t)
	snapshotter := fixture.snapshotter
	oldRoot := filepath.Join(t.TempDir(), "old-staging")
	rootCloses, fired := 0, false
	snapshotter.stableDeleteOps = &stableDeleteOps{close: func(file *os.File) error {
		isRoot := file.Name() == snapshotter.stagingRoot
		err := file.Close()
		if !isRoot {
			return err
		}
		rootCloses++
		if rootCloses == 4 {
			fired = true
			if err := os.Rename(snapshotter.stagingRoot, oldRoot); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(snapshotter.stagingRoot, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		return err
	}}
	authority, err := snapshotter.CancelQuota(context.Background(), request)
	_, removedErr := os.Stat(filepath.Join(control.Directory, "quota-removed.json"))
	if !fired || err == nil || authority != (storagequota.RetirementAuthority{}) || !errors.Is(removedErr, os.ErrNotExist) || manager.retireCalls != 0 {
		t.Fatalf("late staging root replacement escaped: fired=%t root-closes=%d removal-stat=%v retire=%d err=%v", fired, rootCloses, removedErr, manager.retireCalls, err)
	}
}

// TestQuotaCancelPeerControlSyncCannotAdoptReplacement changes one original
// birth-record inode during synchronization of the deletion fence, before the
// next global inventory begins. Same canonical bytes cannot become a new
// accepted baseline that authorizes deletion of the existing directory graph.
func TestQuotaCancelPeerControlSyncCannotAdoptReplacement(t *testing.T) {
	fixture, request, manager, control := quotaCancelPeerFixture(t)
	snapshotter := fixture.snapshotter
	baseSync := snapshotter.syncDirectoryFn
	backup := filepath.Join(t.TempDir(), "upper-original.json")
	fired, unlinks := false, 0
	snapshotter.syncDirectoryFn = func(path string) error {
		if err := baseSync(path); err != nil {
			return err
		}
		if fired || path != control.Directory {
			return nil
		}
		if _, err := os.Stat(filepath.Join(control.Directory, "quota-delete.json")); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			t.Fatal(err)
		}
		fired = true
		original := filepath.Join(control.Directory, "upper.json")
		raw, err := os.ReadFile(original)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(original, backup); err != nil {
			t.Fatal(err)
		}
		return os.WriteFile(original, raw, 0o600)
	}
	snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error { unlinks++; return unix.Unlinkat(fd, name, flags) }}
	authority, err := snapshotter.CancelQuota(context.Background(), request)
	if !fired || err == nil || authority != (storagequota.RetirementAuthority{}) || unlinks != 0 || manager.retireCalls != 0 {
		t.Fatalf("synchronization adopted replacement birth original: fired=%t unlinks=%d retire=%d authority=%+v err=%v", fired, unlinks, manager.retireCalls, authority, err)
	}
}

// TestQuotaCancelPeerCheckpointWriteCannotAdoptReplacement changes a preexisting
// birth original while writing each new cleanup checkpoint. The one permitted
// new filename cannot authorize substitution of any existing canonical record.
func TestQuotaCancelPeerCheckpointWriteCannotAdoptReplacement(t *testing.T) {
	for _, checkpoint := range []string{"quota-delete.json", "quota-removed.json", "quota-retired.json"} {
		t.Run(checkpoint, func(t *testing.T) {
			fixture, request, manager, control := quotaCancelPeerFixture(t)
			snapshotter := fixture.snapshotter
			backup := filepath.Join(t.TempDir(), "upper-original.json")
			fired := false
			snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) != checkpoint {
					return nil
				}
				fired = true
				original := filepath.Join(control.Directory, "upper.json")
				raw, err := os.ReadFile(original)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(original, backup); err != nil {
					t.Fatal(err)
				}
				return os.WriteFile(original, raw, 0o600)
			}
			authority, err := snapshotter.CancelQuota(context.Background(), request)
			maxRetire := 0
			if checkpoint == "quota-retired.json" {
				maxRetire = 1
			}
			if !fired || err == nil || authority != (storagequota.RetirementAuthority{}) || manager.retireCalls > maxRetire {
				t.Fatalf("checkpoint write adopted replacement birth: fired=%t retire=%d max-retire=%d authority=%+v err=%v", fired, manager.retireCalls, maxRetire, authority, err)
			}
		})
	}
}
