//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/storagequota"
)

var _ QuotaObserver = (*storagequota.ManagerDiscovery)(nil)

// snapshotReadOnlyQuota removes all mutation methods from the fixture's public
// method set, modeling the observer used before a manager can be activated.
type snapshotReadOnlyQuota struct{ QuotaObserver }

// TestSnapshotStoreDiscoveryPreservesQuotaOriginals uses real creator records,
// but exposes only the read-only observer to a newly opened discovery handle.
// Discovery cannot call the active store constructor or acquire mutable quotas.
func TestSnapshotStoreDiscoveryPreservesQuotaOriginals(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(f.snapshotter.intentRoot)
	before := recoveryTree(t, root)
	limits, labels := f.manager.limitsCalls, f.manager.labelCalls
	observer := snapshotReadOnlyQuota{QuotaObserver: f.manager}
	discovery, err := DiscoverSnapshotStore(context.Background(), root, f.snapshotter.chains, observer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = discovery.Close() })
	for i := 0; i < 2; i++ {
		report, err := discovery.Discover(context.Background())
		if err != nil || report != (RecoverReport{}) {
			t.Fatalf("quota discovery granted publication or cleanup: %+v %v", report, err)
		}
	}
	if f.manager.limitsCalls != limits || f.manager.labelCalls != labels || !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatal("read-only snapshot opening changed original storage or quota")
	}
	if discovery.state.store.quotaManager != nil || discovery.state.store.syncDirectoryFn != nil || discovery.state.store.publishFn != nil {
		t.Fatal("discovery configured a mutation dependency")
	}
	files := discovery.state.roots
	copy := *discovery
	if err := copy.Close(); err != nil {
		t.Fatal(err)
	}
	if report, err := discovery.Discover(context.Background()); !errors.Is(err, os.ErrClosed) || report != (RecoverReport{}) {
		t.Fatalf("closed copy left a usable inventory: %+v %v", report, err)
	}
	for _, root := range files {
		if root.file.Fd() != ^uintptr(0) {
			t.Fatal("Close leaked an original managed-root descriptor")
		}
	}
	if _, err := f.manager.InspectAllocation(context.Background(), f.request.Reservation); err != nil {
		t.Fatalf("closing discovery damaged its borrowed observer: %v", err)
	}
}

// TestSnapshotStoreDiscoveryRetainsIncompleteBirths verifies all real durable
// response-loss checkpoints can be observed without finishing mkdir or labels.
func TestSnapshotStoreDiscoveryRetainsIncompleteBirths(t *testing.T) {
	for _, name := range []string{"intent.json", "parent.json", "upper.json", "work.json", "quota-prepared.json"} {
		t.Run(name, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == name {
					return errors.New("lost original record response")
				}
				return nil
			}
			if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err == nil {
				t.Fatal("fixture did not stop at the original record")
			}
			if err := f.snapshotter.Close(); err != nil {
				t.Fatal(err)
			}
			root := filepath.Dir(f.snapshotter.intentRoot)
			before := recoveryTree(t, root)
			limits, labels := f.manager.limitsCalls, f.manager.labelCalls
			discovery, err := DiscoverSnapshotStore(context.Background(), root, f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
			if err != nil {
				t.Fatal(err)
			}
			if err := discovery.Close(); err != nil {
				t.Fatal(err)
			}
			if f.manager.limitsCalls != limits || f.manager.labelCalls != labels || !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("discovery resumed an incomplete creator")
			}
		})
	}
}

// TestSnapshotStoreDiscoveryPreservesLegacyInventory proves this opening path
// also recognizes old unbounded snapshots and leaves recoverable staging intact.
func TestSnapshotStoreDiscoveryPreservesLegacyInventory(t *testing.T) {
	s, chains, root := newTestSnapshotter(t)
	prepareTestSnapshot(t, s)
	createRecoverableStaging(t, s, "old-unpublished")
	before := recoveryTree(t, root)
	discovery, err := DiscoverSnapshotStore(context.Background(), root, chains, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer discovery.Close()
	report, err := discovery.Discover(context.Background())
	if err != nil || report.VerifiedSnapshots != 1 || report.RemovedStaging != 0 || report.SkippedStaging != 0 {
		t.Fatalf("legacy discovery changed its meaning: %+v %v", report, err)
	}
	if !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatal("legacy staging was cleaned during opening")
	}
}

// TestSnapshotStoreDiscoveryRejectsIncompleteFixedLayout proves a read-only
// opener cannot create a missing directory as the mutable constructor does.
func TestSnapshotStoreDiscoveryRejectsIncompleteFixedLayout(t *testing.T) {
	for _, child := range []string{"snapshots", ".staging", ".intents"} {
		t.Run(child, func(t *testing.T) {
			_, chains, root := newTestSnapshotter(t)
			if err := os.Remove(filepath.Join(root, child)); err != nil {
				t.Fatal(err)
			}
			before := recoveryTree(t, root)
			if discovery, err := DiscoverSnapshotStore(context.Background(), root, chains, nil); err == nil || discovery != nil {
				t.Fatal("missing fixed layout was initialized")
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("failed opening changed existing layout")
			}
		})
	}
}

// TestSnapshotStoreDiscoveryRejectsReplacementAndNewValidEntries verifies an
// original inventory never silently refreshes to a different but valid graph.
func TestSnapshotStoreDiscoveryRejectsReplacementAndNewValidEntries(t *testing.T) {
	for _, problem := range []string{"replace-empty-root", "add-valid-stage", "rewrite-control"} {
		t.Run(problem, func(t *testing.T) {
			s, chains, root := newTestSnapshotter(t)
			published := prepareTestSnapshot(t, s)
			discovery, err := DiscoverSnapshotStore(context.Background(), root, chains, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer discovery.Close()
			switch problem {
			case "replace-empty-root":
				if err := os.Rename(s.stagingRoot, filepath.Join(root, "old-stage-root")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(s.stagingRoot, 0o700); err != nil {
					t.Fatal(err)
				}
			case "add-valid-stage":
				createRecoverableStaging(t, s, "later-valid-stage")
			case "rewrite-control":
				path := filepath.Join(filepath.Dir(published.UpperDir), "owner.json")
				payload, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, append(payload, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := recoveryTree(t, root)
			if report, err := discovery.Discover(context.Background()); err == nil || report != (RecoverReport{}) {
				t.Fatalf("discovery adopted later inventory: %+v %v", report, err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("drift rejection modified storage")
			}
		})
	}
}

// TestSnapshotStoreDiscoveryRequiresOriginalQuotaObserver rejects omission,
// typed nil and foreign reservations while retaining all valid creator files.
func TestSnapshotStoreDiscoveryRequiresOriginalQuotaObserver(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(f.snapshotter.intentRoot)
	before := recoveryTree(t, root)
	var typedNil *storagequota.ManagerDiscovery
	foreign := *f.manager
	foreign.reservation.ProjectID++
	for _, observer := range []QuotaObserver{nil, typedNil, &foreign} {
		if discovery, err := DiscoverSnapshotStore(context.Background(), root, f.snapshotter.chains, observer); err == nil || discovery != nil {
			t.Fatal("quota original was accepted without its original observer")
		}
	}
	if !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatal("rejected observer changed the quota tree")
	}
}

// TestSnapshotStoreDiscoveryCancellationAndNilHandles returns zero observations
// for cancelled or unavailable contexts without changing existing storage.
func TestSnapshotStoreDiscoveryCancellationAndNilHandles(t *testing.T) {
	_, chains, root := newTestSnapshotter(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, ctx} {
		if discovery, err := DiscoverSnapshotStore(ctx, root, chains, nil); err == nil || discovery != nil {
			t.Fatal("invalid context opened a usable discovery")
		}
	}
	for _, discovery := range []*Discovery{nil, {}} {
		if report, err := discovery.Discover(context.Background()); err == nil || report != (RecoverReport{}) {
			t.Fatal("unavailable discovery returned a report")
		}
		if err := discovery.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
