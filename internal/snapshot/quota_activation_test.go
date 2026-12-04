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

// activationQuotaObserver becomes unusable when the fixture's allocator is
// activated, proving Snapshot handoff does not call the consumed old observer.
type activationQuotaObserver struct {
	QuotaObserver
	consumed bool
}

// InspectAllocation rejects reads through the consumed discovery interface;
// active observation must instead use the explicitly supplied original manager.
func (observer *activationQuotaObserver) InspectAllocation(ctx context.Context, reservation storagequota.Reservation) (storagequota.Allocation, error) {
	if observer.consumed {
		return storagequota.Allocation{}, os.ErrClosed
	}
	return observer.QuotaObserver.InspectAllocation(ctx, reservation)
}

// openQuotaActivationFixture closes the real creator lock and opens the same
// original storage with read-only injected quota facts under a real EX flock.
func openQuotaActivationFixture(t *testing.T, f *quotaCreatorFixture) (*QuotaDiscovery, *activationQuotaObserver) {
	t.Helper()
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	observer := &activationQuotaObserver{QuotaObserver: f.manager}
	discovery, err := discoverQuotaSnapshotStore(context.Background(), filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, observer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = discovery.Close() })
	return discovery, observer
}

// TestQuotaSnapshotActivationRetainsEveryCreationCheckpoint transfers the
// original root FD for every real durable private-creation checkpoint, with no
// reinitialization, quota mutation or reads through the consumed old observer.
func TestQuotaSnapshotActivationRetainsEveryCreationCheckpoint(t *testing.T) {
	for _, checkpoint := range []string{"empty", "intent.json", "parent.json", "upper.json", "work.json", "quota-prepared.json", "prepared"} {
		t.Run(checkpoint, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			if checkpoint != "empty" {
				if checkpoint != "prepared" {
					f.snapshotter.stableWriteFn = func(path string, value any) error {
						if err := writeExclusiveJSON(path, value); err != nil {
							return err
						}
						if filepath.Base(path) == checkpoint {
							return errors.New("lost private creation checkpoint response")
						}
						return nil
					}
				}
				_, err := f.snapshotter.PrepareQuota(context.Background(), f.request)
				if (checkpoint == "prepared") != (err == nil) {
					t.Fatalf("checkpoint %s not reached: %v", checkpoint, err)
				}
			}
			discovery, observer := openQuotaActivationFixture(t, f)
			originals := discovery.state.roots
			rootFD := originals[0].file.Fd()
			before := recoveryTree(t, originals[0].file.Name())
			limits, labels := f.manager.limitsCalls, f.manager.labelCalls
			observer.consumed = true
			originChecks := 0
			active, err := discovery.activate(context.Background(), f.manager, func(context.Context) error {
				originChecks++
				return nil
			})
			if err != nil || active == nil {
				t.Fatalf("activation failed: %v", err)
			}
			t.Cleanup(func() { _ = active.Close() })
			if active.quotaGate.file != originals[0].file || active.quotaGate.file.Fd() != rootFD || originChecks != 2 {
				t.Fatal("activation replaced the lock FD or omitted origin validation")
			}
			for index := 1; index < len(originals); index++ {
				if originals[index].file.Fd() != ^uintptr(0) {
					t.Fatal("activation leaked a discovery child descriptor")
				}
			}
			if active.quotaManager != f.manager || !reflect.DeepEqual(before, recoveryTree(t, originals[0].file.Name())) || f.manager.limitsCalls != limits || f.manager.labelCalls != labels {
				t.Fatal("activation changed original storage, allocator or quota")
			}
			copy := *discovery
			if err := copy.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := discovery.Discover(context.Background()); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("old discovery remained usable: %v", err)
			}
			if _, err := active.PrepareQuota(context.Background(), f.request); err != nil {
				t.Fatal("transferred creator cannot resume its original checkpoint", err)
			}
			if err := active.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := f.manager.InspectAllocation(context.Background(), f.request.Reservation); err != nil {
				t.Fatal("creator closure damaged the borrowed allocator", err)
			}
		})
	}
}

// TestQuotaSnapshotDiscoveryNeverInitializesMissingLayout checks each missing
// fixed directory and a busy original root against actual filesystem contents;
// rejected startup must neither restore a child nor retain its failed root lock.
func TestQuotaSnapshotDiscoveryNeverInitializesMissingLayout(t *testing.T) {
	for _, missing := range []string{"snapshots", ".staging", ".intents", "busy"} {
		t.Run(missing, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			root := filepath.Dir(f.snapshotter.intentRoot)
			if missing != "busy" {
				if err := f.snapshotter.Close(); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(root, missing)); err != nil {
					t.Fatal(err)
				}
			}
			before := recoveryTree(t, root)
			discovery, err := discoverQuotaSnapshotStore(context.Background(), root, f.snapshotter.chains, snapshotReadOnlyQuota{f.manager})
			if err == nil || discovery != nil || !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatalf("failed startup initialized storage: %v", err)
			}
			if missing != "busy" {
				gate, err := openQuotaCreatorGate(root)
				if err != nil {
					t.Fatal("failed startup retained its root lock", err)
				}
				if err := gate.close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestQuotaSnapshotActivationFailureConsumesDiscovery injects denied origin,
// cancellation and lost FDs at different handoff stages. Failure returns no
// creator, closes all owned roots and cannot consume the borrowed manager.
func TestQuotaSnapshotActivationFailureConsumesDiscovery(t *testing.T) {
	for _, failure := range []string{"origin-first", "origin-final", "canceled", "child-close", "nil-manager", "missing-production-origin"} {
		t.Run(failure, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
				t.Fatal(err)
			}
			discovery, _ := openQuotaActivationFixture(t, f)
			originals := discovery.state.roots
			root := originals[0].file.Name()
			before := recoveryTree(t, root)
			checks := 0
			verify := func(context.Context) error {
				checks++
				if failure == "origin-first" || failure == "origin-final" && checks == 2 {
					return errors.New("supplied manager is not the original activated allocator")
				}
				if failure == "child-close" && checks == 2 {
					if err := originals[1].file.Close(); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}
			ctx := context.Background()
			if failure == "canceled" {
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			}
			var active *FileSnapshotter
			var err error
			switch failure {
			case "nil-manager":
				active, err = discovery.activate(ctx, (*quotaCreatorManager)(nil), verify)
			case "missing-production-origin":
				active, err = discovery.Activate(ctx, &storagequota.Manager{})
			default:
				active, err = discovery.activate(ctx, f.manager, verify)
			}
			if err == nil || active != nil {
				t.Fatal("uncertain activation returned a creator")
			}
			for _, original := range originals {
				if original.file.Fd() != ^uintptr(0) {
					t.Fatal("activation failure retained an owned descriptor")
				}
			}
			if _, err := discovery.activate(context.Background(), f.manager, verify); !errors.Is(err, os.ErrClosed) {
				t.Fatal("failed discovery could be activated again", err)
			}
			if err := discovery.Close(); err != nil {
				t.Fatal("Close repeated an uncertain descriptor release", err)
			}
			gate, err := openQuotaCreatorGate(root)
			if err != nil {
				t.Fatal("failed activation retained its EX root lock", err)
			}
			if err := gate.close(); err != nil {
				t.Fatal(err)
			}
			if _, err := f.manager.InspectAllocation(context.Background(), f.request.Reservation); err != nil {
				t.Fatal("failed activation closed the borrowed allocator", err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("failed activation changed original storage")
			}
		})
	}
}

// TestQuotaSnapshotDiscoveryRequiresOriginWithEmptyInventory rejects empty
// graphs whose allocator origin is absent or already unusable, even though no
// quota record would otherwise invoke the borrowed observer during discovery.
func TestQuotaSnapshotDiscoveryRequiresOriginWithEmptyInventory(t *testing.T) {
	for _, absent := range []bool{true, false} {
		t.Run(map[bool]string{true: "missing", false: "unusable"}[absent], func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			discovery, _ := openQuotaActivationFixture(t, f)
			if !absent {
				discovery.origin = &storagequota.ManagerDiscovery{}
			}
			root := filepath.Dir(f.snapshotter.intentRoot)
			before := recoveryTree(t, root)
			report, err := discovery.Discover(context.Background())
			if err == nil || report != (RecoverReport{}) {
				t.Fatal("empty graph bypassed its unusable allocator origin", err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) || f.manager.limitsCalls != 0 || f.manager.labelCalls != 0 {
				t.Fatal("failed empty discovery changed storage or quota")
			}
		})
	}
}
