//go:build linux && amd64

package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/storagequota"
)

// openQuotaInventoryFixture releases the actual creator EX gate before opening
// the same ordinary-file tree through the production shared discovery protocol.
func openQuotaInventoryFixture(t *testing.T, f *quotaCreatorFixture, observer QuotaObserver) *Discovery {
	t.Helper()
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	discovery, err := DiscoverSnapshotStore(context.Background(), filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, observer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := discovery.Close(); err != nil {
			t.Error(err)
		}
	})
	return discovery
}

// requireQuotaInventoryOriginals compares exported values to separately read
// strict creator records, including absent births and retained cleanup originals.
func requireQuotaInventoryOriginals(t *testing.T, inventory QuotaInventory, control *stableControl, request QuotaRequest, allocation storagequota.Allocation) {
	t.Helper()
	if inventory.SchemaVersion != 1 || len(inventory.Entries) != 1 || len(inventory.EvidenceSHA256) != 64 {
		t.Fatalf("incomplete quota inventory: %+v", inventory)
	}
	entry := inventory.Entries[0]
	if entry.IntentSchemaVersion != 2 || entry.Request != request || entry.IntentChecksum != control.Intent.Checksum || len(entry.ControlSHA256) != 64 || entry.Allocation != allocation ||
		!reflect.DeepEqual(entry.Births, control.Quota.Fresh) || !reflect.DeepEqual(entry.Prepared, control.Quota.Prepared) || !reflect.DeepEqual(entry.Delete, control.Quota.Delete) || !reflect.DeepEqual(entry.Removed, control.Quota.Removed) || !reflect.DeepEqual(entry.Retired, control.Quota.Retired) {
		t.Fatal("quota inventory changed or omitted original creator/allocation evidence")
	}
	encoded, err := json.Marshal(inventory)
	if err != nil || bytes.Contains(encoded, []byte(control.Intent.StagingName)) || bytes.Contains(encoded, []byte(control.Directory)) || bytes.Contains(encoded, []byte("staging_name")) {
		t.Fatalf("private inventory exported a data/control path: %v", err)
	}
}

// TestQuotaInventoryPreservesCreationCheckpoints exports actual response-loss
// windows without recreating missing births, setting limits or finishing labels.
func TestQuotaInventoryPreservesCreationCheckpoints(t *testing.T) {
	for _, boundary := range []string{"intent.json", "parent.json", "upper.json", "work.json", "quota-prepared.json", "complete"} {
		t.Run(boundary, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			if boundary != "complete" {
				f.snapshotter.stableWriteFn = func(path string, value any) error {
					if err := writeExclusiveJSON(path, value); err != nil {
						return err
					}
					if filepath.Base(path) == boundary {
						return errors.New("lost creator checkpoint response")
					}
					return nil
				}
			}
			_, err := f.snapshotter.PrepareQuota(context.Background(), f.request)
			if (boundary == "complete") != (err == nil) {
				t.Fatalf("creation did not reach its requested checkpoint: %v", err)
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			discovery := openQuotaInventoryFixture(t, f, f.manager)
			root := filepath.Dir(f.snapshotter.intentRoot)
			before := recoveryTree(t, root)
			limits, labels := f.manager.limitsCalls, f.manager.labelCalls
			inventory, err := discovery.QuotaInventory(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			requireQuotaInventoryOriginals(t, inventory, control, f.request, f.manager.allocation)
			if inventory.Entries[0].StagingPresent != (control.Quota.Fresh[0] != nil) {
				t.Fatal("inventory confused private staging with absent data")
			}
			repeated, err := discovery.QuotaInventory(context.Background())
			if err != nil || !reflect.DeepEqual(repeated, inventory) || f.manager.limitsCalls != limits || f.manager.labelCalls != labels || !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatalf("read-only inventory changed storage or its captured originals: %v", err)
			}
		})
	}
}

// TestQuotaInventoryPreservesRetirementAndClone verifies the complete original
// private rollback survives removal and that exported optional records/maps are
// independent copies, without another Retire call or filesystem mutation.
func TestQuotaInventoryPreservesRetirementAndClone(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	request, manager := quotaCancellationFixture(t, f)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	if _, err := f.snapshotter.CancelQuota(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	discovery := openQuotaInventoryFixture(t, f, manager)
	before := recoveryTree(t, filepath.Dir(f.snapshotter.intentRoot))
	retireCalls := manager.retireCalls
	inventory, err := discovery.QuotaInventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	requireQuotaInventoryOriginals(t, inventory, control, f.request, manager.allocation)
	if inventory.Entries[0].StagingPresent || inventory.Entries[0].Retired == nil {
		t.Fatal("retired inventory lost its original completed-removal distinction")
	}
	cloned := inventory.Clone()
	entry := &cloned.Entries[0]
	entry.Births[0].Directory.Identity.Inode++
	entry.Prepared.IntentChecksum = "changed"
	entry.Delete.Graph.BirthCount = 0
	if entry.Delete.Cancellation.Fence.Receipts[0].Attributes == nil {
		entry.Delete.Cancellation.Fence.Receipts[0].Attributes = make(map[string]string)
	}
	entry.Delete.Cancellation.Fence.Receipts[0].Attributes["caller-change"] = "changed"
	entry.Removed.Evidence.RemovedBirthCount = 0
	entry.Retired.Checksum = "changed"
	entry.Request.Key = "changed"
	requireQuotaInventoryOriginals(t, inventory, control, f.request, manager.allocation)
	repeated, err := discovery.QuotaInventory(context.Background())
	if err != nil || !reflect.DeepEqual(repeated, inventory) || manager.retireCalls != retireCalls || !reflect.DeepEqual(before, recoveryTree(t, filepath.Dir(f.snapshotter.intentRoot))) {
		t.Fatalf("inventory aliases or resumes private retirement: %v", err)
	}
}

// TestQuotaInventoryPreservesCleanupCheckpoints exports the frozen original
// graph while its live directory prefix shortens, without completing any rmdir,
// removal record or allocator retirement that lost its original response.
func TestQuotaInventoryPreservesCleanupCheckpoints(t *testing.T) {
	for _, boundary := range []string{"quota-delete.json", "work", "quota-removed.json"} {
		t.Run(boundary, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			request, manager := quotaCancellationFixture(t, f)
			if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
				t.Fatal(err)
			}
			lost := errors.New("cleanup checkpoint response lost")
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if filepath.Base(path) == boundary {
					return lost
				}
				return nil
			}
			f.snapshotter.stableDeleteOps = &stableDeleteOps{unlink: func(fd int, name string, flags int) error {
				if err := unix.Unlinkat(fd, name, flags); err != nil {
					return err
				}
				if name == boundary {
					return lost
				}
				return nil
			}}
			if _, err := f.snapshotter.CancelQuota(context.Background(), request); !errors.Is(err, lost) {
				t.Fatalf("cleanup did not reach the real checkpoint: %v", err)
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			discovery := openQuotaInventoryFixture(t, f, manager)
			before := recoveryTree(t, filepath.Dir(f.snapshotter.intentRoot))
			retireCalls, limits, labels := manager.retireCalls, manager.limitsCalls, manager.labelCalls
			inventory, err := discovery.QuotaInventory(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			requireQuotaInventoryOriginals(t, inventory, control, f.request, manager.allocation)
			entry := inventory.Entries[0]
			if entry.Delete == nil || entry.Delete.Graph.BirthCount != 3 || entry.Retired != nil || entry.StagingPresent != (boundary != "quota-removed.json") {
				t.Fatal("inventory lost the original full graph or promoted cleanup")
			}
			if manager.retireCalls != retireCalls || manager.limitsCalls != limits || manager.labelCalls != labels || !reflect.DeepEqual(before, recoveryTree(t, filepath.Dir(f.snapshotter.intentRoot))) {
				t.Fatal("cleanup inventory resumed mutation")
			}
		})
	}
}

// TestQuotaInventoryEmptyAndLegacyRemainComplete returns no private entries
// for legacy data while still binding and verifying the whole original graph.
func TestQuotaInventoryEmptyAndLegacyRemainComplete(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		snapshotter, chains, root := newTestSnapshotter(t)
		if legacy {
			prepareTestSnapshot(t, snapshotter)
		}
		discovery, err := DiscoverSnapshotStore(context.Background(), root, chains, nil)
		if err != nil {
			t.Fatal(err)
		}
		before := recoveryTree(t, root)
		inventory, err := discovery.QuotaInventory(context.Background())
		if err != nil || inventory.SchemaVersion != 1 || len(inventory.Entries) != 0 || len(inventory.EvidenceSHA256) != 64 || !reflect.DeepEqual(before, recoveryTree(t, root)) {
			t.Fatalf("legacy/empty inventory was not complete and read-only: %v", err)
		}
		if err := discovery.Close(); err != nil {
			t.Fatal(err)
		}
		if inventory, err := discovery.QuotaInventory(context.Background()); !errors.Is(err, os.ErrClosed) || !reflect.DeepEqual(inventory, QuotaInventory{}) {
			t.Fatalf("closed inventory returned evidence: %+v %v", inventory, err)
		}
	}
}

// TestQuotaInventoryRejectsOriginalDrift returns zero evidence when an original
// inode changes, an unknown control appears or a late allocator callback changes
// already observed files. It never repairs or re-baselines the captured graph.
func TestQuotaInventoryRejectsOriginalDrift(t *testing.T) {
	for _, scenario := range []string{"same-bytes-new-inode", "unknown-control", "late-callback", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
				t.Fatal(err)
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			discovery := openQuotaInventoryFixture(t, f, f.manager)
			path := filepath.Join(control.Directory, "intent.json")
			replace := func() {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				temporary := filepath.Join(t.TempDir(), "original-copy")
				if err := os.WriteFile(temporary, data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(temporary, path); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch scenario {
			case "same-bytes-new-inode":
				replace()
			case "unknown-control":
				if err := os.WriteFile(filepath.Join(control.Directory, "foreign"), []byte("retain"), 0600); err != nil {
					t.Fatal(err)
				}
			case "late-callback":
				f.manager.observe = func(string) { f.manager.observe = nil; replace() }
			case "canceled":
				cancel()
			}
			limits, labels := f.manager.limitsCalls, f.manager.labelCalls
			inventory, err := discovery.QuotaInventory(ctx)
			if err == nil || !reflect.DeepEqual(inventory, QuotaInventory{}) || f.manager.limitsCalls != limits || f.manager.labelCalls != labels {
				t.Fatalf("drift or cancellation produced inventory/effects: %+v %v", inventory, err)
			}
		})
	}
}

// TestQuotaInventoryExclusiveRequiresOriginalAllocator ensures empty EX stores
// cannot export apparently valid startup evidence without a live concrete origin.
func TestQuotaInventoryExclusiveRequiresOriginalAllocator(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	discovery, err := discoverQuotaSnapshotStore(context.Background(), filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	defer discovery.Close()
	for _, origin := range []*storagequota.ManagerDiscovery{nil, {}} {
		discovery.origin = origin
		inventory, err := discovery.QuotaInventory(context.Background())
		if err == nil || !reflect.DeepEqual(inventory, QuotaInventory{}) {
			t.Fatalf("unavailable allocator origin exported empty EX evidence: %+v %v", inventory, err)
		}
	}
}

// TestActorRecoveryInventoryRejectsUnownedStaging starts from the original
// empty layout, then adds a valid legacy stage which a quota-only list excludes.
func TestActorRecoveryInventoryRejectsUnownedStaging(t *testing.T) {
	s, _, _ := newTestSnapshotter(t)
	ctx := context.Background()
	original, err := s.EmptyRecoveryFingerprint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := s.ActorRecoveryInventory(ctx, original)
	if err != nil || len(inventory.Entries) != 0 || len(inventory.EvidenceSHA256) != 64 {
		t.Fatalf("empty original: %+v, %v", inventory, err)
	}
	if _, err := s.ActorRecoveryInventory(ctx, "different original"); err == nil {
		t.Fatal("different original layout accepted")
	}
	createRecoverableStaging(t, s, "preserved-stage")
	if got, err := s.ActorRecoveryInventory(ctx, original); err == nil || got.EvidenceSHA256 != "" {
		t.Fatal("accepted unowned valid staging")
	}
}
