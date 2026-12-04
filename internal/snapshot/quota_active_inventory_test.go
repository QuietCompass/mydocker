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

// TestActiveQuotaInventoryPreservesPendingOriginals captures every actual
// creator response-loss boundary without releasing EX, completing preparation
// or invoking any write/sync seam. Shared discovery must remain excluded.
func TestActiveQuotaInventoryPreservesPendingOriginals(t *testing.T) {
	for _, boundary := range []string{"intent.json", "parent.json", "upper.json", "work.json", "quota-prepared.json", "complete"} {
		t.Run(boundary, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			if boundary != "complete" {
				f.snapshotter.stableWriteFn = func(path string, value any) error {
					if err := writeExclusiveJSON(path, value); err != nil {
						return err
					}
					if filepath.Base(path) == boundary {
						return errors.New("lost checkpoint response")
					}
					return nil
				}
			}
			_, err := f.snapshotter.PrepareQuota(context.Background(), f.request)
			if (err == nil) != (boundary == "complete") {
				t.Fatalf("checkpoint: %v", err)
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Dir(f.snapshotter.intentRoot)
			before := recoveryTree(t, root)
			limits, labels := f.manager.limitsCalls, f.manager.labelCalls
			forbidFingerprintEffects(t, f.snapshotter)
			f.manager.observe = func(string) {
				if f.snapshotter.lifecycle.TryLock() {
					f.snapshotter.lifecycle.Unlock()
					t.Fatal("inventory released its lifecycle lock during observation")
				}
			}
			inventory, err := f.snapshotter.QuotaInventory(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			requireQuotaInventoryOriginals(t, inventory, control, f.request, f.manager.allocation)
			if other, err := DiscoverSnapshotStore(context.Background(), root, f.snapshotter.chains, f.manager); err == nil {
				_ = other.Close()
				t.Fatal("active inventory released its original EX gate")
			}
			if f.manager.limitsCalls != limits || f.manager.labelCalls != labels || !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("inventory changed private preparation")
			}
			f.manager.observe = nil
			discovery := openQuotaInventoryFixture(t, f, f.manager)
			shared, err := discovery.QuotaInventory(context.Background())
			if err != nil || !reflect.DeepEqual(shared, inventory) {
				t.Fatalf("active/shared originals differ: %v", err)
			}
		})
	}
}

// TestActiveQuotaInventoryRejectsNewValidAllocation advances an intent-only
// allocation to another individually valid phase during the final semantic
// scan. A complete report must retain its first observed allocation value.
func TestActiveQuotaInventoryRejectsNewValidAllocation(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	f.snapshotter.stableWriteFn = func(path string, value any) error {
		if err := writeExclusiveJSON(path, value); err != nil {
			return err
		}
		return errors.New("lost intent response")
	}
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err == nil {
		t.Fatal("fixture did not retain pending intent")
	}
	calls := 0
	f.manager.observe = func(kind string) {
		if kind != "allocation" {
			t.Fatalf("intent-only fixture observed directories: %s", kind)
		}
		calls++
		if calls == 3 {
			f.manager.allocation.State = storagequota.AllocationLimitsPrepared
		}
	}
	forbidFingerprintEffects(t, f.snapshotter)
	inventory, err := f.snapshotter.QuotaInventory(context.Background())
	if calls != 3 || err == nil || !reflect.DeepEqual(inventory, QuotaInventory{}) {
		t.Fatalf("new valid allocation replaced original: calls=%d inventory=%+v err=%v", calls, inventory, err)
	}
	if f.manager.limitsCalls != 0 || f.manager.labelCalls != 0 {
		t.Fatal("observation prepared quota")
	}
}

// TestActiveQuotaInventoryRejectsFinalReplacement changes originals from the
// last allocator callback, after the semantic scans, so final raw checks must
// reject same-byte inode substitution, new unknown entries and cancellation.
func TestActiveQuotaInventoryRejectsFinalReplacement(t *testing.T) {
	for _, fault := range []string{"same-bytes-new-inode", "unknown-control", "root-replaced", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			f := newQuotaCreatorFixture(t)
			if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
				t.Fatal(err)
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			f.manager.observe = func(string) { calls++ }
			if _, err := f.snapshotter.QuotaInventory(context.Background()); err != nil {
				t.Fatal(err)
			}
			last := calls
			if last == 0 {
				t.Fatal("fixture missed allocator observation")
			}
			calls = 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.manager.observe = func(string) {
				calls++
				if calls != last {
					return
				}
				switch fault {
				case "same-bytes-new-inode":
					path := filepath.Join(control.Directory, "intent.json")
					payload, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					temporary := filepath.Join(t.TempDir(), "replacement")
					if err := os.WriteFile(temporary, payload, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(temporary, path); err != nil {
						t.Fatal(err)
					}
				case "unknown-control":
					if err := os.WriteFile(filepath.Join(control.Directory, "foreign"), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				case "root-replaced":
					quotaGatePeerReplaceRoot(t, f.snapshotter)
				case "canceled":
					cancel()
				}
			}
			limits, labels := f.manager.limitsCalls, f.manager.labelCalls
			forbidFingerprintEffects(t, f.snapshotter)
			inventory, err := f.snapshotter.QuotaInventory(ctx)
			if calls != last || err == nil || !reflect.DeepEqual(inventory, QuotaInventory{}) {
				t.Fatalf("final drift returned evidence: calls=%d/%d inventory=%+v err=%v", calls, last, inventory, err)
			}
			if f.manager.limitsCalls != limits || f.manager.labelCalls != labels {
				t.Fatal("failed discovery changed quota")
			}
		})
	}
}

// TestActiveQuotaInventoryLegacyAndClosed preserves legacy data and empty
// evidence, while a closed active creator can neither return data nor reopen SH.
func TestActiveQuotaInventoryLegacyAndClosed(t *testing.T) {
	s, _, root := newTestSnapshotter(t)
	prepareTestSnapshot(t, s)
	createRecoverableStaging(t, s, "quota-inventory-legacy")
	before := recoveryTree(t, root)
	forbidFingerprintEffects(t, s)
	first, err := s.QuotaInventory(context.Background())
	if err != nil || first.SchemaVersion != 1 || len(first.Entries) != 0 || len(first.EvidenceSHA256) != 64 {
		t.Fatalf("legacy inventory: %+v %v", first, err)
	}
	again, err := s.QuotaInventory(context.Background())
	if err != nil || !reflect.DeepEqual(first, again) || !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatalf("legacy changed: %v", err)
	}
	f := newQuotaCreatorFixture(t)
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	closed, err := f.snapshotter.QuotaInventory(context.Background())
	if err == nil || !reflect.DeepEqual(closed, QuotaInventory{}) {
		t.Fatalf("closed creator: %+v %v", closed, err)
	}
}
