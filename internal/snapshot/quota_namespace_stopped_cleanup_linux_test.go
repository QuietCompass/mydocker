//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/operation"
)

// AcquireStoppedNamespace binds the test lease to the exact original checkpoint
// and retains the same lock-order checks as completed-overlay cleanup tests.
func (f *namespaceCleanupTestFence) AcquireStoppedNamespace(ctx context.Context, request QuotaCleanupRequest, checkpoint QuotaNamespaceSourceCheckpoint) (QuotaNamespaceCleanupLease, error) {
	f.mu.Lock()
	f.acquires++
	if f.held || f.refs.StoppedSource == nil || checkpoint != *f.refs.StoppedSource || request != f.refs.Request || ctx.Err() != nil {
		f.mu.Unlock()
		return nil, ErrConflict
	}
	f.held = true
	return f, nil
}

// TestStoppedNamespaceQuotaRetirement exercises genuine source closure,
// exact rollback authority, strict empty-graph deletion and one-time retirement
// with ordinary files and the existing injected quota identity observer.
func TestStoppedNamespaceQuotaRetirement(t *testing.T) {
	for _, scenario := range []string{"closed", "changed-source", "foreign-result", "unexpected-data", "late-close"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			f, ops, _, _, _ := namespaceSourceFixture(t)
			var original *QuotaNamespaceSource
			var checkpoint QuotaNamespaceSourceCheckpoint
			closeFile := ops.close
			ops.close = func(file *os.File) error {
				err := closeFile(file)
				if scenario == "late-close" && original != nil && file == original.files[0] {
					return errors.Join(err, ErrConflict)
				}
				return err
			}
			_, outcome := f.snapshotter.withNewQuotaNamespaceSource(ctx, f.request, func(source *QuotaNamespaceSource) error {
				original = source
				var err error
				checkpoint, err = source.PreparationCheckpoint(ctx)
				if err != nil {
					return err
				}
				return source.StopBeforeMount(ctx, checkpoint)
			}, ops)
			if outcome == nil || original == nil || original.ClosedBeforeMount(outcome) != (scenario != "late-close") {
				t.Fatal("unexpected source closure", outcome)
			}
			request := QuotaCleanupRequest{Preparation: f.request, OperationID: f.request.Reservation.Intent.OperationID, Type: operation.TypeCreate, Fingerprint: f.request.Reservation.Intent.RequestFingerprint}
			digest, err := checkpoint.EvidenceChecksum()
			if err != nil {
				t.Fatal(err)
			}
			refs := QuotaNamespaceRelease{SchemaVersion: 4, Request: request, BootID: f.request.Reservation.Epoch.BootID, PreparedSHA256: digest, StoppedSource: &checkpoint, OwnerBirthSHA256: strings.Repeat("a", 64), ChildClosedSHA256: strings.Repeat("b", 64), ReleasedSHA256: strings.Repeat("c", 64)}
			control, err := f.snapshotter.readStableControl(ctx, f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			stage, _ := f.snapshotter.stablePaths(control)
			unexpected := filepath.Join(stage, "work", "unexpected")
			if scenario == "unexpected-data" {
				if err := os.WriteFile(unexpected, []byte("retain"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "changed-source" {
				checkpoint.Sources[1].Inode++
			}
			if scenario == "foreign-result" {
				outcome = errors.New(outcome.Error())
			}
			fence := &namespaceCleanupTestFence{store: f.snapshotter, refs: refs}
			manager := f.snapshotter.quotaManager.(*quotaPublishedManager)
			authority, err := f.snapshotter.RemoveStoppedNamespaceQuota(ctx, request, outcome, fence)
			if scenario != "closed" {
				if err == nil || manager.retireCalls != 0 {
					t.Fatal("unproven source retired", authority, err)
				}
				if scenario == "unexpected-data" {
					data, err := os.ReadFile(unexpected)
					if err != nil || string(data) != "retain" {
						t.Fatal("unexpected payload changed", err)
					}
				}
				return
			}
			if err != nil || authority.Validate() != nil || manager.retireCalls != 1 {
				t.Fatal(authority, err)
			}
			inventory, err := f.snapshotter.QuotaInventory(ctx)
			if err != nil || len(inventory.Entries) != 1 || inventory.Entries[0].NamespaceRetired == nil || inventory.Entries[0].NamespaceComplete != nil || inventory.Entries[0].StagingPresent {
				t.Fatal(inventory, err)
			}
			if _, err := f.snapshotter.RemoveStoppedNamespaceQuota(ctx, request, outcome, fence); err == nil || manager.retireCalls != 1 {
				t.Fatal("stopped source replayed", err)
			}
		})
	}
}
