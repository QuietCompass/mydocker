//go:build linux

package filesystem

import (
	"context"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/snapshot"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
)

// quotaRecoveryFixture creates independently validated domain and create
// binding values, then models private quota boundary evidence. It deliberately
// cannot supply a public storage policy because that schema does not exist.
func quotaRecoveryFixture(t *testing.T) (snapshot.QuotaInventory, []state.ContainerAttemptRecord, []state.OperationRecord) {
	t.Helper()
	f := newProviderFixture(t)
	sandbox, err := domain.NewSandbox(f.sandboxID, domain.SandboxSpec{})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Status.Phase, sandbox.Status.ObservedGeneration = domain.SandboxReady, domain.InitialGeneration
	pair, err := domain.NewContainerAttempt(sandbox, domain.ContainerID(f.owner.Target.ID), f.attemptID, f.process, f.image.Digest(), "")
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(map[string]any{
		"sandbox_id": f.sandboxID, "container_id": pair.Container.ID, "attempt_id": f.attemptID,
		"process": f.process, "image_digest": f.image.Digest(),
	})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := state.NewContainerCreateBinding(pair, f.owner.OperationID, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := storagequota.Resolve(storagequota.AttemptUpperWork, storagequota.Limits{AllocatedBytes: storagequota.MinAllocatedBytes, Inodes: storagequota.MinInodes})
	if err != nil {
		t.Fatal(err)
	}
	reservation := storagequota.Reservation{SchemaVersion: 3,
		Config: storagequota.ManagerConfig{ManagerID: strings.Repeat("a", 64), FirstProjectID: 100, LastProjectID: 200},
		Root:   storagequota.FilesystemRootIdentity{FilesystemUUID: strings.Repeat("b", 32), Inode: 2}, ProjectID: 100,
		Intent: storagequota.AllocationIntent{OperationID: f.owner.OperationID, Target: f.owner.Target, Generation: 1, OwnerToken: f.owner.Token,
			RequestFingerprint: fingerprint, SandboxID: string(f.sandboxID), AttemptID: string(f.attemptID), Policy: policy}}
	reservation.Epoch.BootID = "11111111-1111-4111-8111-111111111111"
	reservation.Epoch.Device, reservation.Epoch.MountID, reservation.Epoch.UniqueMountID = 1, 2, 3
	if err := reservation.Validate(); err != nil {
		t.Fatal(err)
	}
	inventory := snapshot.QuotaInventory{SchemaVersion: 1, EvidenceSHA256: strings.Repeat("c", 64), Entries: []snapshot.QuotaInventoryEntry{{
		Request:    snapshot.QuotaRequest{Key: f.owner.Token, ParentChainID: f.image.ChainID, AttemptID: f.attemptID, Reservation: reservation},
		Allocation: storagequota.Allocation{ProjectID: reservation.ProjectID, Intent: reservation.Intent, State: storagequota.AllocationReserved},
	}}}
	return inventory, []state.ContainerAttemptRecord{{ContainerAttempt: pair, CreateBinding: &binding}}, []state.OperationRecord{{Operation: operation.Operation{ID: f.owner.OperationID, Target: f.owner.Target, Type: operation.TypeCreate, Fingerprint: fingerprint}}}
}

// TestQuotaRecoveryRecordsRejectOrphansAndFalseAuthority exercises real
// cross-record joins and verifies even exact legacy identity never authorizes
// private quota state as a publicly recoverable Snapshot.
func TestQuotaRecoveryRecordsRejectOrphansAndFalseAuthority(t *testing.T) {
	for _, fault := range []string{"no-policy", "orphan-container", "orphan-operation", "fingerprint", "attempt", "binding", "allocation", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			inventory, containers, operations := quotaRecoveryFixture(t)
			want := ""
			switch fault {
			case "no-policy":
				want = "no public storage policy"
			case "orphan-container":
				containers = nil
				want = "no original Container"
			case "orphan-operation":
				operations = nil
				want = "no original create operation"
			case "fingerprint":
				operations[0].Operation.Fingerprint.SHA256 = strings.Repeat("d", 64)
				want = "conflicts with its original Container create"
			case "attempt":
				containers[0].ContainerAttempt.Attempt.ID = "other-attempt"
				want = "conflicts with its original Container create"
			case "binding":
				containers[0].CreateBinding = nil
				want = "independently persisted create binding"
			case "allocation":
				inventory.Entries[0].Allocation.ProjectID++
				want = "allocation conflicts"
			case "duplicate":
				inventory.Entries = append(inventory.Entries, inventory.Entries[0])
				want = "duplicate private"
			}
			if err := validateQuotaRecoveryRecords(inventory, containers, operations); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: %v", fault, err)
			}
		})
	}
}

// TestQuotaRecoveryBlocksEffectsAndRetainsOriginals verifies the actual
// Provider blocks private graphs before Recover, retains empty legacy originals
// across later engine callbacks, and rejects drift within one Discover call.
func TestQuotaRecoveryBlocksEffectsAndRetainsOriginals(t *testing.T) {
	t.Run("private-pending", func(t *testing.T) {
		f := newProviderFixture(t)
		inventory, containers, operations := quotaRecoveryFixture(t)
		f.snapshots.quotaRead = func() (snapshot.QuotaInventory, error) { return inventory.Clone(), nil }
		if verify, err := f.provider.CaptureRecoverySnapshot(context.Background(), containers, operations); err == nil || verify != nil {
			t.Fatal("private graph returned recovery authority")
		}
		if err := f.provider.DiscoverFilesystem(context.Background()); err == nil {
			t.Fatal("standalone discovery admitted private graph")
		}
		if _, err := f.provider.Recover(context.Background()); err == nil {
			t.Fatal("Recover admitted private graph")
		}
		for _, call := range f.log.snapshot() {
			if call != "snapshot.discover" && call != "mount.recover" && call != "bundle.discover" {
				t.Fatalf("unknown graph effect: %s", call)
			}
		}
	})
	t.Run("late-original", func(t *testing.T) {
		f := newProviderFixture(t)
		verify, err := f.provider.CaptureRecoverySnapshot(context.Background(), nil, nil)
		if err != nil || verify == nil {
			t.Fatalf("empty capture: %v", err)
		}
		if err := verify(context.Background()); err != nil {
			t.Fatal(err)
		}
		f.snapshots.quotaRead = func() (snapshot.QuotaInventory, error) {
			return snapshot.QuotaInventory{SchemaVersion: 1, EvidenceSHA256: strings.Repeat("b", 64)}, nil
		}
		if err := verify(context.Background()); err == nil {
			t.Fatal("accepted a newly valid original inventory")
		}
	})
	t.Run("within-discovery", func(t *testing.T) {
		f := newProviderFixture(t)
		calls := 0
		f.snapshots.quotaRead = func() (snapshot.QuotaInventory, error) {
			calls++
			return snapshot.QuotaInventory{SchemaVersion: 1, EvidenceSHA256: strings.Repeat(string(rune('a'+calls)), 64)}, nil
		}
		if _, err := f.provider.Recover(context.Background()); err == nil {
			t.Fatal("accepted inventory replacement across component callbacks")
		}
		for _, call := range f.log.snapshot() {
			if call == "snapshot.recover" || call == "bundle.recover" {
				t.Fatal("drift reached cleanup")
			}
		}
	})
}
