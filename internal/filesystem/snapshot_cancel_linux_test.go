//go:build linux

package filesystem

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/mount"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/rollback"
	"mydocker/internal/snapshot"
)

// cancellationRequest projects only the original immutable creator identities,
// never deriving missing receipt authority from a second Prepare invocation.
func cancellationRequest(fixture *providerFixture) providerapi.SnapshotRequest {
	return providerapi.SnapshotRequest{Owner: fixture.owner, SandboxID: fixture.sandboxID, AttemptID: fixture.attemptID, ImageDigest: fixture.image.Digest(),
		CreateBinding: providerapi.SnapshotCreateBinding{SchemaVersion: 1, ContainerID: domain.ContainerID(fixture.owner.Target.ID), AttemptID: fixture.attemptID, CreateOperationID: fixture.owner.OperationID,
			RequestFingerprint: operation.RequestFingerprint{Version: operation.CurrentFingerprintVersion, SHA256: strings.Repeat("a", 64)}, SpecIdentitySHA256: strings.Repeat("b", 64)}}
}

// cancellationCallRequest builds provider-boundary test data with a complete
// synthetic prefix. Engine tests independently exercise the authoritative Store
// construction; this fixture does not authenticate a durable rollback itself.
func cancellationCallRequest(t *testing.T, fixture *providerFixture) providerapi.SnapshotCancelRequest {
	t.Helper()
	request := cancellationRequest(fixture)
	cancel := providerapi.SnapshotCancelRequest{Request: request, Fence: providerapi.SnapshotRollbackFence{
		SchemaVersion: 1,
		CreateOperation: operation.Operation{SchemaVersion: operation.SchemaVersion, ID: request.Owner.OperationID, Type: operation.TypeCreate,
			Target: request.Owner.Target, Fingerprint: request.CreateBinding.RequestFingerprint, State: operation.StateRunning,
			Stage: operation.StageRollback, Result: operation.ResultPending, Reason: operation.ReasonNone},
		RollbackCause: rollback.Cause{Reason: operation.ReasonInternal, Message: "original Snapshot prepare failure"},
	}}
	for index, kind := range []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams} {
		backend := ownership.ProviderLinux
		if index == 0 {
			backend = ownership.ProviderCgroupV2
		}
		cancel.Fence.Receipts[index] = ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: backend, Kind: kind,
			LocalID: string(kind), Owner: request.Owner, EvidenceSHA256: strings.Repeat("c", 64)}
	}
	if err := cancel.Validate(); err != nil {
		t.Fatal(err)
	}
	return cancel
}

// TestCancelSnapshotOriginalAcquisition handles both unpublished and published
// response loss with the exact original spec and a verified absent mount target.
func TestCancelSnapshotOriginalAcquisition(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "published", true: "pending"}[pending], func(t *testing.T) {
			fixture := newProviderFixture(t)
			receipt := fixture.acquireSnapshot(t)
			key := receipt.Attributes["snapshot_key"]
			fixture.snapshots.pending = map[string]bool{key: pending}
			before := len(fixture.log.snapshot())
			result, err := fixture.provider.CancelSnapshot(context.Background(), cancellationCallRequest(t, fixture))
			if err != nil || result.Validate() != nil || result.Disposition != providerapi.CleanupRemoved {
				t.Fatalf("cancel: %+v %v", result, err)
			}
			want := []snapshotCancelCall{{key, fixture.image.ChainID, fixture.attemptID, snapshot.MountStateAbsent}}
			if !reflect.DeepEqual(fixture.snapshots.cancellations, want) {
				t.Fatalf("cancellation changed original spec: %+v", fixture.snapshots.cancellations)
			}
			for _, call := range fixture.log.snapshot()[before:] {
				if call == "snapshot.prepare" {
					t.Fatal("cancel reacquired a missing receipt")
				}
			}
			fixture.images.ensureErr = errors.New("Image unavailable after cancellation")
			result, err = fixture.provider.CancelSnapshot(context.Background(), cancellationCallRequest(t, fixture))
			if err != nil || result.Disposition != providerapi.CleanupAlreadyAbsent || len(fixture.snapshots.cancellations) != 1 {
				t.Fatalf("absent retry unnecessarily reopened Image or cancellation: %+v %v", result, err)
			}
		})
	}
}

// TestCancelSnapshotAbsentBeforeImageAvailability permits definite pre-Prepare
// Image failures to finish rollback without creating any snapshot or intent.
func TestCancelSnapshotAbsentBeforeImageAvailability(t *testing.T) {
	fixture := newProviderFixture(t)
	fixture.images.ensureErr = errors.New("Image preflight failed before snapshot creation")
	result, err := fixture.provider.CancelSnapshot(context.Background(), cancellationCallRequest(t, fixture))
	if err != nil || result.Disposition != providerapi.CleanupAlreadyAbsent || result.Validate() != nil {
		t.Fatalf("absent cancellation: %+v %v", result, err)
	}
	for _, call := range fixture.log.snapshot() {
		if call == "image.ensure" || call == "snapshot.prepare" || call == "snapshot.cancel" {
			t.Fatalf("absent cancellation performed %s", call)
		}
	}
}

// TestCancelSnapshotRejectsUnknownMountAndChangedSpec keeps pending ownership
// intact when either live mount absence or the immutable acquisition mismatches.
func TestCancelSnapshotRejectsUnknownMountAndChangedSpec(t *testing.T) {
	for _, kind := range []string{"mounted", "foreign-absence", "attempt", "chain", "cancel-error"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newProviderFixture(t)
			receipt := fixture.acquireSnapshot(t)
			key := receipt.Attributes["snapshot_key"]
			fixture.snapshots.pending = map[string]bool{key: true}
			request := cancellationCallRequest(t, fixture)
			switch kind {
			case "mounted":
				fixture.mounts.setInspectHook(func(value mount.Inspection) mount.Inspection { value.Status = mount.StatusMountedOwned; return value })
			case "foreign-absence":
				fixture.mounts.setInspectHook(func(value mount.Inspection) mount.Inspection { value.TargetID = "other-target"; return value })
			case "attempt":
				request.Request.AttemptID = "other-attempt"
			case "chain":
				value := fixture.snapshots.entries[key]
				value.ParentChainID = "sha256:" + strings.Repeat("b", 64)
				fixture.snapshots.entries[key] = value
			case "cancel-error":
				fixture.snapshots.cancelErr = errors.New("uncertain cancellation")
			}
			result, err := fixture.provider.CancelSnapshot(context.Background(), request)
			if err == nil || result != (providerapi.CleanupObservation{}) || !fixture.snapshots.pending[key] {
				t.Fatalf("unsafe cancellation: %+v %v", result, err)
			}
			if (kind == "mounted" || kind == "foreign-absence") && len(fixture.snapshots.cancellations) != 0 {
				t.Fatal("uncertain mount reached snapshot mutation")
			}
		})
	}
}

// uncertainCancelSnapshotter injects unclassified discovery or a falsely
// successful Cancel so the real provider must demand its own absence readback.
type uncertainCancelSnapshotter struct {
	*fakeSnapshotter
	getErr      error
	keepPending bool
}

// Get preserves the normal fake contract except for one explicit unknown read.
func (backend uncertainCancelSnapshotter) Get(ctx context.Context, key string) (snapshot.Snapshot, error) {
	if backend.getErr != nil {
		return snapshot.Snapshot{}, backend.getErr
	}
	return backend.fakeSnapshotter.Get(ctx, key)
}

// Cancel can report success without deleting the entry to test postcondition
// validation; every ordinary case still checks the complete original fake spec.
func (backend uncertainCancelSnapshotter) Cancel(ctx context.Context, key, chain string, attempt domain.AttemptID, state snapshot.MountState) error {
	if backend.keepPending {
		return nil
	}
	return backend.fakeSnapshotter.Cancel(ctx, key, chain, attempt, state)
}

// TestCancelSnapshotRequiresClassifiedStateAndFinalAbsence prevents unknown
// discovery or a backend's unsupported success from releasing rollback resources.
func TestCancelSnapshotRequiresClassifiedStateAndFinalAbsence(t *testing.T) {
	for _, kind := range []string{"unknown-discovery", "pending-after-cancel"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newProviderFixture(t)
			receipt := fixture.acquireSnapshot(t)
			key := receipt.Attributes["snapshot_key"]
			fixture.snapshots.pending = map[string]bool{key: true}
			backend := uncertainCancelSnapshotter{fakeSnapshotter: fixture.snapshots, keepPending: true}
			if kind == "unknown-discovery" {
				backend.getErr = errors.New("unclassified original snapshot graph")
			}
			fixture.provider.snapshots = backend
			result, err := fixture.provider.CancelSnapshot(context.Background(), cancellationCallRequest(t, fixture))
			if err == nil || result != (providerapi.CleanupObservation{}) || !fixture.snapshots.pending[key] {
				t.Fatalf("uncertain backend completed cancellation: %+v %v", result, err)
			}
		})
	}
}

// TestRemoveSnapshotContinuesOnlyOriginalPublishedDeletion distinguishes normal
// Unknown inspection from a cleanup-only original receipt comparison; altered
// evidence or a never-published pending graph must still block all deletion.
func TestRemoveSnapshotContinuesOnlyOriginalPublishedDeletion(t *testing.T) {
	for _, kind := range []string{"original", "changed-receipt", "changed-metadata", "unpublished"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newProviderFixture(t)
			receipt := fixture.acquireSnapshot(t)
			key := receipt.Attributes["snapshot_key"]
			fixture.snapshots.deleting = map[string]bool{key: true}
			switch kind {
			case "changed-receipt":
				receipt.EvidenceSHA256 = strings.Repeat("f", 64)
			case "changed-metadata":
				fixture.snapshots.setGetHook(func(value snapshot.Snapshot) snapshot.Snapshot { value.UpperIdentity.Inode++; return value })
			case "unpublished":
				fixture.snapshots.deleting[key] = false
				fixture.snapshots.pending = map[string]bool{key: true}
			}
			scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: receipt}
			before, err := fixture.provider.InspectSnapshot(context.Background(), scope)
			if err != nil || before.Presence != providerapi.PresenceUnknown {
				t.Fatalf("incomplete snapshot claimed ordinary presence: %+v %v", before, err)
			}
			result, err := fixture.provider.RemoveSnapshot(context.Background(), scope)
			if kind == "original" {
				if err != nil || result.Validate() != nil || len(fixture.snapshots.removed) != 1 {
					t.Fatalf("original interrupted deletion failed: %+v %v", result, err)
				}
			} else if err == nil || result != (providerapi.CleanupObservation{}) || len(fixture.snapshots.removed) != 0 {
				t.Fatalf("unverified original receipt reached Remove: %+v %v", result, err)
			}
		})
	}
}

// TestCancelSnapshotRejectsInvalidFenceBeforeObservation requires an original
// rollback even for absent storage, before mount, Image or Snapshot read calls.
func TestCancelSnapshotRejectsInvalidFenceBeforeObservation(t *testing.T) {
	for _, fault := range []string{"missing-fence", "not-rollback", "cause", "cleanup-fingerprint", "receipt-order", "receipt-adopted"} {
		t.Run(fault, func(t *testing.T) {
			fixture := newProviderFixture(t)
			cancel := cancellationCallRequest(t, fixture)
			switch fault {
			case "missing-fence":
				cancel.Fence = providerapi.SnapshotRollbackFence{}
			case "not-rollback":
				cancel.Fence.CreateOperation.Stage = operation.StageSnapshotPrepare
			case "cause":
				cancel.Fence.RollbackCause.Message = ""
			case "cleanup-fingerprint":
				cancel.Fence.CreateOperation.Fingerprint.SHA256 = strings.Repeat("d", 64)
			case "receipt-order":
				cancel.Fence.Receipts[1], cancel.Fence.Receipts[2] = cancel.Fence.Receipts[2], cancel.Fence.Receipts[1]
			case "receipt-adopted":
				cancel.Fence.Receipts[2].Adopted = true
			}
			before := fixture.log.snapshot()
			result, err := fixture.provider.CancelSnapshot(context.Background(), cancel)
			if err == nil || result != (providerapi.CleanupObservation{}) || !reflect.DeepEqual(before, fixture.log.snapshot()) {
				t.Fatalf("invalid rollback reached filesystem observation: result=%+v err=%v calls=%v", result, err, fixture.log.snapshot())
			}
		})
	}
}
