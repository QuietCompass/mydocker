package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// guardedSnapshotBackend captures the engine's live scope while retaining the
// existing fake host behavior; no filesystem or namespace effects are performed.
type guardedSnapshotBackend struct {
	*fakeHost
	guard         provider.SnapshotCleanupGuard
	observed      provider.SnapshotRollbackState
	denyAdmission bool
	guardAttempts int
}

// remember verifies original store values twice and mutates the first copy to
// prove that the provider cannot change subsequent authoritative observations.
func (backend *guardedSnapshotBackend) remember(ctx context.Context, guard provider.SnapshotCleanupGuard) error {
	backend.guardAttempts++
	first, err := guard.Verify(ctx)
	if err != nil {
		return err
	}
	backend.guard, backend.observed = guard, first
	first.Fence.Receipts[0].Attributes = map[string]string{"caller": "changed"}
	second, err := guard.Verify(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(second, backend.observed) {
		return errors.New("guard returned aliased store records")
	}
	return nil
}

// quotaGuardReadStore alters only the guard's read view after real engine
// creation/checkpointing, modeling incomplete external Store implementations.
type quotaGuardReadStore struct {
	state.Store
	edit func(*state.OperationRecord)
}

// View lends an immutable altered reader while all writes use the real Store.
func (store quotaGuardReadStore) View(ctx context.Context, action func(state.Reader) error) error {
	return store.Store.View(ctx, func(reader state.Reader) error { return action(quotaGuardReadReader{Reader: reader, edit: store.edit}) })
}

// quotaGuardReadReader preserves every unrelated read and changes only operation
// rollback metadata so the real guard must independently check its provenance.
type quotaGuardReadReader struct {
	state.Reader
	edit func(*state.OperationRecord)
}

// GetOperation returns the actual operation with a deterministic rollback fault.
func (reader quotaGuardReadReader) GetOperation(id operation.OperationID) (state.OperationRecord, error) {
	record, err := reader.Reader.GetOperation(id)
	if err == nil {
		reader.edit(&record)
	}
	return record, err
}

// TestQuotaCleanupGuardRequiresEveryOriginalRollbackDescriptor drives the real
// Create/Rollback caller and rejects empty, reordered or unfenced inverses before
// its provider can turn a three-receipt prefix into reserve-only cleanup.
func TestQuotaCleanupGuardRequiresEveryOriginalRollbackDescriptor(t *testing.T) {
	for _, fault := range []string{"empty", "reordered", "unstarted"} {
		t.Run(fault, func(t *testing.T) {
			host := newFakeHost()
			runtime, _ := testEngine(t, host)
			request := m4bContainerRequest("quota-guard-original", domain.ProcessSpec{})
			prepareM4BSandbox(t, runtime, host, request.SandboxID)
			backend := &guardedSnapshotBackend{fakeHost: host}
			runtime.providers.Filesystem = backend
			host.failAfterEnsureKind = ownership.KindSnapshot
			if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("expected Snapshot response loss")
			}
			runtime.store = quotaGuardReadStore{Store: runtime.store, edit: func(record *state.OperationRecord) {
				if record.Operation.ID != request.OperationID || record.Operation.Stage != operation.StageRollback {
					return
				}
				switch fault {
				case "empty":
					record.Rollback = nil
				case "reordered":
					record.Rollback[0], record.Rollback[1] = record.Rollback[1], record.Rollback[0]
				case "unstarted":
					record.Rollback[0].Started = false
				}
			}}
			if _, err := runtime.RollbackCreate(context.Background(), request.OperationID, lifecycle.Failure{Reason: operation.ReasonInternal, Message: "original quota rollback"}); err == nil {
				t.Fatal("incomplete original rollback admitted")
			}
			if backend.guardAttempts != 1 || len(host.snapshotCancelRequests) != 0 || !host.present[ownership.KindSnapshot] || !host.present[ownership.KindStreams] {
				t.Fatal("guard was bypassed or cleanup ran", backend.guardAttempts, host.snapshotCancelRequests)
			}
		})
	}
}

// CancelSnapshotWithGuard consumes the borrowed original pre-snapshot fence
// before delegating the uncertain acquisition's existing cleanup behavior.
func (backend *guardedSnapshotBackend) CancelSnapshotWithGuard(ctx context.Context, request provider.SnapshotCancelRequest, guard provider.SnapshotCleanupGuard) (provider.CleanupObservation, error) {
	if err := backend.remember(ctx, guard); err != nil {
		return provider.CleanupObservation{}, err
	}
	return backend.fakeHost.CancelSnapshot(ctx, request)
}

// RemoveSnapshotWithGuard requires the exact pending receipt under the borrowed
// target lock and then performs only the fixture's in-memory inverse.
func (backend *guardedSnapshotBackend) RemoveSnapshotWithGuard(ctx context.Context, request provider.OwnedReceiptRequest, guard provider.SnapshotCleanupGuard) (provider.CleanupObservation, error) {
	if err := backend.remember(ctx, guard); err != nil {
		return provider.CleanupObservation{}, err
	}
	if backend.observed.Snapshot == nil || !reflect.DeepEqual(*backend.observed.Snapshot, request.Receipt) {
		return provider.CleanupObservation{}, errors.New("snapshot receipt changed")
	}
	return backend.fakeHost.RemoveSnapshot(ctx, request)
}

// AdmitSnapshotRuntime models the explicit incomplete quota execution gate.
func (backend *guardedSnapshotBackend) AdmitSnapshotRuntime(context.Context, provider.OwnedReceiptRequest) error {
	if backend.denyAdmission {
		return errors.New("quota execution is not connected")
	}
	return nil
}

// TestQuotaCleanupGuardOriginalPrefixesAndExpiry exercises real engine Store
// checkpoints for both uncertain and published snapshot acquisition and confirms
// that the callback cannot retain authority after the target lock is released.
func TestQuotaCleanupGuardOriginalPrefixesAndExpiry(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(map[bool]string{false: "uncertain_snapshot", true: "published_before_overlay"}[published], func(t *testing.T) {
			host := newFakeHost()
			runtime, _ := testEngine(t, host)
			request := m4bContainerRequest("quota-prefix", domain.ProcessSpec{})
			prepareM4BSandbox(t, runtime, host, request.SandboxID)
			backend := &guardedSnapshotBackend{fakeHost: host, denyAdmission: published}
			runtime.providers.Filesystem = backend
			if !published {
				host.failAfterEnsureKind = ownership.KindSnapshot
			}
			if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("expected rejected or interrupted acquisition")
			}
			if !published {
				if _, err := runtime.RollbackCreate(context.Background(), request.OperationID, lifecycle.Failure{Reason: operation.ReasonInternal, Message: "original quota rollback"}); err != nil {
					t.Fatal(err)
				}
			}
			progress, err := runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
			if err != nil || progress.Operation.State != operation.StateFailed {
				t.Fatalf("rollback did not finish: %+v %v", progress, err)
			}
			if backend.guard == nil || (backend.observed.Snapshot != nil) != published || backend.observed.Request.Owner.OperationID != request.OperationID {
				t.Fatal("missing original guarded prefix")
			}
			if _, err := backend.guard.Verify(context.Background()); err == nil {
				t.Fatal("guard survived released target lock")
			}
			if host.created[ownership.KindOverlayMount] != 0 || host.created[ownership.KindInitProcess] != 0 {
				t.Fatal("unsupported execution acquired overlay or init")
			}
		})
	}
}

// TestQuotaCleanupGuardRejectsUncheckpointedInitEffects demonstrates why five
// receipts cannot prove no process references: init may exist before its receipt.
func TestQuotaCleanupGuardRejectsUncheckpointedInitEffects(t *testing.T) {
	host := newFakeHost()
	runtime, _ := testEngine(t, host)
	request := m4bContainerRequest("quota-init-window", domain.ProcessSpec{})
	prepareM4BSandbox(t, runtime, host, request.SandboxID)
	backend := &guardedSnapshotBackend{fakeHost: host}
	runtime.providers.Filesystem = backend
	host.failAfterEnsureKind = ownership.KindInitProcess
	if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("expected init response loss")
	}
	progress, err := runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
	if err != nil || len(progress.Receipts) != 5 || !host.present[ownership.KindInitProcess] {
		t.Fatalf("missing init receipt-loss window: %+v %v", progress, err)
	}
	if _, err := runtime.RollbackCreate(context.Background(), request.OperationID, lifecycle.Failure{Reason: operation.ReasonInternal, Message: "unsafe init window"}); err == nil {
		t.Fatal("unsafe snapshot cleanup completed")
	}
	if !host.present[ownership.KindSnapshot] || !host.present[ownership.KindStreams] || !host.present[ownership.KindInitProcess] || backend.guard != nil {
		t.Fatal("unknown init window authorized snapshot or earlier cleanup")
	}
}
