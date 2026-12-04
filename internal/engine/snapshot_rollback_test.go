package engine

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// snapshotCheckpointFailStore aborts the real transaction after a snapshot
// receipt would be checkpointed, retaining the original three-receipt prefix.
type snapshotCheckpointFailStore struct {
	state.Store
	operationID operation.OperationID
	failed      bool
}

// Update injects one precommit failure without changing the underlying Store's
// atomicity; the fake host effect has already happened outside the transaction.
func (store *snapshotCheckpointFailStore) Update(ctx context.Context, update func(state.Tx) error) error {
	return store.Store.Update(ctx, func(tx state.Tx) error {
		if err := update(tx); err != nil {
			return err
		}
		current, err := tx.GetOperation(store.operationID)
		if err == nil && !store.failed && current.Operation.Stage == operation.StageSnapshotPrepare && len(current.Receipts) == 4 {
			store.failed = true
			return errors.New("snapshot receipt checkpoint interrupted")
		}
		return nil
	})
}

// TestSnapshotRollbackCancelsBothReceiptLossWindows exercises actual create
// response loss and transaction failure, requiring cancellation before the
// earlier LIFO inverses without inventing a receipt or repeating acquisition.
func TestSnapshotRollbackCancelsBothReceiptLossWindows(t *testing.T) {
	for _, boundary := range []string{"prepare-response", "receipt-checkpoint"} {
		t.Run(boundary, func(t *testing.T) {
			host := newFakeHost()
			runtime, store := testEngine(t, host)
			request := m4bContainerRequest("cancel-"+boundary, domain.ProcessSpec{})
			prepareM4BSandbox(t, runtime, host, request.SandboxID)
			if boundary == "prepare-response" {
				host.failAfterEnsureKind = ownership.KindSnapshot
			} else {
				faultStore := &snapshotCheckpointFailStore{Store: store, operationID: request.OperationID}
				var err error
				runtime, err = NewWithClock(faultStore, testProviders(t, host), fixedClock{})
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("expected snapshot acquisition interruption")
			}
			progress, err := runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
			if err != nil || len(progress.Receipts) != 3 || !host.present[ownership.KindSnapshot] {
				t.Fatalf("wrong interruption boundary: %+v %v", progress, err)
			}
			host.snapshotCancelHook = func() {
				current, err := runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
				if err != nil || current.Operation.Stage != operation.StageRollback || current.RollbackCause == nil || len(host.cleanupOrder) != 0 {
					t.Fatalf("cancel preceded rollback fence or followed earlier cleanup: %+v %v", current, err)
				}
				captured := host.snapshotCancelRequests[len(host.snapshotCancelRequests)-1]
				if !reflect.DeepEqual(captured.Fence.CreateOperation, current.Operation) || captured.Fence.RollbackCause != *current.RollbackCause || !reflect.DeepEqual(captured.Fence.Receipts[:], current.Receipts) {
					t.Fatal("provider did not receive the complete original rollback operation, cause and receipt prefix")
				}
			}
			result, err := runtime.RollbackCreate(context.Background(), request.OperationID, lifecycle.Failure{Reason: operation.ReasonInternal, Message: "explicit cancellation"})
			if err != nil || result.State != operation.StateFailed {
				t.Fatalf("rollback: %+v %v", result, err)
			}
			want := []ownership.Kind{ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate, ownership.KindAttemptCgroup}
			if !reflect.DeepEqual(host.cleanupOrder, want) || len(host.snapshotRequests) != 1 || len(host.snapshotCancelRequests) != 1 || host.snapshotRequests[0] != host.snapshotCancelRequests[0].Request {
				t.Fatalf("incorrect original cancellation/order: cleanup=%v creates=%v cancels=%v", host.cleanupOrder, host.snapshotRequests, host.snapshotCancelRequests)
			}
			progress, err = runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
			if err != nil || len(progress.Receipts) != 3 || len(progress.Rollback) != 3 {
				t.Fatal("cancellation invented an acquisition receipt or inverse", err)
			}
			if _, err := runtime.CreateContainer(context.Background(), request); err == nil || len(host.snapshotRequests) != 1 {
				t.Fatal("original failed create reacquired its canceled snapshot")
			}
		})
	}
}

// snapshotCancelResponseLoss models successful durable backend cancellation
// followed by a lost response, leaving engine rollback fenced but incomplete.
type snapshotCancelResponseLoss struct{ *fakeHost }

// CancelSnapshot performs the real fake cleanup first and hides its success,
// exercising replay from the backend's already-absent state after FileStore reopen.
func (backend snapshotCancelResponseLoss) CancelSnapshot(ctx context.Context, request provider.SnapshotCancelRequest) (provider.CleanupObservation, error) {
	if _, err := backend.fakeHost.CancelSnapshot(ctx, request); err != nil {
		return provider.CleanupObservation{}, err
	}
	return provider.CleanupObservation{}, errors.New("cancellation response lost")
}

// TestSnapshotRollbackReopensAfterCancellationFailure covers failure before
// cancellation and after its durable effect, retaining the original rollback
// cause, request and earlier resources until exact retry proves absence.
func TestSnapshotRollbackReopensAfterCancellationFailure(t *testing.T) {
	for _, boundary := range []string{"before-effect", "after-effect"} {
		t.Run(boundary, func(t *testing.T) {
			host := newFakeHost()
			path := filepath.Join(secureEngineStateDirectory(t), "state.json")
			store, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			host.networkStore = store
			runtime, err := NewWithClock(store, testProviders(t, host), fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			request := m4bContainerRequest("cancel-reopen-"+boundary, domain.ProcessSpec{})
			prepareM4BSandbox(t, runtime, host, request.SandboxID)
			host.failAfterEnsureKind = ownership.KindSnapshot
			if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("expected interrupted Prepare")
			}
			if boundary == "before-effect" {
				host.snapshotCancelErr = errors.New("snapshot cleanup unavailable")
			} else {
				runtime.providers.Filesystem = snapshotCancelResponseLoss{host}
			}
			failure := lifecycle.Failure{Reason: operation.ReasonInternal, Message: "original explicit rollback cause"}
			if _, err := runtime.RollbackCreate(context.Background(), request.OperationID, failure); err == nil {
				t.Fatal("uncertain cancellation completed rollback")
			}
			progress, err := runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
			if err != nil || progress.Operation.Stage != operation.StageRollback || progress.RollbackCause == nil || progress.RollbackCause.Message != failure.Message {
				t.Fatalf("rollback fence/cause lost: %+v %v", progress, err)
			}
			for _, inverse := range progress.Rollback {
				if inverse.Succeeded {
					t.Fatal("earlier inverse ran after failed cancellation")
				}
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			host.networkStore = store
			host.snapshotCancelErr = nil
			runtime, err = NewWithClock(store, testProviders(t, host), fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := runtime.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			progress, err = runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
			if err != nil || progress.Operation.State != operation.StateFailed || progress.RollbackCause.Message != failure.Message {
				t.Fatalf("original canceled create did not recover: %+v %v", progress, err)
			}
			if len(host.snapshotRequests) != 1 || len(host.snapshotCancelRequests) != 2 || !reflect.DeepEqual(host.snapshotCancelRequests[0], host.snapshotCancelRequests[1]) {
				t.Fatalf("reopen replaced acquisition or cancellation: %+v %+v", host.snapshotRequests, host.snapshotCancelRequests)
			}
		})
	}
}

// TestSnapshotRollbackRequiresCancellationBackend prevents missing or typed-nil
// filesystem wiring from silently completing a three-receipt image rollback.
func TestSnapshotRollbackRequiresCancellationBackend(t *testing.T) {
	for _, typed := range []bool{false, true} {
		t.Run(map[bool]string{false: "nil", true: "typed-nil"}[typed], func(t *testing.T) {
			host := newFakeHost()
			runtime, _ := testEngine(t, host)
			request := m4bContainerRequest("missing-cancel-backend", domain.ProcessSpec{})
			prepareM4BSandbox(t, runtime, host, request.SandboxID)
			host.failAfterEnsureKind = ownership.KindSnapshot
			if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("expected response loss")
			}
			runtime.providers.Filesystem = nil
			if typed {
				runtime.providers.Filesystem = (*fakeHost)(nil)
			}
			if _, err := runtime.RollbackCreate(context.Background(), request.OperationID, lifecycle.Failure{Reason: operation.ReasonInternal, Message: "cancel original create"}); err == nil {
				t.Fatal("missing cancellation backend completed rollback")
			}
			progress, err := runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
			if err != nil || !progress.Operation.State.Active() || progress.Operation.Stage != operation.StageRollback || len(host.cleanupOrder) != 0 {
				t.Fatalf("missing backend lost original pending effects: %+v %v", progress, err)
			}
		})
	}
}
