package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// snapshotProvenanceStore exposes one controlled conflicting read while keeping
// the actual persisted operation and pair intact for retry and cleanup assertions.
type snapshotProvenanceStore struct {
	state.Store
	operationID operation.OperationID
	containerID domain.ContainerID
	mutate      func(*state.OperationRecord, *state.ContainerAttemptRecord)
	views       int
}

// View captures both original records in one underlying read transaction and
// injects a conflict only into the borrowed read view, never into durable state.
func (store *snapshotProvenanceStore) View(ctx context.Context, read func(state.Reader) error) error {
	store.views++
	return store.Store.View(ctx, func(reader state.Reader) error {
		create, err := reader.GetOperation(store.operationID)
		if err != nil {
			return err
		}
		pair, err := reader.GetContainerAttempt(store.containerID)
		if err != nil {
			return err
		}
		store.mutate(&create, &pair)
		return read(snapshotProvenanceReader{Reader: reader, operationID: store.operationID, containerID: store.containerID, create: create, pair: pair})
	})
}

// snapshotProvenanceReader returns cloned conflicting originals only for the
// exact requested keys so production must validate values, not trust lookup IDs.
type snapshotProvenanceReader struct {
	state.Reader
	operationID operation.OperationID
	containerID domain.ContainerID
	create      state.OperationRecord
	pair        state.ContainerAttemptRecord
}

// GetOperation supplies the injected operation without leaking mutable fixture
// slices into the caller or silently changing the underlying store's identity.
func (reader snapshotProvenanceReader) GetOperation(id operation.OperationID) (state.OperationRecord, error) {
	if id == reader.operationID {
		return reader.create.Clone(), nil
	}
	return reader.Reader.GetOperation(id)
}

// GetContainerAttempt supplies the injected original binding and immutable pair
// together, allowing tests to distinguish stored corruption from stale inputs.
func (reader snapshotProvenanceReader) GetContainerAttempt(id domain.ContainerID) (state.ContainerAttemptRecord, error) {
	if id == reader.containerID {
		return reader.pair.Clone(), nil
	}
	return reader.Reader.GetContainerAttempt(id)
}

// snapshotProvenanceInterrupted creates real lifecycle intent and a durable
// three-receipt prefix, then loses the fake snapshot's response before checkpoint.
func snapshotProvenanceInterrupted(t *testing.T, suffix string) (*Engine, *state.MemoryStore, *fakeHost, lifecycle.ContainerCreateRequest, state.OperationRecord, state.ContainerAttemptRecord) {
	t.Helper()
	host := newFakeHost()
	runtime, store := testEngine(t, host)
	request := m4bContainerRequest(suffix, domain.ProcessSpec{})
	prepareM4BSandbox(t, runtime, host, request.SandboxID)
	host.failAfterEnsureKind = ownership.KindSnapshot
	if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("snapshot response-loss fixture unexpectedly completed")
	}
	var create state.OperationRecord
	var pair state.ContainerAttemptRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		create, err = reader.GetOperation(request.OperationID)
		if err != nil {
			return err
		}
		pair, err = reader.GetContainerAttempt(request.ContainerID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(create.Receipts) != 3 || len(host.snapshotRequests) != 1 || pair.CreateBinding == nil {
		t.Fatal("fixture lacks independently persisted original acquisition")
	}
	return runtime, store, host, request, create, pair
}

// TestSnapshotAcquisitionRejectsConflictingOriginalView checks the actual next
// acquisition boundary without allowing an invalid original to reach Ensure.
func TestSnapshotAcquisitionRejectsConflictingOriginalView(t *testing.T) {
	for _, fault := range []string{"missing-binding", "binding-operation", "binding-fingerprint", "binding-spec", "operation-fingerprint", "operation-id", "pair-sandbox", "pair-process", "pair-limits", "receipt-owner", "receipt-changed", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			runtime, store, host, request, create, pair := snapshotProvenanceInterrupted(t, "provenance-"+fault)
			changed := &snapshotProvenanceStore{Store: store, operationID: request.OperationID, containerID: request.ContainerID}
			changed.mutate = func(op *state.OperationRecord, retained *state.ContainerAttemptRecord) {
				switch fault {
				case "missing-binding":
					retained.CreateBinding = nil
				case "binding-operation":
					retained.CreateBinding.CreateOperationID = "later-create"
				case "binding-fingerprint":
					retained.CreateBinding.RequestFingerprint.SHA256 = strings.Repeat("c", 64)
				case "binding-spec":
					retained.CreateBinding.SpecIdentitySHA256 = strings.Repeat("c", 64)
				case "operation-fingerprint":
					op.Operation.Fingerprint.SHA256 = strings.Repeat("c", 64)
				case "operation-id":
					op.Operation.ID = "later-create"
				case "pair-sandbox":
					retained.ContainerAttempt.Container.SandboxID = "sandbox-other"
					retained.ContainerAttempt.Attempt.SandboxID = "sandbox-other"
				case "pair-process":
					retained.ContainerAttempt.Container.Spec.Process.Argv = []string{"/changed"}
				case "pair-limits":
					retained.ContainerAttempt.Container.Spec.Limits.PidsLimit++
				case "receipt-owner":
					other, err := ownership.NewOwnerKey("other-create", op.Operation.Target, 1)
					if err != nil {
						t.Fatal(err)
					}
					op.Receipts[0].Owner = other
				case "receipt-changed":
					op.Receipts[0].EvidenceSHA256 = strings.Repeat("d", 64)
				case "rollback":
					op.Operation.Stage = operation.StageRollback
				}
			}
			runtime.store = changed
			_, stage, err := runtime.acquireContainerReceipt(context.Background(), host.snapshotRequests[0].Owner, pair.ContainerAttempt, provider.SandboxNamespaces{}, nil, create.Receipts)
			if err == nil || stage != operation.StageSnapshotPrepare || changed.views != 1 || len(host.snapshotRequests) != 1 || len(host.snapshotCancelRequests) != 0 || len(host.cleanupOrder) != 0 {
				t.Fatalf("conflicting original crossed acquisition boundary: views=%d stage=%s err=%v", changed.views, stage, err)
			}
		})
	}
}

// TestSnapshotAcquisitionRejectsStaleInputs keeps a previously read pair and
// receipt prefix from overriding the fresh, independently validated Store view.
func TestSnapshotAcquisitionRejectsStaleInputs(t *testing.T) {
	for _, field := range []string{"pair", "receipts"} {
		t.Run(field, func(t *testing.T) {
			runtime, _, host, _, create, pair := snapshotProvenanceInterrupted(t, "stale-"+field)
			if field == "pair" {
				pair.ContainerAttempt.Container.Spec.Limits.PidsLimit++
			} else {
				create.Receipts[0].EvidenceSHA256 = strings.Repeat("d", 64)
			}
			_, _, err := runtime.acquireContainerReceipt(context.Background(), host.snapshotRequests[0].Owner, pair.ContainerAttempt, provider.SandboxNamespaces{}, nil, create.Receipts)
			if err == nil || len(host.snapshotRequests) != 1 {
				t.Fatalf("stale input reached EnsureSnapshot: %v", err)
			}
		})
	}
}

// TestSnapshotCancellationRejectsConflictingOriginalView leaves earlier
// resources untouched when a fenced retry cannot prove the original create,
// including a lookup that returns a complete but different operation identity.
func TestSnapshotCancellationRejectsConflictingOriginalView(t *testing.T) {
	for _, fault := range []string{"missing-binding", "operation-fingerprint", "binding-spec", "receipt-owner", "operation-substitution", "missing-cause", "invalid-cause", "not-rollback", "receipt-order", "receipt-adopted"} {
		t.Run(fault, func(t *testing.T) {
			runtime, store, host, request, _, _ := snapshotProvenanceInterrupted(t, "cancel-provenance-"+fault)
			host.snapshotCancelErr = errors.New("retain original rollback fence")
			if _, err := runtime.RollbackCreate(context.Background(), request.OperationID, lifecycle.Failure{Reason: operation.ReasonInternal, Message: "original rollback"}); err == nil {
				t.Fatal("expected original cancellation interruption")
			}
			changed := &snapshotProvenanceStore{Store: store, operationID: request.OperationID, containerID: request.ContainerID}
			changed.mutate = func(op *state.OperationRecord, retained *state.ContainerAttemptRecord) {
				switch fault {
				case "missing-binding":
					retained.CreateBinding = nil
				case "operation-fingerprint":
					op.Operation.Fingerprint.SHA256 = strings.Repeat("c", 64)
				case "binding-spec":
					retained.CreateBinding.SpecIdentitySHA256 = strings.Repeat("c", 64)
				case "missing-cause":
					op.RollbackCause = nil
				case "invalid-cause":
					op.RollbackCause.Message = ""
				case "not-rollback":
					op.Operation.Stage = operation.StageSnapshotPrepare
				case "receipt-order":
					op.Receipts[1], op.Receipts[2] = op.Receipts[2], op.Receipts[1]
				case "receipt-adopted":
					op.Receipts[2].Adopted = true
				case "receipt-owner", "operation-substitution":
					otherID := operation.OperationID("other-original-create")
					other, err := ownership.NewOwnerKey(otherID, op.Operation.Target, 1)
					if err != nil {
						t.Fatal(err)
					}
					if fault == "receipt-owner" {
						op.Receipts[0].Owner = other
					} else {
						op.Operation.ID = otherID
						retained.CreateBinding.CreateOperationID = otherID
						for index := range op.Receipts {
							op.Receipts[index].Owner = other
						}
					}
				}
			}
			runtime.store = changed
			host.snapshotCancelErr = nil
			result, err := runtime.cancelPendingSnapshotAcquisition(context.Background(), request.OperationID)
			if err == nil || result != nil || changed.views != 1 || len(host.snapshotCancelRequests) != 1 || len(host.cleanupOrder) != 0 {
				t.Fatalf("conflicting original authorized cancellation: views=%d result=%+v err=%v", changed.views, result, err)
			}
		})
	}
}

// TestSnapshotProvenanceEnsureRetryUsesOriginalBinding resumes an interrupted
// receipt checkpoint with identical original provenance and keeps a later noop
// from replacing the persisted create identity or invoking Snapshot again.
func TestSnapshotProvenanceEnsureRetryUsesOriginalBinding(t *testing.T) {
	host := newFakeHost()
	runtime, store := testEngine(t, host)
	request := m4bContainerRequest("ensure-provenance-retry", domain.ProcessSpec{})
	prepareM4BSandbox(t, runtime, host, request.SandboxID)
	faultStore := &snapshotCheckpointFailStore{Store: store, operationID: request.OperationID}
	runtime, err := NewWithClock(faultStore, testProviders(t, host), fixedClock{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("expected interrupted Snapshot receipt checkpoint")
	}
	originalPair := reconnectRecord(t, store, request.ContainerID)
	original := host.snapshotRequests[0]
	if state.ContainerCreateBinding(original.CreateBinding) != *originalPair.CreateBinding {
		t.Fatal("initial acquisition lost the independently stored binding")
	}
	if _, err := runtime.CreateContainer(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if len(host.snapshotRequests) != 2 || host.snapshotRequests[1] != original {
		t.Fatal("transport retry changed the original Snapshot request")
	}
	request.OperationID = "later-create-noop"
	if _, err := runtime.CreateContainer(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	retained := reconnectRecord(t, store, request.ContainerID)
	if len(host.snapshotRequests) != 2 || retained.CreateBinding == nil || *retained.CreateBinding != *originalPair.CreateBinding {
		t.Fatal("later create noop replaced original provenance or reacquired Snapshot")
	}
}

// TestSnapshotProvenanceSurvivesFileStoreReopenAndCancellation preserves the
// full original binding across lost preparation, daemon reopening and exact
// receipt-free rollback; retries never substitute a caller's later operation.
func TestSnapshotProvenanceSurvivesFileStoreReopenAndCancellation(t *testing.T) {
	ctx := context.Background()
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
	request := m4bContainerRequest("provenance-reopen", domain.ProcessSpec{})
	prepareM4BSandbox(t, runtime, host, request.SandboxID)
	host.failAfterEnsureKind = ownership.KindSnapshot
	if _, err := runtime.CreateContainer(ctx, request); err == nil {
		t.Fatal("expected snapshot response loss")
	}
	original := host.snapshotRequests[0]
	pair := reconnectRecord(t, store, request.ContainerID)
	if pair.CreateBinding == nil || state.ContainerCreateBinding(original.CreateBinding) != *pair.CreateBinding || original.SandboxID != pair.ContainerAttempt.Container.SandboxID || original.CreateBinding.CreateOperationID != request.OperationID {
		t.Fatal("EnsureSnapshot did not receive the complete independently stored create binding")
	}
	host.snapshotCancelErr = errors.New("retain original rollback for reopen")
	if _, err := runtime.RollbackCreate(ctx, request.OperationID, lifecycle.Failure{Reason: operation.ReasonInternal, Message: "original rollback"}); err == nil {
		t.Fatal("expected cancellation interruption")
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
	if _, err := runtime.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.snapshotRequests) != 1 || len(host.snapshotCancelRequests) != 2 {
		t.Fatal("recovery reacquired or replaced the original snapshot request")
	}
	for _, canceled := range host.snapshotCancelRequests {
		if canceled.Request != original {
			t.Fatal("receipt-free cancellation changed original create provenance")
		}
	}
}
