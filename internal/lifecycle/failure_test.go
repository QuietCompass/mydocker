package lifecycle

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// TestFailSandboxCreateAfterRollbackRequiresAbsenceAndReplays verifies preflight failure deletes only Creating metadata and persists one exact failure result.
func TestFailSandboxCreateAfterRollbackRequiresAbsenceAndReplays(t *testing.T) {
	_, store := testCoordinator(t)
	coordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	request := SandboxCreateRequest{OperationID: "op-fail-sandbox", SandboxID: "sandbox-fail", Spec: testSandboxSpec()}
	begin, err := coordinator.BeginSandboxCreate(context.Background(), request)
	if err != nil {
		t.Fatalf("BeginSandboxCreate() error = %v", err)
	}
	failureRequest := SandboxCreateFailureRequest{
		OperationID: request.OperationID, SandboxID: request.SandboxID, Fingerprint: begin.Fingerprint,
		Failure:      Failure{Reason: operation.ReasonPrecondition, Message: "rootful preflight is unavailable"},
		Verification: testVerification(VerificationSandboxAbsent, nil),
	}
	failed, err := coordinator.FailSandboxCreateAfterRollback(context.Background(), failureRequest)
	if err == nil {
		t.Fatal("FailSandboxCreateAfterRollback() error = nil, want stable operation failure")
	}
	if failed.Operation.State != operation.StateFailed || failed.Operation.Result != operation.ResultFailed || failed.Operation.Reason != operation.ReasonPrecondition || !failed.Removed {
		t.Fatalf("failed Sandbox result = %#v", failed)
	}
	if _, err := coordinator.GetSandbox(context.Background(), request.SandboxID); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("GetSandbox(after failed create) error = %v, want ErrNotFound", err)
	}
	replayed, err := coordinator.FailSandboxCreateAfterRollback(context.Background(), failureRequest)
	if err == nil || replayed.Resolution != operation.ResolutionReplay || !reflect.DeepEqual(replayed.Operation.Response, failed.Operation.Response) {
		t.Fatalf("FailSandboxCreateAfterRollback(retry) = (%#v, %v)", replayed, err)
	}
}

// TestFailContainerCreateAfterCompletedRollbackRetainsHistory verifies verified cleanup produces a stopped not-run Attempt and immutable failure condition.
func TestFailContainerCreateAfterCompletedRollbackRetainsHistory(t *testing.T) {
	abstractCoordinator, store := testCoordinator(t)
	sandbox := createReadySandbox(t, abstractCoordinator, "sandbox-fail-container")
	coordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	request := ContainerCreateRequest{
		OperationID: "op-fail-container", SandboxID: sandbox.ID, ContainerID: "container-fail", AttemptID: "attempt-fail",
		Process: testProcessSpec(), RootFS: "prepared-rootfs-failure",
	}
	begin, err := coordinator.BeginContainerCreate(context.Background(), request)
	if err != nil {
		t.Fatalf("BeginContainerCreate() error = %v", err)
	}
	target := operation.Target{Kind: operation.TargetContainer, ID: string(request.ContainerID)}
	receipt, rollbackRecord := testCheckpointAcquisition(
		t, request.OperationID, target, ownership.ProviderCgroupV2, ownership.KindAttemptCgroup,
		"attempt-cgroup-failure", ownership.ActionRemoveCgroup,
	)
	if _, err := coordinator.CheckpointOperation(context.Background(), CheckpointRequest{
		OperationID: request.OperationID, Target: target, Fingerprint: begin.Fingerprint,
		Stage: operation.StagePrepareCgroup, Rollback: []rollback.Record{rollbackRecord}, Receipts: []ownership.Receipt{receipt},
	}); err != nil {
		t.Fatalf("CheckpointOperation(acquired) error = %v", err)
	}
	rollbackRecord.Started = true
	rollbackRecord.Succeeded = true
	rollbackCause, err := rollback.NewCause(operation.ReasonInternal, "namespace preparation failed")
	if err != nil {
		t.Fatalf("NewCause() error = %v", err)
	}
	if _, err := coordinator.CheckpointOperation(context.Background(), CheckpointRequest{
		OperationID: request.OperationID, Target: target, Fingerprint: begin.Fingerprint,
		Stage: operation.StageRollback, RollbackCause: &rollbackCause, Rollback: []rollback.Record{rollbackRecord}, Receipts: []ownership.Receipt{receipt},
	}); err != nil {
		t.Fatalf("CheckpointOperation(rollback complete) error = %v", err)
	}
	failureRequest := ContainerCreateFailureRequest{
		OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: begin.Fingerprint,
		Failure:      Failure{Reason: operation.ReasonInternal, Message: "namespace preparation failed"},
		Verification: testVerification(VerificationAttemptAbsent, nil),
	}
	failed, err := coordinator.FailContainerCreateAfterRollback(context.Background(), failureRequest)
	if err == nil {
		t.Fatal("FailContainerCreateAfterRollback() error = nil, want stable operation failure")
	}
	if failed.Operation.State != operation.StateFailed || failed.ContainerAttempt == nil || failed.ContainerAttempt.Attempt.Phase != domain.AttemptStopped || failed.ContainerAttempt.Attempt.Outcome.Presence != domain.OutcomeNotApplicable {
		t.Fatalf("failed Container result = %#v", failed)
	}
	conditions := failed.ContainerAttempt.Attempt.Conditions
	if len(conditions) != 1 || conditions[0].Type != domain.ConditionFailure || conditions[0].Reason != string(operation.ReasonInternal) {
		t.Fatalf("failure conditions = %#v", conditions)
	}
	assertCurrentPair := func(stage string) {
		current, currentErr := coordinator.GetSandbox(context.Background(), request.SandboxID)
		if currentErr != nil || current.Status.CurrentContainerID == nil || *current.Status.CurrentContainerID != request.ContainerID ||
			current.Status.CurrentAttemptID == nil || *current.Status.CurrentAttemptID != request.AttemptID {
			t.Fatalf("Sandbox current pair %s = (%#v, %v)", stage, current.Status, currentErr)
		}
	}
	assertCurrentPair("after failed create")
	if viewErr := store.View(context.Background(), func(reader state.Reader) error {
		record, getErr := reader.GetContainerAttempt(request.ContainerID)
		if getErr != nil {
			return getErr
		}
		if record.CreateBinding == nil || record.FailedCreateRollbackProof == nil ||
			record.CreateBinding.ContainerID != request.ContainerID || record.CreateBinding.AttemptID != request.AttemptID ||
			record.CreateBinding.CreateOperationID != request.OperationID || !record.CreateBinding.RequestFingerprint.Equal(begin.Fingerprint) ||
			record.FailedCreateRollbackProof.CreateOperationID != request.OperationID ||
			record.FailedCreateRollbackProof.AttemptID != request.AttemptID {
			t.Fatalf("persisted failed-create binding/proof = %#v/%#v", record.CreateBinding, record.FailedCreateRollbackProof)
		}
		_, getErr = reader.GetCompleteContainerCreateRollback(request.ContainerID)
		return getErr
	}); viewErr != nil {
		t.Fatalf("read exact failed-create rollback proof: %v", viewErr)
	}
	replayed, err := coordinator.FailContainerCreateAfterRollback(context.Background(), failureRequest)
	if err == nil || replayed.Resolution != operation.ResolutionReplay || !reflect.DeepEqual(replayed.ContainerAttempt, failed.ContainerAttempt) {
		t.Fatalf("FailContainerCreateAfterRollback(retry) = (%#v, %v)", replayed, err)
	}
	assertCurrentPair("after exact failure replay")
	deleteRequest := ContainerActionRequest{OperationID: "op-delete-failed-container", ContainerID: request.ContainerID}
	deleting, err := coordinator.BeginContainerDelete(context.Background(), deleteRequest)
	if err != nil {
		t.Fatalf("BeginContainerDelete(failed history) error = %v", err)
	}
	deleted, err := coordinator.ConfirmContainerDelete(context.Background(), ContainerConfirmRequest{
		OperationID: deleteRequest.OperationID, ContainerID: deleteRequest.ContainerID,
		Fingerprint: deleting.Fingerprint, Verification: testVerification(VerificationAttemptAbsent, nil),
	})
	if err != nil || !deleted.Removed {
		t.Fatalf("ConfirmContainerDelete(failed history) = (%#v, %v)", deleted, err)
	}
	current, err := coordinator.GetSandbox(context.Background(), request.SandboxID)
	if err != nil || current.Status.CurrentContainerID != nil || current.Status.CurrentAttemptID != nil {
		t.Fatalf("Sandbox current pair after failed-history delete = (%#v, %v)", current.Status, err)
	}
}

// TestFailContainerCreateRejectsPendingRollback verifies terminal failure cannot strand a started inverse and the transaction remains resumable.
func TestFailContainerCreateRejectsPendingRollback(t *testing.T) {
	abstractCoordinator, store := testCoordinator(t)
	sandbox := createReadySandbox(t, abstractCoordinator, "sandbox-pending-rollback")
	coordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	request := ContainerCreateRequest{
		OperationID: "op-pending-rollback", SandboxID: sandbox.ID, ContainerID: "container-pending", AttemptID: "attempt-pending",
		Process: testProcessSpec(), RootFS: "prepared-rootfs-pending",
	}
	begin, err := coordinator.BeginContainerCreate(context.Background(), request)
	if err != nil {
		t.Fatalf("BeginContainerCreate() error = %v", err)
	}
	target := operation.Target{Kind: operation.TargetContainer, ID: string(request.ContainerID)}
	receipt, rollbackRecord := testCheckpointAcquisition(
		t, request.OperationID, target, ownership.ProviderCgroupV2, ownership.KindAttemptCgroup,
		"attempt-cgroup-pending", ownership.ActionRemoveCgroup,
	)
	if _, err := coordinator.CheckpointOperation(context.Background(), CheckpointRequest{
		OperationID: request.OperationID, Target: target, Fingerprint: begin.Fingerprint,
		Stage: operation.StagePrepareCgroup, Rollback: []rollback.Record{rollbackRecord}, Receipts: []ownership.Receipt{receipt},
	}); err != nil {
		t.Fatalf("CheckpointOperation(acquired) error = %v", err)
	}
	rollbackRecord.Started = true
	rollbackCause, err := rollback.NewCause(operation.ReasonCleanup, "owned cgroup remains busy")
	if err != nil {
		t.Fatalf("NewCause() error = %v", err)
	}
	if _, err := coordinator.CheckpointOperation(context.Background(), CheckpointRequest{
		OperationID: request.OperationID, Target: target, Fingerprint: begin.Fingerprint,
		Stage: operation.StageRollback, RollbackCause: &rollbackCause, Rollback: []rollback.Record{rollbackRecord}, Receipts: []ownership.Receipt{receipt},
	}); err != nil {
		t.Fatalf("CheckpointOperation(rollback pending) error = %v", err)
	}
	_, err = coordinator.FailContainerCreateAfterRollback(context.Background(), ContainerCreateFailureRequest{
		OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: begin.Fingerprint,
		Failure:      Failure{Reason: operation.ReasonCleanup, Message: "owned cgroup remains busy"},
		Verification: testVerification(VerificationAttemptAbsent, nil),
	})
	if !errors.Is(err, state.ErrInvalidRecord) {
		t.Fatalf("FailContainerCreateAfterRollback(pending cleanup) error = %v, want ErrInvalidRecord", err)
	}
	pair, getErr := coordinator.GetContainer(context.Background(), request.ContainerID)
	if getErr != nil || pair.Attempt.Phase != domain.AttemptCreating {
		t.Fatalf("GetContainer(after rejected failure) = (%#v, %v)", pair, getErr)
	}
	progress, getErr := coordinator.GetOperationProgress(context.Background(), request.OperationID)
	if getErr != nil || progress.Operation.State != operation.StateRunning || !progress.Rollback[0].Started || progress.Rollback[0].Succeeded {
		t.Fatalf("GetOperationProgress(after rejected failure) = (%#v, %v)", progress, getErr)
	}
}

// missingCreateBindingStore simulates an alternate Store returning a corrupt
// Creating projection to the lifecycle transaction while its durable backing
// data remains valid under the state package's stricter commit invariant.
type missingCreateBindingStore struct {
	state.Store
	containerID domain.ContainerID
}

// Update masks the original-create binding only inside the supplied callback,
// allowing the lifecycle fail-closed guard to be tested without committing an
// invalid v7 ownership graph to MemoryStore.
func (store missingCreateBindingStore) Update(ctx context.Context, fn func(state.Tx) error) error {
	return store.Store.Update(ctx, func(tx state.Tx) error {
		return fn(missingCreateBindingTx{Tx: tx, containerID: store.containerID})
	})
}

// missingCreateBindingTx removes the binding from the selected pair returned
// to the caller and delegates every other read and mutation unchanged.
type missingCreateBindingTx struct {
	state.Tx
	containerID domain.ContainerID
}

// GetContainerAttempt returns a cloned corrupt projection for the selected
// pair so rejection cannot mutate or weaken the valid underlying fixture.
func (tx missingCreateBindingTx) GetContainerAttempt(containerID domain.ContainerID) (state.ContainerAttemptRecord, error) {
	record, err := tx.Tx.GetContainerAttempt(containerID)
	if err == nil && containerID == tx.containerID {
		record.CreateBinding = nil
	}
	return record, err
}

// TestFailContainerCreateRejectsMissingOriginalBinding verifies a corrupt
// Store projection cannot be terminalized without proving which exact create
// published the Creating pair.
func TestFailContainerCreateRejectsMissingOriginalBinding(t *testing.T) {
	abstractCoordinator, store := testCoordinator(t)
	sandbox := createReadySandbox(t, abstractCoordinator, "sandbox-missing-create-binding")
	seedCoordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	request := ContainerCreateRequest{
		OperationID: "op-missing-create-binding", SandboxID: sandbox.ID,
		ContainerID: "container-missing-create-binding", AttemptID: "attempt-missing-create-binding",
		Process: testProcessSpec(), RootFS: "prepared-rootfs-missing-create-binding",
	}
	begin, err := seedCoordinator.BeginContainerCreate(context.Background(), request)
	if err != nil {
		t.Fatalf("BeginContainerCreate() setup error = %v", err)
	}
	coordinator := testCoordinatorForStoreProfile(t, missingCreateBindingStore{
		Store: store, containerID: request.ContainerID,
	}, state.HostProfileLinuxM2)

	_, err = coordinator.FailContainerCreateAfterRollback(context.Background(), ContainerCreateFailureRequest{
		OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: begin.Fingerprint,
		Failure:      Failure{Reason: operation.ReasonInternal, Message: "fixture failure before host effects"},
		Verification: testVerification(VerificationAttemptAbsent, nil),
	})
	if !domain.IsCode(err, domain.CodeFailedPrecondition) {
		t.Fatalf("FailContainerCreateAfterRollback(missing binding) error = %v, want failed precondition", err)
	}
	persisted, getErr := coordinator.GetContainer(context.Background(), request.ContainerID)
	if getErr != nil || persisted.Attempt.Phase != domain.AttemptCreating {
		t.Fatalf("GetContainer(after missing-binding rejection) = (%#v, %v), want Creating", persisted, getErr)
	}
	progress, getErr := coordinator.GetOperationProgress(context.Background(), request.OperationID)
	if getErr != nil || !progress.Operation.State.Active() || progress.Operation.Stage != operation.StagePersistIntent {
		t.Fatalf("GetOperationProgress(after missing-binding rejection) = (%#v, %v), want active persist intent", progress, getErr)
	}
}
