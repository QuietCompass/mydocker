package engine

import (
	"strings"
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
)

// TestExecutorCleanupBindsPrebirthRollback exercises an actual FileStore
// acquisition prefix and the actor reference returned after a lost birth reply.
func TestExecutorCleanupBindsPrebirthRollback(t *testing.T) {
	_, _, original, owner := executorAcquisitionFixture(t)
	op := original.Create.Clone()
	op.Operation.Stage = operation.StageRollback
	op.RollbackCause = &rollback.Cause{Reason: operation.ReasonInternal, Message: "create failed before Init"}
	pair := original.Pair.ContainerAttempt
	ref := provider.ExecutorActorReference{SchemaVersion: 1, Owner: owner, Incarnation: strings.Repeat("1", 64), BirthSHA256: strings.Repeat("2", 64), SandboxID: pair.Container.SandboxID, AttemptID: pair.Attempt.ID}
	receipt := original.Create.Receipts[2]
	request, err := executorCleanupRequest(op, op, original.Pair, receipt, &ref)
	if err != nil || request.Operation.ID != owner.OperationID || request.Reference != ref {
		t.Fatal(request, err)
	}
	if _, err := executorCleanupRequest(op, op, original.Pair, receipt, nil); err == nil {
		t.Fatal("three-receipt prefix lost the actual cancellation reference")
	}
	other := ref
	other.AttemptID = "other-attempt"
	if _, err := executorCleanupRequest(op, op, original.Pair, receipt, &other); err == nil {
		t.Fatal("different Attempt admitted")
	}
	changed := receipt.Clone()
	changed.EvidenceSHA256 = strings.Repeat("9", 64)
	if _, err := executorCleanupRequest(op, op, original.Pair, changed, &ref); err == nil {
		t.Fatal("changed checkpoint admitted")
	}
}
