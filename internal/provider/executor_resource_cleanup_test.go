package provider

import (
	"testing"

	"mydocker/internal/operation"
)

// TestExecutorCleanupRequiresExactOperation covers distinct deletion and
// acquisition rollback, including post-adoption use of the original receipt.
func TestExecutorCleanupRequiresExactOperation(t *testing.T) {
	cancel := executorCancellationFixture(t, true)
	base := ExecutorCleanupRequest{SchemaVersion: 1, Reference: *cancel.Reference, Operation: cancel.CreateOperation, Resource: OwnedReceiptRequest{Owner: cancel.Birth.Owner, Receipt: cancel.Receipts[3]}}
	digest, err := base.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	deletion := base
	deletion.Operation.ID = "delete-executor"
	deletion.Operation.Type = operation.TypeDelete
	deletion.Operation.Stage = operation.StagePersistIntent
	deletion.Resource.Receipt, err = deletion.Resource.Receipt.Adopt()
	if err != nil {
		t.Fatal(err)
	}
	other, err := deletion.EvidenceDigest()
	if err != nil || digest == other {
		t.Fatal(other, err)
	}
	for _, apply := range []func(*ExecutorCleanupRequest){
		func(r *ExecutorCleanupRequest) { r.Operation.ID = r.Reference.Owner.OperationID },
		func(r *ExecutorCleanupRequest) { r.Resource.Receipt.Adopted = false },
		func(r *ExecutorCleanupRequest) { r.Operation.Stage = operation.StageRollback },
		func(r *ExecutorCleanupRequest) { r.Operation.Target.ID = "foreign-container" },
		func(r *ExecutorCleanupRequest) { r.Operation.Type = operation.TypeStart },
	} {
		bad := deletion
		apply(&bad)
		if err := bad.Validate(); err == nil {
			t.Fatal("invalid delete binding accepted")
		}
	}
	base.Operation.Stage = operation.StagePrepareStreams
	if err := base.Validate(); err == nil {
		t.Fatal("unfenced create can remove original")
	}
}
