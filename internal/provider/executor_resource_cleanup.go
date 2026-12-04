package provider

import (
	"errors"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// ExecutorCleanupRequest carries the active lifecycle operation separately from
// the create owner of the resource. The actor uses the former to bind retries
// and the latter to verify the exact retained object before removing anything.
type ExecutorCleanupRequest struct {
	SchemaVersion uint32                 `json:"schema_version"`
	Reference     ExecutorActorReference `json:"reference"`
	Resource      OwnedReceiptRequest    `json:"resource"`
	Operation     operation.Operation    `json:"operation"`
}

// Validate confines asset removal to an adopted delete or the original fenced
// create rollback. Actual held receipts and the cancellation fence are checked
// by the actor independently of this wire contract.
func (request ExecutorCleanupRequest) Validate() error {
	ref, resource, op := request.Reference, request.Resource, request.Operation
	if request.SchemaVersion != 1 || ref.SchemaVersion != 1 || ref.Owner.Validate() != nil || ref.SandboxID.Validate() != nil || ref.AttemptID.Validate() != nil ||
		domain.ValidateSHA256Digest("actor_incarnation", "sha256:"+ref.Incarnation) != nil || domain.ValidateSHA256Digest("actor_birth", "sha256:"+ref.BirthSHA256) != nil ||
		resource.Owner != ref.Owner || resource.Receipt.Owner != ref.Owner || resource.Receipt.Validate() != nil || op.Validate() != nil || op.Target.Kind != operation.TargetContainer || op.Target != ref.Owner.Target || !op.State.Active() {
		return errors.New("Executor cleanup lost its operation, receipt or actor identity")
	}
	switch op.Type {
	case operation.TypeDelete:
		if op.ID == ref.Owner.OperationID || !resource.Receipt.Adopted || (op.Stage != operation.StagePersistIntent && op.Stage != operation.StageTeardown) {
			return errors.New("Executor delete requires its distinct active operation and adopted receipt")
		}
	case operation.TypeCreate:
		if op.ID != ref.Owner.OperationID || resource.Receipt.Adopted || op.Stage != operation.StageRollback {
			return errors.New("Executor cleanup requires the original fenced create")
		}
	default:
		return errors.New("operation cannot remove an Executor resource")
	}
	return nil
}

// EvidenceDigest binds an authenticated RPC response to the exact leased
// resource and the operation as read in this request's Store transaction.
func (request ExecutorCleanupRequest) EvidenceDigest() (string, error) {
	if err := request.Validate(); err != nil {
		return "", err
	}
	return ownership.EvidenceDigest(request)
}
