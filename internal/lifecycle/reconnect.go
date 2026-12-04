package lifecycle

import (
	"context"
	"errors"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// ReconnectAttemptRequest is an internal, already observed same-boot Running
// proof. Expected is the immutable Store snapshot checked by engine under its
// target lock. This is not an API or permission to rediscover arbitrary PIDs.
type ReconnectAttemptRequest struct {
	OperationID  operation.OperationID
	Expected     state.ContainerAttemptRecord
	Verification Verification
}

// ConditionRequest binds replay to the exact pre-observation aggregate and
// positive supervisor evidence without changing the existing state-event schema.
func (request ReconnectAttemptRequest) ConditionRequest() (ReconcileConditionRequest, error) {
	pair := request.Expected.ContainerAttempt
	if err := pair.Validate(); err != nil {
		return ReconcileConditionRequest{}, err
	}
	if err := request.Verification.validateFor(VerificationAttemptRunning); err != nil {
		return ReconcileConditionRequest{}, err
	}
	if request.Expected.Revision == 0 || pair.Attempt.Phase != domain.AttemptRunning || pair.Attempt.ProcessIdentity == nil || request.Verification.ProcessIdentity == nil || *request.Verification.ProcessIdentity != *pair.Attempt.ProcessIdentity {
		return ReconcileConditionRequest{}, errors.New("reconnect requires a retained Running Attempt and positive supervisor evidence")
	}
	found := false
	for _, condition := range pair.Attempt.Conditions {
		if condition.Type == domain.ConditionCleanupPending {
			return ReconcileConditionRequest{}, errors.New("cleanup-pending Attempt cannot reconnect")
		}
		if condition.Type == domain.ConditionProcessIdentityUnknown {
			if condition.Reason != "DaemonRestart" {
				return ReconcileConditionRequest{}, errors.New("only the legacy DaemonRestart condition can be cleared by reconnect")
			}
			found = true
		}
	}
	if !found {
		return ReconcileConditionRequest{}, errors.New("reconnect clear requires the exact legacy DaemonRestart condition")
	}
	digest, err := ownership.EvidenceDigest(struct {
		Expected   state.ContainerAttemptRecord `json:"expected"`
		Supervisor string                       `json:"supervisor"`
	}{request.Expected, request.Verification.Evidence})
	if err != nil {
		return ReconcileConditionRequest{}, err
	}
	return ReconcileConditionRequest{OperationID: request.OperationID, Target: operation.Target{Kind: operation.TargetContainer, ID: string(pair.Container.ID)}, Clear: domain.ConditionProcessIdentityUnknown, Evidence: digest, ObservedAt: request.Verification.ObservedAt}, nil
}

// ReconnectAttempt clears only an exact legacy restart condition after engine's
// positive same-boot observation. CAS, full aggregate comparison and active-target
// fences run in the write transaction; a late observation cannot change new state.
// Replaying this request returns its immutable response without another mutation.
func (c *Coordinator) ReconnectAttempt(ctx context.Context, request ReconnectAttemptRequest) (ReconcileConditionResult, error) {
	request.Expected = request.Expected.Clone()
	request.Verification = request.Verification.Clone()
	condition, err := request.ConditionRequest()
	if err != nil {
		return ReconcileConditionResult{}, err
	}
	expectedDigest, err := ownership.EvidenceDigest(request.Expected)
	if err != nil {
		return ReconcileConditionResult{}, err
	}
	return c.reconcileCondition(ctx, condition, func(tx state.Tx) error {
		current, err := tx.GetContainerAttempt(request.Expected.ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		actualDigest, err := ownership.EvidenceDigest(current)
		if err != nil {
			return err
		}
		if current.Revision != request.Expected.Revision || actualDigest != expectedDigest {
			return state.ErrRevisionConflict
		}
		sandbox, err := tx.GetSandbox(current.ContainerAttempt.Container.SandboxID)
		if err != nil {
			return err
		}
		if sandbox.Sandbox.Status.Phase != domain.SandboxReady {
			return state.ErrRevisionConflict
		}
		for _, value := range sandbox.Sandbox.Status.Conditions {
			if value.Type == domain.ConditionCleanupPending || value.Type == domain.ConditionProcessIdentityUnknown {
				return state.ErrRevisionConflict
			}
		}
		for _, target := range []operation.Target{condition.Target, {Kind: operation.TargetSandbox, ID: string(current.ContainerAttempt.Container.SandboxID)}} {
			if _, err := tx.ActiveOperation(target); !errors.Is(err, state.ErrNotFound) {
				if err != nil {
					return err
				}
				return state.ErrActiveOperation
			}
		}
		// Like action-time signal authorization, the verifier consumes only the
		// immutable identity and must not recursively read this Store transaction.
		if err := c.verifier.Verify(ctx, condition.Target, *request.Verification.ProcessIdentity); err != nil {
			return err
		}
		return ctx.Err()
	})
}
