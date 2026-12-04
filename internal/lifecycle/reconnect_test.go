package lifecycle

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// reconnectLifecycleFixture creates a real transaction graph and a legacy
// restart condition; only the process verifier is the existing abstract fixture.
func reconnectLifecycleFixture(t *testing.T) (*Coordinator, *state.MemoryStore, ReconnectAttemptRequest) {
	t.Helper()
	coordinator, store := testCoordinator(t)
	sandbox := createReadySandbox(t, coordinator, "sandbox-reconnect-cas")
	pair := createRunningContainer(t, coordinator, sandbox.ID, "container-reconnect-cas", "attempt-reconnect-cas", "reconnect-cas")
	_, err := coordinator.ReconcileCondition(context.Background(), ReconcileConditionRequest{OperationID: "op-reconnect-legacy", Target: operation.Target{Kind: operation.TargetContainer, ID: string(pair.Container.ID)}, Condition: &domain.Condition{Type: domain.ConditionProcessIdentityUnknown, Reason: "DaemonRestart", Message: "legacy"}, Evidence: "old observed state", ObservedAt: testWallTime()})
	if err != nil {
		t.Fatal(err)
	}
	var record state.ContainerAttemptRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		record, err = reader.GetContainerAttempt(pair.Container.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return coordinator, store, ReconnectAttemptRequest{OperationID: "op-reconnect-cas", Expected: record, Verification: testVerification(VerificationAttemptRunning, pair.Attempt.ProcessIdentity)}
}

// TestReconnectAttemptTransactionGuards proves stale revision, exact receipt
// drift, changed condition and active lifecycle intents cannot remove a marker.
func TestReconnectAttemptTransactionGuards(t *testing.T) {
	for _, name := range []string{"revision", "receipt", "condition", "active operation", "unverified", "terminal proof", "wrong identity", "cancel", "verifier failure"} {
		t.Run(name, func(t *testing.T) {
			coordinator, store, request := reconnectLifecycleFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "revision":
				request.Expected.Revision++
			case "receipt":
				request.Expected.CreateBinding = nil
			case "condition":
				request.Expected.ContainerAttempt.Attempt.Conditions[0].Message = "different original condition"
				request.Expected.ContainerAttempt.Container.Status.Conditions[0].Message = "different original condition"
			case "active operation":
				_, err := coordinator.PlanKill(ctx, KillRequest{OperationID: "op-reconnect-concurrent-kill", ContainerID: request.Expected.ContainerAttempt.Container.ID, Policy: request.Expected.ContainerAttempt.Container.Spec.Process.Termination})
				if err != nil {
					t.Fatal(err)
				}
				if err := store.View(ctx, func(reader state.Reader) error {
					var err error
					request.Expected, err = reader.GetContainerAttempt(request.Expected.ContainerAttempt.Container.ID)
					return err
				}); err != nil {
					t.Fatal(err)
				}
			case "unverified":
				request.Verification.Verified = false
			case "terminal proof":
				request.Verification.Kind = VerificationAttemptStopped
			case "wrong identity":
				request.Verification.ProcessIdentity.Handle += "-foreign"
			case "cancel":
				cancel()
			case "verifier failure":
				coordinator.verifier = reconnectRejectingVerifier{}
			}
			before, err := coordinator.GetContainer(context.Background(), request.Expected.ContainerAttempt.Container.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := coordinator.ReconnectAttempt(ctx, request); err == nil {
				t.Fatal("unsafe transaction cleared a recovery condition")
			}
			after, err := coordinator.GetContainer(context.Background(), before.Container.ID)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Fatalf("failed transaction changed aggregate: %v", err)
			}
			if err := store.View(context.Background(), func(reader state.Reader) error {
				_, err := reader.GetOperation(request.OperationID)
				if !errors.Is(err, state.ErrNotFound) {
					t.Fatalf("failed transaction created an operation: %v", err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// reconnectRejectingVerifier injects a late strong-identity/close failure after
// the transaction has matched its complete expected persistence snapshot.
type reconnectRejectingVerifier struct{}

// Verify refuses authority without signaling or reading any host process.
func (reconnectRejectingVerifier) Verify(context.Context, operation.Target, domain.ProcessIdentity) error {
	return errors.New("post-observation identity unavailable")
}

// TestReconnectAttemptRejectsOtherUnknown keeps a different reason ineligible
// even when the supplied proof is otherwise a positive Running observation.
func TestReconnectAttemptRejectsOtherUnknown(t *testing.T) {
	coordinator, _, request := reconnectLifecycleFixture(t)
	request.Expected.ContainerAttempt.Attempt.Conditions[0].Reason = "UnverifiedOwner"
	request.Expected.ContainerAttempt.Container.Status.Conditions[0].Reason = "UnverifiedOwner"
	if _, err := coordinator.ReconnectAttempt(context.Background(), request); err == nil {
		t.Fatal("arbitrary identity unknown became reconnectable")
	}
}
