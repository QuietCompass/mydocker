package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// TestWallTimeTerminalLifecycleKeepsIndependentResult drives real lifecycle stop, OOM attribution, replay and reopen with injected host observations and no privileged execution.
func TestWallTimeTerminalLifecycleKeepsIndependentResult(t *testing.T) {
	for _, timerState := range []string{domain.WallTimeNotReached, domain.WallTimeReached, domain.WallTimeUnknown} {
		t.Run(timerState, func(t *testing.T) {
			ctx := context.Background()
			host := newFakeHost()
			engine, store := testEngine(t, host)
			n := int64(1000)
			sandbox := lifecycle.SandboxCreateRequest{OperationID: "op-wall-sandbox", SandboxID: "sandbox-wall-final", Spec: domain.SandboxSpec{Hostname: "wall-final", Network: domain.NetworkIntent{Mode: "none"}, Resources: domain.Resources{Limits: domain.ResourceLimits{WallTimeLimitMilliseconds: &n}}}}
			if _, err := engine.CreateSandbox(ctx, sandbox); err != nil {
				t.Fatal(err)
			}
			request := lifecycle.ContainerCreateRequest{OperationID: "op-wall-create", SandboxID: sandbox.SandboxID, ContainerID: "container-wall-final", AttemptID: "attempt-wall-final", RootFS: "prepared-wall-final", Process: domain.ProcessSpec{Argv: []string{"/bin/work"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}}
			if _, err := engine.CreateContainer(ctx, request); err != nil {
				t.Fatal(err)
			}
			if _, err := engine.StartContainer(ctx, lifecycle.ContainerActionRequest{OperationID: "op-wall-start", ContainerID: request.ContainerID}); err != nil {
				t.Fatal(err)
			}
			now := fixedClock{}.Now()
			outcome := domain.ExitOutcome(23, domain.EvidenceUnknown, now, now.Add(time.Second), time.Second)
			outcome.WallTime = &domain.WallTimeResult{SchemaVersion: 1, LimitMilliseconds: n, State: timerState}
			invalid := outcome.Clone()
			invalid.WallTime.LimitMilliseconds++
			invalidRequest := lifecycle.RecordStoppedRequest{OperationID: "op-invalid-wall-stop", ContainerID: request.ContainerID, Outcome: invalid, Verification: lifecycle.Verification{Kind: lifecycle.VerificationAttemptStopped, Verified: true, Evidence: "injected-invalid-limit"}}
			if _, err := engine.Coordinator().BeginRecordStopped(ctx, invalidRequest); err == nil {
				t.Fatal("Begin accepted a final result for another immutable limit")
			}
			if err := store.View(ctx, func(r state.Reader) error {
				_, err := r.GetOperation(invalidRequest.OperationID)
				if !errors.Is(err, state.ErrNotFound) {
					t.Fatal("invalid observation created durable intent", err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			host.mu.Lock()
			host.oomKill = 1
			host.attempt = AttemptObservation{Terminal: true, Evidence: "wall-final-observation", Outcome: outcome.Clone()}
			host.mu.Unlock()
			result, err := engine.RecordTerminal(ctx, "op-wall-terminal", request.ContainerID)
			if err != nil {
				t.Fatal(err)
			}
			expected := outcome.Clone()
			expected.OOM = domain.EvidenceTrue
			if result.ContainerAttempt == nil || !reflect.DeepEqual(result.ContainerAttempt.Attempt.Outcome, expected) {
				t.Fatalf("terminal lost independent process/timer facts: %#v", result.ContainerAttempt)
			}
			original := result.ContainerAttempt.Attempt.Outcome.Clone()
			result.ContainerAttempt.Attempt.Outcome.WallTime.State = "caller-mutated"
			reopened, err := NewWithClock(store, testProviders(t, host), fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			retained, err := reopened.Coordinator().GetContainer(ctx, request.ContainerID)
			if err != nil || !reflect.DeepEqual(retained.Attempt.Outcome, original) {
				t.Fatal("reopen or returned pointer changed result", err)
			}
			replayRequest := reopened.terminalRecordRequest("op-wall-terminal", request.ContainerID, AttemptObservation{Terminal: true, Evidence: "replay-proof", Outcome: original.Clone()})
			replay, err := reopened.Coordinator().RecordStopped(ctx, replayRequest)
			if err != nil || replay.Resolution != operation.ResolutionReplay || !reflect.DeepEqual(replay.ContainerAttempt.Attempt.Outcome, original) {
				t.Fatal("terminal replay changed", err)
			}
			replayRequest.Outcome.WallTime.State = domain.WallTimeUnknown
			if timerState == domain.WallTimeUnknown {
				replayRequest.Outcome.WallTime.State = domain.WallTimeReached
			}
			if _, err := reopened.Coordinator().RecordStopped(ctx, replayRequest); !errors.Is(err, operation.ErrBindingMismatch) {
				t.Fatal("different timer result reused stop operation", err)
			}
		})
	}
}
