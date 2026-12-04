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
	"mydocker/internal/provider"
)

// startFinalizingSupervisor injects exactly one observation gap after the gate
// release checkpoint, then exposes a genuine normal-exit fact from the fake host.
// The embedded provider keeps all owner checks and counts physical gate releases.
type startFinalizingSupervisor struct {
	*fakeHost
	afterRelease func()
	finalizing   bool
	observations int
}

// ObserveAttempt checks that release is already durable before returning the
// one transient error; later calls cannot repeat the one-shot release effect.
func (supervisor *startFinalizingSupervisor) ObserveAttempt(ctx context.Context, request provider.OwnedReceiptRequest) (AttemptObservation, error) {
	supervisor.observations++
	supervisor.mu.Lock()
	released := supervisor.releaseCalls > 0
	supervisor.mu.Unlock()
	if released && !supervisor.finalizing {
		supervisor.finalizing = true
		supervisor.afterRelease()
		started := fixedClock{}.Now()
		supervisor.mu.Lock()
		supervisor.attempt = AttemptObservation{Terminal: true, Outcome: domain.ExitOutcome(23, domain.EvidenceFalse, started, started.Add(time.Second), time.Second), Evidence: "sealed-normal-exit-23"}
		supervisor.mu.Unlock()
		return AttemptObservation{}, provider.MarkObservationUnavailable(errors.New("workload terminal finalization is in progress"))
	}
	return supervisor.fakeHost.ObserveAttempt(ctx, request)
}

// TestStartContainerReplaysFinalizingGapWithOneGateRelease distinguishes a
// successful fast workload from a failed exec: the same original Start resumes
// after unavailable and records captured exit 23, while another op cannot act.
func TestStartContainerReplaysFinalizingGapWithOneGateRelease(t *testing.T) {
	host := newFakeHost()
	engine, _ := testEngine(t, host)
	prepareCreatedContainer(t, engine)
	ctx := context.Background()
	request := lifecycle.ContainerActionRequest{OperationID: "op-start-finalizing", ContainerID: "container-start-test"}
	supervisor := &startFinalizingSupervisor{fakeHost: host, afterRelease: func() {
		progress, err := engine.Coordinator().GetOperationProgress(ctx, request.OperationID)
		if err != nil || progress.Operation.Stage != operation.StageReleaseStartGate || !progress.Operation.State.Active() {
			t.Fatalf("gap was not after durable release: %+v %v", progress, err)
		}
	}}
	engine.providers.Supervisor = supervisor
	if _, err := engine.StartContainer(ctx, request); !provider.IsObservationUnavailable(err) {
		t.Fatalf("expected finalizing unavailable, got %v", err)
	}
	before, err := engine.Coordinator().GetOperationProgress(ctx, request.OperationID)
	if err != nil || before.Operation.Stage != operation.StageReleaseStartGate || !before.Operation.State.Active() {
		t.Fatalf("Start lost resumable release: %+v %v", before, err)
	}
	observations := supervisor.observations
	other := request
	other.OperationID = "op-start-wrong-operation"
	if _, err := engine.StartContainer(ctx, other); err == nil {
		t.Fatal("another operation advanced an active Start")
	}
	rejected, err := engine.Coordinator().GetOperation(ctx, other.OperationID)
	if err != nil || rejected.Result != operation.ResultFailed || rejected.Reason != operation.ReasonConflict {
		t.Fatalf("wrong operation did not retain durable conflict: %+v %v", rejected, err)
	}
	after, err := engine.Coordinator().GetOperationProgress(ctx, request.OperationID)
	if err != nil || !reflect.DeepEqual(before, after) || supervisor.observations != observations {
		t.Fatalf("wrong operation changed original Start: %+v %v", after, err)
	}
	result, err := engine.StartContainer(ctx, request)
	if err != nil || result.Operation.Result != operation.ResultSucceeded || result.ContainerAttempt == nil {
		t.Fatalf("same Start did not succeed: %+v %v", result, err)
	}
	terminal := result.ContainerAttempt.Attempt
	if terminal.Phase != domain.AttemptStopped || terminal.Outcome.Presence != domain.OutcomeCaptured || terminal.Outcome.ExitCode == nil || *terminal.Outcome.ExitCode != 23 || terminal.Outcome.Signal != "" || terminal.Outcome.OOM != domain.EvidenceFalse {
		t.Fatalf("natural exit corrupted: %+v", terminal)
	}
	replay, err := engine.StartContainer(ctx, request)
	if err != nil || !reflect.DeepEqual(result.ContainerAttempt, replay.ContainerAttempt) || replay.Operation.Result != operation.ResultSucceeded {
		t.Fatalf("terminal replay changed response: %+v %v", replay, err)
	}
	host.mu.Lock()
	releases := host.releaseCalls
	host.mu.Unlock()
	if releases != 1 {
		t.Fatalf("gate released %d times, want one", releases)
	}
}
