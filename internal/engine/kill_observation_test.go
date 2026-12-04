package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// killObservationGap supplies one read failure after the initial delivery was
// checkpointed. Later observations use the very same fake host and its outcome.
type killObservationGap struct {
	*fakeHost
	failure error
	reads   int
}

// ObserveAttempt injects the first read error and forwards later reads while
// preserving the original provider's receipt validation and signal counters.
func (gap *killObservationGap) ObserveAttempt(ctx context.Context, req provider.OwnedReceiptRequest) (AttemptObservation, error) {
	gap.reads++
	if gap.reads == 1 {
		return AttemptObservation{}, gap.failure
	}
	return gap.fakeHost.ObserveAttempt(ctx, req)
}

// TestKillWaitsThroughOriginalObservationGap exercises the public Kill path.
// Only a temporary read inside grace can converge in this call. Loss at expiry
// and a permanent error retain the signal checkpoint without an escalation.
func TestKillWaitsThroughOriginalObservationGap(t *testing.T) {
	transient := provider.MarkObservationUnavailable(errors.New("original terminal being finalized"))
	for _, tc := range []struct {
		name  string
		grace time.Duration
		gap   error
		ok    bool
	}{
		{"terminal-after-gap", time.Minute, transient, true},
		{"gap-at-expiry", 0, transient, false},
		{"permanent-error", time.Minute, errors.New("original identity changed"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeHost()
			engine, _ := testEngine(t, host)
			prepareCreatedContainer(t, engine)
			ctx := context.Background()
			const container = "container-start-test"
			if _, err := engine.StartContainer(ctx, lifecycle.ContainerActionRequest{OperationID: "op-original-start", ContainerID: container}); err != nil {
				t.Fatal(err)
			}
			gap := &killObservationGap{fakeHost: host, failure: tc.gap}
			engine.providers.Supervisor = gap
			req := lifecycle.KillRequest{OperationID: "op-original-stop", ContainerID: container,
				Policy: domain.TerminationPolicy{Signal: "SIGTERM", GracePeriod: tc.grace, EscalationSignal: "SIGKILL"}}
			res, err := engine.KillContainer(ctx, req)
			if tc.ok {
				if err != nil || res.ContainerAttempt == nil || res.ContainerAttempt.Attempt.Outcome.Signal != "SIGTERM" || gap.reads != 2 {
					t.Fatalf("missing original terminal after read gap: result=%+v reads=%d err=%v", res, gap.reads, err)
				}
			} else {
				if !errors.Is(err, tc.gap) || gap.reads != 1 {
					t.Fatalf("missing original read error at boundary: reads=%d err=%v", gap.reads, err)
				}
				progress, err := engine.Coordinator().GetOperationProgress(ctx, req.OperationID)
				if err != nil || progress.Operation.Stage != operation.StageSignalProcess || !progress.Operation.State.Active() {
					t.Fatal("read failure advanced the persisted signal checkpoint", progress, err)
				}
			}
			host.mu.Lock()
			defer host.mu.Unlock()
			if host.signalDeliveries != 1 {
				t.Fatalf("delivered %d signals, want only the original SIGTERM", host.signalDeliveries)
			}
		})
	}
}

// TestKillObservationClockAdjustment cannot authorize escalation from a local
// elapsed timer while the retained absolute grace deadline is still in the future.
func TestKillObservationClockAdjustment(t *testing.T) {
	host := newFakeHost()
	engine, _ := testEngine(t, host)
	prepareCreatedContainer(t, engine)
	ctx := context.Background()
	inventory, err := engine.containerInventory(ctx, "container-start-test")
	if err != nil {
		t.Fatal(err)
	}
	process, err := receiptByKind(inventory, ownership.KindInitProcess)
	if err != nil {
		t.Fatal(err)
	}
	deadline := fixedClock{}.Now()
	engine.clock = &scriptedClock{now: deadline, step: -time.Second}
	terminal := AttemptObservation{Terminal: true, Evidence: "original-child-exit",
		Outcome: domain.ExitOutcome(0, domain.EvidenceFalse, deadline, deadline.Add(time.Second), time.Second)}
	host.attemptSequence = []AttemptObservation{{Running: true, Evidence: "original-child-running"}, terminal}
	got, err := engine.waitForTerminalUntil(ctx, process, deadline)
	if err != nil || !got.Terminal || got.Evidence != terminal.Evidence {
		t.Fatalf("grace ended before its stored absolute deadline: %+v %v", got, err)
	}
}
