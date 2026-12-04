package daemon

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// sandboxWaitTestQuery returns controlled atomic Sandbox/creation observations without any mutator.
type sandboxWaitTestQuery struct {
	queryService
	read func(context.Context, domain.SandboxID) (domain.Sandbox, operation.OperationID, error)
}

// GetSandboxIncarnation forwards each bounded wait read to the test's independently controlled state.
func (q sandboxWaitTestQuery) GetSandboxIncarnation(ctx context.Context, id domain.SandboxID) (domain.Sandbox, operation.OperationID, error) {
	return q.read(ctx, id)
}

// TestSandboxWaitReadsFinalSnapshotAtBudget covers final-read Stop, disappearance and same-ID replacement;
// the clock advances at the two exact scheduled pauses without a wall-clock threshold.
func TestSandboxWaitReadsFinalSnapshotAtBudget(t *testing.T) {
	request := v1.WaitSandboxRequest{SandboxID: "wait", CreateOperationID: "original", WaitMilliseconds: 70}
	s, err := domain.NewSandbox("wait", domain.SandboxSpec{Hostname: "wait", Network: domain.NetworkIntent{Mode: domain.NetworkModeNone}})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Transition(domain.SandboxReady); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"pending", "stopped", "deleted", "replaced", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			reads := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			service := &Service{queries: sandboxWaitTestQuery{read: func(context.Context, domain.SandboxID) (domain.Sandbox, operation.OperationID, error) {
				reads++
				current := s.Clone()
				if reads == 3 {
					switch mode {
					case "deleted":
						return domain.Sandbox{}, "", state.ErrNotFound
					case "replaced":
						return current, "new", nil
					case "stopped", "cancel":
						if err := current.Transition(domain.SandboxStopping); err != nil {
							t.Fatal(err)
						}
						if err := current.Transition(domain.SandboxStopped); err != nil {
							t.Fatal(err)
						}
						if mode == "cancel" {
							cancel()
						}
					}
				}
				return current, "original", nil
			}}}
			clock := &fakeObservationClock{}
			response, err := service.waitSandbox(ctx, v1.RequestContext{RequestID: "read"}, request, clock)
			if reads != 3 || !reflect.DeepEqual(clock.waits, []time.Duration{50 * time.Millisecond, 20 * time.Millisecond}) {
				t.Fatalf("reads=%d pauses=%v", reads, clock.waits)
			}
			switch mode {
			case "deleted":
				assertV1Error(t, err, v1.CodeNotFound, false)
			case "replaced":
				assertV1Error(t, err, v1.CodeFailedPrecondition, false)
			case "cancel":
				assertV1Error(t, err, v1.CodeCanceled, false)
			default:
				if err != nil || response.Satisfied != (mode == "stopped") {
					t.Fatalf("wait=%+v %v", response, err)
				}
			}
		})
	}
}

// TestSandboxWaitUDSDisconnectStopsRead synchronizes with the actual UDS handler and checks that cancelling
// the external request releases the in-flight read; a disconnected observer owns no state mutation.
func TestSandboxWaitUDSDisconnectStopsRead(t *testing.T) {
	entered := make(chan struct{})
	done := make(chan struct{})
	api := workspaceAdapterUDS(t, &Service{queries: sandboxWaitTestQuery{read: func(ctx context.Context, _ domain.SandboxID) (domain.Sandbox, operation.OperationID, error) {
		close(entered)
		<-ctx.Done()
		close(done)
		return domain.Sandbox{}, "", ctx.Err()
	}}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := api.WaitSandbox(ctx, "wait", "original", 10000); result <- err }()
	select {
	case <-entered:
	case err := <-result:
		t.Fatalf("request failed before read: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("wait handler never entered")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("transport cancel=%v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client did not return")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("disconnected read remained live")
	}
}
