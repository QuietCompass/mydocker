package slim

import (
	"context"
	"errors"
	"strings"
	"testing"

	"mydocker/internal/engine"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// reconnectShimClient exposes the interval after a correctly correlated
// control response and before the provider's final strong launcher inspection.
type reconnectShimClient struct {
	delegate ShimClient
	after    func(*shim.ControlResponse, *int)
}

// Do forwards an in-memory control request, then applies one deterministic
// identity drift or close-error fixture without touching host processes.
func (client reconnectShimClient) Do(ctx context.Context, path string, pid int, request shim.ControlRequest) (shim.ControlResponse, int, error) {
	response, peer, err := client.delegate.Do(ctx, path, pid, request)
	if err == nil {
		client.after(&response, &peer)
	}
	return response, peer, err
}

// TestObserveAttemptRejectsIdentityDriftAfterControl verifies owner/peer/control
// success cannot hide a changed process, absent wrapper, failed handle close,
// changed wrapper proof or canceled observation at the second readback boundary.
func TestObserveAttemptRejectsIdentityDriftAfterControl(t *testing.T) {
	for _, name := range []string{"process drift", "wrapper absent", "close failure", "wrong peer", "wrapper proof", "cancel"} {
		t.Run(name, func(t *testing.T) {
			attempt := newPreparedFakeAttempt(t, "reconnect-"+strings.ReplaceAll(name, " ", "-"))
			fixture := attempt.fixture
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			injected := errors.New("injected post-control handle close failure")
			fixture.provider.shim = reconnectShimClient{delegate: fixture.provider.shim, after: func(response *shim.ControlResponse, peer *int) {
				switch name {
				case "process drift", "wrapper absent":
					fixture.runtime.mu.Lock()
					defer fixture.runtime.mu.Unlock()
					key := fakeResourceKey(attempt.owner, ownership.KindInitProcess)
					if name == "wrapper absent" {
						delete(fixture.runtime.resources, key)
					} else {
						fixture.runtime.resources[key] = strings.Repeat("f", 64)
					}
				case "close failure":
					fixture.launcher.inspectErr = injected
				case "wrong peer":
					*peer++
				case "wrapper proof":
					response.Observation.WrapperEvidence = strings.Repeat("f", 64)
				case "cancel":
					cancel()
				}
			}}
			observation, err := fixture.provider.ObserveAttempt(ctx, providerapi.OwnedReceiptRequest{Owner: attempt.owner, Receipt: attempt.process})
			if err == nil || observation != (engine.AttemptObservation{}) {
				t.Fatalf("drift produced observation: %+v %v", observation, err)
			}
			if name == "close failure" && !errors.Is(err, injected) {
				t.Fatalf("post-control close failure lost: %v", err)
			}
		})
	}
}
