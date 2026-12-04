package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// clientWaitSnapshot supplies a valid pending Attempt without implying execution or durable EOF.
func clientWaitSnapshot(containerID, attemptID string) v1.WaitContainerResponse {
	return v1.WaitContainerResponse{Container: v1.Container{ID: containerID, SandboxID: "sandbox", AttemptID: attemptID, Spec: v1.ContainerSpec{RootFS: "rootfs", Process: v1.ProcessSpec{Argv: []string{"/bin/work"}}, Limits: v1.ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 1024}}, Status: v1.ContainerStatus{Phase: "created", Generation: 1, ObservedGeneration: 1, Outcome: v1.Outcome{Presence: "pending", OOM: "unknown"}}}}
}

// TestWaitClientRetriesOnlyTransportLossWithExactSelectors replays one read after response loss while preserving exact identity and changing only transport correlation.
func TestWaitClientRetriesOnlyTransportLossWithExactSelectors(t *testing.T) {
	var paths, ids []string
	// Resource identifiers may contain reserved URL characters but no whitespace.
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		paths = append(paths, request.URL.RequestURI())
		ids = append(ids, request.Header.Get(v1.HeaderRequestID))
		if request.Method != "GET" || request.Header.Get(v1.HeaderOperationID) != "" || request.URL.Query().Get("attempt_id") != "attempt?" || request.URL.Query().Get("wait_ms") != "10000" {
			t.Fatalf("bad observation request: %s %#v", request.URL, request.Header)
		}
		if len(paths) == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		return successfulResponse(t, request, 200, clientWaitSnapshot("container?", "attempt?")), nil
	})
	issued := 0
	c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, transport, func() (string, error) { issued++; return fmt.Sprintf("request-%d", issued), nil })
	response, err := c.WaitContainer(context.Background(), "container?", "attempt?", 10000)
	if err != nil || response.Satisfied || len(paths) != 2 || paths[0] != paths[1] || ids[0] == ids[1] {
		t.Fatalf("response=%#v err=%v paths=%v ids=%v", response, err, paths, ids)
	}
}

// TestWaitClientRejectsInvalidInputsWithoutTransport validates selectors and inclusive budgets before issuing a request.
func TestWaitClientRejectsInvalidInputsWithoutTransport(t *testing.T) {
	c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input reached transport")
		return nil, nil
	}), func() (string, error) { return "request", nil })
	for _, input := range []v1.WaitContainerRequest{{ContainerID: "container"}, {ContainerID: "container/other", AttemptID: "attempt"}, {ContainerID: "container", AttemptID: "attempt", WaitMilliseconds: -1}, {ContainerID: "container", AttemptID: "attempt", WaitMilliseconds: 10001}} {
		if _, err := c.WaitContainer(context.Background(), input.ContainerID, input.AttemptID, input.WaitMilliseconds); err == nil {
			t.Fatalf("accepted %#v", input)
		}
	}
}

// TestWaitClientDoesNotRetrySemanticFailures preserves exact response identity and refuses to convert mismatched or false terminal facts into success.
func TestWaitClientDoesNotRetrySemanticFailures(t *testing.T) {
	for _, kind := range []string{"container", "attempt", "satisfied", "remote"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				if request.URL.Query().Get("wait_ms") != "0" {
					t.Fatal("zero wait omitted")
				}
				response := clientWaitSnapshot("container", "attempt")
				switch kind {
				case "container":
					response.Container.ID = "other"
				case "attempt":
					response.Container.AttemptID = "other"
				case "satisfied":
					response.Satisfied = true
				case "remote":
					return successfulResponse(t, request, v1.HTTPStatus(v1.CodeFailedPrecondition), v1.ErrorEnvelope{RequestID: request.Header.Get(v1.HeaderRequestID), Error: v1.ErrorDetail{Code: v1.CodeFailedPrecondition, Field: "attempt_id", Message: "different Attempt"}}), nil
				}
				return successfulResponse(t, request, 200, response), nil
			}), func() (string, error) { return "request", nil })
			if _, err := c.WaitContainer(context.Background(), "container", "attempt", 0); err == nil || calls != 1 {
				t.Fatalf("error=%v calls=%d", err, calls)
			}
		})
	}
}

// TestWaitClientCancellationEndsOnlyObservation ensures request context cancellation stops transport retry without issuing a mutation.
func TestWaitClientCancellationEndsOnlyObservation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 3, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != "GET" || request.Header.Get(v1.HeaderOperationID) != "" {
			t.Fatal("wait mutated workload")
		}
		cancel()
		return nil, request.Context().Err()
	}), func() (string, error) { return "request", nil })
	_, err := c.WaitContainer(ctx, "container", "attempt", 10000)
	if err == nil || calls != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel=%v calls=%d", err, calls)
	}
}

// TestCapabilitiesClientAcceptsFutureValuesButRejectsUnknownSchema separates forward feature negotiation from breaking response-schema changes.
func TestCapabilitiesClientAcceptsFutureValuesButRejectsUnknownSchema(t *testing.T) {
	for _, schema := range []uint32{1, 2} {
		calls := 0
		c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
			calls++
			if request.Method != "GET" || request.URL.RequestURI() != "/v1/capabilities" || request.Header.Get(v1.HeaderOperationID) != "" {
				t.Fatal(request.URL)
			}
			return successfulResponse(t, request, 200, v1.CapabilitiesResponse{SchemaVersion: schema, APIVersions: []string{"v1"}, Capabilities: []v1.Capability{{Name: "future.feature", Revision: 99}}}), nil
		}), func() (string, error) { return "request", nil })
		response, err := c.Capabilities(context.Background())
		if (err == nil) != (schema == 1) || calls != 1 {
			t.Fatalf("response=%#v error=%v calls=%d", response, err, calls)
		}
	}
}
