package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// TestLogCompletionClientRetriesOnlyTransportLoss preserves exact escaped selectors while assigning fresh request correlation to an observation retry.
func TestLogCompletionClientRetriesOnlyTransportLoss(t *testing.T) {
	var paths, ids []string
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		paths = append(paths, request.URL.RequestURI())
		ids = append(ids, request.Header.Get(v1.HeaderRequestID))
		if request.Method != "GET" || request.Header.Get(v1.HeaderOperationID) != "" || request.URL.Query().Get("attempt_id") != "attempt?" || len(request.URL.Query()) != 1 || request.Body != nil {
			t.Fatalf("invalid observation transport: %s %#v", request.URL, request.Header)
		}
		if len(paths) == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		return successfulResponse(t, request, 200, v1.LogCompletionResponse{SchemaVersion: 1, ContainerID: "container?", AttemptID: "attempt?", State: v1.LogCompletionComplete, Completion: &v1.LogCompletionSummary{}}), nil
	})
	issued := 0
	c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, transport, func() (string, error) { issued++; return fmt.Sprintf("request-%d", issued), nil })
	response, err := c.GetLogCompletion(context.Background(), "container?", "attempt?")
	if err != nil || response.State != v1.LogCompletionComplete || response.Completion == nil || len(paths) != 2 || paths[0] != paths[1] || paths[0] != "/v1/containers/container%3F/logs/completion?attempt_id=attempt%3F" || ids[0] == ids[1] {
		t.Fatalf("response=%#v err=%v paths=%v ids=%v", response, err, paths, ids)
	}
}

// TestLogCompletionClientRejectsInvalidSelectorsBeforeTransport prevents incomplete or path-like identities from reaching the daemon.
func TestLogCompletionClientRejectsInvalidSelectorsBeforeTransport(t *testing.T) {
	c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid selectors reached transport")
		return nil, nil
	}), func() (string, error) { return "request", nil })
	for _, input := range []v1.GetLogCompletionRequest{{}, {ContainerID: "container"}, {ContainerID: "container/other", AttemptID: "attempt"}, {ContainerID: "container", AttemptID: "attempt other"}} {
		if _, err := c.GetLogCompletion(context.Background(), input.ContainerID, input.AttemptID); err == nil {
			t.Fatalf("accepted %#v", input)
		}
	}
	if _, err := c.GetLogCompletion(nil, "container", "attempt"); err == nil {
		t.Fatal("accepted missing observation context")
	}
}

// TestLogCompletionClientRejectsIncompleteAndMismatchedResponses distinguishes transport retry from malformed evidence or an exact-selector mismatch.
func TestLogCompletionClientRejectsIncompleteAndMismatchedResponses(t *testing.T) {
	const valid = `{"schema_version":1,"container_id":"container","attempt_id":"attempt","state":"complete","completion":{"final_cursor":"","stdout_sequence":0,"stderr_sequence":0,"stdout_bytes":0,"stderr_bytes":0}}`
	for name, payload := range map[string]string{
		"container":        strings.Replace(valid, `"container_id":"container"`, `"container_id":"other"`, 1),
		"attempt":          strings.Replace(valid, `"attempt_id":"attempt"`, `"attempt_id":"other"`, 1),
		"schema":           strings.Replace(valid, `"schema_version":1`, `"schema_version":2`, 1),
		"missing zero":     strings.Replace(valid, `,"stdout_bytes":0`, ``, 1),
		"null zero":        strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":null`, 1),
		"null cursor":      strings.Replace(valid, `"final_cursor":""`, `"final_cursor":null`, 1),
		"duplicate":        strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":0,"stdout_bytes":0`, 1),
		"unknown":          strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":0,"path":"/private/log"`, 1),
		"counter mismatch": strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":1`, 1),
		"unsealed proof":   strings.Replace(valid, `"state":"complete"`, `"state":"unsealed"`, 1),
		"missing summary":  `{"schema_version":1,"container_id":"container","attempt_id":"attempt","state":"complete"}`,
		"unsealed null":    `{"schema_version":1,"container_id":"container","attempt_id":"attempt","state":"unsealed","completion":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				return rawResponse(request, 200, payload), nil
			}), func() (string, error) { return "request", nil })
			response, err := c.GetLogCompletion(context.Background(), "container", "attempt")
			if err == nil || calls != 1 || response.State != "" {
				t.Fatalf("response=%#v error=%v calls=%d", response, err, calls)
			}
		})
	}
}

// TestLogCompletionClientDoesNotRetryRemoteFailure preserves the server's stable read error even when its existing envelope advises that a later request may retry.
func TestLogCompletionClientDoesNotRetryRemoteFailure(t *testing.T) {
	calls := 0
	c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 3, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		return successfulResponse(t, request, 503, v1.ErrorEnvelope{RequestID: request.Header.Get(v1.HeaderRequestID), Error: v1.ErrorDetail{Code: v1.CodeUnavailable, Message: "proof unavailable", Retryable: true}}), nil
	}), func() (string, error) { return "request", nil })
	_, err := c.GetLogCompletion(context.Background(), "container", "attempt")
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.StatusCode != 503 || !remote.Envelope.Error.Retryable || remote.Envelope.OperationID != "" || calls != 1 {
		t.Fatalf("remote=%#v error=%v calls=%d", remote, err, calls)
	}
}

// TestLogCompletionClientCancellationCannotPublishComplete stops observation retry and rejects a successful response delivered after caller cancellation.
func TestLogCompletionClientCancellationCannotPublishComplete(t *testing.T) {
	for _, phase := range []string{"before", "transport", "response"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 3, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				if request.Method != "GET" || request.Header.Get(v1.HeaderOperationID) != "" {
					t.Fatal("completion observation mutated workload")
				}
				cancel()
				if phase == "transport" {
					return nil, request.Context().Err()
				}
				return successfulResponse(t, request, 200, v1.LogCompletionResponse{SchemaVersion: 1, ContainerID: "container", AttemptID: "attempt", State: v1.LogCompletionComplete, Completion: &v1.LogCompletionSummary{}}), nil
			}), func() (string, error) { return "request", nil })
			if phase == "before" {
				cancel()
			}
			response, err := c.GetLogCompletion(ctx, "container", "attempt")
			if !errors.Is(err, context.Canceled) || response.State != "" || (phase == "before" && calls != 0) || (phase != "before" && calls != 1) {
				t.Fatalf("response=%#v cancel=%v calls=%d", response, err, calls)
			}
		})
	}
}
