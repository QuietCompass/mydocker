package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/strictjson"
	clientapi "mydocker/pkg/client"
)

const m5DevptsCreateAttemptMarker = "M5_DEVPTS_CREATE_ATTEMPT "

// m5DevptsCreateAttempt records every explicit call, including the first error
// and final success or failure. RequestSHA256 covers the actual JSON request
// body; SandboxID separately binds the route because it is not a body field.
type m5DevptsCreateAttempt struct {
	SchemaVersion uint32 `json:"schema_version"`
	Attempt       int    `json:"attempt"`
	OperationID   string `json:"operation_id"`
	SandboxID     string `json:"sandbox_id"`
	RequestSHA256 string `json:"request_sha256"`
	ErrorCode     string `json:"error_code"`
	Error         string `json:"error"`
	Continue      bool   `json:"continue"`
}

// createM5DevptsContainer retries only this acceptance scenario's initial
// CreateContainer, at most three times with the original context, operation and
// immutable JSON body. It does not extend the client's 45-second timeout or
// interpret uncertainty as permission to create another Container Attempt.
func createM5DevptsContainer(ctx context.Context, create func(context.Context, string, string, v1.CreateContainerRequest) (v1.ContainerResponse, error), operationID, sandboxID string, input v1.CreateContainerRequest, logf func(string, ...any)) (v1.ContainerResponse, error) {
	if ctx == nil || create == nil || logf == nil {
		return v1.ContainerResponse{}, errors.New("devpts Create retry requires context, client and evidence logger")
	}
	if err := ctx.Err(); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := v1.ValidateOperationID(operationID); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := v1.ValidateResourceID("sandbox_id", sandboxID); err != nil {
		return v1.ContainerResponse{}, err
	}
	input.SandboxID = sandboxID
	if err := input.Validate(); err != nil {
		return v1.ContainerResponse{}, err
	}
	payload, err := json.Marshal(input)
	if err != nil {
		return v1.ContainerResponse{}, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	for attempt := 1; attempt <= 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return v1.ContainerResponse{}, err
		}
		// Decode our own frozen body into fresh nested slices/pointers so a
		// previous call cannot alter later requests through shared Go values.
		var request v1.CreateContainerRequest
		if err := strictjson.Decode(payload, &request); err != nil {
			return v1.ContainerResponse{}, err
		}
		request.SandboxID = sandboxID
		response, callErr := create(ctx, operationID, sandboxID, request)
		contextErr := ctx.Err()
		if callErr == nil && contextErr != nil {
			callErr = contextErr
		}
		again := attempt < 3 && contextErr == nil && retryM5DevptsCreateError(callErr, operationID)
		observation := m5DevptsCreateAttempt{SchemaVersion: 1, Attempt: attempt, OperationID: operationID, SandboxID: sandboxID, RequestSHA256: digest, Continue: again}
		if callErr != nil {
			observation.ErrorCode = string(clientapi.CodeOf(callErr))
			observation.Error = callErr.Error()
		}
		raw, err := json.Marshal(observation)
		if err != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, err)
		}
		logf("%s%s", m5DevptsCreateAttemptMarker, raw)
		if contextErr != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, contextErr)
		}
		if callErr == nil {
			return response, nil
		}
		if !again {
			return v1.ContainerResponse{}, callErr
		}
	}
	return v1.ContainerResponse{}, errors.New("devpts Create retry bound exhausted")
}

// retryM5DevptsCreateError admits transport uncertainty and only a fully
// correlated retryable remote deadline. Schema, conflict, expired-operation and
// caller-cancellation errors never authorize another submission.
func retryM5DevptsCreateError(err error, operationID string) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var remote *clientapi.RemoteError
	if errors.As(err, &remote) {
		return remote != nil && remote.Envelope.Validate() == nil &&
			(v1.RequestContext{RequestID: remote.Envelope.RequestID, OperationID: remote.Envelope.OperationID}).ValidateMutation() == nil &&
			remote.Envelope.OperationID == operationID && remote.StatusCode == http.StatusGatewayTimeout &&
			remote.Code() == v1.CodeDeadlineExceeded && remote.Envelope.Error.Retryable
	}
	var transport *clientapi.TransportError
	return errors.As(err, &transport) && transport != nil
}

// m5DevptsRetryFixture supplies nested immutable intent and a valid correlated
// deadline envelope without contacting a daemon or creating kernel resources.
func m5DevptsRetryFixture() (v1.CreateContainerRequest, *clientapi.RemoteError) {
	return v1.CreateContainerRequest{
			ContainerID: "container-retry", AttemptID: "attempt-retry", ImageDigest: "sha256:" + strings.Repeat("a", 64),
			Process:    v1.ProcessSpec{Argv: []string{"/probe", "hold"}, Environment: []v1.EnvVar{{Name: "FIXTURE", Value: "original"}}, WorkingDirectory: "/", Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}},
			RootfsView: &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"},
		}, &clientapi.RemoteError{StatusCode: http.StatusGatewayTimeout, Envelope: v1.ErrorEnvelope{
			RequestID: "request-retry", OperationID: "operation-retry", Error: v1.ErrorDetail{Code: v1.CodeDeadlineExceeded, Message: "request deadline exceeded", Retryable: true},
		}}
}

// m5DevptsRetryLogger strictly decodes the same marker emitted into native
// go-test JSON, making loss or malformed retry evidence fail ordinary tests.
func m5DevptsRetryLogger(t *testing.T, observations *[]m5DevptsCreateAttempt) func(string, ...any) {
	t.Helper()
	return func(format string, values ...any) {
		line := fmt.Sprintf(format, values...)
		if !strings.HasPrefix(line, m5DevptsCreateAttemptMarker) {
			t.Fatalf("missing attempt evidence marker: %s", line)
		}
		var observation m5DevptsCreateAttempt
		if err := strictjson.Decode([]byte(strings.TrimPrefix(line, m5DevptsCreateAttemptMarker)), &observation); err != nil {
			t.Fatal(err)
		}
		*observations = append(*observations, observation)
	}
}

// TestM5DevptsCreateRetryPreservesExactIntent exercises transport, validated
// remote deadline and success in sequence, including mutation of borrowed
// nested values to prove each retry restores the original bytes and identity.
func TestM5DevptsCreateRetryPreservesExactIntent(t *testing.T) {
	input, deadline := m5DevptsRetryFixture()
	original, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	calls := 0
	var observations []m5DevptsCreateAttempt
	want := v1.ContainerResponse{Container: v1.Container{ID: input.ContainerID}}
	create := func(gotContext context.Context, operationID, sandboxID string, request v1.CreateContainerRequest) (v1.ContainerResponse, error) {
		calls++
		body, err := json.Marshal(request)
		if err != nil || !bytes.Equal(body, original) || gotContext != ctx || operationID != "operation-retry" || sandboxID != "sandbox-retry" || request.SandboxID != sandboxID {
			t.Fatalf("call %d changed original context, route, operation or body: %s %v", calls, body, err)
		}
		request.Process.Argv[0] = "/changed"
		request.Process.Environment[0].Value = "changed"
		request.Process.Security.UID = 1
		request.RootfsView.Profile = "changed"
		if calls == 1 {
			return v1.ContainerResponse{}, &clientapi.TransportError{Cause: io.EOF}
		}
		if calls == 2 {
			return v1.ContainerResponse{}, deadline
		}
		return want, nil
	}
	got, err := createM5DevptsContainer(ctx, create, "operation-retry", "sandbox-retry", input, m5DevptsRetryLogger(t, &observations))
	if err != nil || !reflect.DeepEqual(got, want) || calls != 3 || len(observations) != 3 {
		t.Fatalf("exact retry: got %+v calls %d observations %+v err %v", got, calls, observations, err)
	}
	for index, observation := range observations {
		if observation.SchemaVersion != 1 || observation.Attempt != index+1 || observation.OperationID != "operation-retry" || observation.SandboxID != "sandbox-retry" || observation.RequestSHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) || observation.Continue != (index < 2) {
			t.Fatalf("attempt evidence drift: %+v", observation)
		}
	}
	if observations[0].ErrorCode != string(v1.CodeUnavailable) || !strings.Contains(observations[0].Error, "EOF") || observations[1].ErrorCode != string(v1.CodeDeadlineExceeded) || observations[1].Error != deadline.Error() || observations[2].ErrorCode != "" || observations[2].Error != "" {
		t.Fatalf("first failure or final success lost from evidence: %+v", observations)
	}
	after, _ := json.Marshal(input)
	if !bytes.Equal(original, after) {
		t.Fatal("helper leaked a borrowed request mutation into caller intent")
	}
}

// TestM5DevptsCreateRetryBoundStopsAtThree retains all failures and the final
// transport cause instead of silently extending the scenario's retry budget.
// A client-local deadline may retry only while the total context remains live.
func TestM5DevptsCreateRetryBoundStopsAtThree(t *testing.T) {
	for _, cause := range []error{io.EOF, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			input, _ := m5DevptsRetryFixture()
			calls := 0
			var observations []m5DevptsCreateAttempt
			create := func(context.Context, string, string, v1.CreateContainerRequest) (v1.ContainerResponse, error) {
				calls++
				return v1.ContainerResponse{}, &clientapi.TransportError{Cause: cause}
			}
			result, err := createM5DevptsContainer(context.Background(), create, "operation-retry", "sandbox-retry", input, m5DevptsRetryLogger(t, &observations))
			if !errors.Is(err, cause) || calls != 3 || len(observations) != 3 || !reflect.DeepEqual(result, v1.ContainerResponse{}) {
				t.Fatalf("unbounded retry or fabricated success: calls=%d evidence=%+v err=%v", calls, observations, err)
			}
			for index, observation := range observations {
				if observation.Attempt != index+1 || observation.Error == "" || observation.Continue != (index < 2) {
					t.Fatalf("retry exhaustion lost an attempt: %+v", observations)
				}
			}
		})
	}
}

// TestM5DevptsCreateRetryRejectsOtherErrors keeps retry eligibility narrow,
// including corrupted correlation/status fields and retryable unrelated codes.
func TestM5DevptsCreateRetryRejectsOtherErrors(t *testing.T) {
	for _, name := range []string{"schema", "bare-deadline", "canceled-transport", "nil-remote", "wrong-operation", "missing-request", "invalid-request", "wrong-status", "empty-message", "not-retryable", "conflict", "operation_expired", "outcome_unknown", "internal", "unavailable", "unknown-code"} {
		t.Run(name, func(t *testing.T) {
			input, remote := m5DevptsRetryFixture()
			var failure error = remote
			switch name {
			case "schema":
				failure = errors.New("decode response: unknown schema field")
			case "bare-deadline":
				failure = context.DeadlineExceeded
			case "canceled-transport":
				failure = &clientapi.TransportError{Cause: context.Canceled}
			case "nil-remote":
				failure = (*clientapi.RemoteError)(nil)
			case "wrong-operation":
				remote.Envelope.OperationID = "other-operation"
			case "missing-request":
				remote.Envelope.RequestID = ""
			case "invalid-request":
				remote.Envelope.RequestID = "invalid request"
			case "wrong-status":
				remote.StatusCode = http.StatusServiceUnavailable
			case "empty-message":
				remote.Envelope.Error.Message = ""
			case "not-retryable":
				remote.Envelope.Error.Retryable = false
			default:
				remote.Envelope.Error.Code = v1.ErrorCode(name)
				remote.StatusCode = v1.HTTPStatus(remote.Code())
			}
			calls := 0
			var observations []m5DevptsCreateAttempt
			create := func(context.Context, string, string, v1.CreateContainerRequest) (v1.ContainerResponse, error) {
				calls++
				return v1.ContainerResponse{}, failure
			}
			_, err := createM5DevptsContainer(context.Background(), create, "operation-retry", "sandbox-retry", input, m5DevptsRetryLogger(t, &observations))
			if err != failure || calls != 1 || len(observations) != 1 || observations[0].Continue {
				t.Fatalf("nonretryable failure resubmitted: calls=%d evidence=%+v err=%v", calls, observations, err)
			}
		})
	}
}

// TestM5DevptsCreateRetryHonorsOriginalContext stops before the first call or
// after an in-flight cancellation, including a client that returns late success.
func TestM5DevptsCreateRetryHonorsOriginalContext(t *testing.T) {
	for _, boundary := range []string{"before", "transport-return", "success-return"} {
		t.Run(boundary, func(t *testing.T) {
			input, _ := m5DevptsRetryFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if boundary == "before" {
				cancel()
			}
			calls := 0
			var observations []m5DevptsCreateAttempt
			create := func(got context.Context, _, _ string, _ v1.CreateContainerRequest) (v1.ContainerResponse, error) {
				calls++
				if got != ctx {
					t.Fatal("helper replaced the total context")
				}
				cancel()
				if boundary == "success-return" {
					return v1.ContainerResponse{Container: v1.Container{ID: "late"}}, nil
				}
				return v1.ContainerResponse{}, &clientapi.TransportError{Cause: io.EOF}
			}
			result, err := createM5DevptsContainer(ctx, create, "operation-retry", "sandbox-retry", input, m5DevptsRetryLogger(t, &observations))
			wantCalls := 1
			if boundary == "before" {
				wantCalls = 0
			}
			if !errors.Is(err, context.Canceled) || calls != wantCalls || len(observations) != wantCalls || !reflect.DeepEqual(result, v1.ContainerResponse{}) {
				t.Fatalf("canceled request continued: calls=%d evidence=%+v result=%+v err=%v", calls, observations, result, err)
			}
			if len(observations) != 0 && observations[0].Continue {
				t.Fatal("cancellation evidence authorized another attempt")
			}
		})
	}
}
