package main

import (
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
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/strictjson"
	clientapi "mydocker/pkg/client"
)

const m5KillAttemptMarker = "M5_KILL_ATTEMPT "
const m5KillWaitMarker = "M5_KILL_WAIT "

const m5DevptsKillAttemptMarker = "M5_DEVPTS_KILL_ATTEMPT "
const m5DevptsKillWaitMarker = "M5_DEVPTS_KILL_WAIT "

// m5DevptsKillAttempt retains each explicit call and its original remote error.
// HTTPStatus and response identities are populated only from RemoteError; zero
// and nil on success or local errors never invent an HTTP response observation.
type m5DevptsKillAttempt struct {
	SchemaVersion       uint32            `json:"schema_version"`
	Attempt             int               `json:"attempt"`
	OperationID         string            `json:"operation_id"`
	ContainerID         string            `json:"container_id"`
	RequestSHA256       string            `json:"request_sha256"`
	ErrorCode           string            `json:"error_code"`
	Error               string            `json:"error"`
	ContextError        string            `json:"context_error"`
	HTTPStatus          int               `json:"http_status"`
	ResponseRequestID   string            `json:"response_request_id"`
	ResponseOperationID string            `json:"response_operation_id"`
	ErrorEnvelope       *v1.ErrorEnvelope `json:"error_envelope"`
	Continue            bool              `json:"continue"`
}

// m5DevptsKillWait preserves the exact durable read between mutation attempts.
// A satisfied read never substitutes for the subsequent original Kill replay.
type m5DevptsKillWait struct {
	SchemaVersion    uint32                   `json:"schema_version"`
	AfterAttempt     int                      `json:"after_attempt"`
	OperationID      string                   `json:"operation_id"`
	ContainerID      string                   `json:"container_id"`
	AttemptID        string                   `json:"attempt_id"`
	WaitMilliseconds int                      `json:"wait_ms"`
	Response         v1.WaitContainerResponse `json:"response"`
	ErrorCode        string                   `json:"error_code"`
	Error            string                   `json:"error"`
	ContextError     string                   `json:"context_error"`
	ValidationError  string                   `json:"validation_error"`
	HTTPStatus       int                      `json:"http_status"`
	ErrorEnvelope    *v1.ErrorEnvelope        `json:"error_envelope"`
}

// killM5DevptsContainer retains the existing devpts evidence markers while
// using the shared M5 same-operation retry and exact-Attempt observation contract.
func killM5DevptsContainer(ctx context.Context, kill func(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error), wait func(context.Context, string, string, int) (v1.WaitContainerResponse, error), operationID, containerID, attemptID string, policy v1.TerminationPolicy, logf func(string, ...any)) (v1.ContainerResponse, error) {
	return killM5ContainerWithEvidence(ctx, kill, wait, operationID, containerID, attemptID, policy, logf, m5DevptsKillAttemptMarker, m5DevptsKillWaitMarker)
}

// killM5Container lets M5 native fixtures observe a transient finalization gap
// without replacing the original context, operation, Attempt or graceful policy.
func killM5Container(ctx context.Context, kill func(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error), wait func(context.Context, string, string, int) (v1.WaitContainerResponse, error), operationID, containerID, attemptID string, policy v1.TerminationPolicy, logf func(string, ...any)) (v1.ContainerResponse, error) {
	return killM5ContainerWithEvidence(ctx, kill, wait, operationID, containerID, attemptID, policy, logf, m5KillAttemptMarker, m5KillWaitMarker)
}

// killM5ContainerWithEvidence shares the bounded retry algorithm for all M5
// fixtures. At most three calls retain the original context, route, operation
// and value-only policy; no deadline or grace period is reset. A qualified
// correlated retryable 503 waits once on the exact durable Attempt before replay;
// at most two 10000 ms observations use the same total context. Marker arguments
// only choose the evidence vocabulary and cannot alter response qualification.
func killM5ContainerWithEvidence(ctx context.Context, kill func(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error), wait func(context.Context, string, string, int) (v1.WaitContainerResponse, error), operationID, containerID, attemptID string, policy v1.TerminationPolicy, logf func(string, ...any), attemptMarker, waitMarker string) (v1.ContainerResponse, error) {
	if ctx == nil || kill == nil || wait == nil || logf == nil {
		return v1.ContainerResponse{}, errors.New("M5 Kill retry requires context, clients and evidence logger")
	}
	if err := ctx.Err(); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := v1.ValidateOperationID(operationID); err != nil {
		return v1.ContainerResponse{}, err
	}
	request := v1.KillContainerRequest{ContainerID: containerID, Policy: policy}
	if err := request.Validate(); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := (v1.WaitContainerRequest{ContainerID: containerID, AttemptID: attemptID, WaitMilliseconds: 10000}).Validate(); err != nil {
		return v1.ContainerResponse{}, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return v1.ContainerResponse{}, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	for attempt := 1; attempt <= 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return v1.ContainerResponse{}, err
		}
		response, callErr := kill(ctx, operationID, containerID, policy)
		contextErr := ctx.Err()
		again := attempt < 3 && contextErr == nil && retryM5MutationError(callErr, operationID)
		observation := m5DevptsKillAttempt{SchemaVersion: 1, Attempt: attempt, OperationID: operationID, ContainerID: containerID, RequestSHA256: digest, Continue: again}
		if callErr != nil {
			observation.ErrorCode = string(clientapi.CodeOf(callErr))
			observation.Error = callErr.Error()
			var remote *clientapi.RemoteError
			if errors.As(callErr, &remote) && remote != nil {
				envelope := remote.Envelope
				observation.HTTPStatus = remote.StatusCode
				observation.ResponseRequestID = envelope.RequestID
				observation.ResponseOperationID = envelope.OperationID
				observation.ErrorEnvelope = &envelope
			}
		}
		if contextErr != nil {
			observation.ContextError = contextErr.Error()
		}
		raw, err := json.Marshal(observation)
		if err != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, contextErr, err)
		}
		logf("%s%s", attemptMarker, raw)
		if err := ctx.Err(); err != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, err)
		}
		if callErr == nil {
			return response, nil
		}
		if !again {
			return v1.ContainerResponse{}, callErr
		}
		if err := waitM5DevptsKill(ctx, wait, attempt, operationID, containerID, attemptID, logf, waitMarker); err != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, err)
		}
	}
	return v1.ContainerResponse{}, errors.New("M5 Kill retry bound exhausted")
}

// waitM5DevptsKill observes the exact persistent Attempt once between qualified
// errors, retaining the full response even if validation fails. It does not
// interpret stopped or captured as proof that the Kill request succeeded.
func waitM5DevptsKill(ctx context.Context, wait func(context.Context, string, string, int) (v1.WaitContainerResponse, error), afterAttempt int, operationID, containerID, attemptID string, logf func(string, ...any), marker string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	response, callErr := wait(ctx, containerID, attemptID, 10000)
	contextErr := ctx.Err()
	var validationErr error
	if callErr == nil {
		validationErr = response.Validate()
		if response.Container.ID != containerID || response.Container.AttemptID != attemptID {
			validationErr = errors.Join(validationErr, errors.New("M5 Kill wait changed Container Attempt identity"))
		}
	}
	row := m5DevptsKillWait{SchemaVersion: 1, AfterAttempt: afterAttempt, OperationID: operationID, ContainerID: containerID, AttemptID: attemptID, WaitMilliseconds: 10000, Response: response}
	if callErr != nil {
		row.ErrorCode, row.Error = string(clientapi.CodeOf(callErr)), callErr.Error()
		var remote *clientapi.RemoteError
		if errors.As(callErr, &remote) && remote != nil {
			envelope := remote.Envelope
			row.HTTPStatus, row.ErrorEnvelope = remote.StatusCode, &envelope
		}
	}
	if contextErr != nil {
		row.ContextError = contextErr.Error()
	}
	if validationErr != nil {
		row.ValidationError = validationErr.Error()
	}
	raw, err := json.Marshal(row)
	if err != nil {
		return errors.Join(callErr, contextErr, validationErr, err)
	}
	logf("%s%s", marker, raw)
	return errors.Join(callErr, ctx.Err(), validationErr)
}

// retryM5MutationError accepts only a valid same-operation 503 unavailable
// response explicitly marked retryable. Transport errors, 504, cancellation,
// protocol damage and unrelated API errors do not authorize an extra call.
func retryM5MutationError(err error, operationID string) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var remote *clientapi.RemoteError
	return errors.As(err, &remote) && remote != nil && remote.Envelope.Validate() == nil &&
		(v1.RequestContext{RequestID: remote.Envelope.RequestID, OperationID: remote.Envelope.OperationID}).ValidateMutation() == nil &&
		remote.Envelope.OperationID == operationID && remote.StatusCode == http.StatusServiceUnavailable &&
		remote.Code() == v1.CodeUnavailable && remote.Envelope.Error.Retryable
}

// m5DevptsKillRetryFixture supplies the exact explicit graceful policy and a
// correlated observation-gap envelope without a daemon or privileged effects.
func m5DevptsKillRetryFixture() (v1.TerminationPolicy, *clientapi.RemoteError) {
	return v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}, &clientapi.RemoteError{
		StatusCode: http.StatusServiceUnavailable,
		Envelope: v1.ErrorEnvelope{RequestID: "request-kill", OperationID: "operation-kill", Error: v1.ErrorDetail{
			Code: v1.CodeUnavailable, Message: "workload supervisor is temporarily unavailable", Retryable: true,
		}},
	}
}

// m5DevptsKillWaitFixture returns a valid unsatisfied durable snapshot without
// sleeping or inferring any process outcome; tests control every state change.
func m5DevptsKillWaitFixture(_ context.Context, containerID, attemptID string, _ int) (v1.WaitContainerResponse, error) {
	return v1.WaitContainerResponse{Container: v1.Container{ID: containerID, SandboxID: "sandbox-kill", AttemptID: attemptID,
		Spec:   v1.ContainerSpec{RootFS: "rootfs", Process: v1.ProcessSpec{Argv: []string{"/probe"}}, Limits: v1.ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 1024}},
		Status: v1.ContainerStatus{Phase: "created", Generation: 1, ObservedGeneration: 1, Outcome: v1.Outcome{Presence: "pending", OOM: "unknown"}},
	}}, nil
}

// m5DevptsKillRetryLogger checks the native JSON marker while retaining each
// observation independently, including remote correlation and original errors.
func m5DevptsKillRetryLogger(t *testing.T, observations *[]m5DevptsKillAttempt, waits *[]m5DevptsKillWait) func(string, ...any) {
	t.Helper()
	return func(format string, values ...any) {
		line := fmt.Sprintf(format, values...)
		if strings.HasPrefix(line, m5DevptsKillWaitMarker) {
			var observation m5DevptsKillWait
			if err := strictjson.Decode([]byte(strings.TrimPrefix(line, m5DevptsKillWaitMarker)), &observation); err != nil {
				t.Fatal(err)
			}
			*waits = append(*waits, observation)
			return
		}
		if !strings.HasPrefix(line, m5DevptsKillAttemptMarker) {
			t.Fatalf("missing Kill evidence marker: %s", line)
		}
		var observation m5DevptsKillAttempt
		if err := strictjson.Decode([]byte(strings.TrimPrefix(line, m5DevptsKillAttemptMarker)), &observation); err != nil {
			t.Fatal(err)
		}
		*observations = append(*observations, observation)
	}
}

// TestM5DevptsKillRetryPreservesIntentAndRemoteEvidence models the observed
// unavailable-then-terminal sequence without weakening the caller's terminal
// assertion or losing the first response when the same operation later succeeds.
func TestM5DevptsKillRetryPreservesIntentAndRemoteEvidence(t *testing.T) {
	policy, remote := m5DevptsKillRetryFixture()
	ctx := context.Background()
	body, _ := json.Marshal(v1.KillContainerRequest{Policy: policy})
	want := v1.ContainerResponse{Container: v1.Container{ID: "container-kill"}}
	calls := 0
	var observations []m5DevptsKillAttempt
	var waits []m5DevptsKillWait
	kill := func(got context.Context, op, container string, actual v1.TerminationPolicy) (v1.ContainerResponse, error) {
		calls++
		if got != ctx || op != "operation-kill" || container != "container-kill" || actual != policy {
			t.Fatalf("call %d changed immutable Kill intent", calls)
		}
		actual.Signal = "SIGKILL"
		if calls == 1 {
			return v1.ContainerResponse{}, remote
		}
		return want, nil
	}
	got, err := killM5DevptsContainer(ctx, kill, m5DevptsKillWaitFixture, "operation-kill", "container-kill", "attempt-kill", policy, m5DevptsKillRetryLogger(t, &observations, &waits))
	if err != nil || !reflect.DeepEqual(got, want) || calls != 2 || len(observations) != 2 {
		t.Fatalf("exact retry: calls=%d evidence=%+v result=%+v err=%v", calls, observations, got, err)
	}
	for index, row := range observations {
		if row.SchemaVersion != 1 || row.Attempt != index+1 || row.OperationID != "operation-kill" || row.ContainerID != "container-kill" || row.RequestSHA256 != fmt.Sprintf("%x", sha256.Sum256(body)) || row.Continue != (index == 0) || row.ContextError != "" {
			t.Fatalf("changed attempt evidence: %+v", row)
		}
	}
	first, last := observations[0], observations[1]
	if first.HTTPStatus != 503 || first.ResponseRequestID != remote.Envelope.RequestID || first.ResponseOperationID != remote.Envelope.OperationID || !reflect.DeepEqual(first.ErrorEnvelope, &remote.Envelope) || first.Error != remote.Error() || first.ErrorCode != string(v1.CodeUnavailable) {
		t.Fatalf("original remote response was lost: %+v", first)
	}
	if last.Error != "" || last.ErrorCode != "" || last.HTTPStatus != 0 || last.ErrorEnvelope != nil || last.ResponseRequestID != "" || last.ResponseOperationID != "" {
		t.Fatalf("success fabricated an error or HTTP observation: %+v", last)
	}
	if len(waits) != 1 || waits[0].AfterAttempt != 1 || waits[0].WaitMilliseconds != 10000 || waits[0].ContainerID != "container-kill" || waits[0].AttemptID != "attempt-kill" || waits[0].Response.Satisfied {
		t.Fatalf("durable wait identity or budget changed: %+v", waits)
	}
}

// TestM5DevptsKillRetryBoundRetainsEveryFailure verifies a persistent outage
// stops after three calls and returns the last original error without success.
func TestM5DevptsKillRetryBoundRetainsEveryFailure(t *testing.T) {
	policy, remote := m5DevptsKillRetryFixture()
	var observations []m5DevptsKillAttempt
	var waits []m5DevptsKillWait
	calls := 0
	kill := func(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error) {
		calls++
		remote.Envelope.RequestID = fmt.Sprintf("request-kill-%d", calls)
		return v1.ContainerResponse{}, remote
	}
	result, err := killM5DevptsContainer(context.Background(), kill, m5DevptsKillWaitFixture, "operation-kill", "container-kill", "attempt-kill", policy, m5DevptsKillRetryLogger(t, &observations, &waits))
	if err != remote || calls != 3 || len(observations) != 3 || len(waits) != 2 || !reflect.DeepEqual(result, v1.ContainerResponse{}) {
		t.Fatalf("retry bound or failure changed: calls=%d err=%v", calls, err)
	}
	for index, row := range observations {
		if row.Attempt != index+1 || row.Continue != (index < 2) || row.Error == "" || row.ErrorEnvelope == nil || row.ErrorEnvelope.RequestID != fmt.Sprintf("request-kill-%d", index+1) {
			t.Fatalf("failure evidence was replaced: %+v", row)
		}
	}
}

// TestM5DevptsKillRetryRejectsOtherErrors proves correlation, status, retryable
// and code are all required; local transport and 504 are deliberately excluded.
func TestM5DevptsKillRetryRejectsOtherErrors(t *testing.T) {
	for _, name := range []string{"schema", "transport", "deadline", "canceled", "nil-remote", "wrong-operation", "missing-request", "invalid-request", "wrong-status", "empty-message", "not-retryable", "conflict", "operation_expired", "outcome_unknown", "internal", "unknown-code"} {
		t.Run(name, func(t *testing.T) {
			policy, remote := m5DevptsKillRetryFixture()
			var failure error = remote
			switch name {
			case "schema":
				failure = errors.New("decode response: unknown schema")
			case "transport":
				failure = &clientapi.TransportError{Cause: io.EOF}
			case "deadline":
				remote.StatusCode = 504
				remote.Envelope.Error.Code = v1.CodeDeadlineExceeded
			case "canceled":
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
				remote.StatusCode = 504
			case "empty-message":
				remote.Envelope.Error.Message = ""
			case "not-retryable":
				remote.Envelope.Error.Retryable = false
			default:
				remote.Envelope.Error.Code = v1.ErrorCode(name)
				remote.StatusCode = v1.HTTPStatus(remote.Code())
			}
			calls := 0
			var observations []m5DevptsKillAttempt
			var waits []m5DevptsKillWait
			kill := func(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error) {
				calls++
				return v1.ContainerResponse{}, failure
			}
			_, err := killM5DevptsContainer(context.Background(), kill, m5DevptsKillWaitFixture, "operation-kill", "container-kill", "attempt-kill", policy, m5DevptsKillRetryLogger(t, &observations, &waits))
			if err != failure || calls != 1 || len(observations) != 1 || len(waits) != 0 || observations[0].Continue {
				t.Fatalf("unqualified error retried: calls=%d evidence=%+v err=%v", calls, observations, err)
			}
		})
	}
}

// TestM5DevptsKillRetryHonorsContext refuses canceled authorization before a
// call and after an error or late success while retaining the original envelope.
func TestM5DevptsKillRetryHonorsContext(t *testing.T) {
	for _, boundary := range []string{"before", "remote-return", "success-return", "after-log", "success-after-log"} {
		t.Run(boundary, func(t *testing.T) {
			policy, remote := m5DevptsKillRetryFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if boundary == "before" {
				cancel()
			}
			calls := 0
			var observations []m5DevptsKillAttempt
			var waits []m5DevptsKillWait
			kill := func(got context.Context, _, _ string, _ v1.TerminationPolicy) (v1.ContainerResponse, error) {
				calls++
				if got != ctx {
					t.Fatal("helper replaced total context")
				}
				if boundary != "after-log" && boundary != "success-after-log" {
					cancel()
				}
				if boundary == "success-return" || boundary == "success-after-log" {
					return v1.ContainerResponse{Container: v1.Container{ID: "late"}}, nil
				}
				return v1.ContainerResponse{}, remote
			}
			logger := m5DevptsKillRetryLogger(t, &observations, &waits)
			logf := func(format string, args ...any) {
				logger(format, args...)
				if boundary == "after-log" || boundary == "success-after-log" {
					cancel()
				}
			}
			result, err := killM5DevptsContainer(ctx, kill, m5DevptsKillWaitFixture, "operation-kill", "container-kill", "attempt-kill", policy, logf)
			want := 1
			if boundary == "before" {
				want = 0
			}
			if !errors.Is(err, context.Canceled) || calls != want || len(observations) != want || len(waits) != 0 || !reflect.DeepEqual(result, v1.ContainerResponse{}) {
				t.Fatalf("cancellation lost: calls=%d evidence=%+v result=%+v err=%v", calls, observations, result, err)
			}
			if boundary == "remote-return" && (!reflect.DeepEqual(observations[0].ErrorEnvelope, &remote.Envelope) || observations[0].ContextError == "" || observations[0].Continue) {
				t.Fatal("cancellation replaced original remote failure")
			}
		})
	}
}

// TestM5DevptsKillRetryWaitCannotReplaceMutation requires exact Kill replay
// even after a satisfied Wait, preserving a later mutation error as a failure.
func TestM5DevptsKillRetryWaitCannotReplaceMutation(t *testing.T) {
	policy, remote := m5DevptsKillRetryFixture()
	ctx := context.Background()
	mutationFailure := errors.New("replayed Kill response failed validation")
	calls, waitCalls := 0, 0
	var order []string
	var observations []m5DevptsKillAttempt
	var waits []m5DevptsKillWait
	kill := func(got context.Context, op, container string, actual v1.TerminationPolicy) (v1.ContainerResponse, error) {
		calls++
		order = append(order, "kill")
		if got != ctx || op != "operation-kill" || container != "container-kill" || actual != policy {
			t.Fatal("Kill replay changed request")
		}
		if calls == 1 {
			return v1.ContainerResponse{}, remote
		}
		return v1.ContainerResponse{}, mutationFailure
	}
	wait := func(got context.Context, container, attempt string, milliseconds int) (v1.WaitContainerResponse, error) {
		waitCalls++
		order = append(order, "wait")
		if got != ctx || container != "container-kill" || attempt != "attempt-kill" || milliseconds != 10000 {
			t.Fatal("Wait changed context, identity or budget")
		}
		response, _ := m5DevptsKillWaitFixture(got, container, attempt, milliseconds)
		response.Container.Status.Phase = "stopped"
		response.Container.Status.Outcome.Presence = "unknown"
		response.Container.Status.Conditions = []v1.Condition{{Type: "OutcomeUnknown", Reason: "fixture_unknown", Message: "Wait preserves unknown outcome"}}
		response.Satisfied = true
		return response, nil
	}
	result, err := killM5DevptsContainer(ctx, kill, wait, "operation-kill", "container-kill", "attempt-kill", policy, m5DevptsKillRetryLogger(t, &observations, &waits))
	if err != mutationFailure || calls != 2 || waitCalls != 1 || !reflect.DeepEqual(order, []string{"kill", "wait", "kill"}) || !reflect.DeepEqual(result, v1.ContainerResponse{}) || len(waits) != 1 || !waits[0].Response.Satisfied || waits[0].Response.Container.Status.Outcome.Presence != "unknown" {
		t.Fatalf("Wait fabricated Kill success: result=%+v calls=%d/%d order=%v waits=%+v err=%v", result, calls, waitCalls, order, waits, err)
	}
}

// TestM5DevptsKillRetryWaitFailureStopsMutation rejects failed, mismatched or
// malformed durable observations and cancellation without a second Kill call.
func TestM5DevptsKillRetryWaitFailureStopsMutation(t *testing.T) {
	for _, boundary := range []string{"remote-error", "container", "attempt", "snapshot", "satisfaction", "cancel-return", "cancel-log"} {
		t.Run(boundary, func(t *testing.T) {
			policy, remote := m5DevptsKillRetryFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			readFailure := &clientapi.RemoteError{StatusCode: 404, Envelope: v1.ErrorEnvelope{RequestID: "request-wait", Error: v1.ErrorDetail{Code: v1.CodeNotFound, Message: "Container missing"}}}
			calls, waitCalls := 0, 0
			var observations []m5DevptsKillAttempt
			var waits []m5DevptsKillWait
			kill := func(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error) {
				calls++
				return v1.ContainerResponse{}, remote
			}
			wait := func(got context.Context, container, attempt string, milliseconds int) (v1.WaitContainerResponse, error) {
				waitCalls++
				if got != ctx || container != "container-kill" || attempt != "attempt-kill" || milliseconds != 10000 {
					t.Fatal("Wait changed original arguments")
				}
				response, _ := m5DevptsKillWaitFixture(got, container, attempt, milliseconds)
				switch boundary {
				case "remote-error":
					return response, readFailure
				case "container":
					response.Container.ID = "foreign-container"
				case "attempt":
					response.Container.AttemptID = "foreign-attempt"
				case "snapshot":
					response.Container.Spec.Process.Argv = nil
				case "satisfaction":
					response.Satisfied = true
				case "cancel-return":
					cancel()
				}
				return response, nil
			}
			logger := m5DevptsKillRetryLogger(t, &observations, &waits)
			logf := func(format string, args ...any) {
				logger(format, args...)
				if boundary == "cancel-log" && len(waits) == 1 {
					cancel()
				}
			}
			result, err := killM5DevptsContainer(ctx, kill, wait, "operation-kill", "container-kill", "attempt-kill", policy, logf)
			if err == nil || calls != 1 || waitCalls != 1 || len(waits) != 1 || !reflect.DeepEqual(result, v1.ContainerResponse{}) {
				t.Fatalf("invalid Wait allowed replay: calls=%d/%d waits=%+v err=%v", calls, waitCalls, waits, err)
			}
			if boundary == "remote-error" && (!errors.Is(err, readFailure) || waits[0].HTTPStatus != 404 || !reflect.DeepEqual(waits[0].ErrorEnvelope, &readFailure.Envelope)) {
				t.Fatal("Wait error evidence lost")
			}
			if strings.HasPrefix(boundary, "cancel-") && !errors.Is(err, context.Canceled) {
				t.Fatal("Wait cancellation was hidden")
			}
		})
	}
}

// TestM5KillRetryGenericEvidenceMatchesDevpts proves both public fixture entry
// points use the same exact replay/Wait behavior and preserve legacy markers.
func TestM5KillRetryGenericEvidenceMatchesDevpts(t *testing.T) {
	capture := func(generic bool) []string {
		policy, remote := m5DevptsKillRetryFixture()
		calls := 0
		var lines []string
		kill := func(context.Context, string, string, v1.TerminationPolicy) (v1.ContainerResponse, error) {
			calls++
			if calls == 1 {
				return v1.ContainerResponse{}, remote
			}
			return v1.ContainerResponse{Container: v1.Container{ID: "container-kill"}}, nil
		}
		helper := killM5DevptsContainer
		if generic {
			helper = killM5Container
		}
		response, err := helper(context.Background(), kill, m5DevptsKillWaitFixture, "operation-kill", "container-kill", "attempt-kill", policy, func(format string, values ...any) {
			lines = append(lines, fmt.Sprintf(format, values...))
		})
		if err != nil || response.Container.ID != "container-kill" || calls != 2 || len(lines) != 3 {
			t.Fatalf("shared replay failed: calls=%d response=%+v evidence=%v error=%v", calls, response, lines, err)
		}
		return lines
	}
	legacy, generic := capture(false), capture(true)
	for index, line := range legacy {
		oldMarker, newMarker := m5DevptsKillAttemptMarker, m5KillAttemptMarker
		if index == 1 {
			oldMarker, newMarker = m5DevptsKillWaitMarker, m5KillWaitMarker
		}
		if !strings.HasPrefix(line, oldMarker) || !strings.HasPrefix(generic[index], newMarker) || strings.TrimPrefix(line, oldMarker) != strings.TrimPrefix(generic[index], newMarker) {
			t.Fatalf("shared evidence drift: legacy=%q generic=%q", line, generic[index])
		}
	}
}
