package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/strictjson"
	clientapi "mydocker/pkg/client"
)

// m5StartRetryLogger captures both evidence records without losing original
// response identities when a fake subsequently mutates its response object.
func m5StartRetryLogger(t *testing.T, calls *[]m5StartAttempt, pauses *[]m5StartPause) func(string, ...any) {
	t.Helper()
	return func(format string, values ...any) {
		line := fmt.Sprintf(format, values...)
		switch {
		case strings.HasPrefix(line, m5StartAttemptMarker):
			var row m5StartAttempt
			if err := strictjson.Decode([]byte(strings.TrimPrefix(line, m5StartAttemptMarker)), &row); err != nil {
				t.Fatal(err)
			}
			*calls = append(*calls, row)
		case strings.HasPrefix(line, m5StartPauseMarker):
			var row m5StartPause
			if err := strictjson.Decode([]byte(strings.TrimPrefix(line, m5StartPauseMarker)), &row); err != nil {
				t.Fatal(err)
			}
			*pauses = append(*pauses, row)
		default:
			t.Fatalf("unexpected Start evidence: %s", line)
		}
	}
}

// TestM5StartRetryPreservesRequestAndBound proves immutable intent, original
// error evidence, 1s/2s pauses and three-call exhaustion using no wall-clock wait.
func TestM5StartRetryPreservesRequestAndBound(t *testing.T) {
	for _, succeeds := range []bool{true, false} {
		t.Run(fmt.Sprint(succeeds), func(t *testing.T) {
			_, remote := m5DevptsKillRetryFixture()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			deadline, _ := ctx.Deadline()
			want := v1.ContainerResponse{Container: v1.Container{ID: "container-start"}}
			var calls []m5StartAttempt
			var pauses []m5StartPause
			var order []string
			attempts := 0
			start := func(actual context.Context, op, cid string) (v1.ContainerResponse, error) {
				attempts++
				order = append(order, "start")
				actualDeadline, ok := actual.Deadline()
				if actual != ctx || !ok || actualDeadline != deadline || op != "operation-kill" || cid != "container-start" {
					t.Fatal("Start intent or total deadline changed")
				}
				remote.Envelope.RequestID = fmt.Sprintf("request-start-%d", attempts)
				if succeeds && attempts == 3 {
					return want, nil
				}
				return v1.ContainerResponse{}, remote
			}
			pause := func(actual context.Context, duration time.Duration) error {
				if actual != ctx || duration != time.Duration(attempts)*time.Second {
					t.Fatalf("wrong pause: %s", duration)
				}
				order = append(order, "pause")
				return nil
			}
			got, err := startM5ContainerWithPause(ctx, start, "operation-kill", "container-start", m5StartRetryLogger(t, &calls, &pauses), pause)
			if attempts != 3 || len(calls) != 3 || len(pauses) != 2 || !reflect.DeepEqual(order, []string{"start", "pause", "start", "pause", "start"}) {
				t.Fatalf("retry bound/order: %d %+v", attempts, order)
			}
			if succeeds && (err != nil || !reflect.DeepEqual(got, want)) {
				t.Fatalf("success changed: %+v %v", got, err)
			}
			if !succeeds && (err != remote || !reflect.DeepEqual(got, v1.ContainerResponse{})) {
				t.Fatalf("final original error lost: %+v %v", got, err)
			}
			body, _ := json.Marshal(v1.StartContainerRequest{ContainerID: "container-start"})
			for i, row := range calls {
				if row.SchemaVersion != 1 || row.Attempt != i+1 || row.OperationID != "operation-kill" || row.ContainerID != "container-start" || row.RequestSHA256 != fmt.Sprintf("%x", sha256.Sum256(body)) || row.Continue != (i < 2) || row.ContextError != "" {
					t.Fatalf("changed evidence: %+v", row)
				}
				if succeeds && i == 2 {
					if row.Error != "" || row.ErrorEnvelope != nil || row.HTTPStatus != 0 {
						t.Fatalf("fabricated remote success evidence: %+v", row)
					}
				} else if row.HTTPStatus != 503 || row.ErrorCode != string(v1.CodeUnavailable) || row.Error == "" || row.ErrorEnvelope == nil || row.ErrorEnvelope.RequestID != fmt.Sprintf("request-start-%d", i+1) || row.ResponseRequestID != row.ErrorEnvelope.RequestID || row.ResponseOperationID != "operation-kill" || !reflect.DeepEqual(row.ErrorEnvelope.Error, remote.Envelope.Error) {
					t.Fatalf("lost original envelope: %+v", row)
				}
			}
			for i, row := range pauses {
				if row.AfterAttempt != i+1 || row.Nanoseconds != int64(time.Duration(i+1)*time.Second) || row.OperationID != "operation-kill" || row.ContainerID != "container-start" || row.Error != "" || row.ContextError != "" {
					t.Fatalf("pause evidence: %+v", row)
				}
			}
		})
	}
}

// TestM5StartRetryRejectsOtherErrors keeps missing-exec/internal failures,
// malformed correlations, transport loss and 504 outside the replay policy.
func TestM5StartRetryRejectsOtherErrors(t *testing.T) {
	for _, name := range []string{"transport", "wrong-op", "missing-request", "invalid-request", "not-retryable", "504", "internal", "empty-message", "canceled", "deadline", "unknown-code"} {
		t.Run(name, func(t *testing.T) {
			_, remote := m5DevptsKillRetryFixture()
			var failure error = remote
			switch name {
			case "transport":
				failure = &clientapi.TransportError{Cause: io.EOF}
			case "wrong-op":
				remote.Envelope.OperationID = "another-operation"
			case "missing-request":
				remote.Envelope.RequestID = ""
			case "invalid-request":
				remote.Envelope.RequestID = "bad request"
			case "not-retryable":
				remote.Envelope.Error.Retryable = false
			case "504":
				remote.StatusCode = 504
			case "internal":
				remote.Envelope.Error.Code = v1.CodeInternal
			case "empty-message":
				remote.Envelope.Error.Message = ""
			case "canceled":
				failure = errors.Join(remote, context.Canceled)
			case "deadline":
				failure = errors.Join(remote, context.DeadlineExceeded)
			case "unknown-code":
				remote.Envelope.Error.Code = "unknown-code"
			}
			calls := 0
			var rows []m5StartAttempt
			var pauses []m5StartPause
			_, err := startM5ContainerWithPause(context.Background(), func(context.Context, string, string) (v1.ContainerResponse, error) {
				calls++
				return v1.ContainerResponse{}, failure
			}, "operation-kill", "container-start", m5StartRetryLogger(t, &rows, &pauses), func(context.Context, time.Duration) error { t.Fatal("unauthorized pause"); return nil })
			if err != failure || calls != 1 || len(rows) != 1 || rows[0].Continue || len(pauses) != 0 {
				t.Fatalf("unauthorized replay: %d %v", calls, err)
			}
		})
	}
}

// TestM5StartRetryCancellationPreservesOriginalError verifies cancellation at
// call, logging and pause boundaries cannot start another mutation or erase 503.
func TestM5StartRetryCancellationPreservesOriginalError(t *testing.T) {
	for _, boundary := range []string{"call", "log", "pause", "pause-error"} {
		t.Run(boundary, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, remote := m5DevptsKillRetryFixture()
			calls := 0
			var rows []m5StartAttempt
			var pauses []m5StartPause
			logger := m5StartRetryLogger(t, &rows, &pauses)
			sentinel := errors.New("injected bounded pause failure")
			_, err := startM5ContainerWithPause(ctx, func(context.Context, string, string) (v1.ContainerResponse, error) {
				calls++
				if boundary == "call" {
					cancel()
				}
				return v1.ContainerResponse{}, remote
			}, "operation-kill", "container-start", func(format string, args ...any) {
				logger(format, args...)
				if boundary == "log" {
					cancel()
				}
			}, func(actual context.Context, _ time.Duration) error {
				if actual != ctx {
					t.Fatal("replaced context")
				}
				if boundary == "pause-error" {
					return sentinel
				}
				cancel()
				return ctx.Err()
			})
			wantErr := error(context.Canceled)
			if boundary == "pause-error" {
				wantErr = sentinel
			}
			if calls != 1 || !errors.Is(err, remote) || !errors.Is(err, wantErr) || len(rows) != 1 || rows[0].Error != remote.Error() {
				t.Fatalf("lost error or extra call: %d %v %+v", calls, err, rows)
			}
		})
	}
}

// TestM5StartRetryExpiredContextDoesNotCall verifies both the real pause and
// request helper respect cancellation/deadline without resetting the budget.
func TestM5StartRetryExpiredContextDoesNotCall(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err := startM5Container(ctx, func(context.Context, string, string) (v1.ContainerResponse, error) {
		t.Fatal("expired Start called")
		return v1.ContainerResponse{}, nil
	}, "operation-start", "container-start", t.Logf)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline lost: %v", err)
	}
	if err := pauseM5Start(ctx, time.Hour); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("pause extended deadline: %v", err)
	}
}
