package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	clientapi "mydocker/pkg/client"
)

// Cap consecutive unavailable observations of one page even if the enclosing
// multi-Attempt fixture still has time. Successful pages reset this budget.
const m5ReconnectMaxUnavailable = 32

// m5ReconnectLogRead retains the first validated 503 and the cumulative count
// for the original Attempt. A failed observation never advances its cursor.
type m5ReconnectLogRead struct {
	ContainerID string            `json:"container_id"`
	AttemptID   string            `json:"attempt_id"`
	Unavailable int               `json:"unavailable"`
	FirstCursor v1.LogCursor      `json:"first_cursor"`
	First       *v1.ErrorEnvelope `json:"first,omitempty"`
}

// readM5LogPage retries only a correlated, retryable unavailable GET on the same
// cursor. It preserves the last response on exhaustion or cancellation and
// reports the original denial immediately, before waiting for another read.
func readM5LogPage[P v1.LogListResponse | v1.QuotaLogsResponse](ctx context.Context, r *m5ReconnectLogRead, cursor v1.LogCursor, limit int, next <-chan time.Time,
	read func(context.Context, string, string, v1.LogCursor, int) (P, error), logf func(string, ...any)) (P, error) {
	var empty P
	for failures := 1; ; failures++ {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		page, err := read(ctx, r.ContainerID, r.AttemptID, cursor, limit)
		if err == nil {
			return page, ctx.Err()
		}
		var remote *clientapi.RemoteError
		if !errors.As(err, &remote) || remote == nil || remote.StatusCode != http.StatusServiceUnavailable ||
			remote.Code() != v1.CodeUnavailable || !remote.Envelope.Error.Retryable || remote.Envelope.Validate() != nil ||
			(v1.RequestContext{RequestID: remote.Envelope.RequestID, OperationID: remote.Envelope.OperationID}).ValidateRead() != nil {
			return empty, err
		}
		r.Unavailable++
		if r.First == nil {
			envelope := remote.Envelope
			r.First, r.FirstCursor = &envelope, cursor
			logf("M5_LOG_PAGE_FIRST_UNAVAILABLE container=%s attempt=%s cursor=%q request=%s http=%d error=%v", r.ContainerID, r.AttemptID, cursor, envelope.RequestID, remote.StatusCode, err)
		}
		if failures == m5ReconnectMaxUnavailable {
			return empty, fmt.Errorf("log GET remained unavailable for %d consecutive responses at cursor %q: %w", failures, cursor, err)
		}
		select {
		case <-ctx.Done():
			return empty, errors.Join(ctx.Err(), err)
		case <-next:
			if stop := ctx.Err(); stop != nil {
				return empty, errors.Join(stop, err)
			}
		}
	}
}

// TestOSCrashPrefixGETKeepsCursor covers a temporary publication-lock conflict
// after an earlier page, exact route reuse, the raw denial, and a later page.
func TestOSCrashPrefixGETKeepsCursor(t *testing.T) {
	readout := m5ReconnectLogRead{ContainerID: "container-m5r-a", AttemptID: "attempt-m5r-a"}
	remote := &clientapi.RemoteError{StatusCode: 503, Envelope: v1.ErrorEnvelope{RequestID: "request-prefix", Error: v1.ErrorDetail{Code: v1.CodeUnavailable, Message: "committed read unavailable", Retryable: true}}}
	next := make(chan time.Time, 1)
	next <- time.Time{}
	ctx := context.Background()
	var calls, first int
	result := v1.LogListResponse{NextCursor: "second"}
	for _, cursor := range []v1.LogCursor{"first", "second"} {
		got, err := readM5LogPage(ctx, &readout, cursor, 64, next, func(c context.Context, container, attempt string, after v1.LogCursor, limit int) (v1.LogListResponse, error) {
			calls++
			if c != ctx || container != readout.ContainerID || attempt != readout.AttemptID || after != cursor || limit != 64 {
				t.Fatal("changed original GET")
			}
			if calls == 1 {
				return v1.LogListResponse{NextCursor: "discarded"}, remote
			}
			return result, nil
		}, func(format string, args ...any) {
			first++
			if !strings.Contains(fmt.Sprintf(format, args...), remote.Envelope.RequestID) {
				t.Fatal("first unavailable read lacks its original request ID")
			}
		})
		if err != nil || !reflect.DeepEqual(got, result) {
			t.Fatal("unexpected page", got, err)
		}
	}
	if calls != 3 || first != 1 || readout.Unavailable != 1 || readout.FirstCursor != "first" || !reflect.DeepEqual(readout.First, &remote.Envelope) {
		t.Fatal("incorrect read evidence", readout)
	}
}

// TestOSCrashPrefixGETStopsOnUnprovedRead covers bounded persistent 503s,
// cancellation while waiting, incorrect envelopes and permanent read errors.
func TestOSCrashPrefixGETStopsOnUnprovedRead(t *testing.T) {
	for _, name := range []string{"persistent", "canceled", "not retryable", "missing", "operation", "transport"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			next := make(chan time.Time, m5ReconnectMaxUnavailable)
			for i := 0; i < cap(next); i++ {
				next <- time.Time{}
			}
			remote := &clientapi.RemoteError{StatusCode: 503, Envelope: v1.ErrorEnvelope{RequestID: "request-prefix", Error: v1.ErrorDetail{Code: v1.CodeUnavailable, Message: "original denial", Retryable: true}}}
			var denied error = remote
			expectedCalls, expectedUnavailable := 1, 0
			switch name {
			case "persistent":
				expectedCalls, expectedUnavailable = m5ReconnectMaxUnavailable, m5ReconnectMaxUnavailable
			case "canceled":
				expectedUnavailable = 1
			case "not retryable":
				remote.Envelope.Error.Retryable = false
			case "missing":
				remote.Envelope.Error.Code = v1.CodeNotFound
				remote.StatusCode = 404
			case "operation":
				remote.Envelope.OperationID = "unexpected-mutation"
			case "transport":
				denied = errors.New("connection closed")
			}
			calls := 0
			r := m5ReconnectLogRead{ContainerID: "container-m5r-a", AttemptID: "attempt-m5r-a"}
			got, err := readM5LogPage(ctx, &r, "original", 64, next, func(context.Context, string, string, v1.LogCursor, int) (v1.LogListResponse, error) {
				calls++
				if name == "canceled" {
					cancel()
				}
				return v1.LogListResponse{NextCursor: "discarded"}, denied
			}, t.Logf)
			if !errors.Is(err, denied) || errors.Is(err, context.Canceled) != (name == "canceled") || got.NextCursor != "" || calls != expectedCalls || r.Unavailable != expectedUnavailable {
				t.Fatalf("calls=%d unavailable=%d cursor=%q err=%v", calls, r.Unavailable, got.NextCursor, err)
			}
		})
	}
}

// TestExecutorQuotaReadinessPage checks the quota-specific page type, fixed size
// and cursor after a temporary refusal; malformed denials cannot authorize a retry.
func TestExecutorQuotaReadinessPage(t *testing.T) {
	for _, name := range []string{"correlated retry", "missing request ID", "not retryable"} {
		t.Run(name, func(t *testing.T) {
			r := m5ReconnectLogRead{ContainerID: "smoke-container", AttemptID: "smoke-attempt"}
			denial := &clientapi.RemoteError{StatusCode: http.StatusServiceUnavailable, Envelope: v1.ErrorEnvelope{RequestID: "request-quota-ready", Error: v1.ErrorDetail{Code: v1.CodeUnavailable, Message: "committed page unavailable", Retryable: true}}}
			switch name {
			case "missing request ID":
				denial.Envelope.RequestID = ""
			case "not retryable":
				denial.Envelope.Error.Retryable = false
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			next := make(chan time.Time, 1)
			next <- time.Time{}
			calls := 0
			cursor := v1.LogCursor("original-page")
			page := v1.QuotaLogsResponse{ContainerID: r.ContainerID, AttemptID: r.AttemptID, NextCursor: "next-page", Status: v1.QuotaLogStatus{State: v1.QuotaLogUnsealed}}
			got, err := readM5LogPage(ctx, &r, cursor, 32, next, func(gotCtx context.Context, container, attempt string, after v1.LogCursor, limit int) (v1.QuotaLogsResponse, error) {
				calls++
				if gotCtx != ctx || container != r.ContainerID || attempt != r.AttemptID || after != cursor || limit != 32 {
					t.Fatal("quota request changed across retry")
				}
				if calls == 1 {
					return v1.QuotaLogsResponse{NextCursor: "rejected-page"}, denial
				}
				return page, nil
			}, t.Logf)
			if name != "correlated retry" {
				if calls != 1 || r.Unavailable != 0 || r.First != nil || got.NextCursor != "" || !errors.Is(err, denial) {
					t.Fatal("invalid refusal was retried or consumed", calls, got, err)
				}
				return
			}
			if err != nil || calls != 2 || r.Unavailable != 1 || r.FirstCursor != cursor || !reflect.DeepEqual(r.First, &denial.Envelope) || !reflect.DeepEqual(got, page) {
				t.Fatal("quota page or first refusal was lost", calls, got, r, err)
			}
		})
	}
}
