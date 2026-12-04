package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// quotaClientStatus provides a complete wire DTO without claiming process completion.
func quotaClientStatus() v1.QuotaLogCompletionResponse {
	return v1.QuotaLogCompletionResponse{SchemaVersion: 1, ContainerID: "container?", AttemptID: "attempt?", Status: v1.QuotaLogStatus{State: v1.QuotaLogUnsealed, PolicyProfile: "encoded-spool-v1", OutputSpoolLimitBytes: 131072, EncodedSpoolBytes: 1024}}
}

// TestQuotaClientExactTransportRetry keeps original selectors across response loss and never issues an operation or legacy fallback.
func TestQuotaClientExactTransportRetry(t *testing.T) {
	for _, completion := range []bool{false, true} {
		t.Run(fmt.Sprint(completion), func(t *testing.T) {
			var urls, ids []string
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				urls = append(urls, r.URL.RequestURI())
				ids = append(ids, r.Header.Get(v1.HeaderRequestID))
				if r.Method != "GET" || r.Header.Get(v1.HeaderOperationID) != "" || r.Body != nil || r.URL.Query().Get("attempt_id") != "attempt?" {
					t.Fatal("invalid read", r)
				}
				if len(urls) == 1 {
					return nil, io.ErrUnexpectedEOF
				}
				response := quotaClientStatus()
				if completion {
					return successfulResponse(t, r, 200, response), nil
				}
				return successfulResponse(t, r, 200, v1.QuotaLogsResponse{SchemaVersion: 1, ContainerID: response.ContainerID, AttemptID: response.AttemptID, Status: response.Status, Frames: []v1.LogFrame{}}), nil
			})
			issued := 0
			c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, transport, func() (string, error) { issued++; return fmt.Sprintf("request-%d", issued), nil })
			var err error
			if completion {
				_, err = c.GetQuotaLogCompletion(context.Background(), "container?", "attempt?")
			} else {
				_, err = c.QuotaLogs(context.Background(), "container?", "attempt?", "", 2)
			}
			if err != nil || len(urls) != 2 || urls[0] != urls[1] || ids[0] == ids[1] || !strings.HasPrefix(urls[0], "/v1/containers/container%3F/logs/quota") {
				t.Fatal(err, urls, ids)
			}
		})
	}
}

// TestQuotaClientRejectsInputsAndSemanticFailures prevents invalid requests, malformed evidence and wrong Attempts from retrying as another endpoint.
func TestQuotaClientRejectsInputsAndSemanticFailures(t *testing.T) {
	c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input reached transport")
		return nil, nil
	}), func() (string, error) { return "request", nil })
	for _, input := range []v1.QuotaLogsRequest{{}, {ContainerID: "container?", AttemptID: "attempt?", Limit: 0}, {ContainerID: "container?", AttemptID: "attempt?", Limit: 101}, {ContainerID: "container?", AttemptID: "attempt?", Limit: 1, After: "bogus"}} {
		if _, err := c.QuotaLogs(context.Background(), input.ContainerID, input.AttemptID, input.After, input.Limit); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if _, err := c.GetQuotaLogCompletion(nil, "container?", "attempt?"); err == nil {
		t.Fatal("accepted nil context")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.GetQuotaLogCompletion(canceled, "container?", "attempt?"); err == nil {
		t.Fatal("accepted cancellation")
	}
	raw, _ := json.Marshal(quotaClientStatus())
	for _, payload := range []string{strings.Replace(string(raw), `"attempt_id":"attempt?"`, `"attempt_id":"other"`, 1), strings.Replace(string(raw), `"stdout_bytes":0,`, "", 1), strings.Replace(string(raw), `"state":"unsealed"`, `"state":"complete"`, 1), string(raw) + "{}"} {
		calls := 0
		client := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(r *http.Request) (*http.Response, error) { calls++; return rawResponse(r, 200, payload), nil }), func() (string, error) { return "request", nil })
		response, err := client.GetQuotaLogCompletion(context.Background(), "container?", "attempt?")
		if err == nil || calls != 1 || response.SchemaVersion != 0 {
			t.Fatal("semantic error retried or returned evidence", err, calls)
		}
	}
}

// TestQuotaClientPreservesTypedRemoteErrors confirms unsupported/legacy Attempts fail explicitly without retry or downgrade.
func TestQuotaClientPreservesTypedRemoteErrors(t *testing.T) {
	calls := 0
	c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return successfulResponse(t, r, 412, v1.ErrorEnvelope{RequestID: r.Header.Get(v1.HeaderRequestID), Error: v1.ErrorDetail{Code: v1.CodeFailedPrecondition, Field: "logs.quota", Message: "quota unavailable"}}), nil
	}), func() (string, error) { return "request", nil })
	_, err := c.QuotaLogs(context.Background(), "container?", "attempt?", "", 1)
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Code() != v1.CodeFailedPrecondition || calls != 1 {
		t.Fatal(err, calls)
	}
}

// TestQuotaClientRejectsImpossiblePageWithoutRetry catches checksum-valid bytes/sequence contradictions before returning frames or trying another endpoint.
func TestQuotaClientRejectsImpossiblePageWithoutRetry(t *testing.T) {
	for _, badSequence := range []bool{false, true} {
		t.Run(fmt.Sprint(badSequence), func(t *testing.T) {
			base := quotaClientStatus()
			total, retainedBytes, sequence := uint64(1), uint64(1), uint64(1)
			payload := []byte{'x', 'y'}
			if badSequence {
				total = 2
				retainedBytes = 2
				sequence = 2
				payload = []byte{'x'}
			}
			cursor, _ := v1.NewLogCursor(base.ContainerID, base.AttemptID, 1)
			last, _ := v1.NewLogCursor(base.ContainerID, base.AttemptID, total)
			base.Status.Retained = v1.QuotaLogRetained{Cursor: last, StdoutSequence: total, StdoutBytes: retainedBytes, EncodedDataBytes: retainedBytes + total*uint64(156+len(base.ContainerID)+len(base.AttemptID))}
			base.Status.EncodedSpoolBytes += base.Status.Retained.EncodedDataBytes
			digest := sha256.Sum256(payload)
			page := v1.QuotaLogsResponse{SchemaVersion: 1, ContainerID: base.ContainerID, AttemptID: base.AttemptID, Status: base.Status, Frames: []v1.LogFrame{{ContainerID: base.ContainerID, AttemptID: base.AttemptID, Stream: "stdout", Cursor: 1, Sequence: sequence, Payload: payload, PayloadSHA256: hex.EncodeToString(digest[:])}}, NextCursor: cursor, HasMore: badSequence}
			calls := 0
			c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return successfulResponse(t, r, 200, page), nil
			}), func() (string, error) { return "request", nil })
			response, err := c.QuotaLogs(context.Background(), base.ContainerID, base.AttemptID, "", 1)
			if err == nil || calls != 1 || response.SchemaVersion != 0 || response.Frames != nil {
				t.Fatal("impossible page escaped or retried", response, err, calls)
			}
		})
	}
}
