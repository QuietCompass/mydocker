package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
)

// quotaServiceFixture isolates quota reads from all lifecycle mutations and optional capability advertisement.
type quotaServiceFixture struct {
	*observationService
	calls  int
	mutate func(*v1.QuotaLogsResponse)
}

// QuotaLogs returns an empty current snapshot through the same public validation used for nonempty pages.
func (s *quotaServiceFixture) QuotaLogs(_ context.Context, c v1.RequestContext, r v1.QuotaLogsRequest) (v1.QuotaLogsResponse, error) {
	s.calls++
	response := v1.QuotaLogsResponse{SchemaVersion: 1, ContainerID: r.ContainerID, AttemptID: r.AttemptID, Status: serverQuotaStatus(), Frames: []v1.LogFrame{}}
	if s.mutate != nil {
		s.mutate(&response)
	}
	return response, nil
}

// GetQuotaLogCompletion exercises the independent status route without introducing a lifecycle operation.
func (s *quotaServiceFixture) GetQuotaLogCompletion(_ context.Context, c v1.RequestContext, r v1.GetLogCompletionRequest) (v1.QuotaLogCompletionResponse, error) {
	s.calls++
	return v1.QuotaLogCompletionResponse{SchemaVersion: 1, ContainerID: r.ContainerID, AttemptID: r.AttemptID, Status: serverQuotaStatus()}, nil
}

// serverQuotaStatus supplies a valid unsealed policy snapshot without claiming loss-free output.
func serverQuotaStatus() v1.QuotaLogStatus {
	return v1.QuotaLogStatus{State: v1.QuotaLogUnsealed, PolicyProfile: "encoded-spool-v1", OutputSpoolLimitBytes: 131072, EncodedSpoolBytes: 1024}
}

// newQuotaServiceFixture attaches only optional read methods to the ordinary server fixture.
func newQuotaServiceFixture() *quotaServiceFixture {
	return &quotaServiceFixture{observationService: newObservationService()}
}

// TestQuotaRoutesUseUDSWithoutCapability connects both endpoints through the public client while leaving capability disclosure unchanged.
func TestQuotaRoutesUseUDSWithoutCapability(t *testing.T) {
	service := newQuotaServiceFixture()
	_, client, _ := startTestServer(t, service, Config{})
	page, err := client.QuotaLogs(context.Background(), "container?", "attempt?", "", 1)
	if err != nil || page.Status.State != v1.QuotaLogUnsealed {
		t.Fatal(page, err)
	}
	status, err := client.GetQuotaLogCompletion(context.Background(), "container?", "attempt?")
	if err != nil || status.Status.State != v1.QuotaLogUnsealed {
		t.Fatal(status, err)
	}
	capabilities, err := client.Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, capability := range capabilities.Capabilities {
		if strings.Contains(capability.Name, "quota") {
			t.Fatal("premature quota capability")
		}
	}
	if service.calls != 2 || service.createEffects != 0 {
		t.Fatal("read mutated lifecycle", service.calls)
	}
}

// TestQuotaRoutesRejectMalformedRequests validates paths, body, query multiplicity and operation headers before any evidence access.
func TestQuotaRoutesRejectMalformedRequests(t *testing.T) {
	for _, fixture := range []struct{ method, path, body, op string }{
		{"GET", "/v1/containers/c/logs/quota?attempt_id=a&limit=101", "", ""},
		{"GET", "/v1/containers/c/logs/quota?attempt_id=a&limit=0", "", ""},
		{"GET", "/v1/containers/c/logs/quota?attempt_id=a&attempt_id=b", "", ""},
		{"GET", "/v1/containers/c/logs/quota?attempt_id=a&after=bad", "", ""},
		{"GET", "/v1/containers/c/logs/quota?attempt_id=a&path=/tmp", "", ""},
		{"GET", "/v1/containers/c/logs/quota/completion?attempt_id=a&limit=1", "", ""},
		{"GET", "/v1/containers/c/logs/quota/completion", "", ""},
		{"GET", "/v1/containers/c/logs/quota?attempt_id=a", "{}", ""},
		{"GET", "/v1/containers/c/logs/quota?attempt_id=a", "", "operation"},
		{"POST", "/v1/containers/c/logs/quota?attempt_id=a", "", ""},
	} {
		t.Run(fmt.Sprint(fixture), func(t *testing.T) {
			s := newQuotaServiceFixture()
			server := &Server{service: s}
			request := httptest.NewRequest(fixture.method, fixture.path, strings.NewReader(fixture.body))
			request.Header.Set(v1.HeaderRequestID, "quota-read")
			request.Header.Set(v1.HeaderOperationID, fixture.op)
			out := httptest.NewRecorder()
			server.ServeHTTP(out, request)
			if out.Code < 400 || s.calls != 0 {
				t.Fatal(out.Code, out.Body.String(), s.calls)
			}
		})
	}
}

// TestQuotaRoutesRejectInvalidServicePage prevents a compromised adapter from returning wrong identity or contradictory same-snapshot status.
func TestQuotaRoutesRejectInvalidServicePage(t *testing.T) {
	for _, mutate := range []func(*v1.QuotaLogsResponse){func(r *v1.QuotaLogsResponse) { r.AttemptID = "other" }, func(r *v1.QuotaLogsResponse) { r.HasMore = true }, func(r *v1.QuotaLogsResponse) { r.Frames = nil }, func(r *v1.QuotaLogsResponse) { r.Status.State = v1.QuotaLogFinalComplete }} {
		s := newQuotaServiceFixture()
		s.mutate = mutate
		request := httptest.NewRequest(http.MethodGet, "/v1/containers/c/logs/quota?attempt_id=a&limit=1", nil)
		request.Header.Set(v1.HeaderRequestID, "quota-read")
		out := httptest.NewRecorder()
		(&Server{service: s}).ServeHTTP(out, request)
		if out.Code != 500 || s.calls != 1 {
			t.Fatal(out.Code, out.Body.String(), s.calls)
		}
	}
}

// TestQuotaServerRejectsImpossiblePageInventory refuses malformed adapter facts even when frame checksums and standalone retained status are valid.
func TestQuotaServerRejectsImpossiblePageInventory(t *testing.T) {
	for _, badSequence := range []bool{false, true} {
		t.Run(fmt.Sprint(badSequence), func(t *testing.T) {
			s := newQuotaServiceFixture()
			s.mutate = func(r *v1.QuotaLogsResponse) {
				total, retainedBytes, sequence := uint64(1), uint64(1), uint64(1)
				payload := []byte{'x', 'y'}
				if badSequence {
					total = 2
					retainedBytes = 2
					sequence = 2
					payload = []byte{'x'}
				}
				r.NextCursor, _ = v1.NewLogCursor(r.ContainerID, r.AttemptID, 1)
				last, _ := v1.NewLogCursor(r.ContainerID, r.AttemptID, total)
				r.Status.Retained = v1.QuotaLogRetained{Cursor: last, StdoutSequence: total, StdoutBytes: retainedBytes, EncodedDataBytes: retainedBytes + total*uint64(156+len(r.ContainerID)+len(r.AttemptID))}
				r.Status.EncodedSpoolBytes += r.Status.Retained.EncodedDataBytes
				digest := sha256.Sum256(payload)
				r.Frames = []v1.LogFrame{{ContainerID: r.ContainerID, AttemptID: r.AttemptID, Stream: "stdout", Cursor: 1, Sequence: sequence, Payload: payload, PayloadSHA256: hex.EncodeToString(digest[:])}}
				r.HasMore = badSequence
			}
			request := httptest.NewRequest(http.MethodGet, "/v1/containers/c/logs/quota?attempt_id=a&limit=1", nil)
			request.Header.Set(v1.HeaderRequestID, "quota-read")
			out := httptest.NewRecorder()
			(&Server{service: s}).ServeHTTP(out, request)
			if out.Code != 500 || s.calls != 1 {
				t.Fatal(out.Code, out.Body.String(), s.calls)
			}
		})
	}
}
