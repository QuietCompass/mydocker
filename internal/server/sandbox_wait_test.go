package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
)

// sandboxWaitWireFixture returns a valid stopped snapshot for an intentionally unrelated creation.
type sandboxWaitWireFixture struct{ *observationService }

// WaitSandbox exposes a mismatched original to verify that the HTTP boundary will not publish it as the requested terminal.
func (s *sandboxWaitWireFixture) WaitSandbox(context.Context, v1.RequestContext, v1.WaitSandboxRequest) (v1.WaitSandboxResponse, error) {
	return v1.WaitSandboxResponse{Sandbox: v1.Sandbox{ID: "s", Spec: v1.SandboxSpec{Hostname: "s", Network: v1.NetworkIntent{Mode: "none"}}, Status: v1.SandboxStatus{Phase: "stopped", Generation: 1, ObservedGeneration: 1}}, CreateOperationID: "another", Satisfied: true}, nil
}

// TestSandboxWaitRouteRejectsAmbiguity checks canonical selectors, read-only semantics, optional wiring
// and mismatched service results without issuing a mutation or waiting on a timer.
func TestSandboxWaitRouteRejectsAmbiguity(t *testing.T) {
	valid := "/v1/sandboxes/s/wait?create_operation_id=original&wait_ms=0"
	base := newObservationService()
	with := &sandboxWaitWireFixture{base}
	request := func(service Service, method, path, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set(v1.HeaderRequestID, "read")
		w := httptest.NewRecorder()
		(&Server{service: service}).ServeHTTP(w, r)
		return w.Code
	}
	for _, tc := range []struct {
		service            Service
		method, path, body string
		want               int
	}{
		{base, "GET", valid, "", 503}, {with, "GET", valid, "", 500}, {with, "POST", valid, "", 405},
		{with, "GET", valid, "{}", 400}, {with, "GET", valid + "&wait_ms=1", "", 400}, {with, "GET", valid + "&unknown=1", "", 400},
		{with, "GET", "/v1/sandboxes/s/wait?wait_ms=0", "", 400}, {with, "GET", "/v1/sandboxes/s/wait?create_operation_id=original&wait_ms=01", "", 400},
	} {
		if code := request(tc.service, tc.method, tc.path, tc.body); code != tc.want {
			t.Errorf("%s %s: got %d want %d", tc.method, tc.path, code, tc.want)
		}
	}
	base.capabilities.Capabilities = append(base.capabilities.Capabilities, v1.Capability{Name: v1.CapabilitySandboxWait, Revision: 1})
	if code := request(base, "GET", "/v1/capabilities", ""); code != 500 {
		t.Fatalf("advertised unwired Sandbox wait status %d", code)
	}
}
