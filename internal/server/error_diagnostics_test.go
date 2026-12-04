package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
)

// TestInternalErrorDiagnosticsPreservePrivateCause verifies request correlation
// reaches the private sink while the public response keeps the safe message.
func TestInternalErrorDiagnosticsPreservePrivateCause(t *testing.T) {
	private := errors.New("private kernel readback mismatch /runtime/owners/example")
	service := newFakeService()
	service.getSandboxHook = func(context.Context, v1.RequestContext, string) (v1.SandboxResponse, error) {
		return v1.SandboxResponse{}, v1.WrapError(v1.CodeInternal, "", "internal server error", false, private)
	}
	calls := 0
	endpoint, err := New(Config{SocketPath: "/unused/api.sock", ReportInternalError: func(requestID, operationID string, err error) {
		calls++
		if requestID != "request-diagnostic" || operationID != "" || !errors.Is(err, private) {
			t.Errorf("private diagnostic lost correlation/cause: %q %q %v", requestID, operationID, err)
		}
	}}, service)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sandbox-diagnostic", nil)
	request.Header.Set(v1.HeaderRequestID, "request-diagnostic")
	response := httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || calls != 1 || strings.Contains(response.Body.String(), private.Error()) || !strings.Contains(response.Body.String(), "internal server error") {
		t.Fatalf("unsafe or missing diagnostic response: status=%d calls=%d body=%s", response.Code, calls, response.Body.String())
	}
	service.getSandboxHook = func(context.Context, v1.RequestContext, string) (v1.SandboxResponse, error) {
		return v1.SandboxResponse{}, context.DeadlineExceeded
	}
	response = httptest.NewRecorder()
	endpoint.ServeHTTP(response, request)
	if response.Code != http.StatusGatewayTimeout || calls != 1 {
		t.Fatalf("deadline was misreported as an internal failure: status=%d calls=%d", response.Code, calls)
	}
}
