package client

import (
	"context"
	"net/http"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// TestSandboxWaitClientChecksBothSelectorsAndExplicitTerminal verifies path escaping, request correlation and
// exact response identity, including omitted false-valued satisfaction, without retrying semantic mismatches.
func TestSandboxWaitClientChecksBothSelectorsAndExplicitTerminal(t *testing.T) {
	for _, kind := range []string{"valid", "sandbox", "create", "satisfied", "missing"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			c := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.Header.Get(v1.HeaderOperationID) != "" || r.URL.EscapedPath() != "/v1/sandboxes/sandbox%3F/wait" || r.URL.Query().Get("create_operation_id") != "owner?" || r.URL.Query().Get("wait_ms") != "0" {
					t.Fatalf("bad request %s %v", r.URL, r.Header)
				}
				s := v1.Sandbox{ID: "sandbox?", Spec: v1.SandboxSpec{Hostname: "wait", Network: v1.NetworkIntent{Mode: "none"}}, Status: v1.SandboxStatus{Phase: "ready", Generation: 1, ObservedGeneration: 1}}
				response := map[string]any{"sandbox": s, "create_operation_id": "owner?", "satisfied": false}
				switch kind {
				case "sandbox":
					s.ID = "different"
					response["sandbox"] = s
				case "create":
					response["create_operation_id"] = "replacement"
				case "satisfied":
					response["satisfied"] = true
				case "missing":
					delete(response, "satisfied")
				}
				return successfulResponse(t, r, 200, response), nil
			}), func() (string, error) { return "read", nil })
			_, err := c.WaitSandbox(context.Background(), "sandbox?", "owner?", 0)
			if (err == nil) != (kind == "valid") || calls != 1 {
				t.Fatalf("err=%v requests=%d", err, calls)
			}
			for _, in := range []v1.WaitSandboxRequest{{SandboxID: "", CreateOperationID: "x"}, {SandboxID: "x"}, {SandboxID: "x", CreateOperationID: "op", WaitMilliseconds: 10001}} {
				if _, err := c.WaitSandbox(context.Background(), in.SandboxID, in.CreateOperationID, in.WaitMilliseconds); err == nil || calls != 1 {
					t.Fatalf("accepted/wired invalid request %+v", in)
				}
			}
		})
	}
}
