package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	v1 "mydocker/api/runtime/v1"
)

// workspaceContractService isolates Workspace transport hooks while retaining
// the ordinary server fixture for all unrelated public endpoints.
type workspaceContractService struct {
	*fakeService
	calls  atomic.Int64
	change func(string, *v1.WorkspaceResponse)
}

// workspaceContractResponse constructs only public fields with caller-selected
// operation identity, leaving all private storage state out of transport fixtures.
func workspaceContractResponse(operationID, verb, id, sandbox string) v1.WorkspaceResponse {
	value := v1.WorkspaceResponse{Workspace: v1.Workspace{ID: id, SandboxID: sandbox, Spec: v1.WorkspaceSpec{UID: 1000, GID: 1001}, Generation: 1, Phase: "ready"}}
	if operationID != "" {
		value.Operation = &v1.Operation{ID: operationID, Type: verb, Target: v1.ResourceRef{Kind: "workspace", ID: id}, Fingerprint: v1.RequestFingerprint{Version: 1, SHA256: strings.Repeat("a", 64)}, State: "succeeded", Stage: "complete", Result: "succeeded", Reason: "none"}
	}
	return value
}

// CreateWorkspace echoes exact route/body selectors before an optional hostile
// result substitution is validated by the server.
func (service *workspaceContractService) CreateWorkspace(_ context.Context, correlation v1.RequestContext, request v1.CreateWorkspaceRequest) (v1.WorkspaceResponse, error) {
	service.calls.Add(1)
	value := workspaceContractResponse(correlation.OperationID, "create", request.WorkspaceID, request.SandboxID)
	value.Workspace.Spec = request.Spec
	if service.change != nil {
		service.change("create", &value)
	}
	return value, nil
}

// GetWorkspace returns no operation metadata for an ordinary authoritative read.
func (service *workspaceContractService) GetWorkspace(_ context.Context, _ v1.RequestContext, request v1.GetWorkspaceRequest) (v1.WorkspaceResponse, error) {
	service.calls.Add(1)
	value := workspaceContractResponse("", "", request.WorkspaceID, "sandbox")
	if service.change != nil {
		service.change("get", &value)
	}
	return value, nil
}

// ListWorkspaces binds collection membership to the selected Sandbox route.
func (service *workspaceContractService) ListWorkspaces(_ context.Context, _ v1.RequestContext, request v1.ListWorkspacesRequest) (v1.WorkspaceListResponse, error) {
	service.calls.Add(1)
	value := workspaceContractResponse("", "", "workspace", request.SandboxID)
	if service.change != nil {
		service.change("list", &value)
	}
	return v1.WorkspaceListResponse{Workspaces: []v1.Workspace{value.Workspace}}, nil
}

// DeleteWorkspace returns only a terminal operation for the selected data ID.
func (service *workspaceContractService) DeleteWorkspace(_ context.Context, correlation v1.RequestContext, request v1.DeleteWorkspaceRequest) (v1.OperationResponse, error) {
	service.calls.Add(1)
	value := workspaceContractResponse(correlation.OperationID, "delete", request.WorkspaceID, "sandbox")
	if service.change != nil {
		service.change("delete", &value)
	}
	return v1.OperationResponse{Operation: *value.Operation}, nil
}

// TestWorkspaceRoutesThroughPublicUDS exercises all four typed client methods
// over the actual local HTTP listener with operation and resource correlation.
func TestWorkspaceRoutesThroughPublicUDS(t *testing.T) {
	service := &workspaceContractService{fakeService: newFakeService()}
	_, api, _ := startTestServer(t, service, Config{})
	created, err := api.CreateWorkspace(context.Background(), "workspace-create", "sandbox", v1.CreateWorkspaceRequest{WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 1000, GID: 1001}})
	if err != nil || created.Workspace.ID != "workspace" {
		t.Fatal("create", err)
	}
	if _, err := api.GetWorkspace(context.Background(), "workspace"); err != nil {
		t.Fatal("get", err)
	}
	if list, err := api.ListWorkspaces(context.Background(), "sandbox"); err != nil || len(list.Workspaces) != 1 {
		t.Fatal("list", err)
	}
	if _, err := api.DeleteWorkspace(context.Background(), "workspace-delete", "workspace"); err != nil {
		t.Fatal("delete", err)
	}
	if service.calls.Load() != 4 || service.createEffects != 0 {
		t.Fatal("Workspace routes reached unrelated mutations")
	}
}

// TestWorkspaceRoutesRejectUnsafeBodiesBeforeService verifies strict JSON,
// method/query/read-body and route authority boundaries below client validation.
func TestWorkspaceRoutesRejectUnsafeBodiesBeforeService(t *testing.T) {
	service := &workspaceContractService{fakeService: newFakeService()}
	transport, err := New(Config{SocketPath: "/unused/test.sock"}, service)
	if err != nil {
		t.Fatal(err)
	}
	valid := `{"workspace_id":"workspace","spec":{"uid":1000,"gid":1001}}`
	for _, tc := range []struct {
		method, path, body, op string
		status                 int
	}{
		{"POST", "/v1/sandboxes/sandbox/workspaces", `{"workspace_id":"workspace","sandbox_id":"other","spec":{"uid":1000,"gid":1001}}`, "op", 400},
		{"POST", "/v1/sandboxes/sandbox/workspaces", `{"workspace_id":"workspace","path":"/host/private","spec":{"uid":1000,"gid":1001}}`, "op", 400},
		{"POST", "/v1/sandboxes/sandbox/workspaces", `{"workspace_id":"workspace","target":"/other","spec":{"uid":1000,"gid":1001}}`, "op", 400},
		{"POST", "/v1/sandboxes/sandbox/workspaces", `{"workspace_id":"workspace","spec":{"uid":0,"gid":1001}}`, "op", 400},
		{"POST", "/v1/sandboxes/sandbox/workspaces", `{"workspace_id":"workspace","spec":{"uid":1000,"uid":1001,"gid":1001}}`, "op", 400},
		{"POST", "/v1/sandboxes/sandbox/workspaces", valid + ` {}`, "op", 400},
		{"POST", "/v1/sandboxes/sandbox/workspaces", valid, "", 400},
		{"POST", "/v1/sandboxes/sandbox/workspaces?path=/host", valid, "op", 400},
		{"DELETE", "/v1/workspaces/workspace", `{"workspace_id":"other"}`, "op", 400},
		{"DELETE", "/v1/workspaces/workspace", `{"source":null}`, "op", 400},
		{"GET", "/v1/workspaces/workspace", `{}`, "", 400},
		{"GET", "/v1/workspaces/workspace", "", "op", 400},
		{"GET", "/v1/sandboxes/sandbox/workspaces?owner=private", "", "", 400},
		{"GET", "/v1/sandboxes/sandbox/workspaces", `{}`, "", 400},
		{"POST", "/v1/workspaces/workspace", valid, "op", 405},
		{"GET", "/v1/workspaces/workspace/other", "", "", 404},
	} {
		request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		request.Header.Set("Content-Type", v1.MediaTypeJSON)
		request.Header.Set(v1.HeaderRequestID, "request")
		request.Header.Set(v1.HeaderOperationID, tc.op)
		writer := httptest.NewRecorder()
		transport.ServeHTTP(writer, request)
		if writer.Code != tc.status {
			t.Errorf("%s %s body=%s: status=%d want=%d body=%s", tc.method, tc.path, tc.body, writer.Code, tc.status, writer.Body.String())
		}
	}
	if service.calls.Load() != 0 || service.createEffects != 0 {
		t.Fatal("invalid request reached mutation boundary")
	}
}

// TestWorkspaceServerRejectsMismatchedReplies fails closed on service-provided
// operation, parent, immutable-owner or private-response substitutions.
func TestWorkspaceServerRejectsMismatchedReplies(t *testing.T) {
	for _, mutation := range []string{"create-id", "create-parent", "create-spec", "create-operation", "get-operation", "list-parent", "delete-target", "delete-private"} {
		t.Run(mutation, func(t *testing.T) {
			service := &workspaceContractService{fakeService: newFakeService(), change: func(_ string, value *v1.WorkspaceResponse) {
				switch mutation {
				case "create-id":
					value.Workspace.ID = "other"
				case "create-parent", "list-parent":
					value.Workspace.SandboxID = "other"
				case "create-spec":
					value.Workspace.Spec.UID++
				case "create-operation":
					value.Operation.ID = "other"
				case "get-operation":
					value.Operation = workspaceContractResponse("unexpected", "create", value.Workspace.ID, "sandbox").Operation
				case "delete-target":
					value.Operation.Target.ID = "other"
				case "delete-private":
					value.Operation.Response = json.RawMessage(`{"source":"/host/private"}`)
				}
			}}
			transport, err := New(Config{SocketPath: "/unused/test.sock"}, service)
			if err != nil {
				t.Fatal(err)
			}
			method, path, body, op := "POST", "/v1/sandboxes/sandbox/workspaces", `{"workspace_id":"workspace","spec":{"uid":1000,"gid":1001}}`, "op"
			if strings.HasPrefix(mutation, "get") {
				method, path, body, op = "GET", "/v1/workspaces/workspace", "", ""
			}
			if strings.HasPrefix(mutation, "list") {
				method, path, body, op = "GET", "/v1/sandboxes/sandbox/workspaces", "", ""
			}
			if strings.HasPrefix(mutation, "delete") {
				method, path, body, op = "DELETE", "/v1/workspaces/workspace", `{}`, "op"
			}
			request := httptest.NewRequest(method, path, strings.NewReader(body))
			request.Header.Set("Content-Type", v1.MediaTypeJSON)
			request.Header.Set(v1.HeaderRequestID, "request")
			request.Header.Set(v1.HeaderOperationID, op)
			writer := httptest.NewRecorder()
			transport.ServeHTTP(writer, request)
			if writer.Code != 500 || strings.Contains(writer.Body.String(), "/host/private") {
				t.Fatalf("invalid response escaped: %d %s", writer.Code, writer.Body.String())
			}
		})
	}
}

// TestWorkspaceMissingOptionalServiceIsUnavailable keeps old servers working
// while refusing every Workspace route without any unrelated lifecycle effect.
func TestWorkspaceMissingOptionalServiceIsUnavailable(t *testing.T) {
	service := newFakeService()
	_, api, _ := startTestServer(t, service, Config{})
	if _, err := api.CreateWorkspace(context.Background(), "create", "sandbox", v1.CreateWorkspaceRequest{WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 1, GID: 1}}); err == nil {
		t.Fatal("missing backend create succeeded")
	}
	if _, err := api.GetWorkspace(context.Background(), "workspace"); err == nil {
		t.Fatal("missing backend get succeeded")
	}
	if _, err := api.ListWorkspaces(context.Background(), "sandbox"); err == nil {
		t.Fatal("missing backend list succeeded")
	}
	if _, err := api.DeleteWorkspace(context.Background(), "delete", "workspace"); err == nil {
		t.Fatal("missing backend delete succeeded")
	}
	if service.createEffects != 0 {
		t.Fatal("missing backend mutated old service")
	}
}
