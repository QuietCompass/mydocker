package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// clientWorkspaceResponse constructs public metadata independently of any
// backend implementation for transport substitution and correlation tests.
func clientWorkspaceResponse() v1.WorkspaceResponse {
	op := validSandboxMutationResponse("workspace-create", "workspace").Operation
	op.Target.Kind = "workspace"
	return v1.WorkspaceResponse{Workspace: v1.Workspace{ID: "workspace", SandboxID: "sandbox", Spec: v1.WorkspaceSpec{UID: 1000, GID: 1001}, Generation: 1, Phase: "ready"}, Operation: op}
}

// TestWorkspaceClientTransportRetryPreservesIntent verifies one durable create
// survives a lost response without putting the Sandbox route ID into JSON.
func TestWorkspaceClientTransportRetryPreservesIntent(t *testing.T) {
	var bodies, requests []string
	calls := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, string(body))
		requests = append(requests, request.Header.Get(v1.HeaderRequestID))
		if request.URL.EscapedPath() != "/v1/sandboxes/sandbox/workspaces" || request.Method != "POST" || request.Header.Get(v1.HeaderOperationID) != "workspace-create" || strings.Contains(string(body), "sandbox_id") {
			t.Fatalf("bad request=%+v body=%s", request, body)
		}
		if calls == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		return successfulResponse(t, request, 201, clientWorkspaceResponse()), nil
	})
	issued := 0
	api := newWithTransport(Config{Timeout: time.Second, MaxResponseBytes: 1 << 20, TransportRetries: 1}, transport, func() (string, error) { issued++; return strings.Repeat("r", issued), nil })
	response, err := api.CreateWorkspace(context.Background(), "workspace-create", "sandbox", v1.CreateWorkspaceRequest{SandboxID: "ignored-body-route", WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 1000, GID: 1001}})
	if err != nil || response.Operation == nil || calls != 2 || bodies[0] != bodies[1] || requests[0] == requests[1] {
		t.Fatalf("retry=%+v err=%v calls=%d", response, err, calls)
	}
}

// TestWorkspaceClientRejectsSubstitutedResponses checks request, operation,
// resource, parent, phase and private payload binding without semantic retries.
func TestWorkspaceClientRejectsSubstitutedResponses(t *testing.T) {
	for _, mutation := range []string{"workspace", "sandbox", "uid", "phase", "operation-id", "operation-type", "operation-target", "operation-missing", "private-response", "request-header", "operation-header", "private-field"} {
		t.Run(mutation, func(t *testing.T) {
			calls := 0
			api := newWithTransport(Config{Timeout: time.Second, MaxResponseBytes: 1 << 20, TransportRetries: 2}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				value := clientWorkspaceResponse()
				switch mutation {
				case "workspace":
					value.Workspace.ID = "other"
				case "sandbox":
					value.Workspace.SandboxID = "other"
				case "uid":
					value.Workspace.Spec.UID++
				case "phase":
					value.Workspace.Phase = "creating"
				case "operation-id":
					value.Operation.ID = "other"
				case "operation-type":
					value.Operation.Type = "delete"
				case "operation-target":
					value.Operation.Target.ID = "other"
				case "operation-missing":
					value.Operation = nil
				case "private-response":
					value.Operation.Response = json.RawMessage(`{"source":"private"}`)
				}
				response := successfulResponse(t, request, 201, value)
				if mutation == "request-header" {
					response.Header.Set(v1.HeaderRequestID, "other")
				}
				if mutation == "operation-header" {
					response.Header.Set(v1.HeaderOperationID, "other")
				}
				if mutation == "private-field" {
					raw, _ := json.Marshal(value)
					response = rawResponse(request, 201, strings.TrimSuffix(string(raw), "}")+`,"source":null}`)
				}
				return response, nil
			}), func() (string, error) { return "workspace-request", nil })
			if _, err := api.CreateWorkspace(context.Background(), "workspace-create", "sandbox", v1.CreateWorkspaceRequest{WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 1000, GID: 1001}}); err == nil || calls != 1 {
				t.Fatalf("substitution=%s err=%v calls=%d", mutation, err, calls)
			}
		})
	}
}

// TestWorkspaceClientReadAndDeleteBindings enforces empty delete bodies,
// operation-free reads and exact collection/delete target correlation.
func TestWorkspaceClientReadAndDeleteBindings(t *testing.T) {
	for _, endpoint := range []string{"get", "list", "delete"} {
		for _, invalid := range []bool{false, true} {
			t.Run(endpoint+map[bool]string{false: "-valid", true: "-invalid"}[invalid], func(t *testing.T) {
				api := imageTestClient(roundTripFunc(func(request *http.Request) (*http.Response, error) {
					value := clientWorkspaceResponse()
					switch endpoint {
					case "get":
						if request.Method != "GET" || request.URL.Path != "/v1/workspaces/workspace" || request.Header.Get(v1.HeaderOperationID) != "" {
							t.Fatal("bad Get request")
						}
						value.Operation = nil
						if invalid {
							value.Workspace.ID = "other"
						}
						return successfulResponse(t, request, 200, value), nil
					case "list":
						if request.Method != "GET" || request.URL.Path != "/v1/sandboxes/sandbox/workspaces" || request.Header.Get(v1.HeaderOperationID) != "" {
							t.Fatal("bad List request")
						}
						if invalid {
							value.Workspace.SandboxID = "other"
						}
						return successfulResponse(t, request, 200, v1.WorkspaceListResponse{Workspaces: []v1.Workspace{value.Workspace}}), nil
					default:
						if request.Method != "DELETE" || request.URL.Path != "/v1/workspaces/workspace" || request.Header.Get(v1.HeaderOperationID) != "workspace-delete" {
							t.Fatal("bad Delete request")
						}
						assertEmptyJSONObject(t, request)
						value.Operation.ID, value.Operation.Type = "workspace-delete", "delete"
						if invalid {
							value.Operation.Response = json.RawMessage(`{"delete_authority":"private"}`)
						}
						return successfulResponse(t, request, 200, v1.OperationResponse{Operation: *value.Operation}), nil
					}
				}))
				var err error
				switch endpoint {
				case "get":
					_, err = api.GetWorkspace(context.Background(), "workspace")
				case "list":
					_, err = api.ListWorkspaces(context.Background(), "sandbox")
				default:
					_, err = api.DeleteWorkspace(context.Background(), "workspace-delete", "workspace")
				}
				if (err != nil) != invalid {
					t.Fatalf("invalid=%t err=%v", invalid, err)
				}
			})
		}
	}
}

// TestWorkspaceClientRejectsInvalidSelectorsLocally prevents malformed IDs and
// root ownership from causing any HTTP call or operation allocation.
func TestWorkspaceClientRejectsInvalidSelectorsLocally(t *testing.T) {
	api := imageTestClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input reached transport")
		return nil, nil
	}))
	if _, err := api.CreateWorkspace(context.Background(), "operation", "sandbox", v1.CreateWorkspaceRequest{WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 0, GID: 1}}); err == nil {
		t.Fatal("root UID accepted")
	}
	if _, err := api.CreateWorkspace(context.Background(), "", "sandbox", v1.CreateWorkspaceRequest{WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 1, GID: 1}}); err == nil {
		t.Fatal("missing operation accepted")
	}
	if _, err := api.GetWorkspace(context.Background(), "/host/private"); err == nil {
		t.Fatal("host path accepted")
	}
	if _, err := api.ListWorkspaces(context.Background(), "sandbox/other"); err == nil {
		t.Fatal("nested route accepted")
	}
	if _, err := api.DeleteWorkspace(context.Background(), "operation", "workspace/other"); err == nil {
		t.Fatal("nested delete accepted")
	}
}
