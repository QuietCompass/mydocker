package v1

import (
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/strictjson"
)

// TestWorkspaceCreateStrictWireContract excludes route authority and host
// control fields while accepting only explicit numeric non-root ownership.
func TestWorkspaceCreateStrictWireContract(t *testing.T) {
	for _, body := range []string{
		`{"workspace_id":"workspace","spec":{"uid":1,"gid":4294967294}}`,
		`{"workspace_id":"workspace","spec":{"uid":1000,"gid":1001}}`,
	} {
		var request CreateWorkspaceRequest
		if err := strictjson.Decode([]byte(body), &request); err != nil {
			t.Fatal(err)
		}
		request.SandboxID = "sandbox-route"
		if err := request.Validate(); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(request)
		if err != nil || strings.Contains(string(encoded), "sandbox_id") {
			t.Fatal("route identity entered body", err)
		}
	}
	for _, body := range []string{
		`{"workspace_id":"workspace","spec":{"uid":0,"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":1,"gid":0}}`,
		`{"workspace_id":"workspace","spec":{"uid":4294967295,"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":1,"gid":4294967295}}`,
		`{"workspace_id":"workspace","spec":{"uid":null,"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":1.5,"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":-1,"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":4294967296,"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":"user","gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":1,"UID":2,"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":1,"uid":2,"gid":1}}`,
		`{"workspace_id":"workspace","sandbox_id":"body","spec":{"uid":1,"gid":1}}`,
		`{"workspace_id":"workspace","target":"/workspace","spec":{"uid":1,"gid":1}}`,
		`{"workspace_id":"workspace","path":"/host/private","spec":{"uid":1,"gid":1}}`,
		`{"workspace_id":"workspace","source":"/host/private","spec":{"uid":1,"gid":1}}`,
		`{"workspace_id":"workspace","spec":{"uid":1,"gid":1,"mode":"rw"}}`,
		`{"workspace_id":"workspace","spec":{"uid":1,"gid":1}} {}`,
	} {
		var request CreateWorkspaceRequest
		err := strictjson.Decode([]byte(body), &request)
		request.SandboxID = "sandbox-route"
		if err == nil {
			err = request.Validate()
		}
		if err == nil {
			t.Errorf("unsafe body accepted: %s", body)
		}
	}
	for _, body := range []string{`{"workspace_id":"body"}`, `{"target":"/workspace"}`, `{"path":"/host/private"}`, `{"owner":null}`} {
		var request DeleteWorkspaceRequest
		if err := strictjson.Decode([]byte(body), &request); err == nil {
			t.Errorf("delete body accepted authority: %s", body)
		}
	}
}

// TestWorkspaceAttachmentStrictPolicyAndLegacyNil checks additive wire
// compatibility and fixed-target RW/RO policy across create and response paths.
func TestWorkspaceAttachmentStrictPolicyAndLegacyNil(t *testing.T) {
	base := CreateContainerRequest{SandboxID: "sandbox", ContainerID: "container", AttemptID: "attempt", RootFS: "/prepared", Process: ProcessSpec{Argv: []string{"/bin/work"}}}
	legacy, err := json.Marshal(base)
	if err != nil || strings.Contains(string(legacy), `"workspace"`) {
		t.Fatal("nil changed legacy bytes", err)
	}
	for _, mode := range []string{"rw", "ro"} {
		request := base
		request.RootFS, request.ImageDigest = "", "sha256:"+strings.Repeat("a", 64)
		request.Process.Security = &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1001}
		request.Workspace = &WorkspaceAttachmentSpec{WorkspaceID: "workspace", Mode: mode}
		if err := request.Validate(); err != nil {
			t.Fatal("valid Workspace attachment", err)
		}
		for _, mutation := range []string{"rootfs", "no-image", "no-security", "root-user", "mode", "path"} {
			changed := request
			copy := *request.Workspace
			changed.Workspace = &copy
			switch mutation {
			case "rootfs":
				changed.RootFS = "/host/root"
			case "no-image":
				changed.ImageDigest = ""
			case "no-security":
				changed.Process.Security = nil
			case "root-user":
				changed.Process.Security = &ExecutionSecuritySpec{Profile: "restricted-v1", GID: 1}
			case "mode":
				changed.Workspace.Mode = "readwrite"
			case "path":
				changed.Workspace.WorkspaceID = "/host/private"
			}
			if err := changed.Validate(); err == nil {
				t.Errorf("attachment accepted %s", mutation)
			}
		}
	}
	for _, raw := range []string{`{"workspace_id":"workspace","mode":"rw","target":"/other"}`, `{"workspace_id":"workspace","mode":"rw","source":"/host"}`, `{"workspace_id":"workspace","mode":"rw","mode":"ro"}`, `{"Workspace_id":"workspace","mode":"ro"}`} {
		var spec WorkspaceAttachmentSpec
		if err := strictjson.Decode([]byte(raw), &spec); err == nil {
			t.Error("attachment override accepted", raw)
		}
	}
	for _, member := range []string{"", `,"workspace":null`} {
		var request CreateContainerRequest
		raw := strings.TrimSuffix(string(legacy), "}") + member + "}"
		if err := strictjson.Decode([]byte(raw), &request); err != nil {
			t.Fatal(err)
		}
		if request.Workspace != nil || request.Validate() != nil {
			t.Fatal("legacy nil rejected")
		}
	}
}

// TestWorkspacePublicResponsesRejectPrivateAndAmbiguousData validates
// public phase, ordering, ownership and operation/resource response boundaries.
func TestWorkspacePublicResponsesRejectPrivateAndAmbiguousData(t *testing.T) {
	workspace := Workspace{ID: "workspace", SandboxID: "sandbox", Spec: WorkspaceSpec{UID: 1000, GID: 1001}, Generation: 1, Phase: "ready"}
	operation := Operation{ID: "operation", Type: "create", Target: ResourceRef{Kind: "workspace", ID: workspace.ID}, Fingerprint: RequestFingerprint{Version: 1, SHA256: strings.Repeat("a", 64)}, State: "succeeded", Stage: "complete", Result: "succeeded", Reason: "none"}
	response := WorkspaceResponse{Workspace: workspace, Operation: &operation}
	if err := response.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"generation", "phase", "uid", "operation-target", "private-response"} {
		changed := response
		copy := operation
		changed.Operation = &copy
		switch mutation {
		case "generation":
			changed.Workspace.Generation++
		case "phase":
			changed.Workspace.Phase = "running"
		case "uid":
			changed.Workspace.Spec.UID = 0
		case "operation-target":
			changed.Operation.Target.ID = "other"
		case "private-response":
			changed.Operation.Response = json.RawMessage(`{"source":"private"}`)
		}
		if changed.Validate() == nil {
			t.Error("invalid public response accepted", mutation)
		}
	}
	if (WorkspaceListResponse{Workspaces: []Workspace{workspace, workspace}}).Validate() == nil {
		t.Fatal("duplicate Workspace accepted")
	}
	first := workspace
	first.ID = "a-workspace"
	if (WorkspaceListResponse{Workspaces: []Workspace{workspace, first}}).Validate() == nil {
		t.Fatal("unordered Workspace accepted")
	}
	encoded, _ := json.Marshal(response)
	for _, private := range []string{`"source":null`, `"delete_authority":null`, `"storage_root":"/host"`} {
		raw := strings.TrimSuffix(string(encoded), "}") + "," + private + "}"
		var decoded WorkspaceResponse
		if strictjson.Decode([]byte(raw), &decoded) == nil {
			t.Error("private response field accepted", private)
		}
	}
}
