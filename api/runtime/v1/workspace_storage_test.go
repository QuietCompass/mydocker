package v1

import (
	"encoding/json"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
	"testing"
)

// TestWorkspaceStoragePublicWire separates request limits from the derived
// effective policy and never lets clients supply policy in Workspace create.
func TestWorkspaceStoragePublicWire(t *testing.T) {
	for _, raw := range []string{`{"workspace_storage":null}`, `{"workspace_storage":{"allocated_bytes":16777216}}`, `{"workspace_storage":{"allocated_bytes":16777216,"inodes":null}}`} {
		var limits ResourceLimits
		if json.Unmarshal([]byte(raw), &limits) == nil {
			t.Fatal("ambiguous request accepted", raw)
		}
	}
	policy, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256})
	if err != nil {
		t.Fatal(err)
	}
	value := WorkspaceStoragePolicy(policy)
	workspace := Workspace{ID: "data", SandboxID: "sandbox", Spec: WorkspaceSpec{UID: 1000, GID: 1001}, Generation: 1, Phase: "creating", Storage: &value}
	raw, _ := json.Marshal(workspace)
	var loaded Workspace
	if err := json.Unmarshal(raw, &loaded); err != nil {
		t.Fatal(err)
	}
	if err := loaded.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(policy)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "soft_limits")
	raw, _ = json.Marshal(fields)
	var incomplete WorkspaceStoragePolicy
	if json.Unmarshal(raw, &incomplete) == nil {
		t.Fatal("public policy omitted false semantics")
	}
	policy.Scope = storagepolicy.AttemptUpperWork
	raw, _ = json.Marshal(policy)
	var bad WorkspaceStoragePolicy
	if json.Unmarshal(raw, &bad) == nil {
		t.Fatal("Attempt policy accepted")
	}
	var null Workspace
	if json.Unmarshal([]byte(`{"storage":null}`), &null) == nil {
		t.Fatal("null policy accepted")
	}
	var create CreateWorkspaceRequest
	if strictjson.Decode([]byte(`{"workspace_id":"data","spec":{"uid":1000,"gid":1001},"storage":{}}`), &create) == nil {
		t.Fatal("client supplied derived policy")
	}
}
