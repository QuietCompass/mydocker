package domain

import (
	"encoding/json"
	"mydocker/internal/storagepolicy"
	"reflect"
	"testing"
)

// TestWorkspaceStorageHasIndependentBudget verifies separate Sandbox inputs,
// fixed scopes, detached ownership and strict restore of the persistent budget.
func TestWorkspaceStorageHasIndependentBudget(t *testing.T) {
	input := Resources{Limits: ResourceLimits{Storage: &storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128}, WorkspaceStorage: &storagepolicy.Limits{AllocatedBytes: 64 << 20, Inodes: 512}}}
	limits, err := ResolveResourceLimits(input)
	if err != nil {
		t.Fatal(err)
	}
	if limits.Storage.Scope != storagepolicy.AttemptUpperWork || limits.WorkspaceStorage.Scope != storagepolicy.WorkspaceData || limits.Storage.AllocatedBytes != 16<<20 || limits.WorkspaceStorage.AllocatedBytes != 64<<20 {
		t.Fatal("budgets crossed")
	}
	copiedInput := input.Clone()
	copiedInput.Limits.WorkspaceStorage.Inodes++
	copiedLimits := limits.Clone()
	copiedLimits.WorkspaceStorage.Inodes++
	workspace := Workspace{ID: "data", Spec: WorkspaceSpec{SandboxID: "sandbox", UID: 1000, GID: 1001}, Generation: InitialGeneration, Phase: WorkspaceCreating, Storage: storagepolicy.ClonePolicy(limits.WorkspaceStorage)}
	copy := workspace.Clone()
	copy.Storage.Inodes++
	if input.Limits.WorkspaceStorage.Inodes != 512 || limits.WorkspaceStorage.Inodes != 512 || workspace.Storage.Inodes != 512 {
		t.Fatal("budget pointer escaped")
	}
	raw, err := json.Marshal(workspace)
	if err != nil {
		t.Fatal(err)
	}
	var loaded Workspace
	if err := json.Unmarshal(raw, &loaded); err != nil || !reflect.DeepEqual(workspace, loaded) {
		t.Fatal("policy restore", err)
	}
	wrong := limits.Clone()
	wrong.WorkspaceStorage.Scope = storagepolicy.AttemptUpperWork
	if wrong.Validate() == nil {
		t.Fatal("Attempt scope used for Workspace")
	}
}

// TestWorkspaceStorageRejectsAmbiguousWire exercises real request, copied limit
// and Workspace decoders, including missing false-valued effective semantics.
func TestWorkspaceStorageRejectsAmbiguousWire(t *testing.T) {
	for _, raw := range []string{`{"workspace_storage":null}`, `{"workspace_storage":{}}`, `{"workspace_storage":{"allocated_bytes":16777216}}`, `{"workspace_storage":{"allocated_bytes":16777216,"inodes":null}}`, `{"Workspace_Storage":{"allocated_bytes":16777216,"inodes":128}}`} {
		var limits ResourceLimits
		if json.Unmarshal([]byte(raw), &limits) == nil {
			t.Fatal("ambiguous budget accepted", raw)
		}
	}
	policy, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(policy)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"soft_limits", "execution_guard", "quota_block_bytes"} {
		bad := make(map[string]json.RawMessage)
		for k, v := range fields {
			bad[k] = v
		}
		delete(bad, name)
		raw, _ := json.Marshal(map[string]any{"workspace_storage": bad})
		var limits ResolvedResourceLimits
		if json.Unmarshal(raw, &limits) == nil {
			t.Fatal("weak copied policy", name)
		}
		raw, _ = json.Marshal(map[string]any{"storage": bad})
		var workspace Workspace
		if json.Unmarshal(raw, &workspace) == nil {
			t.Fatal("weak Workspace policy", name)
		}
	}
	var workspace Workspace
	if json.Unmarshal([]byte(`{"storage":null}`), &workspace) == nil {
		t.Fatal("null Workspace policy")
	}
}
