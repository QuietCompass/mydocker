package v1

import (
	"encoding/json"
	"mydocker/internal/storagepolicy"
	"testing"
)

// TestStorageWireRequiresCompletePolicy verifies the public decoder refuses
// ambiguous input and accepts the complete path-free effective Attempt policy.
func TestStorageWireRequiresCompletePolicy(t *testing.T) {
	for _, raw := range []string{`{"storage":null}`, `{"storage":{"allocated_bytes":16777216}}`, `{"storage":{"allocated_bytes":16777216,"inodes":null}}`, `{"storage":{"allocated_bytes":16777217,"inodes":128}}`, `{"storage":{"allocated_bytes":16777216,"Inodes":128}}`} {
		var limits ResourceLimits
		if json.Unmarshal([]byte(raw), &limits) == nil {
			t.Fatal("ambiguous public storage accepted", raw)
		}
	}
	var limits ResourceLimits
	if err := json.Unmarshal([]byte(`{"storage":{"allocated_bytes":16777216,"inodes":128}}`), &limits); err != nil {
		t.Fatal(err)
	}
	policy, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, storagepolicy.Limits(*limits.Storage))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"storage": policy, "cpu_unlimited": true, "cpu_limit_milli": nil, "memory_unlimited": true, "memory_limit_bytes": nil, "pids_limit": 1024})
	var output ResolvedResourceLimits
	if err := json.Unmarshal(raw, &output); err != nil {
		t.Fatal(err)
	}
	if err := validateResolvedLimits(output); err != nil {
		t.Fatal(err)
	}
	policy.Scope = storagepolicy.WorkspaceData
	raw, _ = json.Marshal(policy)
	var projected StoragePolicy
	if json.Unmarshal(raw, &projected) == nil {
		t.Fatal("Workspace scope accepted for Attempt")
	}
}
