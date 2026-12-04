package storagequota

import (
	"encoding/json"
	"testing"

	"mydocker/internal/storagepolicy"
)

// mustPolicy supplies validated allocator test intent without defaulting inputs.
func mustPolicy(t *testing.T, scope Scope, limits Limits) Policy {
	t.Helper()
	policy, err := Resolve(scope, limits)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// TestPolicyAliasPreservesAllocatorWire proves the allocator uses the pure type
// directly and preserves the pre-extraction persisted JSON and evidence digest.
func TestPolicyAliasPreservesAllocatorWire(t *testing.T) {
	var limits Limits = storagepolicy.Limits{AllocatedBytes: 16777216, Inodes: 128}
	var scope Scope = storagepolicy.WorkspaceData
	var policy storagepolicy.Policy = mustPolicy(t, scope, limits)
	golden := `{"schema_version":1,"profile":"ext4-project-v1","scope":"workspace_data","allocated_bytes":16777216,"inodes":128,"quota_block_bytes":1024,"accounting":"ext4_native_allocated_blocks","soft_limits":false,"overflow_action":"allocation_edquot","execution_guard":"deny_project_mutation_v1"}`
	encoded, err := json.Marshal(policy)
	if err != nil || string(encoded) != golden {
		t.Fatalf("allocator wire changed: %s %v", encoded, err)
	}
	if err := ValidatePolicyJSON([]byte(golden), policy); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLimitsJSON([]byte(`{"allocated_bytes":16777216,"inodes":128}`), limits); err != nil {
		t.Fatal(err)
	}
	digest, err := policy.EvidenceDigest()
	if err != nil || digest != "73683ebe0be030b2fe181a16675beed7bb092d4362b4ab55710442071c0f68c3" {
		t.Fatalf("allocator policy digest changed: %s %v", digest, err)
	}
	if ValidatePolicyJSON([]byte(`{}`), policy) == nil || ValidateLimitsJSON([]byte(`{}`), limits) == nil {
		t.Fatal("allocator forwarding admitted incomplete intent")
	}
}
