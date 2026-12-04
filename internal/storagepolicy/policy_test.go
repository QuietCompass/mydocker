package storagepolicy

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
)

// TestPolicyAdmissionAndScope verifies paired explicit units, exact bounds and
// independent Workspace/Attempt intent; no filesystem operation is involved.
func TestPolicyAdmissionAndScope(t *testing.T) {
	for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
		for _, limits := range []Limits{{16777216, 128}, {1099511627776, 1048576}, {16778240, 129}} {
			policy, err := Resolve(scope, limits)
			if err != nil || policy.Validate() != nil || policy.Clone() != policy {
				t.Fatalf("resolve %s %+v: %+v %v", scope, limits, policy, err)
			}
		}
	}
	for _, limits := range []Limits{{}, {-1, 128}, {16777215, 128}, {1099511627777, 128}, {16777217, 128}, {math.MaxInt64, 128}, {math.MinInt64, 128}, {16777216, 0}, {16777216, 127}, {16777216, 1048577}, {16777216, math.MaxInt64}} {
		if _, err := Resolve(WorkspaceData, limits); err == nil {
			t.Fatalf("accepted invalid pair %+v", limits)
		}
	}
	for _, scope := range []Scope{"", "workspace", "Workspace_data", "all_storage"} {
		if _, err := Resolve(scope, Limits{16777216, 128}); err == nil {
			t.Fatalf("accepted scope %q", scope)
		}
	}
	base, _ := Resolve(WorkspaceData, Limits{16777216, 128})
	baseDigest, _ := base.EvidenceDigest()
	for _, policy := range []Policy{mustPolicy(t, AttemptUpperWork, Limits{16777216, 128}), mustPolicy(t, WorkspaceData, Limits{16778240, 128}), mustPolicy(t, WorkspaceData, Limits{16777216, 129})} {
		digest, err := policy.EvidenceDigest()
		if err != nil || digest == baseDigest {
			t.Fatalf("independent quota intent shared digest: %s %v", digest, err)
		}
	}
}

// mustPolicy constructs valid test intent without defaulting rejected inputs.
func mustPolicy(t *testing.T, scope Scope, limits Limits) Policy {
	t.Helper()
	policy, err := Resolve(scope, limits)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// TestPolicyCompleteWireContract guards omitted/null false and numeric members,
// exact field spelling, duplicate/unknown keys and caller-policy disagreement.
func TestPolicyCompleteWireContract(t *testing.T) {
	policy := mustPolicy(t, WorkspaceData, Limits{16777216, 128})
	golden := `{"schema_version":1,"profile":"ext4-project-v1","scope":"workspace_data","allocated_bytes":16777216,"inodes":128,"quota_block_bytes":1024,"accounting":"ext4_native_allocated_blocks","soft_limits":false,"overflow_action":"allocation_edquot","execution_guard":"deny_project_mutation_v1"}`
	encoded, err := json.Marshal(policy)
	if err != nil || string(encoded) != golden {
		t.Fatalf("fixed JSON differs: %s %v", encoded, err)
	}
	if err := ValidatePolicyJSON([]byte(golden), policy); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	for key := range fields {
		for _, mode := range []string{"omit", "null", "case", "duplicate"} {
			t.Run(key+"/"+mode, func(t *testing.T) {
				copy := make(map[string]json.RawMessage)
				for k, v := range fields {
					copy[k] = v
				}
				switch mode {
				case "omit":
					delete(copy, key)
				case "null":
					copy[key] = json.RawMessage("null")
				case "case":
					delete(copy, key)
					copy[strings.ToUpper(key)] = fields[key]
				}
				bad, err := json.Marshal(copy)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "duplicate" {
					bad = []byte(`{"` + key + `":` + string(fields[key]) + `,` + string(bad[1:]))
				}
				if ValidatePolicyJSON(bad, policy) == nil {
					t.Fatalf("accepted %s", bad)
				}
			})
		}
	}
	for _, raw := range []string{golden + " {}", "null", `[]`, strings.Replace(golden, `"schema_version":1`, `"unknown":1,"schema_version":1`, 1), strings.Replace(golden, `"soft_limits":false`, `"soft_limits":true`, 1), strings.Replace(golden, `"inodes":128`, `"inodes":128.0`, 1), strings.Replace(golden, `"allocated_bytes":16777216`, `"allocated_bytes":1.6777216e7`, 1), strings.Repeat(" ", MaxPolicyJSONBytes) + golden} {
		if ValidatePolicyJSON([]byte(raw), policy) == nil {
			t.Fatalf("accepted noncanonical document %.350s", raw)
		}
	}
	var reordered any
	if err := json.Unmarshal(encoded, &reordered); err != nil {
		t.Fatal(err)
	}
	reorderedRaw, err := json.MarshalIndent(reordered, "", "  ")
	if err != nil || ValidatePolicyJSON(reorderedRaw, policy) != nil {
		t.Fatalf("harmless member order/whitespace rejected: %v", err)
	}
	mutators := []func(*Policy){func(p *Policy) { p.SchemaVersion++ }, func(p *Policy) { p.Profile = "ext4" }, func(p *Policy) { p.QuotaBlockBytes = 512 }, func(p *Policy) { p.Accounting = "apparent_size" }, func(p *Policy) { p.SoftLimits = true }, func(p *Policy) { p.OverflowAction = "kill" }, func(p *Policy) { p.ExecutionGuard = "" }}
	for i, mutate := range mutators {
		p := policy
		mutate(&p)
		if p.Validate() == nil {
			t.Fatalf("weakened member %d accepted", i)
		}
		if _, err := p.EvidenceDigest(); err == nil {
			t.Fatalf("weakened member %d hashed", i)
		}
	}
}

// TestLimitsJSONRequiresBothDimensions rejects missing/null/overflow/rounding
// before a storage policy could authorize any resource allocation.
func TestLimitsJSONRequiresBothDimensions(t *testing.T) {
	limits := Limits{16777216, 128}
	for _, raw := range []string{`{"allocated_bytes":16777216,"inodes":128}`, `{ "inodes":128, "allocated_bytes":16777216 }`} {
		if err := ValidateLimitsJSON([]byte(raw), limits); err != nil {
			t.Fatal(err)
		}
	}
	for i, raw := range []string{`{}`, `null`, `{"allocated_bytes":16777216}`, `{"inodes":128}`, `{"allocated_bytes":null,"inodes":128}`, `{"allocated_bytes":16777216,"inodes":null}`, `{"Allocated_bytes":16777216,"inodes":128}`, `{"allocated_bytes":16777216,"inodes":128,"inodes":128}`, `{"allocated_bytes":16777216,"inodes":128,"unknown":0}`, `{"allocated_bytes":16777216,"inodes":"128"}`, `{"allocated_bytes":16777216.0,"inodes":128}`, `{"allocated_bytes":9223372036854775808,"inodes":128}`, `{"allocated_bytes":16777216,"inodes":129}`} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if ValidateLimitsJSON([]byte(raw), limits) == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
}
