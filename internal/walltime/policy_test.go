package walltime

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestFixedPolicyBoundsAndStrictJSON checks admission and every complete policy
// member without using any real clock, timer or workload operation.
func TestFixedPolicyBoundsAndStrictJSON(t *testing.T) {
	for _, n := range []int64{0, -1, 999, 604800001, 9223372036854775807} {
		if _, err := Resolve(n); err == nil {
			t.Fatalf("accepted limit %d", n)
		}
	}
	for _, n := range []int64{MinLimitMilliseconds, MaxLimitMilliseconds} {
		p, err := Resolve(n)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidatePolicyJSON(raw, p); err != nil {
			t.Fatal(err)
		}
		a, err := p.EvidenceDigest()
		if err != nil || len(a) != 64 {
			t.Fatal(a, err)
		}
		clone := p.Clone()
		clone.Clock = "monotonic"
		if clone.Validate() == nil {
			t.Fatal("clock override accepted")
		}
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields)
		for key := range fields {
			for _, null := range []bool{false, true} {
				copy := map[string]json.RawMessage{}
				for k, v := range fields {
					copy[k] = v
				}
				if null {
					copy[key] = json.RawMessage("null")
				} else {
					delete(copy, key)
				}
				bad, _ := json.Marshal(copy)
				if ValidatePolicyJSON(bad, p) == nil {
					t.Fatalf("accepted missing/null %s", key)
				}
			}
		}
		for _, bad := range []string{string(raw) + " {}", strings.Replace(string(raw), `"profile":`, `"Profile":`, 1), strings.Replace(string(raw), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1), strings.Replace(string(raw), `"schema_version":1`, `"unknown":0,"schema_version":1`, 1), "null"} {
			if ValidatePolicyJSON([]byte(bad), p) == nil {
				t.Fatal("accepted malformed policy", bad)
			}
		}
	}
}
