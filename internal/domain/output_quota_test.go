package domain

import (
	"encoding/json"
	"testing"

	"mydocker/internal/outputquota"
)

// TestOutputQuotaResolvesWithoutAliasing preserves legacy wire and copies quota
// separately from scheduling intent into immutable Attempt limits.
func TestOutputQuotaResolvesWithoutAliasing(t *testing.T) {
	legacy, err := ResolveResourceLimits(Resources{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(legacy)
	if string(encoded) != `{"cpu_unlimited":true,"cpu_limit_milli":null,"memory_unlimited":true,"memory_limit_bytes":null,"pids_limit":1024}` {
		t.Fatalf("legacy wire changed: %s", encoded)
	}
	limit := outputquota.MinSpoolBytes
	resources := Resources{Limits: ResourceLimits{OutputSpoolLimitBytes: &limit}}
	resolved, err := ResolveResourceLimits(resources)
	if err != nil {
		t.Fatal(err)
	}
	clone := resolved.Clone()
	copied := resources.Clone()
	limit++
	if *resolved.OutputSpoolLimitBytes != outputquota.MinSpoolBytes || *copied.Limits.OutputSpoolLimitBytes != outputquota.MinSpoolBytes {
		t.Fatal("quota aliases caller")
	}
	*clone.OutputSpoolLimitBytes++
	if *resolved.OutputSpoolLimitBytes != outputquota.MinSpoolBytes {
		t.Fatal("clone aliases original")
	}
	for _, raw := range []string{`{"output_spool_limit_bytes":null}`, `{"output_spool_limit_bytes":1.5}`, `{"output_spool_limit_bytes":9223372036854775808}`, `{"Output_Spool_Limit_Bytes":131072}`, `{"output_spool_limit_bytes":131072,"output_spool_limit_bytes":131072}`} {
		var value ResourceLimits
		if json.Unmarshal([]byte(raw), &value) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
