package v1

import (
	"encoding/json"
	"testing"

	"mydocker/internal/outputquota"
)

// TestOutputQuotaAPIRejectsAmbiguousIntent verifies both public request and
// response limits retain nil legacy vocabulary and reject unsafe quota values.
func TestOutputQuotaAPIRejectsAmbiguousIntent(t *testing.T) {
	for _, n := range []int64{0, -1, outputquota.MinSpoolBytes - 1, outputquota.MaxSpoolBytes + 1} {
		if validateResources(Resources{Limits: ResourceLimits{OutputSpoolLimitBytes: &n}}) == nil {
			t.Fatalf("accepted %d", n)
		}
		if validateResolvedLimits(ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 1, OutputSpoolLimitBytes: &n}) == nil {
			t.Fatalf("accepted resolved %d", n)
		}
	}
	for _, n := range []int64{outputquota.MinSpoolBytes, outputquota.MaxSpoolBytes} {
		if err := validateResources(Resources{Limits: ResourceLimits{OutputSpoolLimitBytes: &n}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{`{"output_spool_limit_bytes":null}`, `{"output_spool_limit_bytes":1.5}`, `{"output_spool_limit_bytes":9223372036854775808}`, `{"Output_Spool_Limit_Bytes":131072}`, `{"output_spool_limit_bytes":131072,"output_spool_limit_bytes":131072}`} {
		var request ResourceLimits
		if json.Unmarshal([]byte(raw), &request) == nil {
			t.Fatalf("accepted request %s", raw)
		}
		var response ResolvedResourceLimits
		if json.Unmarshal([]byte(raw), &response) == nil {
			t.Fatalf("accepted response %s", raw)
		}
	}
}
