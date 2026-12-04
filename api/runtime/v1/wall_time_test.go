package v1

import (
	"encoding/json"
	"testing"

	"mydocker/internal/walltime"
)

// TestWallTimeAPIRejectsAmbiguousIntent verifies both public request and
// response limits retain nil legacy vocabulary and reject unsafe wall-time values.
func TestWallTimeAPIRejectsAmbiguousIntent(t *testing.T) {
	for _, n := range []int64{0, -1, walltime.MinLimitMilliseconds - 1, walltime.MaxLimitMilliseconds + 1} {
		if validateResources(Resources{Limits: ResourceLimits{WallTimeLimitMilliseconds: &n}}) == nil {
			t.Fatalf("accepted %d", n)
		}
		if validateResolvedLimits(ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 1, WallTimeLimitMilliseconds: &n}) == nil {
			t.Fatalf("accepted resolved %d", n)
		}
	}
	for _, n := range []int64{walltime.MinLimitMilliseconds, walltime.MaxLimitMilliseconds} {
		if err := validateResources(Resources{Limits: ResourceLimits{WallTimeLimitMilliseconds: &n}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{`{"wall_time_limit_ms":null}`, `{"wall_time_limit_ms":1.5}`, `{"wall_time_limit_ms":9223372036854775808}`, `{"Wall_Time_Limit_Ms":1000}`, `{"wall_time_limit_ms":1000,"wall_time_limit_ms":1000}`} {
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
