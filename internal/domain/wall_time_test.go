package domain

import (
	"encoding/json"
	"testing"

	"mydocker/internal/walltime"
)

// TestWallTimeRequiresRestrictedFinalProcess checks that time intent cannot be
// attached to legacy root execution or an invalid fixed identity.
func TestWallTimeRequiresRestrictedFinalProcess(t *testing.T) {
	n := walltime.MinLimitMilliseconds
	for _, security := range []*ExecutionSecuritySpec{nil, {Profile: "restricted-v1", UID: 0, GID: 1}, {Profile: "restricted-v1", UID: 1, GID: 0}, {Profile: "future", UID: 1, GID: 1}} {
		if ValidateWallTimeProcess(&n, ProcessSpec{Security: security}) == nil {
			t.Fatalf("accepted %+v", security)
		}
	}
	if err := ValidateWallTimeProcess(&n, ProcessSpec{Security: &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2}}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateWallTimeProcess(nil, ProcessSpec{}); err != nil {
		t.Fatal("nil changed legacy", err)
	}
}

// TestWallTimeResolvesWithoutAliasing preserves legacy wire and copies wall-time
// separately from scheduling intent into immutable Attempt limits.
func TestWallTimeResolvesWithoutAliasing(t *testing.T) {
	legacy, err := ResolveResourceLimits(Resources{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(legacy)
	if string(encoded) != `{"cpu_unlimited":true,"cpu_limit_milli":null,"memory_unlimited":true,"memory_limit_bytes":null,"pids_limit":1024}` {
		t.Fatalf("legacy wire changed: %s", encoded)
	}
	limit := walltime.MinLimitMilliseconds
	resources := Resources{Limits: ResourceLimits{WallTimeLimitMilliseconds: &limit}}
	resolved, err := ResolveResourceLimits(resources)
	if err != nil {
		t.Fatal(err)
	}
	clone := resolved.Clone()
	copied := resources.Clone()
	limit++
	if *resolved.WallTimeLimitMilliseconds != walltime.MinLimitMilliseconds || *copied.Limits.WallTimeLimitMilliseconds != walltime.MinLimitMilliseconds {
		t.Fatal("wall-time aliases caller")
	}
	*clone.WallTimeLimitMilliseconds++
	if *resolved.WallTimeLimitMilliseconds != walltime.MinLimitMilliseconds {
		t.Fatal("clone aliases original")
	}
	for _, raw := range []string{`{"wall_time_limit_ms":null}`, `{"wall_time_limit_ms":1.5}`, `{"wall_time_limit_ms":9223372036854775808}`, `{"Wall_Time_Limit_Ms":1000}`, `{"wall_time_limit_ms":1000,"wall_time_limit_ms":1000}`} {
		var value ResourceLimits
		if json.Unmarshal([]byte(raw), &value) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
