package daemon

import (
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/walltime"
	"testing"
)

// TestWallTimeProjectionCopiesBothDirections prevents the API adapter from
// dropping wall-time or sharing mutable limit pointers with lifecycle authority.
func TestWallTimeProjectionCopiesBothDirections(t *testing.T) {
	n := walltime.MinLimitMilliseconds
	input := v1.SandboxSpec{Resources: v1.Resources{Limits: v1.ResourceLimits{WallTimeLimitMilliseconds: &n}}}
	spec := sandboxSpecToDomain(input)
	n++
	if *spec.Resources.Limits.WallTimeLimitMilliseconds != walltime.MinLimitMilliseconds {
		t.Fatal("input aliases domain")
	}
	projected := projectResources(spec.Resources)
	*projected.Limits.WallTimeLimitMilliseconds++
	if *spec.Resources.Limits.WallTimeLimitMilliseconds != walltime.MinLimitMilliseconds {
		t.Fatal("response aliases domain")
	}
	resolved, err := domain.ResolveResourceLimits(spec.Resources)
	if err != nil {
		t.Fatal(err)
	}
	output := projectResolvedLimits(resolved)
	*output.WallTimeLimitMilliseconds++
	if *resolved.WallTimeLimitMilliseconds != walltime.MinLimitMilliseconds {
		t.Fatal("resolved projection aliases authority")
	}
}
