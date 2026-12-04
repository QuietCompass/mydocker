package daemon

import (
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
	"testing"
)

// TestOutputQuotaProjectionCopiesBothDirections prevents the API adapter from
// dropping quota or sharing mutable limit pointers with lifecycle authority.
func TestOutputQuotaProjectionCopiesBothDirections(t *testing.T) {
	n := outputquota.MinSpoolBytes
	input := v1.SandboxSpec{Resources: v1.Resources{Limits: v1.ResourceLimits{OutputSpoolLimitBytes: &n}}}
	spec := sandboxSpecToDomain(input)
	n++
	if *spec.Resources.Limits.OutputSpoolLimitBytes != outputquota.MinSpoolBytes {
		t.Fatal("input aliases domain")
	}
	projected := projectResources(spec.Resources)
	*projected.Limits.OutputSpoolLimitBytes++
	if *spec.Resources.Limits.OutputSpoolLimitBytes != outputquota.MinSpoolBytes {
		t.Fatal("response aliases domain")
	}
	resolved, err := domain.ResolveResourceLimits(spec.Resources)
	if err != nil {
		t.Fatal(err)
	}
	output := projectResolvedLimits(resolved)
	*output.OutputSpoolLimitBytes++
	if *resolved.OutputSpoolLimitBytes != outputquota.MinSpoolBytes {
		t.Fatal("resolved projection aliases authority")
	}
}
