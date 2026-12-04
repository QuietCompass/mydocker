package daemon

import (
	"context"
	"encoding/json"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"reflect"
	"testing"
)

// TestIOPolicyProjectionCopiesAndBindsAllAxes exercises both actual Sandbox and
// Attempt response projections, ensuring no independent axis is lost or aliased.
func TestIOPolicyProjectionCopiesAndBindsAllAxes(t *testing.T) {
	policy := v1.IOPolicy{Profile: v1.ProfileManagedOCIIOV1,
		ReadBytesPerSecond: v1.IOScalar{Value: 524288}, WriteBytesPerSecond: v1.IOScalar{Value: 1048576},
		ReadIOPS: v1.IOScalar{Value: 8}, WriteIOPS: v1.IOScalar{Unlimited: true}}
	original := policy
	input := v1.SandboxSpec{Resources: v1.Resources{Limits: v1.ResourceLimits{IO: &policy}}}
	spec := sandboxSpecToDomain(input)
	policy.ReadBytesPerSecond.Value++
	if spec.Resources.Limits.IO.ReadBytesPerSecond.Value != original.ReadBytesPerSecond.Value {
		t.Fatal("input aliases domain")
	}
	projected := projectResources(spec.Resources)
	if *projected.Limits.IO != original {
		t.Fatal("projection lost axis", projected.Limits.IO)
	}
	projected.Limits.IO.WriteBytesPerSecond.Value++
	if spec.Resources.Limits.IO.WriteBytesPerSecond.Value != original.WriteBytesPerSecond.Value {
		t.Fatal("response aliases domain")
	}
	resolved, err := domain.ResolveResourceLimits(spec.Resources)
	if err != nil {
		t.Fatal(err)
	}
	output := projectResolvedLimits(resolved)
	if *output.IO != original {
		t.Fatal("Attempt projection lost axis")
	}
	output.IO.ReadIOPS.Value++
	if resolved.IO.ReadIOPS.Value != 8 {
		t.Fatal("Attempt response aliases domain")
	}
	publicRaw, _ := json.Marshal(original)
	domainRaw, _ := json.Marshal(spec.Resources.Limits.IO)
	if !reflect.DeepEqual(publicRaw, domainRaw) {
		t.Fatal("public/domain policy vocabulary diverged")
	}
	a, err := original.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	b, err := spec.Resources.Limits.IO.EvidenceDigest()
	if err != nil || a != b {
		t.Fatal("policy digest diverged", a, b, err)
	}
	if ioPolicyToDomain(nil) != nil || projectIOPolicy(nil) != nil {
		t.Fatal("omission changed")
	}
}

// ioCapabilityMutator models protocol dependency wiring without host probing.
type ioCapabilityMutator struct {
	*recordingMutator
	available bool
}

// ManagedOCIIOAvailable returns the explicit capability fixture wiring only.
func (mutator *ioCapabilityMutator) ManagedOCIIOAvailable() bool { return mutator.available }

// TestIOCapabilityRequiresCompleteOwnerWiring keeps a protocol claim separate
// from unknown host readiness and preserves omission for legacy backends.
func TestIOCapabilityRequiresCompleteOwnerWiring(t *testing.T) {
	for _, available := range []bool{false, true} {
		service := &Service{mutator: &ioCapabilityMutator{recordingMutator: &recordingMutator{}, available: available}}
		got, err := service.Capabilities(context.Background(), v1.RequestContext{RequestID: "io-capability"}, v1.GetCapabilitiesRequest{})
		if err != nil || got.Validate() != nil {
			t.Fatal(got, err)
		}
		if available {
			if len(got.Capabilities) != 1 || got.Capabilities[0] != (v1.Capability{Name: v1.CapabilityManagedOCIIO, Revision: 1}) {
				t.Fatal(got)
			}
		} else if len(got.Capabilities) != 0 {
			t.Fatal("advertised missing owner", got)
		}
	}
}
