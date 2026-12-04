package daemon

import (
	"encoding/json"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"reflect"
	"testing"
)

// TestStorageProjectionRetainsBothDimensions exercises actual request and
// response conversions, including complete resolved semantics and alias freedom.
func TestStorageProjectionRetainsBothDimensions(t *testing.T) {
	input := v1.SandboxSpec{Resources: v1.Resources{Limits: v1.ResourceLimits{Storage: &v1.StorageLimits{AllocatedBytes: 32 << 20, Inodes: 256}}}}
	spec := sandboxSpecToDomain(input)
	input.Resources.Limits.Storage.Inodes++
	if spec.Resources.Limits.Storage.Inodes != 256 {
		t.Fatal("request aliases domain")
	}
	projected := projectResources(spec.Resources)
	projected.Limits.Storage.AllocatedBytes += 1024
	if spec.Resources.Limits.Storage.AllocatedBytes != 32<<20 {
		t.Fatal("response aliases domain")
	}
	resolved, err := domain.ResolveResourceLimits(spec.Resources)
	if err != nil {
		t.Fatal(err)
	}
	response := projectResolvedLimits(resolved)
	a, _ := json.Marshal(response.Storage)
	b, _ := json.Marshal(resolved.Storage)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("public effective policy changed")
	}
	response.Storage.Inodes++
	if resolved.Storage.Inodes != 256 {
		t.Fatal("Attempt response aliases")
	}
	if storageLimitsToDomain(nil) != nil || projectStorageLimits(nil) != nil || projectStoragePolicy(nil) != nil {
		t.Fatal("legacy omission changed")
	}
}
