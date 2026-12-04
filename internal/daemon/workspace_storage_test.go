package daemon

import (
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"testing"
)

// TestWorkspaceStorageProjection retains distinct independent dimensions in
// actual API conversions and detaches every returned policy from domain state.
func TestWorkspaceStorageProjection(t *testing.T) {
	input := v1.SandboxSpec{Resources: v1.Resources{Limits: v1.ResourceLimits{Storage: &v1.StorageLimits{AllocatedBytes: 16 << 20, Inodes: 128}, WorkspaceStorage: &v1.StorageLimits{AllocatedBytes: 64 << 20, Inodes: 512}}}}
	spec := sandboxSpecToDomain(input)
	input.Resources.Limits.WorkspaceStorage.Inodes++
	if spec.Resources.Limits.WorkspaceStorage.Inodes != 512 {
		t.Fatal("input alias")
	}
	limits, err := domain.ResolveResourceLimits(spec.Resources)
	if err != nil {
		t.Fatal(err)
	}
	output := projectResolvedLimits(limits)
	output.WorkspaceStorage.Inodes++
	if limits.WorkspaceStorage.Inodes != 512 || output.Storage.Inodes != 128 {
		t.Fatal("copied budget crossed")
	}
	workspace := domain.Workspace{ID: "data", Spec: domain.WorkspaceSpec{SandboxID: "sandbox", UID: 1000, GID: 1001}, Generation: 1, Phase: domain.WorkspaceCreating, Storage: limits.WorkspaceStorage}
	projected, err := projectWorkspace(workspace)
	if err != nil {
		t.Fatal(err)
	}
	if projected.Storage == nil || projected.Storage.AllocatedBytes != 64<<20 {
		t.Fatal("Workspace response lost policy")
	}
	projected.Storage.Inodes++
	if workspace.Storage.Inodes != 512 {
		t.Fatal("Workspace response alias")
	}
	if projectWorkspaceStoragePolicy(nil) != nil {
		t.Fatal("legacy omitted policy changed")
	}
}
