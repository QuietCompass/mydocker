package domain

import (
	"strings"
	"testing"
)

// TestWorkspaceIntentRequiresExplicitNonRootIdentity rejects zero/sentinel IDs and incomplete Sandbox ownership before any backend can create data.
func TestWorkspaceIntentRequiresExplicitNonRootIdentity(t *testing.T) {
	valid := WorkspaceSpec{SandboxID: "sandbox", UID: 1000, GID: 1001}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []WorkspaceSpec{{SandboxID: "", UID: 1, GID: 2}, {SandboxID: "sandbox", UID: 0, GID: 2}, {SandboxID: "sandbox", UID: 1, GID: 0}, {SandboxID: "sandbox", UID: ^uint32(0), GID: 2}, {SandboxID: "sandbox", UID: 1, GID: ^uint32(0)}} {
		if err := spec.Validate(); err == nil {
			t.Fatalf("invalid identity accepted: %+v", spec)
		}
	}
}

// TestWorkspaceAttachmentBoundary preserves nil legacy behavior while requiring an image, explicit restricted policy and bounded access mode for new attachments.
func TestWorkspaceAttachmentBoundary(t *testing.T) {
	var legacy *WorkspaceAttachmentSpec
	if err := legacy.ValidateFor("", "prepared", ProcessSpec{}); err != nil {
		t.Fatal(err)
	}
	if legacy.Clone() != nil {
		t.Fatal("legacy nil became explicit intent")
	}
	view := &WorkspaceAttachmentSpec{WorkspaceID: "workspace", Mode: WorkspaceReadOnly}
	process := ProcessSpec{Security: &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2}}
	image := "sha256:" + strings.Repeat("a", 64)
	if err := view.ValidateFor(image, "", process); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		image, root string
		process     ProcessSpec
	}{{"", "prepared", process}, {image, "prepared", process}, {image, "", ProcessSpec{}}, {"invalid", "", process}} {
		if err := view.ValidateFor(test.image, test.root, test.process); err == nil {
			t.Fatalf("invalid combination accepted: %+v", test)
		}
	}
	for _, mode := range []WorkspaceMode{"", "read-only", "shared-ro"} {
		bad := *view
		bad.Mode = mode
		if err := bad.Validate(); err == nil {
			t.Fatalf("unsupported mode %q accepted", mode)
		}
	}
	clone := view.Clone()
	clone.Mode = WorkspaceReadWrite
	if view.Mode != WorkspaceReadOnly {
		t.Fatal("clone changed immutable input")
	}
}
