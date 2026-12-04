//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/workspace"
)

// TestActorWorkspaceAvailabilityRequiresOriginalPinRoot verifies that a
// source-only actor cannot admit attachment effects or access a missing pin root.
func TestActorWorkspaceAvailabilityRequiresOriginalPinRoot(t *testing.T) {
	s := &storageActorServer{ctx: context.Background(), workspaceSources: &workspace.UnattachedQuotaSources{}}
	reply, err := s.workspaceAttachmentResponse("workspace-lease-available", json.RawMessage(`{}`), strings.Repeat("a", 64))
	facts, ok := reply.(workspaceActorReply[bool])
	if err != nil || !ok || facts.Result {
		t.Fatal("source-only actor admitted an attachment", err)
	}
	if _, err = s.workspaceAttachmentResponse("workspace-lease-plan-pin", json.RawMessage(`{}`), strings.Repeat("a", 64)); err == nil {
		t.Fatal("missing independent pin root admitted a plan")
	}
}
