package lifecycle

import (
	"bytes"
	"context"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
	"os"
	"reflect"
	"testing"
)

// TestWorkspaceStorageOriginalBudgetPersists verifies actual Begin derives an
// independent Sandbox policy, immutable CAS/retry, and signed FileStore reopen.
// Legacy directory authority cannot promote quota metadata to Ready.
func TestWorkspaceStorageOriginalBudgetPersists(t *testing.T) {
	ctx := context.Background()
	path := secureLifecycleStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
	spec := testSandboxSpec()
	spec.Resources.Limits.Storage = &storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128}
	spec.Resources.Limits.WorkspaceStorage = &storagepolicy.Limits{AllocatedBytes: 64 << 20, Inodes: 512}
	sb, err := c.BeginSandboxCreate(ctx, SandboxCreateRequest{OperationID: "budget-sandbox-create", SandboxID: "budget-sandbox", Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ConfirmSandboxCreate(ctx, SandboxConfirmRequest{OperationID: "budget-sandbox-create", SandboxID: "budget-sandbox", Fingerprint: sb.Fingerprint, Verification: testVerification(VerificationSandboxReady, nil)}); err != nil {
		t.Fatal(err)
	}
	request := WorkspaceCreateRequest{OperationID: "budget-workspace-create", WorkspaceID: "budget-workspace", Spec: domain.WorkspaceSpec{SandboxID: "budget-sandbox", UID: 1000, GID: 1001}}
	begin, err := c.BeginWorkspaceCreate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, *spec.Resources.Limits.WorkspaceStorage)
	if err != nil {
		t.Fatal(err)
	}
	if begin.Workspace.Workspace.Storage == nil || *begin.Workspace.Workspace.Storage != expected {
		t.Fatal("Workspace did not derive its own Sandbox budget")
	}
	original := begin.Workspace.Clone()
	begin.Workspace.Workspace.Storage.Inodes++
	resumed, err := c.BeginWorkspaceCreate(ctx, request)
	if err != nil || resumed.Resolution != operation.ResolutionResume || !reflect.DeepEqual(*resumed.Workspace, original) {
		t.Fatal("retry lost original budget", err)
	}
	for _, change := range []string{"omit", "replace", "scope"} {
		bad := original.Clone()
		switch change {
		case "omit":
			bad.Workspace.Storage = nil
		case "replace":
			bad.Workspace.Storage.Inodes++
		case "scope":
			bad.Workspace.Storage.Scope = storagepolicy.AttemptUpperWork
		}
		if err := store.Update(ctx, func(tx state.Tx) error { _, err := tx.PutWorkspace(bad, bad.Revision); return err }); err == nil {
			t.Fatal("CAS changed budget", change)
		}
	}
	if _, err := c.ConfirmWorkspaceCreate(ctx, WorkspaceConfirmCreateRequest{OperationID: request.OperationID, WorkspaceID: request.WorkspaceID, Fingerprint: resumed.Fingerprint, Source: workspaceSourceFixture(original)}); err == nil {
		t.Fatal("legacy source claimed quota Ready")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c = testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
	got, err := c.GetWorkspace(ctx, request.WorkspaceID)
	if err != nil || !reflect.DeepEqual(got, original) {
		t.Fatal("reopen changed original", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("reopen rewrote state", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	// Re-sign the full real record so rejection tests graph provenance, not checksum.
	bad := original.Clone()
	bad.Workspace.Storage.Inodes++
	encoded := rewriteWorkspaceFileFixture(t, path, original, bad)
	assertWorkspaceFileRejectedFixture(t, path, encoded)
}
