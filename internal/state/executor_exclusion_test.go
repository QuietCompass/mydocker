package state

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// TestExecutorIdentityExclusionRetainsStoppedAndHistoricalOwnership checks all
// retained non-Executor pairs independently from their phase or replay history.
func TestExecutorIdentityExclusionRetainsStoppedAndHistoricalOwnership(t *testing.T) {
	for _, phase := range []domain.AttemptPhase{domain.AttemptCreating, domain.AttemptCreated, domain.AttemptRunning, domain.AttemptStopped} {
		for _, axis := range []string{"uid", "gid", "both"} {
			t.Run(string(phase)+"/"+axis, func(t *testing.T) {
				view, lease := executorLeaseFixture(t, "reserved", 20000, 21000)
				view.data.executorIdentityLeases[lease.ID] = lease
				pair := testContainerAttempt(t, view.data.sandboxes["reserved"].Sandbox, "legacy", "legacy-attempt")
				pair.Container.Status.Phase = phase
				pair.Container.Spec.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 22000, GID: 23000}
				if axis != "gid" {
					pair.Container.Spec.Process.Security.UID = lease.UID
				}
				if axis != "uid" {
					pair.Container.Spec.Process.Security.GID = lease.GID
				}
				record := NewContainerAttemptRecord(pair)
				view.data.containerAttempts[pair.Container.ID] = record
				// The reservation still excludes this pair after the old Sandbox disappears.
				delete(view.data.sandboxes, "reserved")
				if err := view.data.validateExecutorIdentityExclusion(); !errors.Is(err, ErrExecutorIdentityConflict) {
					t.Fatalf("phase/history bypass: %v", err)
				}
				delete(view.data.containerAttempts, pair.Container.ID)
				raw, err := json.Marshal(struct {
					Pair domain.ContainerAttempt `json:"container_attempt"`
				}{pair})
				if err != nil {
					t.Fatal(err)
				}
				view.data.operations["history"] = OperationRecord{Operation: operation.Operation{Response: raw}}
				if err := view.data.validateExecutorIdentityExclusion(); err != nil {
					t.Fatalf("historical response became live authority: %v", err)
				}
				view.data.containerAttempts[pair.Container.ID] = record
				if err := view.data.validateExecutorIdentityExclusion(); !errors.Is(err, ErrExecutorIdentityConflict) {
					t.Fatalf("replay permitted identity reuse: %v", err)
				}
			})
		}
	}
}

// TestExecutorIdentityExclusionWorkspaceIncarnation permits the original
// Sandbox's Workspace during cleanup but rejects a numeric or owner substitution.
func TestExecutorIdentityExclusionWorkspaceIncarnation(t *testing.T) {
	for _, mutation := range []string{"none", "stopped", "foreign-sandbox", "uid-only", "gid-only", "new-incarnation", "unadopted", "missing", "empty", "generation", "zero-revision"} {
		t.Run(mutation, func(t *testing.T) {
			view, lease := executorLeaseFixture(t, "workspace-owner", 20000, 21000)
			view.data.executorIdentityLeases[lease.ID] = lease
			workspace := WorkspaceRecord{Workspace: domain.Workspace{ID: "workspace", Spec: domain.WorkspaceSpec{SandboxID: "workspace-owner", UID: lease.UID, GID: lease.GID}}}
			sandbox := view.data.sandboxes["workspace-owner"]
			switch mutation {
			case "stopped":
				sandbox.Sandbox.Status.Phase = domain.SandboxStopped
			case "foreign-sandbox":
				workspace.Workspace.Spec.SandboxID = "foreign"
			case "uid-only":
				workspace.Workspace.Spec.GID++
			case "gid-only":
				workspace.Workspace.Spec.UID++
			case "new-incarnation":
				owner, err := ownership.NewOwnerKey("new-create", lease.SandboxOwner.Target, lease.SandboxOwner.Generation)
				if err != nil {
					t.Fatal(err)
				}
				for i := range sandbox.HostResources {
					sandbox.HostResources[i].Owner = owner
				}
			case "unadopted":
				sandbox.HostResources[0].Adopted = false
			case "empty":
				sandbox.HostResources = nil
			case "generation":
				sandbox.Sandbox.Status.Generation++
			case "zero-revision":
				sandbox.Revision = 0
			}
			view.data.sandboxes["workspace-owner"] = sandbox
			if mutation == "missing" {
				delete(view.data.sandboxes, "workspace-owner")
			}
			view.data.workspaces[workspace.Workspace.ID] = workspace
			err := view.data.validateExecutorIdentityExclusion()
			if mutation == "none" || mutation == "stopped" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, ErrExecutorIdentityConflict) {
				t.Fatalf("accepted mismatched workspace: %v", err)
			}
		})
	}
}

// TestExecutorIdentityExclusionFileReopen rejects a correctly checksummed current
// file containing a conflicting historical lease, without changing legacy bytes.
func TestExecutorIdentityExclusionFileReopen(t *testing.T) {
	for _, conflicting := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "reserved"}[conflicting], func(t *testing.T) {
			payload := testIOStatePayload(t)
			if conflicting {
				security := payload.ContainerAttempts[0].ContainerAttempt.Container.Spec.Process.Security
				_, lease := executorLeaseFixture(t, "deleted-reservation", security.UID, security.GID)
				payload.ExecutorIdentityLeases = []ExecutorIdentityLease{lease}
			}
			path := filepath.Join(secureStateTestDir(t), "state.json")
			writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV17)
			store, err := NewFileStore(path)
			if conflicting {
				if store != nil {
					closeFileStoreForTest(t, store)
				}
				if !errors.Is(err, ErrExecutorIdentityConflict) {
					t.Fatalf("reopened collision: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				closeFileStoreForTest(t, store)
			}
		})
	}
}
