package state

import (
	"encoding/json"
	"mydocker/internal/storagepolicy"
	"testing"
)

// TestWorkspaceStorageHistoricalSchemaRejectsUpgrade covers every older file
// schema and all real new policy paths, including retained response wrappers.
func TestWorkspaceStorageHistoricalSchemaRejectsUpgrade(t *testing.T) {
	payload := filePayloadFromMemory(newMemoryData())
	sandbox := testReadySandbox(t, "workspace-quota-old")
	sandbox.Spec.Resources.Limits.WorkspaceStorage = &storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256}
	payload.Sandboxes = []SandboxRecord{{SchemaVersion: 1, Revision: 1, Sandbox: sandbox}}
	payload.ExecutorIdentityLeases = nil
	payload.executorIdentityLeasesPresent = false
	for version := uint32(1); version <= 16; version++ {
		if validateExecutorPayloadSchema(payload, version) == nil {
			t.Fatal("old schema admitted Workspace quota", version)
		}
	}
	for _, sample := range []struct{ collection, raw string }{
		{"sandboxes", `[{"sandbox":{"spec":{"resources":{"limits":{"workspace_storage":null}}}}}]`},
		{"container_attempts", `[{"container_attempt":{"container":{"spec":{"limits":{"workspace_storage":null}}}}}]`},
		{"workspaces", `[{"workspace":{"storage":null}}]`},
		{"operations", `[{"operation":{"response":{"workspace":{"workspace":{"storage":null}}}}}]`},
		{"operations", `[{"operation":{"response":{"workspace":{"storage":null}}}}]`},
		{"operations", `[{"operation":{"response":{"sandbox":{"spec":{"resources":{"limits":{"workspace_storage":null}}}}}}]`},
	} {
		if _, err := payloadWireUsesExecutor(map[string]json.RawMessage{sample.collection: json.RawMessage(sample.raw)}); err == nil {
			t.Fatal("null quota erased", sample.raw)
		}
	}
}

// TestWorkspaceStorageReplayRequiresCompleteScope verifies historical opaque
// replies remain readable and actual Workspace policy slots reject weakening.
func TestWorkspaceStorageReplayRequiresCompleteScope(t *testing.T) {
	policy, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256})
	if err != nil {
		t.Fatal(err)
	}
	for _, nested := range []bool{false, true} {
		var wrap func(any) any
		if nested {
			wrap = func(value any) any {
				return map[string]any{"workspace": map[string]any{"workspace": map[string]any{"storage": value}}}
			}
		} else {
			wrap = func(value any) any { return map[string]any{"workspace": map[string]any{"storage": value}} }
		}
		raw, _ := json.Marshal(wrap(policy))
		if err := validateReplayStorage(raw); err != nil {
			t.Fatal("complete replay rejected", err)
		}
		bad := policy
		bad.Scope = storagepolicy.AttemptUpperWork
		raw, _ = json.Marshal(wrap(bad))
		if validateReplayStorage(raw) == nil {
			t.Fatal("replay crossed scopes")
		}
		raw, _ = json.Marshal(wrap(nil))
		if validateReplayStorage(raw) == nil {
			t.Fatal("null replay policy")
		}
		var fields map[string]json.RawMessage
		raw, _ = json.Marshal(policy)
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, "soft_limits")
		raw, _ = json.Marshal(wrap(fields))
		if validateReplayStorage(raw) == nil {
			t.Fatal("replay omitted false semantics")
		}
	}
	if err := validateReplayStorage([]byte(`{"sandbox":{"spec":{"labels":{"workspace_storage":"unrelated"}}}}`)); err != nil {
		t.Fatal(err)
	}
}

// TestWorkspaceStorageAttemptMustMatchOriginalSandbox re-signs immutable
// Container binding so crossed-budget rejection comes from the original parent.
func TestWorkspaceStorageAttemptMustMatchOriginalSandbox(t *testing.T) {
	for _, change := range []string{"valid", "missing", "different"} {
		payload := executorStoragePayload(t)
		limits := storagepolicy.Limits{AllocatedBytes: 64 << 20, Inodes: 512}
		policy, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, limits)
		if err != nil {
			t.Fatal(err)
		}
		payload.Sandboxes[0].Sandbox.Spec.Resources.Limits.WorkspaceStorage = &limits
		pair := &payload.ContainerAttempts[0]
		pair.ContainerAttempt.Container.Spec.Limits.WorkspaceStorage = &policy
		switch change {
		case "missing":
			pair.ContainerAttempt.Container.Spec.Limits.WorkspaceStorage = nil
		case "different":
			pair.ContainerAttempt.Container.Spec.Limits.WorkspaceStorage.Inodes++
		}
		binding, err := NewContainerCreateBinding(pair.ContainerAttempt, payload.Operations[0].Operation.ID, payload.Operations[0].Operation.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		pair.CreateBinding = &binding
		_, err = memoryDataFromPayload(payload, fileSchemaVersionV17)
		if (err == nil) != (change == "valid") {
			t.Fatal("unexpected graph result", change, err)
		}
	}
}
