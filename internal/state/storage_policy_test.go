package state

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mydocker/internal/storagepolicy"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// executorStoragePayload adds complete Sandbox and copied Attempt intent to
// the existing metadata-only admitted graph; it grants no live quota authority.
func executorStoragePayload(t *testing.T) filePayload {
	t.Helper()
	payload := executorProfilePayload(t)
	limits := storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256}
	policy, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, limits)
	if err != nil {
		t.Fatal(err)
	}
	payload.Sandboxes[0].Sandbox.Spec.Resources.Limits.Storage = &limits
	payload.ContainerAttempts[0].ContainerAttempt.Container.Spec.Limits.Storage = &policy
	pair := &payload.ContainerAttempts[0]
	create := payload.Operations[0]
	binding, err := NewContainerCreateBinding(pair.ContainerAttempt, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	pair.CreateBinding = &binding
	return payload
}

// TestStoragePolicySignedStateReopen proves the current file version retains both
// original and resolved intent without rewriting evidence or allocating quota.
func TestStoragePolicySignedStateReopen(t *testing.T) {
	payload := executorStoragePayload(t)
	path := filepath.Join(secureStateTestDir(t), "state.json")
	before := writeSchemaEnvelopeForTest(t, path, payload, currentFileSchemaVersion)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	err = store.View(context.Background(), func(reader Reader) error {
		got, err := reader.GetContainerAttempt(payload.ContainerAttempts[0].ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(got.ContainerAttempt.Container.Spec.Limits.Storage, payload.ContainerAttempts[0].ContainerAttempt.Container.Spec.Limits.Storage) {
			return fmt.Errorf("storage policy changed on reopen")
		}
		return nil
	})
	closeFileStoreForTest(t, store)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("same schema rewrote original", err)
	}
	for _, name := range []string{"omitted", "different", "workspace", "legacy"} {
		bad := executorStoragePayload(t)
		spec := &bad.ContainerAttempts[0].ContainerAttempt.Container.Spec
		switch name {
		case "omitted":
			spec.Limits.Storage = nil
		case "different":
			spec.Limits.Storage.Inodes++
		case "workspace":
			spec.Limits.Storage.Scope = storagepolicy.WorkspaceData
		case "legacy":
			spec.Process.Executor = nil
		}
		if name == "omitted" || name == "different" {
			binding, err := NewContainerCreateBinding(bad.ContainerAttempts[0].ContainerAttempt, bad.Operations[0].Operation.ID, bad.Operations[0].Operation.Fingerprint)
			if err != nil {
				t.Fatal(err)
			}
			bad.ContainerAttempts[0].CreateBinding = &binding
		}
		if _, err := memoryDataFromPayload(bad, fileSchemaVersionV17); err == nil {
			t.Fatal("crossed storage graph accepted", name)
		}
	}
}

// TestStoragePolicyHistoricalVocabularyRejectsUpgrade covers all historical
// schema gates and null/alias presence at the actual nested persistence paths.
func TestStoragePolicyHistoricalVocabularyRejectsUpgrade(t *testing.T) {
	payload := filePayloadFromMemory(newMemoryData())
	sandbox := testReadySandbox(t, "storage-historical")
	sandbox.Spec.Resources.Limits.Storage = &storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128}
	payload.Sandboxes = []SandboxRecord{{SchemaVersion: 1, Revision: 1, Sandbox: sandbox}}
	payload.ExecutorIdentityLeases = nil
	payload.executorIdentityLeasesPresent = false
	for version := uint32(1); version <= 16; version++ {
		if validateExecutorPayloadSchema(payload, version) == nil {
			t.Fatal("old schema accepted storage", version)
		}
	}
	path := filepath.Join(secureStateTestDir(t), "state.json")
	before := writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV16)
	if store, err := NewFileStore(path); err == nil {
		closeFileStoreForTest(t, store)
		t.Fatal("signed v16 upgraded storage")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed restore changed original", err)
	}
	for collection, record := range map[string]string{
		"sandboxes":          `[{"sandbox":{"spec":{"resources":{"limits":{"storage":null}}}}}]`,
		"container_attempts": `[{"container_attempt":{"container":{"spec":{"limits":{"storage":null}}}}}]`,
		"operations":         `[{"operation":{"response":{"sandbox":{"spec":{"resources":{"limits":{"storage":null}}}}}}]`,
	} {
		fields := map[string]json.RawMessage{"sandboxes": []byte("[]"), "container_attempts": []byte("[]"), "operations": []byte("[]")}
		fields[collection] = []byte(record)
		if _, err := payloadWireUsesExecutor(fields); err == nil {
			t.Fatal("null storage presence erased", collection)
		}
	}
}

// TestStorageReplayRejectsWeakenedPolicy keeps opaque old replies unchanged but
// refuses incomplete, null or alias forms in actual retained storage slots.
func TestStorageReplayRejectsWeakenedPolicy(t *testing.T) {
	for _, raw := range []string{`{"sandbox":{"spec":{"resources":{"limits":{"storage":null}}}}}`, `{"sandbox":{"spec":{"resources":{"limits":{"Storage":{"allocated_bytes":16777216,"inodes":128}}}}}}`, `{"container_attempt":{"container":{"spec":{"limits":{"storage":{"scope":"attempt_upper_work"}}}}}}`} {
		if validateReplayStorage([]byte(raw)) == nil {
			t.Fatal("malformed replay accepted", raw)
		}
	}
	if err := validateReplayStorage([]byte(`{"sandbox":{"spec":{"labels":{"storage":"unrelated"}}}}`)); err != nil {
		t.Fatal(err)
	}
}
