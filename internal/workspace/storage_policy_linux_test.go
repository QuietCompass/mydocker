//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
	"os"
	"testing"
)

// TestLegacySourceRejectsQuotaBeforeEffects checks every legacy source boundary
// using real ordinary files: a quota request neither adopts nor mutates them.
func TestLegacySourceRejectsQuotaBeforeEffects(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	policy, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256})
	if err != nil {
		t.Fatal(err)
	}
	request := fixture.request.Clone()
	request.Storage = &policy
	if _, err := fixture.store.Prepare(context.Background(), request); !errors.Is(err, ErrConflict) {
		t.Fatal("legacy prepare accepted quota", err)
	}
	entries, err := os.ReadDir(fixture.root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == parentName(request) {
			t.Fatal("rejected create made owner directory")
		}
	}
	source := prepareWorkspaceTestSource(t, fixture)
	before := readWorkspaceTestFile(t, fixture.parentPath()+"/owner.json")
	if file, err := fixture.store.OpenSource(context.Background(), request, source); !errors.Is(err, ErrConflict) || file != nil {
		t.Fatal("legacy open accepted quota", err)
	}
	if err := fixture.store.Inspect(context.Background(), request, source); !errors.Is(err, ErrConflict) {
		t.Fatal("legacy inspect accepted quota", err)
	}
	if _, err := fixture.store.Discover(context.Background(), SourceDiscoveryRequest{Request: request, Expected: &source}); !errors.Is(err, ErrConflict) {
		t.Fatal("legacy discovery accepted quota", err)
	}
	if _, err := fixture.store.Remove(context.Background(), request, &source, ownership.WorkspaceDeleteAuthority{}); !errors.Is(err, ErrConflict) {
		t.Fatal("legacy removal accepted quota", err)
	}
	after := readWorkspaceTestFile(t, fixture.parentPath()+"/owner.json")
	if !bytes.Equal(before, after) {
		t.Fatal("rejection changed owner")
	}
	raw, _ := json.Marshal(request)
	var loaded Request
	if err := json.Unmarshal(raw, &loaded); err != nil || !loaded.Equal(request) {
		t.Fatal("source policy did not roundtrip", err)
	}
	clone := loaded.Clone()
	clone.Storage.Inodes++
	if loaded.Storage.Inodes != 256 {
		t.Fatal("source policy alias")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["storage"] = json.RawMessage("null")
	raw, _ = json.Marshal(fields)
	if json.Unmarshal(raw, &loaded) == nil {
		t.Fatal("null source policy accepted")
	}
}

// TestLegacyWorkspaceServiceRejectsQuotaBeforeBegin verifies no operation,
// source directory or backend call appears when quota ownership is unavailable.
func TestLegacyWorkspaceServiceRejectsQuotaBeforeBegin(t *testing.T) {
	fixture := newSourceServiceFixture(t, nil)
	sandbox, err := domain.NewSandbox("quota-service-sandbox", domain.SandboxSpec{Hostname: "quota", Network: domain.NetworkIntent{Mode: domain.NetworkModeNone}, Resources: domain.Resources{Limits: domain.ResourceLimits{WorkspaceStorage: &storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256}}}})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Status.Phase = domain.SandboxReady
	sandbox.Status.ObservedGeneration = domain.InitialGeneration
	if err := fixture.state.Update(context.Background(), func(tx state.Tx) error { _, err := tx.PutSandbox(state.NewSandboxRecord(sandbox), 0); return err }); err != nil {
		t.Fatal(err)
	}
	request := lifecycle.WorkspaceCreateRequest{OperationID: "quota-service-create", WorkspaceID: "quota-service-data", Spec: domain.WorkspaceSpec{SandboxID: sandbox.ID, UID: fixture.create.Spec.UID, GID: fixture.create.Spec.GID}}
	updates := fixture.state.updates
	if _, err := fixture.service.Create(context.Background(), request); err == nil {
		t.Fatal("quota create reached legacy service")
	}
	if fixture.state.updates != updates || fixture.backend.prepares != 0 || fixture.backend.discovers != 0 || fixture.backend.removes != 0 {
		t.Fatal("unavailable quota crossed effect boundary")
	}
	if err := fixture.state.Store.View(context.Background(), func(reader state.Reader) error {
		_, err := reader.GetOperation(request.OperationID)
		if !errors.Is(err, state.ErrNotFound) {
			t.Fatal("unavailable create persisted operation", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
