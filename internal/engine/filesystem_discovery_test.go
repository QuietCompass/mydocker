package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// TestFilesystemInventoryFailurePrecedesEngineRecovery checks the actual
// engine gate with no Workspace configuration or filesystem receipt. Orphan
// filesystem corruption must prevent checkpointing and identity publication.
func TestFilesystemInventoryFailurePrecedesEngineRecovery(t *testing.T) {
	host := newFakeHost()
	runtime, store := testEngine(t, host)
	if _, err := runtime.CreateSandbox(context.Background(), lifecycle.SandboxCreateRequest{
		OperationID: "filesystem-barrier-sandbox", SandboxID: "filesystem-barrier",
		Spec: domain.SandboxSpec{Network: domain.NetworkIntent{Mode: "none"}},
	}); err != nil {
		t.Fatal(err)
	}
	beforeEvents := engineEventCount(t, store)
	beforeCreated := cloneKindCounts(host.created)
	beforeCleanup := append([]ownership.Kind(nil), host.cleanupOrder...)
	providers := testProviders(t, host)
	providers.Filesystem = host
	reopened, err := NewWithClock(store, providers, fixedClock{})
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("unowned filesystem staging without receipt")
	host.filesystemDiscoveryErr = fault
	if _, err := reopened.Discover(context.Background()); !errors.Is(err, fault) {
		t.Fatalf("discover: %v", err)
	}
	if _, err := reopened.Reconcile(context.Background()); !errors.Is(err, fault) {
		t.Fatalf("reconcile: %v", err)
	}
	if host.filesystemDiscoveryCalls != 2 || engineEventCount(t, store) != beforeEvents || len(reopened.identities) != 0 {
		t.Fatal("unknown filesystem bypassed read-only engine gate")
	}
	if !reflect.DeepEqual(beforeCreated, host.created) || !reflect.DeepEqual(beforeCleanup, host.cleanupOrder) {
		t.Fatal("engine performed host effects after failed inventory")
	}
}

// TestMissingFilesystemRecoveryConfiguration rejects retained image or receipt
// state before per-resource reconciliation, preserving prepared-rootfs support.
func TestMissingFilesystemRecoveryConfiguration(t *testing.T) {
	runtime := &Engine{}
	for _, snapshot := range []recoverySnapshot{
		{containers: []state.ContainerAttemptRecord{{ContainerAttempt: domain.ContainerAttempt{Container: domain.Container{Spec: domain.ContainerSpec{ImageDigest: m4bTestImageDigest}}}}}},
		{containers: []state.ContainerAttemptRecord{{HostResources: []ownership.Receipt{{Provider: ownership.ProviderFilesystem}}}}},
		{sandboxes: []state.SandboxRecord{{HostResources: []ownership.Receipt{{Provider: ownership.ProviderFilesystem}}}}},
		{operations: []state.OperationRecord{{Receipts: []ownership.Receipt{{Provider: ownership.ProviderFilesystem}}}}},
	} {
		if err := runtime.discoverFilesystem(context.Background(), snapshot); err == nil {
			t.Fatal("retained filesystem state accepted without backend")
		}
	}
	if err := runtime.discoverFilesystem(context.Background(), recoverySnapshot{}); err != nil {
		t.Fatal(err)
	}
}
