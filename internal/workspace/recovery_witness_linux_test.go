//go:build linux

package workspace

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/lifecycle"
	"mydocker/internal/state"
)

// captureWorkspaceRecoveryWitness gives the service a detached original engine
// view from the real Store and requires a usable verifier before test mutations.
func captureWorkspaceRecoveryWitness(t *testing.T, f *sourceServiceFixture) func(context.Context) error {
	t.Helper()
	var snapshot sourceStateSnapshot
	if err := f.state.Store.View(context.Background(), func(reader state.Reader) error {
		var err error
		snapshot, err = readSourceState(reader)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	verify, err := f.service.CaptureRecoverySnapshot(context.Background(), snapshot.Workspaces, snapshot.Operations, snapshot.Attachments)
	if err != nil || verify == nil {
		t.Fatalf("capture source recovery witness: verifier present=%t error=%v", verify != nil, err)
	}
	return verify
}

// TestWorkspaceRecoveryWitnessRechecksSameOriginals accepts repeated unchanged
// observations without effects, then rejects a same-byte replacement of the
// original owner inode even though a newly captured discovery would be valid.
func TestWorkspaceRecoveryWitnessRechecksSameOriginals(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	before := workspaceRemoveTree(t, f.storage.root)
	prepares, removes, updates := f.backend.prepares, f.backend.removes, f.state.updates
	verify := captureWorkspaceRecoveryWitness(t, f)
	for pass := 0; pass < 2; pass++ {
		if err := verify(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if f.backend.prepares != prepares || f.backend.removes != removes || f.state.updates != updates || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
		t.Fatal("recovery witness performed a mutation")
	}
	replaceServiceInventoryControl(t, filepath.Join(f.storage.parentPath(), "owner.json"))
	for pass := 0; pass < 2; pass++ {
		if err := verify(context.Background()); !errors.Is(err, state.ErrRevisionConflict) {
			t.Fatalf("original witness adopted replaced inode: %v", err)
		}
	}
	if _, err := f.service.Discover(context.Background()); err != nil {
		t.Fatal("replacement must remain a semantically valid new inventory", err)
	}
	if f.backend.prepares != prepares || f.backend.removes != removes || f.state.updates != updates {
		t.Fatal("failed witness performed a mutation")
	}
}

// TestWorkspaceRecoveryWitnessRejectsStateChange binds the full original
// Workspace operation and revision, not just the stable source directory graph.
func TestWorkspaceRecoveryWitnessRejectsStateChange(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	verify := captureWorkspaceRecoveryWitness(t, f)
	before := workspaceRemoveTree(t, f.storage.root)
	if _, err := f.service.coordinator.BeginWorkspaceDelete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: "witness-later-delete", WorkspaceID: f.create.WorkspaceID}); err != nil {
		t.Fatal(err)
	}
	prepares, removes, updates := f.backend.prepares, f.backend.removes, f.state.updates
	if err := verify(context.Background()); !errors.Is(err, state.ErrRevisionConflict) {
		t.Fatalf("original witness adopted later deleting state: %v", err)
	}
	if f.backend.prepares != prepares || f.backend.removes != removes || f.state.updates != updates || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
		t.Fatal("state witness changed source storage")
	}
}

// TestWorkspaceRecoveryWitnessRejectsMismatchedCapture returns no verifier for
// an engine graph that omits existing source state or has a canceled context.
func TestWorkspaceRecoveryWitnessRejectsMismatchedCapture(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	verify, err := f.service.CaptureRecoverySnapshot(context.Background(), nil, nil, nil)
	if verify != nil || !errors.Is(err, state.ErrRevisionConflict) {
		t.Fatalf("different engine view accepted: verifier present=%t error=%v", verify != nil, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	verify, err = f.service.CaptureRecoverySnapshot(ctx, nil, nil, nil)
	if verify != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled capture accepted: verifier present=%t error=%v", verify != nil, err)
	}
}

// TestWorkspaceRecoveryWitnessCancellationDoesNotReplaceOriginals ensures a
// canceled verification cannot refresh the baseline or consume an unchanged
// witness, while source-store closure fails instead of supplying empty evidence.
func TestWorkspaceRecoveryWitnessCancellationDoesNotReplaceOriginals(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	verify := captureWorkspaceRecoveryWitness(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := verify(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled witness verification: %v", err)
	}
	if err := verify(context.Background()); err != nil {
		t.Fatal("canceled observation consumed original witness", err)
	}
	if err := f.storage.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := verify(context.Background()); err == nil {
		t.Fatal("closed source store supplied successful evidence")
	}
}
