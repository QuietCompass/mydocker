package engine

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// workspaceEngineRequest uses real source/lease transactions with synthetic
// storage identity and existing fake host providers; no directories or mounts are created.
func workspaceEngineRequest(t *testing.T, e *Engine, host *fakeHost, suffix string) lifecycle.ContainerCreateRequest {
	t.Helper()
	r := m4bContainerRequest(suffix, domain.ProcessSpec{Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}})
	r.Workspace = &domain.WorkspaceAttachmentSpec{WorkspaceID: domain.WorkspaceID("workspace-" + suffix), Mode: domain.WorkspaceReadWrite}
	prepareM4BSandbox(t, e, host, r.SandboxID)
	request := lifecycle.WorkspaceCreateRequest{OperationID: operation.OperationID("create-workspace-" + suffix), WorkspaceID: r.Workspace.WorkspaceID, Spec: domain.WorkspaceSpec{SandboxID: r.SandboxID, UID: 1000, GID: 1000}}
	begin, err := e.lifecycle.BeginWorkspaceCreate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	source := ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: request.WorkspaceID, Owner: begin.Workspace.Owner, UID: 1000, GID: 1000, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 11}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 12}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 13}, FilesystemUUID: strings.Repeat("a", 32), FilesystemType: "ext4"}
	if _, err := e.lifecycle.ConfirmWorkspaceCreate(context.Background(), lifecycle.WorkspaceConfirmCreateRequest{OperationID: request.OperationID, WorkspaceID: request.WorkspaceID, Fingerprint: begin.Fingerprint, Source: source}); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestWorkspaceEngineStopsBeforeUnpinnedPivot preserves the actual immutable
// source binding through init/bundle and leaves a retryable occupied Creating
// lease when no kernel pin backend has supplied independent acquisition proof.
func TestWorkspaceEngineStopsBeforeUnpinnedPivot(t *testing.T) {
	host := newFakeHost()
	e, store := testEngine(t, host)
	r := workspaceEngineRequest(t, e, host, "rootfs-boundary")
	for retry := 0; retry < 2; retry++ {
		if _, err := e.CreateContainer(context.Background(), r); err == nil {
			t.Fatal("Workspace without pin became Created")
		}
	}
	progress, err := e.lifecycle.GetOperationProgress(context.Background(), r.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(progress.Receipts) != 9 || !progress.Operation.State.Active() || progress.Operation.Stage == operation.StageRollback {
		t.Fatalf("missing pin lost recoverable prefix: %+v", progress)
	}
	pair, err := e.lifecycle.GetContainer(context.Background(), r.ContainerID)
	if err != nil || pair.Attempt.Phase != domain.AttemptCreating {
		t.Fatalf("wrong pending Attempt: %+v %v", pair, err)
	}
	var lease state.WorkspaceAttachmentRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		lease, err = reader.GetWorkspaceAttachment(r.AttemptID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if lease.State != state.WorkspaceLeaseReserved || lease.EffectsStarted || lease.Pin != nil || lease.Mount != nil {
		t.Fatalf("pin gate synthesized kernel proof: %+v", lease)
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.rootfsRequests) != 0 || host.releaseCalls != 0 || len(host.cleanupOrder) != 0 {
		t.Fatal("missing pin caused pivot, gate release or unproven cleanup")
	}
	expected := lease.Binding()
	for _, input := range host.initRequests {
		if !reflect.DeepEqual(input.Workspace, &expected) || input.ImageDigest != r.ImageDigest {
			t.Fatal("init lost exact immutable Workspace lease")
		}
	}
	for _, input := range host.bundleRequests {
		if !reflect.DeepEqual(input.Workspace, &expected) {
			t.Fatal("bundle lost exact immutable Workspace lease")
		}
	}
}

// TestWorkspaceBindingProjectionPreservesExistingDigest verifies the shared
// type has exactly the old ten-field JSON projection and returns detached values.
func TestWorkspaceBindingProjectionPreservesExistingDigest(t *testing.T) {
	host := newFakeHost()
	e, store := testEngine(t, host)
	r := workspaceEngineRequest(t, e, host, "binding-projection")
	begin, err := e.lifecycle.BeginContainerCreate(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	var lease state.WorkspaceAttachmentRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		lease, err = reader.GetWorkspaceAttachment(r.AttemptID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	legacy := struct {
		WorkspaceID         domain.WorkspaceID                 `json:"workspace_id"`
		WorkspaceGeneration domain.Generation                  `json:"workspace_generation"`
		SandboxID           domain.SandboxID                   `json:"sandbox_id"`
		ContainerID         domain.ContainerID                 `json:"container_id"`
		AttemptID           domain.AttemptID                   `json:"attempt_id"`
		Owner               ownership.OwnerKey                 `json:"owner"`
		Fingerprint         operation.RequestFingerprint       `json:"fingerprint"`
		Source              ownership.WorkspaceSourceAuthority `json:"source"`
		Mode                domain.WorkspaceMode               `json:"mode"`
		Target              string                             `json:"target"`
	}{lease.WorkspaceID, lease.WorkspaceGeneration, lease.SandboxID, lease.ContainerID, lease.AttemptID, lease.Owner, lease.Fingerprint, lease.Source, lease.Mode, lease.Target}
	want, _ := ownership.EvidenceDigest(legacy)
	got, err := lease.BindingDigest()
	if err != nil || got != want {
		t.Fatalf("existing binding digest changed %s %s %v", got, want, err)
	}
	binding, err := e.workspaceBindingFor(context.Background(), lease.Owner, *begin.ContainerAttempt)
	if err != nil {
		t.Fatal(err)
	}
	binding.Source.Data.Generation++
	again, err := e.workspaceBindingFor(context.Background(), lease.Owner, *begin.ContainerAttempt)
	if err != nil || again.Source.Data.Generation == binding.Source.Data.Generation {
		t.Fatal("returned binding aliases durable lease")
	}
	wrong := lease.Owner
	wrong.OperationID = "other-operation"
	if _, err := e.workspaceBindingFor(context.Background(), wrong, *begin.ContainerAttempt); err == nil {
		t.Fatal("foreign create owner obtained lease")
	}
}
