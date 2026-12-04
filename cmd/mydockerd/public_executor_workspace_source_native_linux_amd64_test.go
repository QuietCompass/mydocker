//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/executor"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
	"mydocker/internal/workspace"
	clientapi "mydocker/pkg/client"
)

// TestNativePublicQuotaWorkspaceLifecycle creates and retires a stable
// Workspace through the production UDS. A daemon restart must match that same
// actor's ext4 project, and deletion must independently prove real zero usage.
func TestNativePublicQuotaWorkspaceLifecycle(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "workspace" {
		t.Skip("dedicated public quota Workspace scenario disabled")
	}
	g, env, _, e := publicExecutorPreflight(t)
	if err := os.Mkdir(executorEvidence, 0700); err != nil {
		t.Fatal(err)
	}
	stage := "preflight"
	defer func() {
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/result.json", map[string]any{"schema": 1, "gate": "public-quota-workspace-v1", "candidate": g.Candidate, "boot_id": g.BootID, "vm_uuid": g.VMUUID, "last_stage": stage, "passed": stage == "complete" && !t.Failed()})
	}()
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/environment.json", g)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	_, artifact, _ := publicExecutorLayout(t, e, "")
	catalog := executor.Config{SchemaVersion: 1, Profile: "executor-dedicated-node-v1", IdentityPool: executor.IdentityPool{UIDMin: 26000, UIDMax: 26000, GIDMin: 26000, GIDMax: 26000}, Artifacts: []executor.Artifact{artifact}}
	if _, err := executor.NewCatalog(catalog); err != nil {
		t.Fatal(err)
	}
	writeExecutorPrivateJSON(t, "/m5e/catalog.json", catalog)
	stage = "actor-start"
	const quotaRoot = "/m5q/held-workspaces"
	_, digest, actor := startExecutorNativeStorage(t, ctx, g, env, quotaRoot, "")
	const legacy = "/m5e/legacy-workspaces"
	const pins = "/m5e/legacy-workspace-pins"
	for _, dir := range []string{legacy, pins} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mount(pins, pins, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Unmount(pins, 0); err != nil {
			t.Error("release dedicated legacy pin mount", err)
		}
	}()
	if err := unix.Mount("", pins, "", unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	h := newPublicExecutorHarness(env, digest)
	h.args = append(h.args, "--workspace-root", legacy, "--workspace-pin-root", pins)
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := h.Stop(stop); err != nil {
			t.Error(err)
		}
	}()
	const sandbox = "stable-quota-sandbox"
	const id = "stable-quota-data"
	limits := v1.StorageLimits{AllocatedBytes: 32 << 20, Inodes: 1024}
	if _, err := h.Client().CreateSandbox(ctx, "op-workspace-sandbox", v1.CreateSandboxRequest{SandboxID: sandbox, Spec: v1.SandboxSpec{Hostname: "stable", Network: v1.NetworkIntent{Mode: "loopback"}, Resources: v1.Resources{Limits: v1.ResourceLimits{WorkspaceStorage: &limits}}}}); err != nil {
		t.Fatal(err)
	}
	stage = "public-create"
	create := v1.CreateWorkspaceRequest{WorkspaceID: id, Spec: v1.WorkspaceSpec{UID: 26000, GID: 26000}}
	created, err := h.Client().CreateWorkspace(ctx, "op-stable-create", sandbox, create)
	if err != nil || created.Workspace.ID != id || created.Workspace.SandboxID != sandbox || created.Workspace.Phase != "ready" || created.Workspace.Storage == nil || created.Workspace.Storage.AllocatedBytes != limits.AllocatedBytes || created.Workspace.Storage.Inodes != limits.Inodes {
		t.Fatal("public quota Workspace", created, err)
	}
	inv, err := actor.QuotaSourceInventory(ctx)
	if err != nil || len(inv.Entries) != 1 || inv.Entries[0].Observation.Source == nil || inv.Entries[0].Observation.Presence != workspace.SourcePresent {
		t.Fatal("physical quota inventory", err)
	}
	src := *inv.Entries[0].Observation.Source
	history := filepath.Join(quotaRoot, "quota-history-"+src.Owner.Token)
	var pub workspace.QuotaSourcePublication
	raw, err := os.ReadFile(filepath.Join(history, "ready.json"))
	if err != nil || strictjson.Decode(raw, &pub) != nil || pub.Source != src || src.SchemaVersion != 2 || pub.Quota.Validate() != nil || pub.Quota.Reservation.Intent.SandboxID != sandbox || pub.Quota.Reservation.Intent.AttemptID != "" || pub.Quota.Reservation.Intent.Policy.Scope != storagepolicy.WorkspaceData {
		t.Fatal("physical Workspace project", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/workspace-ready.json", pub)
	stage = "same-actor-reconnect"
	if err = h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err = h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	again, err := h.Client().GetWorkspace(ctx, id)
	if err != nil || !reflect.DeepEqual(again.Workspace, created.Workspace) {
		t.Fatal("reconnected Workspace", err)
	}
	observed, err := actor.QuotaSourceInventory(ctx)
	if err != nil || !reflect.DeepEqual(observed, inv) {
		t.Fatal("reconnected actor originals", err)
	}
	stage = "public-delete"
	del, err := h.Client().DeleteWorkspace(ctx, "op-stable-delete", id)
	if err != nil {
		t.Fatal("public delete", err)
	}
	removed, err := actor.QuotaSourceInventory(ctx)
	if err != nil || len(removed.Entries) != 1 || removed.Entries[0].Observation.Presence != workspace.SourceRemoved || removed.Entries[0].Cleanup == nil || removed.Entries[0].Cleanup.DeleteOperationID != "op-stable-delete" {
		t.Fatal("physical zero and source absence", err)
	}
	var retired storagequota.RetirementAuthority
	raw, err = os.ReadFile(filepath.Join(history, "retired.json"))
	if err != nil || strictjson.Decode(raw, &retired) != nil || retired.Validate() != nil || retired.Reservation != pub.Quota.Reservation {
		t.Fatal("original project retirement", err)
	}
	if _, err = os.Lstat(filepath.Join(quotaRoot, "quota-data-"+src.Owner.Token)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Workspace data parent remains", err)
	}
	if _, err = h.Client().GetWorkspace(ctx, id); clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatal("Workspace remains public", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/workspace-retired.json", retired)
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/workspace-delete.json", del)
	stage = "sandbox-stop"
	stopped, err := h.Client().StopSandbox(ctx, "op-workspace-sandbox-stop", sandbox)
	if err != nil || stopped.Sandbox.ID != sandbox || stopped.Sandbox.Status.Phase != "stopped" {
		t.Fatal("public Sandbox stop", err, stopped.Sandbox.Status.Phase)
	}
	observedSandbox, err := h.Client().GetSandbox(ctx, sandbox)
	if err != nil || !reflect.DeepEqual(observedSandbox.Sandbox, stopped.Sandbox) {
		t.Fatal("stopped Sandbox readback", err)
	}
	stage = "sandbox-delete"
	if _, err = h.Client().DeleteSandbox(ctx, "op-workspace-sandbox-delete", sandbox); err != nil {
		t.Fatal("public Sandbox delete", err)
	}
	if _, err = h.Client().GetSandbox(ctx, sandbox); clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatal("deleted Sandbox remains public", err)
	}
	stage = "complete"
}
