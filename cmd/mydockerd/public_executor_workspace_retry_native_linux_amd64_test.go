//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/executor"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/slim"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
	"mydocker/internal/workspace"
	clientapi "mydocker/pkg/client"
)

type retryWorkspaceAttempt struct {
	Lease           state.WorkspaceAttachmentRecord
	SnapshotKey     string
	StageDirectory  string
	Ready           retryWorkspaceReady
	Start           v1.ContainerResponse
	IdentityLeaseID string
}

// TestNativePublicExecutorWorkspaceRetry admits one stable quota source and two
// exclusive immutable Attempts. It only runs in the explicitly selected fresh guest.
func TestNativePublicExecutorWorkspaceRetry(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "workspace-retry" {
		t.Skip("dedicated Workspace retry guest disabled")
	}
	g, env, manager, binary := publicExecutorPreflight(t)
	if err := os.Mkdir(executorEvidence, 0700); err != nil {
		t.Fatal(err)
	}
	stage := "prepare"
	t.Cleanup(func() {
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/result.json", map[string]any{"schema": 1, "candidate": g.Candidate, "vm_uuid": g.VMUUID, "boot_id": g.BootID, "gate": "public-executor-workspace-retry-v1", "last_stage": stage, "passed": stage == "complete" && !t.Failed()})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/environment.json", g)
	base := preparePublicExecutorWorkspacePins(t)
	layout, artifact, _ := publicExecutorLayout(t, binary, "workspace-retry")
	catalog := executor.Config{SchemaVersion: 1, Profile: "executor-dedicated-node-v1", IdentityPool: executor.IdentityPool{UIDMin: 26000, UIDMax: 26000, GIDMin: 26000, GIDMax: 26000}, Artifacts: []executor.Artifact{artifact}}
	if _, err := executor.NewCatalog(catalog); err != nil {
		t.Fatal(err)
	}
	writeExecutorPrivateJSON(t, "/m5e/catalog.json", catalog)
	_, digest, actor := startExecutorNativeStorage(t, ctx, g, env, publicExecutorWorkspaceRoot, publicExecutorWorkspacePins)
	h := newPublicExecutorHarness(env, digest)
	h.args = append(h.args, "--workspace-root", publicExecutorLegacyRoot, "--workspace-pin-root", publicExecutorLegacyPins)
	defer func() {
		stop, done := context.WithTimeout(context.Background(), 15*time.Second)
		defer done()
		if err := h.Stop(stop); err != nil {
			t.Error(err)
		}
	}()
	defer capturePublicExecutorFailure(t, h)
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	api := h.Client()
	image, err := api.ImportImage(ctx, "op-retry-image", v1.ImportImageRequest{LayoutID: "smoke", Reference: "example.test/mydocker/executor:retry"})
	if err != nil || image.Image.Digest != layout.ManifestDigest {
		t.Fatal("import original image", err)
	}
	limit := int64(1 << 20)
	quota := v1.StorageLimits{AllocatedBytes: 32 << 20, Inodes: 1024}
	sb, err := api.CreateSandbox(ctx, "op-retry-sandbox", v1.CreateSandboxRequest{SandboxID: "smoke-sandbox", Spec: v1.SandboxSpec{Hostname: "smoke", Network: v1.NetworkIntent{Mode: "loopback"}, Resources: v1.Resources{Limits: v1.ResourceLimits{Storage: &quota, WorkspaceStorage: &quota, OutputSpoolLimitBytes: &limit}}}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/sandbox.json", sb)
	stage = "workspace-create"
	w, err := api.CreateWorkspace(ctx, "op-retry-workspace", "smoke-sandbox", v1.CreateWorkspaceRequest{WorkspaceID: publicExecutorWorkspaceID, Spec: v1.WorkspaceSpec{UID: 26000, GID: 26000}})
	if err != nil || w.Workspace.Phase != "ready" {
		t.Fatal("original Workspace", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/workspace.json", w)
	inventory, err := actor.QuotaSourceInventory(ctx)
	if err != nil || len(inventory.Entries) != 1 || inventory.Entries[0].Observation.Presence != workspace.SourcePresent || inventory.Entries[0].Observation.Source == nil {
		t.Fatal("original quota source", err)
	}
	source := *inventory.Entries[0].Observation.Source
	history := filepath.Join(publicExecutorWorkspaceRoot, "quota-history-"+source.Owner.Token)
	var publication workspace.QuotaSourcePublication
	readRetryWorkspaceRecord(t, history, "ready.json", "workspace-ready", &publication)
	if publication.Source != source || source.WorkspaceID != publicExecutorWorkspaceID || source.SchemaVersion != 2 || publication.Quota.Validate() != nil || publication.Quota.Reservation.Intent.SandboxID != "smoke-sandbox" || publication.Quota.Reservation.Intent.AttemptID != "" {
		t.Fatal("original Workspace project differs")
	}
	var previous *retryWorkspaceAttempt
	var releases []state.WorkspaceAttachmentRecord
	for _, role := range retryWorkspaceRoles() {
		done := runRetryWorkspaceAttempt(t, ctx, h, manager, actor, artifact, source, role, previous, func(s string) { stage = role.label + "-" + s })
		previous = &done
		releases = append(releases, done.Lease)
	}
	stage = "workspace-retire"
	removed, err := api.DeleteWorkspace(ctx, "op-retry-workspace-delete", publicExecutorWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/workspace-deleted.json", removed)
	retiredInventory, err := actor.QuotaSourceInventory(ctx)
	if err != nil || len(retiredInventory.Entries) != 1 || retiredInventory.Entries[0].Observation.Presence != workspace.SourceRemoved || retiredInventory.Entries[0].Cleanup == nil || retiredInventory.Entries[0].Cleanup.DeleteOperationID != "op-retry-workspace-delete" {
		t.Fatal("original Workspace deletion absent", err)
	}
	var retirement storagequota.RetirementAuthority
	readRetryWorkspaceRecord(t, history, "retired.json", "workspace-retired", &retirement)
	if retirement.Validate() != nil || retirement.Reservation != publication.Quota.Reservation {
		t.Fatal("Workspace project retirement differs")
	}
	checkRetryWorkspaceHolders(t, history, releases)
	if _, err := api.GetWorkspace(ctx, publicExecutorWorkspaceID); clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatal("retired Workspace still public", err)
	}
	if _, err := os.Lstat(filepath.Join(publicExecutorWorkspaceRoot, "quota-data-"+source.Owner.Token)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retired Workspace directory remains", err)
	}
	if _, err := api.StopSandbox(ctx, "op-retry-stop-sandbox", "smoke-sandbox"); err != nil {
		t.Fatal(err)
	}
	if _, err := api.DeleteSandbox(ctx, "op-retry-delete-sandbox", "smoke-sandbox"); err != nil {
		t.Fatal(err)
	}
	end := captureRootfulM5WorkspaceState(t, h, executorEvidence, "final")
	for i, role := range retryWorkspaceRoles() {
		if !reflect.DeepEqual(retryWorkspaceLease(t, end, role), releases[i]) {
			t.Fatal("retired Workspace lost original lease", role.label)
		}
	}
	if len(end.Pairs) != 0 || len(end.Workspaces) != 0 || len(end.Sandboxes) != 0 || len(end.Leases) != 2 || !reflect.DeepEqual(base, publicExecutorOperatorSubmounts(t)) {
		t.Fatal("owner-verified teardown incomplete")
	}
	if err := requireEmptyRootfulCgroupRoot(env.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	stage = "complete"
}

// readRetryWorkspaceRecord preserves the exact bounded typed kernel/storage
// record, including the original bytes used for independent offline review.
func readRetryWorkspaceRecord(t *testing.T, dir, name, label string, dst any) {
	t.Helper()
	raw, err := publicIORead(filepath.Join(dir, name), 2<<20)
	if err != nil || strictjson.Decode(raw, dst) != nil {
		t.Fatal("original storage record", label, err)
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+label+".json", raw)
}

// runRetryWorkspaceAttempt performs the public Create/Start/replays/Wait/Delete,
// retaining the lease and replacement file identity through deletion and retry.
func runRetryWorkspaceAttempt(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, manager *cgroupv2.Manager, actor *slim.StorageActorClient, artifact executor.Artifact, source ownership.WorkspaceSourceAuthority, r retryWorkspaceRole, previous *retryWorkspaceAttempt, stage func(string)) retryWorkspaceAttempt {
	t.Helper()
	api := h.Client()
	req := r.request(artifact)
	op := "op-retry-" + r.label + "-"
	stage("create")
	created, err := api.CreateContainer(ctx, op+"create", "smoke-sandbox", req)
	if err != nil || created.Container.Status.Phase != "created" || created.Container.AttemptID != r.attempt || created.Container.ID != r.container {
		t.Fatal("public create", err)
	}
	again, err := api.CreateContainer(ctx, op+"create", "smoke-sandbox", req)
	if err != nil || !reflect.DeepEqual(again, created) {
		t.Fatal("Create replay differs", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+r.label+"-create-replay.json", []v1.ContainerResponse{created, again})
	st := captureRootfulM5WorkspaceState(t, h, executorEvidence, r.label+"-created")
	expected := 1
	if previous != nil {
		expected = 2
	}
	if len(st.Pairs) != 1 || len(st.Leases) != expected || len(st.Workspaces) != 1 || st.Workspaces[0].Source == nil || *st.Workspaces[0].Source != source || st.Pairs[0].ExecutorBinding == nil || st.Pairs[0].ExecutorBinding.ExecutableSHA256 != artifact.ExecutableSHA256 {
		t.Fatal("unexpected Attempt or source set")
	}
	l := retryWorkspaceLease(t, st, r)
	if l.State != state.WorkspaceLeaseAttached || l.Source != source || string(l.Owner.OperationID) != op+"create" || l.Mode != domain.WorkspaceMode(r.mode) || l.Kernel == nil || l.Kernel.PinIntent == nil || l.Kernel.MountIntent == nil || l.Pin == nil || l.Mount == nil {
		t.Fatal("original attached lease missing")
	}
	if previous != nil && !reflect.DeepEqual(retryWorkspaceLease(t, st, retryWorkspaceRoles()[0]), previous.Lease) {
		t.Fatal("retry changed the writer's release")
	}
	rec := st.Pairs[0].HostResources
	if len(rec) != 11 {
		t.Fatal("unexpected Attempt resource count", len(rec))
	}
	inspectExecutorNativeReceiptsAt(t, ctx, actor, rec, provider.PresencePresent, r.label+"-present")
	proof := retryWorkspaceAttempt{Lease: l, IdentityLeaseID: st.Pairs[0].ExecutorBinding.IdentityLeaseID}
	observeRetryWorkspaceMount(t, ctx, r, l)
	stage("start")
	start, err := api.StartContainer(ctx, op+"start", r.container)
	if err != nil || start.Container.Status.Phase != "running" || start.Container.Status.ProcessIdentity == nil || !start.Container.Status.ProcessIdentity.Verified {
		t.Fatal("public Start", err)
	}
	proof.Start = start
	replay, err := api.StartContainer(ctx, op+"start", r.container)
	if err != nil || !reflect.DeepEqual(replay, start) {
		t.Fatal("Start replay differs", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+r.label+"-start-replay.json", []v1.ContainerResponse{start, replay})
	stage("observe")
	raw := readPublicReadinessFrame(t, ctx, api, r.container, r.attempt)
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+r.label+"-ready.json", raw)
	if err := strictjson.Decode(raw, &proof.Ready); err != nil {
		t.Fatal(err)
	}
	var origin string
	if previous != nil {
		origin = previous.Ready.Owner.Incarnation
		if previous.IdentityLeaseID != proof.IdentityLeaseID || reflect.DeepEqual(previous.Start.Container.Status.ProcessIdentity, start.Container.Status.ProcessIdentity) {
			t.Fatal("Sandbox identity lease or new process differs")
		}
		old := retryWorkspaceRoles()[0]
		replayed, err := api.StartContainer(ctx, "op-retry-"+old.label+"-start", old.container)
		if err != nil || !reflect.DeepEqual(replayed, previous.Start) {
			t.Fatal("old Start replay changed after workload retry", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/writer-start-during-reader.json", replayed)
	}
	payload, err := verifyRetryWorkspaceReady(proof.Ready, r, origin)
	if err != nil {
		t.Fatal(err)
	}
	if previous != nil && !reflect.DeepEqual(proof.Ready.Proof.Current, previous.Ready.Proof.Current) {
		t.Fatal("read-only Attempt did not reopen the original replacement")
	}
	proof.SnapshotKey, proof.StageDirectory = observeRetryWorkspaceUpper(t, r, rec, payload)
	if previous != nil && (proof.SnapshotKey == previous.SnapshotKey || proof.StageDirectory == previous.StageDirectory || l.Owner == previous.Lease.Owner || l.Kernel.PinIntent.PinKey == previous.Lease.Kernel.PinIntent.PinKey) {
		t.Fatal("old Attempt effects reused")
	}
	dataDir := filepath.Join(publicExecutorWorkspaceRoot, "quota-data-"+source.Owner.Token, "data")
	info := readRootfulM5WorkspaceIdentity(t, dataDir)
	if info.Inode != source.Data.Inode || info.UID != source.UID || info.GID != source.GID {
		t.Fatal("Workspace data source changed")
	}
	file := filepath.Join(dataDir, "retry-payload.bin")
	readPayload := func(phase string) {
		identity := readRootfulM5WorkspaceIdentity(t, file)
		if identity.Device != proof.Ready.Proof.Current.Device || identity.Inode != proof.Ready.Proof.Current.Inode {
			t.Fatal("physical Workspace replacement identity differs")
		}
		got, err := publicIORead(file, 256)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatal("physical persistent bytes differ", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+r.label+"-"+phase+"-payload-identity.json", identity)
		if phase == "running" {
			writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+r.label+"-payload.bin", got)
		}
	}
	readPayload("running")
	stage("stop")
	_, err = api.KillContainer(ctx, op+"stop", r.container, v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(5 * time.Second), EscalationSignal: "SIGKILL"})
	if err != nil {
		t.Fatal(err)
	}
	wait := waitRootfulM5Output(t, &rootfulM5Scenario{ctx: ctx, harness: h, container: r.container, attempt: r.attempt}, executorEvidence, r.label)
	out := wait.Container.Status.Outcome
	if !wait.Satisfied || out.Presence != "captured" || out.ExitCode == nil || *out.ExitCode != 0 || out.Signal != "" {
		t.Fatal("unexpected original Wait", out)
	}
	stage("delete")
	deleted, err := api.DeleteContainer(ctx, op+"delete", r.container)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := api.DeleteContainer(ctx, op+"delete", r.container)
	if err != nil || !reflect.DeepEqual(deleted, repeated) {
		t.Fatal("Delete replay differs", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+r.label+"-delete-replay.json", []any{deleted, repeated})
	inspectExecutorNativeReceiptsAt(t, ctx, actor, rec, provider.PresenceAbsent, r.label+"-absent")
	after := captureRootfulM5WorkspaceState(t, h, executorEvidence, r.label+"-detached")
	released := retryWorkspaceLease(t, after, r)
	if len(after.Pairs) != 0 || len(after.Leases) != expected || released.Binding() != l.Binding() || released.State != state.WorkspaceLeaseReleased || released.Release == nil || string(released.Release.OperationID) != op+"delete" || released.Kernel == nil || released.Kernel.PinAbsent == nil || released.Kernel.MountAbsent == nil {
		t.Fatal("original release incomplete")
	}
	group, err := manager.AttemptPath("smoke-sandbox", domain.AttemptID(r.attempt))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{group, proof.StageDirectory, filepath.Join(publicExecutorWorkspacePins, l.Kernel.PinIntent.PinKey)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("original resource remains", path, err)
		}
	}
	readPayload("detached")
	if previous != nil && !reflect.DeepEqual(retryWorkspaceLease(t, after, retryWorkspaceRoles()[0]), previous.Lease) {
		t.Fatal("reader cleanup changed first release")
	}
	proof.Lease = released
	return proof
}

// retryWorkspaceLease selects exactly the immutable Attempt's lease from
// the retained history, rejecting aliases across the two public resources.
func retryWorkspaceLease(t *testing.T, st rootfulM5WorkspaceSnapshot, r retryWorkspaceRole) state.WorkspaceAttachmentRecord {
	t.Helper()
	for _, l := range st.Leases {
		if string(l.AttemptID) == r.attempt && string(l.ContainerID) == r.container && l.WorkspaceID == publicExecutorWorkspaceID && l.SandboxID == "smoke-sandbox" {
			return l
		}
	}
	t.Fatal("missing original Workspace attachment", r.label)
	return state.WorkspaceAttachmentRecord{}
}
