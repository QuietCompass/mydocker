//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/shim"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestNativeManagedOCIIOWithDaemonOffTerminal waits for the original workload
// to exit while the production daemon runtime is fully closed. Each invocation
// needs a fresh disposable VM; the 90-second probe is not a terminal proof.
func TestNativeManagedOCIIOWithDaemonOffTerminal(t *testing.T) {
	runPublicIOTerminalNative(t, "daemon-off")
}

// TestNativeManagedOCIIOWithStoppedReopen closes the daemon only after its public
// Wait and checksummed FileStore have captured Stopped, then reopens and deletes
// through the public API without replacing the original enforcement lifetime.
func TestNativeManagedOCIIOWithStoppedReopen(t *testing.T) {
	runPublicIOTerminalNative(t, "stopped-reopen")
}

// runPublicIOTerminalNative runs exactly one selected terminal scenario. It
// reuses the reviewed probe, complete preflight and public preparation contract;
// no failure triggers a second workload, controller repair or force cleanup.
func runPublicIOTerminalNative(t *testing.T, scenario string) {
	t.Helper()
	if err := publicIOTerminalCase(os.Getenv("MYDOCKER_PUBLIC_IO_TERMINAL_CASE"), scenario); err != nil {
		if os.Getenv("MYDOCKER_PUBLIC_IO_TERMINAL_CASE") == "" {
			t.Skip("public I/O terminal native gate is disabled")
		}
		t.Fatal(err)
	}
	env, manager, config, inventory := publicIONativeEnvironment(t)
	completed := false
	defer func() {
		writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/result.json", map[string]any{"schema": 1, "gate": "public-managed-oci-io-terminal-v1", "candidate_commit": config.Candidate, "boot_id": config.BootID, "vm_uuid": config.VMUUID, "passed": completed && !t.Failed(), "scope": "same-boot terminal recovery through public API with original two-disk I/O lifetime", "scenario": scenario, "closed_reference_domain": false, "full_m5_complete": false})
	}()
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/environment.json", config)
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/disks-before.json", inventory)
	probe := publicIOAsset(t, "/opt/m5-public-io/assets/io-probe", config.ProbeSHA256)
	layout := publicIOLayout(t, probe)
	h := publicIOHarness(t, env, layout)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := h.Stop(stop); err != nil {
			t.Error(err)
		}
	}()
	defer func() {
		if t.Failed() {
			publicIOFailureOriginals(t, h, config)
		}
	}()
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	imported, err := h.Client().ImportImage(ctx, "op-io-import", v1.ImportImageRequest{LayoutID: "public-io", Reference: "example.test/mydocker/public:io"})
	if err != nil || imported.Image.Digest != layout.ManifestDigest {
		t.Fatal("OCI import differs", err)
	}
	policy := &v1.IOPolicy{Profile: "managed-oci-io-v1", ReadBytesPerSecond: v1.IOScalar{Value: 1 << 20}, WriteBytesPerSecond: v1.IOScalar{Value: 1 << 20}, ReadIOPS: v1.IOScalar{Value: 64}, WriteIOPS: v1.IOScalar{Value: 64}}
	sandbox, err := h.Client().CreateSandbox(ctx, "op-io-sandbox", v1.CreateSandboxRequest{SandboxID: "io-sandbox", Spec: v1.SandboxSpec{Hostname: "io", Network: v1.NetworkIntent{Mode: "none"}, Resources: v1.Resources{Limits: v1.ResourceLimits{IO: policy}}}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/sandbox.json", sandbox)
	workspace, err := h.Client().CreateWorkspace(ctx, "op-io-workspace", "io-sandbox", v1.CreateWorkspaceRequest{WorkspaceID: "io-workspace", Spec: v1.WorkspaceSpec{UID: 65532, GID: 65532}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/workspace.json", workspace)
	request := v1.CreateContainerRequest{ContainerID: "io-container", AttemptID: "io-attempt", ImageDigest: layout.ManifestDigest, Process: v1.ProcessSpec{Argv: []string{"/bin/io-probe"}, WorkingDirectory: "/", Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}, RootfsView: &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}, Workspace: &v1.WorkspaceAttachmentSpec{WorkspaceID: "io-workspace", Mode: "rw"}}
	created, err := h.Client().CreateContainer(ctx, "op-io-create", "io-sandbox", request)
	if err != nil || created.Container.Status.Phase != "created" {
		t.Fatal("public Create", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/created.json", created)
	publicIOEvents(t, ctx, h)
	intent := publicIOIntent(t, h, "created")
	before := publicIOControls(t, ctx, manager, intent, "created")
	for _, source := range intent.Sources {
		index := 0
		if source.Role == "runtime" || source.Role == "workspace" {
			index = 1
		}
		expected := inventory.Sources[index]
		if source.FilesystemUUID != expected.Directory.FilesystemUUID || source.DiskMajor != expected.Disk.Device.Major || source.DiskMinor != expected.Disk.Device.Minor || source.DiskSequence != expected.Disk.DiskSequence {
			t.Fatal("actual role backed by unexpected disk", source)
		}
	}
	if len(intent.Sources) != 5 {
		t.Fatal("complete lower/runtime/upper/work/Workspace sources missing")
	}
	replay, err := h.Client().CreateContainer(ctx, "op-io-create", "io-sandbox", request)
	if err != nil || !reflect.DeepEqual(replay, created) {
		t.Fatal("Create replay differs", err)
	}
	started, err := h.Client().StartContainer(ctx, "op-io-start", "io-container")
	if err != nil || started.Container.Status.Phase != "running" {
		t.Fatal("public Start", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/started.json", started)
	waitRootfulLogMarker(t, h.Client(), "io-container", "io-attempt", "MYDOCKER_PUBLIC_IO=", 30*time.Second)
	logs := collectRootfulLogs(t, h.Client(), "io-container", "io-attempt")
	writeRootfulM5WorkspaceBytes(t, publicIOEvidenceRoot+"/probe.stdout", logs)
	lines := strings.Split(strings.TrimSpace(string(logs)), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "MYDOCKER_PUBLIC_IO=") {
		t.Fatal("unexpected probe output")
	}
	facts, err := validatePublicIOProbe([]byte(strings.TrimPrefix(lines[0], "MYDOCKER_PUBLIC_IO=")))
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/probe.json", facts)
	after := publicIOControls(t, ctx, manager, intent, "running")
	disks := []cgroupv2.IODevice{inventory.Sources[0].Disk.Device, inventory.Sources[1].Disk.Device}
	if err := publicIOStatsDelta(before, after, disks); err != nil {
		t.Fatal(err)
	}
	original := publicIOTerminalSnapshot(t, h, "running", intent, nil, "running")
	lease, err := openPublicIOTerminalObserver(ctx, h, config, intent, original)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	}()
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/terminal-original.json", lease.original)
	first, err := lease.Observe(ctx)
	if err != nil || first.Response.Observation.State != shim.StateRunning {
		t.Fatal("original child not running", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/before-stop-observation.json", first)
	var terminal publicIOTerminalObservation
	if scenario == "stopped-reopen" {
		publicIOTerminalWaitAPI(t, ctx, h, "before-stop-terminal")
		publicIOTerminalSnapshot(t, h, "before-stop", intent, original.HostResources, "stopped")
		terminal, err = lease.Observe(ctx)
		if err != nil || terminal.Response.Observation.State != shim.StateTerminal {
			t.Fatal("persisted terminal lacks original observation", err)
		}
		publicIOControls(t, ctx, manager, intent, "before-stop")
	}
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if h.Client() != nil || h.cancel != nil || h.done != nil {
		t.Fatal("daemon runtime has not fully closed")
	}
	phase := "running"
	if scenario == "stopped-reopen" {
		phase = "stopped"
	}
	publicIOTerminalSnapshot(t, h, "daemon-off-before", intent, original.HostResources, phase)
	offBefore, err := publicIORead(h.config.statePath, 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	offObservation, err := lease.Observe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/daemon-off-first-observation.json", offObservation)
	if scenario == "daemon-off" {
		if offObservation.Response.Observation.State != shim.StateRunning {
			t.Fatal("workload terminated before daemon-off boundary")
		}
		terminal, err = waitPublicIOTerminal(ctx, lease.Observe, publicIOTerminalPause)
		if err != nil {
			t.Fatal(err)
		}
	} else if offObservation.Response.Observation.State != shim.StateTerminal || !reflect.DeepEqual(offObservation.Response.Observation.Terminal, terminal.Response.Observation.Terminal) {
		t.Fatal("original terminal changed during daemon close")
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/original-terminal.json", terminal)
	publicIOTerminalSnapshot(t, h, "daemon-off-after", intent, original.HostResources, phase)
	offAfter, err := publicIORead(h.config.statePath, 32<<20)
	if err != nil || !bytes.Equal(offBefore, offAfter) {
		t.Fatal("daemon-off FileStore changed", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/daemon-off-boundary.json", map[string]any{"scenario": scenario, "runtime_closed": true, "state_before_sha256": publicIOHash(offBefore), "state_after_sha256": publicIOHash(offAfter), "original_phase": phase, "terminal_observed_while_runtime_closed": true})
	publicIOControls(t, ctx, manager, intent, "daemon-off-terminal")
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	observed, err := h.Client().GetContainer(ctx, "io-container")
	if err != nil || observed.Container.Status.Phase != "stopped" || !reflect.DeepEqual(observed.Container.Spec.Limits.IO, policy) || observed.Container.Status.Outcome.ExitCode == nil || *observed.Container.Status.Outcome.ExitCode != 0 {
		t.Fatal("public terminal reopen/Inspect differs", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/reopened.json", observed)
	publicIOTerminalSnapshot(t, h, "reopened-pair", intent, original.HostResources, "stopped")
	if !reflect.DeepEqual(publicIOIntent(t, h, "reopened"), intent) {
		t.Fatal("reopen replaced durable original sources")
	}
	publicIOControls(t, ctx, manager, intent, "reopened")
	afterReopen, err := lease.Observe(ctx)
	if err != nil || afterReopen.Response.Observation.State != shim.StateTerminal || !reflect.DeepEqual(afterReopen.Response.Observation.Terminal, terminal.Response.Observation.Terminal) {
		t.Fatal("reopen replaced original terminal", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/after-reopen-observation.json", afterReopen)
	publicIOTerminalWaitAPI(t, ctx, h, "terminal")
	publicIOControls(t, ctx, manager, intent, "terminal")
	if err := lease.Close(); err != nil {
		t.Fatal("original observer close", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/original-observer-closed.json", map[string]any{"closed": true, "close_calls": lease.closeCalls, "observations": lease.count, "errors": []string{}})
	deleted, err := h.Client().DeleteContainer(ctx, "op-io-delete", "io-container")
	if err != nil {
		t.Fatal("public Delete", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/deleted.json", deleted)
	id := cgroupv2.IOControlIdentity{Device: intent.Cgroup.Device, Inode: intent.Cgroup.Inode, MountID: intent.Cgroup.MountID, UniqueMountID: intent.Cgroup.UniqueMountID, Mode: intent.Cgroup.Mode, UID: intent.Cgroup.UID, GID: intent.Cgroup.GID}
	present, err := manager.ObserveOriginalIO(ctx, domain.SandboxID("io-sandbox"), domain.AttemptID("io-attempt"), intent.BootID, id)
	if err != nil || present {
		t.Fatal("original cgroup remains or unknown", err)
	}
	writeRootfulM5WorkspaceJSON(t, publicIOEvidenceRoot+"/original-cgroup-absent.json", map[string]any{"boot_id": intent.BootID, "sandbox_id": intent.SandboxID, "attempt_id": intent.AttemptID, "identity": intent.Cgroup, "present": false, "error": ""})
	if _, err := h.Client().DeleteWorkspace(ctx, "op-io-delete-workspace", "io-workspace"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Client().StopSandbox(ctx, "op-io-stop-sandbox", "io-sandbox"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Client().DeleteSandbox(ctx, "op-io-delete-sandbox", "io-sandbox"); err != nil {
		t.Fatal(err)
	}
	assertRootfulCgroupsAbsent(t, manager, "io-sandbox", "io-attempt")
	finalRaw, err := publicIORead(h.config.statePath, 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(finalRaw)
	if err != nil {
		t.Fatal(err)
	}
	var operations []state.OperationRecord
	if err := strictjson.Decode(fields["operations"], &operations); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, operation := range operations {
		if string(operation.Operation.ID) == "op-io-create" {
			found = true
			if operation.IOIntent == nil || !reflect.DeepEqual(*operation.IOIntent, intent) {
				t.Fatal("Delete lost historical I/O intent")
			}
		}
	}
	if !found {
		t.Fatal("original create history missing")
	}
	writeRootfulM5WorkspaceBytes(t, publicIOEvidenceRoot+"/deleted-state.json", finalRaw)
	completed = true
}
