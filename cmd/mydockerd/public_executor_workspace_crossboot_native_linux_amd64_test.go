//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"encoding/json"
	"errors"
	"mydocker/internal/isolation"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"mydocker/internal/slim"
	"mydocker/internal/state"
	"mydocker/internal/workspace"
)

// publicExecutorCrossBootMode limits actor ownership handoff to the two explicit first-boot cases.
func publicExecutorCrossBootMode(mode string) bool {
	return mode == "crossboot-before" || mode == "workspace-crossboot-before"
}

// TestNativePublicExecutorWorkspaceCrossBootBefore leaves one verified OCI Attempt and
// its attached RW Workspace with the original guest supervisor for two-boot acceptance.
func TestNativePublicExecutorWorkspaceCrossBootBefore(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "workspace-crossboot-before" {
		t.Skip("dedicated active Workspace two-boot guest required")
	}
	runNativePublicExecutor(t, nil, "workspace-crossboot-before")
}

// captureActiveWorkspaceBoot verifies the same source through durable state, the live actor,
// the borrowed mount and the child-owned marker. The caller retains every authority for reboot.
func captureActiveWorkspaceBoot(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, actor *slim.StorageActorClient) {
	t.Helper()
	snapshot := captureRootfulM5WorkspaceState(t, h, executorEvidence, "workspace-running")
	if len(snapshot.Pairs) != 1 || len(snapshot.Pairs[0].HostResources) != 11 || len(snapshot.Workspaces) != 1 || len(snapshot.Leases) != 1 {
		t.Fatal("expected one Running Attempt with eleven originals and exactly one attached Workspace")
	}
	lease := snapshot.Leases[0]
	if lease.Validate() != nil || lease.State != state.WorkspaceLeaseAttached || lease.Mode != "rw" || lease.Target != "/workspace" || lease.WorkspaceID != publicExecutorWorkspaceID || lease.AttemptID != "smoke-attempt" || lease.ContainerID != "smoke-container" || lease.SandboxID != "smoke-sandbox" || lease.Owner.OperationID != "op-smoke-create" || lease.Source.Owner.OperationID != "op-smoke-workspace" || lease.Source.SchemaVersion != 2 || snapshot.Workspaces[0].Source == nil || *snapshot.Workspaces[0].Source != lease.Source || lease.Release != nil || lease.Pin == nil || lease.Mount == nil || lease.Kernel == nil || lease.Kernel.PinIntent == nil || lease.Kernel.MountIntent == nil {
		t.Fatal("active Workspace original attachment differs")
	}
	inv, err := actor.QuotaSourceInventory(ctx)
	if err != nil || len(inv.Entries) != 1 || inv.Entries[0].Observation.Presence != workspace.SourcePresent || inv.Entries[0].Observation.Source == nil || *inv.Entries[0].Observation.Source != lease.Source || inv.Entries[0].Cleanup != nil {
		t.Fatal("original actor quota source unavailable", err)
	}
	hist := filepath.Join(publicExecutorWorkspaceRoot, "quota-history-"+lease.Source.Owner.Token)
	var publication workspace.QuotaSourcePublication
	readRetryWorkspaceRecord(t, hist, "ready.json", "crossboot-workspace-ready", &publication)
	if publication.Source != lease.Source || publication.Quota.Validate() != nil || publication.Quota.Reservation.Intent.SandboxID != string(lease.SandboxID) || publication.Quota.Reservation.Intent.AttemptID != "" {
		t.Fatal("original Workspace project differs")
	}
	observeRetryWorkspaceMount(t, ctx, retryWorkspaceRole{label: "crossboot-workspace", mode: "rw"}, lease)
	checkPublicWorkspaceMarker(t, "crossboot", lease.Source, readRootfulM5WorkspaceIdentity(t, "/m5q").Device)
}

// TestNativePublicExecutorWorkspaceCrossBootHandles asks the production identity verifier
// about the four first-boot originals. It obtains no actionable handle and requests no mutation.
func TestNativePublicExecutorWorkspaceCrossBootHandles(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "workspace-crossboot-after" {
		t.Skip("dedicated second-boot Workspace guest required")
	}
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_NATIVE") != "disposable-kvm-public-executor-v1" || os.Geteuid() != 0 {
		t.Fatal("missing disposable guest opt-in")
	}
	const evidence = "/opt/m5-public-executor/evidence"
	const file = evidence + "/crossboot-before.json"
	if err := errors.Join(requireNoSymlinkTraversal(file, "original guest handoff"), requireRootOwnedRegular(file, false)); err != nil {
		t.Fatal(err)
	}
	raw, err := publicIORead(file, 1<<20)
	if err != nil || publicIOHash(raw) != os.Getenv("MYDOCKER_CROSSBOOT_PROOF_SHA256") {
		t.Fatal("original guest handoff digest", err)
	}
	var proof struct {
		UUID string
		Boot string
		Live map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &proof); err != nil {
		t.Fatal(err)
	}
	readID := func(path string) string {
		value, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(value))
	}
	boot := readID("/proc/sys/kernel/random/boot_id")
	if readID("/sys/class/dmi/id/sys_vendor") != "QEMU" || !strings.Contains(strings.ToLower(readID("/sys/class/dmi/id/product_name")), "q35") || strings.ToLower(readID("/sys/class/dmi/id/product_uuid")) != proof.UUID || boot == proof.Boot || boot != os.Getenv("MYDOCKER_CROSSBOOT_BOOT_ID") {
		t.Fatal("expected the original VM on its second boot")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ops := isolation.NewSystemOps()
	rejected := map[string]string{}
	seen := map[int]bool{}
	for _, role := range []string{"actor", "keeper", "init", "application"} {
		var p struct {
			PID        int
			BootID     string `json:"boot_id"`
			Start      uint64 `json:"start_ticks"`
			Cgroup     string
			Executable string
		}
		if err := json.Unmarshal(proof.Live[role], &p); err != nil {
			t.Fatal(err)
		}
		original := isolation.ProcessEvidence{PID: p.PID, BootID: p.BootID, StartTime: p.Start, CgroupPath: p.Cgroup, Executable: p.Executable}
		if original.Validate() != nil || p.PID <= 1 || seen[p.PID] || p.BootID != proof.Boot {
			t.Fatal("invalid first-boot identity", role)
		}
		seen[p.PID] = true
		present, err := isolation.ProcessEvidencePresent(ctx, ops, original)
		if err != nil || present {
			t.Fatal("old process present or ambiguous", role, err)
		}
		handle, err := isolation.RestoreProcessHandle(ctx, ops, original)
		if handle != nil {
			_ = handle.Close()
			t.Fatal("old process handle granted", role)
		}
		if !errors.Is(err, syscall.ESRCH) && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, isolation.ErrUnsafeIdentity) {
			t.Fatal("unexpected handle verification failure", role, err)
		}
		rejected[role] = err.Error()
	}
	writeRootfulM5WorkspaceJSON(t, evidence+"/crossboot-handle-rejections.json", map[string]any{"boot_id": boot, "boot_before": proof.Boot, "vm_uuid": proof.UUID, "proof_sha256": publicIOHash(raw), "rejected": rejected})
}
