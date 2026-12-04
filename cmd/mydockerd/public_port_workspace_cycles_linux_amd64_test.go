//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/slim"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
	"mydocker/internal/workspace"
	"mydocker/pkg/client"
)

const publicPortWorkspaceRounds = 4

// TestNativePublicPortWorkspaceCycles is a four-round guest-only allocation
// and retirement check. It creates no workload process and sends no packets.
func TestNativePublicPortWorkspaceCycles(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "port-workspace-cycles" {
		t.Skip("dedicated private control port and Workspace guest disabled")
	}
	runNativePublicExecutor(t, nil, "port-workspace-cycles")
}

type portWorkspaceSample struct {
	Stage           string `json:"stage"`
	Sandboxes       int    `json:"sandboxes"`
	Workspaces      int    `json:"workspaces"`
	Allocations     int    `json:"allocations"`
	Leases          int    `json:"leases"`
	ProjectsActive  int    `json:"projects_active"`
	ProjectsRetired int    `json:"projects_retired"`
	Operations      int    `json:"operations"`
	ProcessPID      int    `json:"process_pid"`
	FDs             int    `json:"fds"`
	RSSKiB          uint64 `json:"rss_kib"`
}

// checkPortWorkspaceSample separates live owners from terminal history and validates
// diagnostic samples without treating FD/RSS observations as fixed thresholds.
func checkPortWorkspaceSample(s portWorkspaceSample, live, retired int) error {
	if s.Sandboxes != live || s.Allocations != live || s.Workspaces != live || s.Leases != 0 || s.ProjectsActive != live || s.ProjectsRetired != retired ||
		s.ProcessPID <= 0 || s.FDs <= 0 || s.RSSKiB == 0 {
		return fmt.Errorf("unexpected original port/Workspace inventory at %s: %+v", s.Stage, s)
	}
	return nil
}

// capturePortWorkspaceSample reads the same open FileStore and actor. Each retired
// entry must retain its original delete fence and the actor rechecks its quota.
func capturePortWorkspaceSample(t *testing.T, ctx context.Context, b *publicBridgeControl, actor *slim.StorageActorClient, label string, live, retired int) workspace.SourceInventory {
	t.Helper()
	s := portWorkspaceSample{Stage: label, ProcessPID: os.Getpid()}
	if err := b.store.View(ctx, func(r state.Reader) error {
		sb, e := r.ListSandboxes()
		if e != nil {
			return e
		}
		ws, e := r.ListWorkspaces("")
		if e != nil {
			return e
		}
		a, e := r.ListNetworkAllocations()
		if e != nil {
			return e
		}
		leases, e := r.ListWorkspaceAttachments()
		if e != nil {
			return e
		}
		ops, e := r.ListOperations()
		if e != nil {
			return e
		}
		s.Sandboxes, s.Workspaces, s.Allocations, s.Leases, s.Operations = len(sb), len(ws), len(a), len(leases), len(ops)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	inv, err := actor.QuotaSourceInventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range inv.Entries {
		switch entry.Observation.Presence {
		case workspace.SourcePresent:
			if entry.Observation.Source == nil || entry.Cleanup != nil {
				t.Fatal("incomplete active project")
			}
			s.ProjectsActive++
		case workspace.SourceRemoved:
			if entry.Cleanup == nil || entry.Observation.Source != nil || entry.Request.Owner != entry.Cleanup.Owner {
				t.Fatal("incomplete project tombstone")
			}
			s.ProjectsRetired++
		default:
			t.Fatal("unexpected partial project", entry.Observation.Presence)
		}
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	s.FDs = len(fds)
	raw, err := publicIORead("/proc/self/status", 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			var unit string
			if _, err := fmt.Sscanf(l, "VmRSS: %d %s", &s.RSSKiB, &unit); err != nil || unit != "kB" {
				t.Fatal("invalid guest process VmRSS", err)
			}
			break
		}
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-sample.json", s)
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-actors.json", inv)
	if err := checkPortWorkspaceSample(s, live, retired); err != nil {
		t.Fatal(err)
	}
	return inv
}

// portWorkspaceProject reads the ext4 project record through the held quota
// filesystem FD only after an original publication authorized this specific ID.
func portWorkspaceProject(t *testing.T, root *os.File, publication workspace.QuotaSourcePublication, label string, retired bool) {
	t.Helper()
	project := publication.Quota.Reservation.ProjectID
	if publication.Quota.Validate() != nil || project < 50010 || project > 50025 {
		t.Fatal("unbound project read")
	}
	named, err := os.Stat(publicExecutorWorkspaceRoot)
	if err != nil {
		t.Fatal(err)
	}
	held, err := root.Stat()
	if err != nil || !os.SameFile(held, named) {
		t.Fatal("quota source directory changed", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(root.Fd()), &st); err != nil || uint64(st.Dev) != publication.Quota.Reservation.Epoch.Device || st.Ino != publication.Source.StorageRoot.Inode || publication.Source.FilesystemUUID != publication.Quota.Reservation.Root.FilesystemUUID {
		t.Fatal("project publication and original quota root differ", err)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(root.Fd()), &fs); err != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		t.Fatal("original filesystem is not ext4", err)
	}
	var words [9]uint64 // native amd64 if_dqblk: eight values, validity mask and zero padding
	_, _, errno := unix.Syscall6(unix.SYS_QUOTACTL_FD, root.Fd(), 0x80000702, uintptr(project), uintptr(unsafe.Pointer(&words[0])), 0, 0)
	runtime.KeepAlive(root)
	if errno != 0 {
		t.Fatal("get original ext4 project", errno)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-getquota.json", map[string]any{"project": project, "fields": words})
	if words[8] != 63 {
		t.Fatal("incomplete ext4 GETQUOTA", words)
	}
	if retired {
		if words != ([9]uint64{8: 63}) {
			t.Fatal("project still charged or limited", words)
		}
	} else if words[0] != 32768 || words[3] != 1024 || words[1] != 0 || words[4] != 0 || words[6] != 0 || words[7] != 0 {
		t.Fatal("active project differs from specified limits", words)
	}
}

// runPublicPortWorkspaceCycles reuses the same daemon, held project root and
// operator bridge. Each original has to close before the next Create starts.
func runPublicPortWorkspaceCycles(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, actor *slim.StorageActorClient, b *publicBridgeControl, stage func(string)) {
	t.Helper()
	root, err := os.Open(publicExecutorWorkspaceRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	capturePortWorkspaceSample(t, ctx, b, actor, "cycles-before", 0, 0)
	used := map[uint32]bool{}
	for round := 1; round <= publicPortWorkspaceRounds; round++ {
		label := fmt.Sprintf("cycle-%d", round)
		sb, ws := label+"-sandbox", label+"-workspace"
		api := h.Client()
		stage(label + "-sandbox-create")
		box, err := api.CreateSandbox(ctx, label+"-create-sandbox", v1.CreateSandboxRequest{SandboxID: sb, Spec: v1.SandboxSpec{Hostname: label, Network: publicBridgeIntent(), Resources: v1.Resources{Limits: v1.ResourceLimits{WorkspaceStorage: &v1.StorageLimits{AllocatedBytes: 32 << 20, Inodes: 1024}}}}})
		if err != nil || box.Sandbox.ID != sb {
			t.Fatal("public Sandbox Create", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-sandbox.json", box)
		stage(label + "-workspace-create")
		created, err := api.CreateWorkspace(ctx, label+"-create-workspace", sb, v1.CreateWorkspaceRequest{WorkspaceID: ws, Spec: v1.WorkspaceSpec{UID: 26000, GID: 26000}})
		if err != nil || created.Workspace.ID != ws || created.Workspace.SandboxID != sb || created.Workspace.Phase != "ready" || created.Workspace.Storage == nil || created.Workspace.Storage.AllocatedBytes != 32<<20 || created.Workspace.Storage.Inodes != 1024 {
			t.Fatal("public Workspace Create", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-workspace.json", created)
		state := captureRootfulM5WorkspaceState(t, h, executorEvidence, label+"-live")
		if len(state.Sandboxes) != 1 || len(state.Workspaces) != 1 || state.Workspaces[0].Source == nil || len(state.Pairs) != 0 || len(state.Leases) != 0 {
			t.Fatal("active stable source fixture inventory differs")
		}
		b.observeOriginals(t, ctx, box.Sandbox, state.Sandboxes, label+"-network-live")
		inv := capturePortWorkspaceSample(t, ctx, b, actor, label+"-live", 1, round-1)
		src := *state.Workspaces[0].Source
		if src.Validate() != nil || src.SchemaVersion != 2 || string(src.WorkspaceID) != ws || string(src.Owner.OperationID) != label+"-create-workspace" {
			t.Fatal("wrong Workspace source")
		}
		matched := false
		for _, entry := range inv.Entries {
			if entry.Observation.Presence == workspace.SourcePresent && *entry.Observation.Source == src && entry.Request.Owner == src.Owner {
				matched = true
			}
		}
		if !matched {
			t.Fatal("original actor does not hold the published Workspace")
		}
		history := filepath.Join(publicExecutorWorkspaceRoot, "quota-history-"+src.Owner.Token)
		raw, err := publicIORead(filepath.Join(history, "ready.json"), 64<<10)
		var pub workspace.QuotaSourcePublication
		if err != nil || strictjson.Decode(raw, &pub) != nil || pub.Source != src || pub.Quota.Validate() != nil || string(pub.Quota.Reservation.Intent.SandboxID) != sb || pub.Quota.Reservation.Intent.Policy.Scope != storagepolicy.WorkspaceData || used[pub.Quota.Reservation.ProjectID] {
			t.Fatal("unbound or reused project", err)
		}
		used[pub.Quota.Reservation.ProjectID] = true
		writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+label+"-ready.json", raw)
		portWorkspaceProject(t, root, pub, label+"-live", false)
		stage(label + "-workspace-delete")
		del, err := api.DeleteWorkspace(ctx, label+"-delete-workspace", ws)
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-workspace-deleted.json", del)
		if _, err := api.GetWorkspace(ctx, ws); client.CodeOf(err) != v1.CodeNotFound {
			t.Fatal("deleted Workspace remains public", err)
		}
		raw, err = publicIORead(filepath.Join(history, "retired.json"), 64<<10)
		var retirement storagequota.RetirementAuthority
		if err != nil || strictjson.Decode(raw, &retirement) != nil || retirement.Validate() != nil || retirement.Reservation != pub.Quota.Reservation || string(retirement.Retirement.Proof.CleanupOperationID) != label+"-delete-workspace" {
			t.Fatal("original project retirement missing", err)
		}
		writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+label+"-retired.json", raw)
		if _, err := os.Lstat(filepath.Join(publicExecutorWorkspaceRoot, "quota-data-"+src.Owner.Token)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("original data directory remains", err)
		}
		portWorkspaceProject(t, root, pub, label+"-retired", true)
		stage(label + "-sandbox-stop-delete")
		stopped, err := api.StopSandbox(ctx, label+"-stop-sandbox", sb)
		if err != nil || stopped.Sandbox.ID != sb || stopped.Sandbox.Status.Phase != "stopped" {
			t.Fatal("public Sandbox Stop", err)
		}
		readback, err := api.GetSandbox(ctx, sb)
		if err != nil || !reflect.DeepEqual(readback.Sandbox, stopped.Sandbox) {
			t.Fatal("public stopped Sandbox readback", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-stopped.json", stopped)
		delbox, err := api.DeleteSandbox(ctx, label+"-delete-sandbox", sb)
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-sandbox-deleted.json", delbox)
		if _, err := api.GetSandbox(ctx, sb); client.CodeOf(err) != v1.CodeNotFound {
			t.Fatal("deleted Sandbox remains public", err)
		}
		b.observeRetirement(t, ctx, h, sb, label+"-delete-sandbox", label+"-closed", label+"-network-closed")
		capturePortWorkspaceSample(t, ctx, b, actor, label+"-closed", 0, round)
	}
}

// TestPublicPortWorkspaceCycleInventory verifies that independently observed
// tombstones may accumulate but no live allocation or lease may cross a round.
func TestPublicPortWorkspaceCycleInventory(t *testing.T) {
	for i := 0; i <= publicPortWorkspaceRounds; i++ {
		closed := portWorkspaceSample{Stage: "closed", ProjectsRetired: i, Operations: 5 * i, FDs: 17 + i, RSSKiB: 8192 + uint64(i)*100, ProcessPID: 3}
		if err := checkPortWorkspaceSample(closed, 0, i); err != nil {
			t.Fatal(err)
		}
		open := closed
		open.Sandboxes, open.Workspaces, open.Allocations, open.ProjectsActive = 1, 1, 1, 1
		if err := checkPortWorkspaceSample(open, 1, i); err != nil {
			t.Fatal(err)
		}
		for _, change := range []func(*portWorkspaceSample){
			func(v *portWorkspaceSample) { v.Sandboxes++ }, func(v *portWorkspaceSample) { v.Workspaces++ },
			func(v *portWorkspaceSample) { v.Allocations++ }, func(v *portWorkspaceSample) { v.Leases++ },
			func(v *portWorkspaceSample) { v.ProjectsActive++ }, func(v *portWorkspaceSample) { v.ProjectsRetired++ },
		} {
			bad := closed
			change(&bad)
			if checkPortWorkspaceSample(bad, 0, i) == nil {
				t.Fatal("unexpected remaining resource accepted", bad)
			}
		}
	}
}
