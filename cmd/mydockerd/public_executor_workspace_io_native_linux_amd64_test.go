//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/slim"
	"mydocker/internal/state"
	"mydocker/internal/workspace"
)

const (
	publicExecutorWorkspaceRoot = "/m5q/held-workspaces"
	publicExecutorWorkspacePins = "/m5e/actor-workspace-pins"
	publicExecutorLegacyRoot    = "/m5e/legacy-workspaces"
	publicExecutorLegacyPins    = "/m5e/legacy-workspace-pins"
)

// TestNativePublicExecutorWorkspaceIO starts the approved E with its own
// four-axis limits and a real quota Workspace on a disposable two-disk guest.
func TestNativePublicExecutorWorkspaceIO(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "workspace-io" {
		t.Skip("dedicated dual-disk Workspace I/O scenario disabled")
	}
	runNativePublicExecutor(t, nil, "workspace-io")
}

// publicExecutorOperatorSubmounts records all submounts on both guest data
// disks. Any added runtime mount or changed operator mount fails teardown.
func publicExecutorOperatorSubmounts(t *testing.T) []rootfulM5WorkspaceMount {
	t.Helper()
	var result []rootfulM5WorkspaceMount
	for _, m := range parseRootfulM5WorkspaceMountInfo(t, readRootfulM5WorkspaceText(t, "/proc/self/mountinfo")) {
		if strings.HasPrefix(m.target, "/m5e/") || strings.HasPrefix(m.target, "/m5q/") {
			result = append(result, m)
		}
	}
	return result
}

// preparePublicExecutorWorkspacePins creates distinct operator-controlled pin
// roots for both providers. Their normal unmounts run after daemon/actor exit.
func preparePublicExecutorWorkspacePins(t *testing.T) []rootfulM5WorkspaceMount {
	t.Helper()
	return setupPublicExecutorWorkspacePins(t, false)
}

// setupPublicExecutorWorkspacePins creates both private operator pin roots. Only the
// two-boot fixture transfers their lifetime to the disposable guest's shutdown.
func setupPublicExecutorWorkspacePins(t *testing.T, retainUntilBoot bool) []rootfulM5WorkspaceMount {
	t.Helper()
	if len(publicExecutorOperatorSubmounts(t)) != 0 {
		t.Fatal("unexpected submount before Workspace setup")
	}
	if !retainUntilBoot {
		t.Cleanup(func() {
			if len(publicExecutorOperatorSubmounts(t)) != 0 {
				t.Error("guest mounts still present after both owners closed")
			}
		})
	}
	if err := os.Mkdir(publicExecutorLegacyRoot, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{publicExecutorWorkspacePins, publicExecutorLegacyPins} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
			t.Fatal(err)
		}
		if !retainUntilBoot {
			t.Cleanup(func() {
				if err := unix.Unmount(path, 0); err != nil {
					t.Error("retire operator pin root", path, err)
				}
			})
		}
		if err := unix.Mount("", path, "", unix.MS_PRIVATE, ""); err != nil {
			t.Fatal(err)
		}
	}
	return publicExecutorOperatorSubmounts(t)
}

// checkAttachedWorkspace joins the live pin, original namespace mount table,
// seventh physical source and signed lease at Created, Running and reconnect.
func (g *publicExecutorIOGuest) checkAttachedWorkspace(t *testing.T, ctx context.Context, actor *slim.StorageActorClient, snapshot rootfulM5WorkspaceSnapshot, plan ownership.IOIntent, label string) {
	t.Helper()
	l := snapshot.Leases[0]
	b := l.Binding()
	if l.Validate() != nil || l.State != state.WorkspaceLeaseAttached || l.WorkspaceID != publicExecutorWorkspaceID || l.Kernel == nil || l.Kernel.PinIntent == nil || l.Kernel.MountIntent == nil || snapshot.Workspaces[0].Source == nil || *snapshot.Workspaces[0].Source != b.Source || plan.ValidateActorWorkspaceBinding(&b) != nil {
		t.Fatal("original stable quota lease unavailable")
	}
	if g.lease != nil && !reflect.DeepEqual(*g.lease, l) {
		t.Fatal("Workspace lease changed across restart")
	}
	g.lease = &l
	p := l.Kernel.PinIntent
	original, err := os.OpenFile(filepath.Join(publicExecutorWorkspacePins, p.PinKey), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	target := isolation.MountNamespaceIdentity{Device: p.TargetMountNamespace.Device, Inode: p.TargetMountNamespace.Inode}
	var cgroup ownership.Receipt
	for _, r := range snapshot.Pairs[0].HostResources {
		if r.Kind == ownership.KindAttemptCgroup {
			cgroup = r
		}
	}
	prefix := filepath.Join(executorEvidence, label+"-workspace-")
	// Keep the sealed input and both kernel observations before any cross-view
	// comparison, including when the two legitimate observers report drift.
	writeRootfulM5WorkspaceBytes(t, prefix+"admitted-mountinfo", []byte(plan.MountInfo))
	defer func() {
		if err := original.Close(); err != nil {
			t.Error(err)
		}
	}()
	readOuter := func(stage string) ([]byte, isolation.BorrowedMountObservation) {
		t.Helper()
		var table []byte
		var observed isolation.BorrowedMountObservation
		err := isolation.RunBorrowedMountNamespaceSession(ctx, isolation.NewSystemOps(), int(original.Fd()), target, func(ctx context.Context, s *isolation.BorrowedMountSession) error {
			var err error
			observed, err = s.Observe(ctx)
			if err != nil {
				return err
			}
			table, err = s.ReadMountInfo(ctx)
			return err
		})
		if err != nil {
			t.Fatal("Workspace pin observer", stage, err)
		}
		writeRootfulM5WorkspaceBytes(t, prefix+stage+"-mountinfo", table)
		writeRootfulM5WorkspaceJSON(t, prefix+stage+"-identity.json", observed)
		return table, observed
	}
	outer, before := readOuter("borrowed-before")
	live, err := actor.ObserveWorkspaceIOMounts(ctx, provider.IOCgroupRequest{Intent: plan, Cgroup: cgroup})
	if err != nil {
		t.Fatal("original PID1 Workspace I/O mount observer", err)
	}
	raw := []byte(live.PID1)
	writeRootfulM5WorkspaceBytes(t, prefix+"mountinfo", raw)
	writeRootfulM5WorkspaceJSON(t, prefix+"observation.json", live)
	other, after := readOuter("borrowed-after")
	root := isolation.MountRootIdentity{Device: plan.Root.Device, Inode: plan.Root.Inode, MountID: plan.Root.MountID}
	if before.Namespace != target || after.Namespace != target || before.Root != root || after.Root != root || plan.MountNamespace != p.TargetMountNamespace || plan.HostMountNamespace != p.HostMountNamespace || plan.BootID != p.BootID || !bytes.Equal(outer, other) || live.PID1 != plan.MountInfo || publicIOHash(raw) != plan.MountInfoSHA256 {
		t.Fatal("live Workspace root, namespace, mount tables or original I/O admission changed")
	}
	if err := live.VerifyBorrowed(outer); err != nil {
		t.Fatal(err)
	}
	m := rootfulM5WorkspaceMountAt(t, parseRootfulM5WorkspaceMountInfo(t, string(raw)), "/workspace")
	if m.parent != l.Kernel.MountIntent.Root.MountID || m.fs != "ext4" || m.device != g.quota.Directory.Device || !rootfulM5WorkspaceHas(m.options, "rw") || !rootfulM5WorkspaceHas(m.options, "nodev") || !rootfulM5WorkspaceHas(m.options, "nosuid") || len(m.optional) != 0 {
		t.Fatal("unexpected live Workspace mount")
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, label+"-workspace-lease.json"), l)
	if label != "created" {
		g.checkWorkspaceFile(t, label)
	}
}

// checkWorkspaceFile compares the E's fresh public incarnation to the file it
// wrote and read back from /workspace, through the independent original source.
func (g *publicExecutorIOGuest) checkWorkspaceFile(t *testing.T, label string) {
	t.Helper()
	checkPublicWorkspaceMarker(t, label, g.lease.Source, g.quota.Directory.Device)
}

// checkPublicWorkspaceMarker compares the original source and child-owned marker to the
// same public readiness incarnation without granting attachment or cleanup authority.
func checkPublicWorkspaceMarker(t *testing.T, label string, src ownership.WorkspaceSourceAuthority, device uint64) {
	t.Helper()
	raw, err := publicIORead(executorEvidence+"/application-ready.json", 16<<10)
	if err != nil || verifyPublicExecutorReady(raw) != nil {
		t.Fatal("original E readiness", err)
	}
	var ready struct{ Owner struct{ Incarnation string } }
	if err := json.Unmarshal(raw, &ready); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(publicExecutorWorkspaceRoot, "quota-data-"+src.Owner.Token, "data")
	parent := readRootfulM5WorkspaceIdentity(t, dir)
	if parent.Device != device || parent.Inode != src.Data.Inode || parent.UID != src.UID || parent.GID != src.GID {
		t.Fatal("Workspace data directory differs")
	}
	path := filepath.Join(dir, "executor-io-readback")
	file := readRootfulM5WorkspaceIdentity(t, path)
	got, err := publicIORead(path, 512)
	if err != nil || string(got) != "public Workspace I/O "+ready.Owner.Incarnation+"\n" || file.Device != parent.Device || file.MountID != parent.MountID || file.Mode != unix.S_IFREG|0600 || file.UID != src.UID || file.GID != src.GID {
		t.Fatal("Workspace E file lost", err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, label+"-workspace-file.json"), map[string]any{"file": file, "source": src, "bytes": len(got), "sha256": publicIOHash(got), "incarnation": ready.Owner.Incarnation})
}

// retireWorkspace requires the original inverse proof and retained contents
// before public delete, then checks physical source absence and its retirement.
func (g *publicExecutorIOGuest) retireWorkspace(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, actor *slim.StorageActorClient) {
	t.Helper()
	s := captureRootfulM5WorkspaceState(t, h, executorEvidence, "workspace-detached")
	if len(s.Leases) != 1 || g.lease == nil {
		t.Fatal("original released lease missing")
	}
	l := s.Leases[0]
	if l.Validate() != nil || l.State != state.WorkspaceLeaseReleased || l.Binding() != g.lease.Binding() || l.Kernel == nil || l.Kernel.MountAbsent == nil || l.Kernel.PinAbsent == nil || l.Release == nil || l.Release.OperationID != "op-smoke-delete" {
		t.Fatal("unproved Workspace release")
	}
	g.released = &l
	key := l.Kernel.PinIntent.PinKey
	if _, err := os.Lstat(filepath.Join(publicExecutorWorkspacePins, key)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Workspace namespace pin remains", err)
	}
	g.checkWorkspaceFile(t, "workspace-detached")
	if _, err := h.Client().DeleteWorkspace(ctx, "op-smoke-workspace-delete", publicExecutorWorkspaceID); err != nil {
		t.Fatal(err)
	}
	observed, err := actor.QuotaSourceInventory(ctx)
	if err != nil || len(observed.Entries) != 1 || observed.Entries[0].Observation.Presence != workspace.SourceRemoved || observed.Entries[0].Cleanup == nil || observed.Entries[0].Cleanup.DeleteOperationID != "op-smoke-workspace-delete" {
		t.Fatal("Workspace quota not retired", err)
	}
	if _, err := os.Lstat(filepath.Join(publicExecutorWorkspaceRoot, "quota-data-"+l.Source.Owner.Token)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("source remains after public delete", err)
	}
	history := filepath.Join(publicExecutorWorkspaceRoot, "quota-history-"+l.Source.Owner.Token, "retired.json")
	raw, err := publicIORead(history, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/workspace-retired.json", raw)
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/workspace-released.json", l)
}

// releasedWorkspaceMatches requires either empty fixture history or the exact
// previously inspected released lease after reopening an empty public Sandbox set.
func (g *publicExecutorIOGuest) releasedWorkspaceMatches(leases []state.WorkspaceAttachmentRecord) bool {
	if !g.attached {
		return len(leases) == 0
	}
	return g.released != nil && len(leases) == 1 && reflect.DeepEqual(leases[0], *g.released)
}
