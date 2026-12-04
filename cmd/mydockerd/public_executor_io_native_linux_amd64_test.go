//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/slim"
	"mydocker/internal/state"
)

// publicExecutorIOGuest retains independent disk provenance for the fixture.
// The public Create must resolve every source back to these same two disks.
type publicExecutorIOGuest struct {
	plain, quota iobinding.SourceIdentity
	intent       *ownership.IOIntent
	attached     bool
	lease        *state.WorkspaceAttachmentRecord
	released     *state.WorkspaceAttachmentRecord
}

// TestNativePublicExecutorIO exercises a benign external E on a fresh,
// opt-in disposable guest. No source device is formatted by this test.
func TestNativePublicExecutorIO(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "io" {
		t.Skip("two-disk public Executor I/O scenario disabled")
	}
	runNativePublicExecutor(t, nil, "io")
}

// preparePublicExecutorIO proves both actual partitions map to distinct whole
// disks before any actor acquisition, then stages the identical static shim
// on the plain ext4 partition so there are exactly two chargeable disks.
func preparePublicExecutorIO(t *testing.T, ctx context.Context, g publicExecutorGuest, env *rootfulTestEnvironment) *publicExecutorIOGuest {
	t.Helper()
	plain, err := iobinding.OpenPrivateRoot("/m5e")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := plain.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	quota, err := iobinding.OpenPrivateRoot("/m5q")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := quota.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	lease, err := iobinding.Capture(ctx, []iobinding.Source{{ID: "plain", File: plain}, {ID: "quota", File: quota}})
	if err != nil {
		t.Fatal("capture original guest disks", err)
	}
	defer func() {
		if err := lease.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	inventory := lease.Inventory()
	if inventory.BootID != g.BootID || len(inventory.Sources) != 2 {
		t.Fatal("wrong I/O preflight epoch or count")
	}
	a, b := inventory.Sources[0], inventory.Sources[1]
	if a.ID != "plain" || b.ID != "quota" || a.Disk.Device == b.Disk.Device || a.Disk.SysfsPath == b.Disk.SysfsPath || a.Directory.FilesystemUUID == b.Directory.FilesystemUUID || a.Directory.Device == b.Directory.Device {
		t.Fatal("I/O needs two ext4 partitions on different original guest disks")
	}
	for _, entry := range []struct {
		s      iobinding.SourceIdentity
		device string
	}{{a, g.Plain}, {b, g.Quota}} {
		d := entry.s.Directory.Device
		partition := cgroupv2.IODevice{Major: unix.Major(d), Minor: unix.Minor(d)}
		if fmt.Sprintf("%d:%d", partition.Major, partition.Minor) != entry.device || partition == entry.s.Disk.Device {
			t.Fatal("I/O guest source is not the preflight partition", entry.s.ID)
		}
	}
	if err := lease.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/io-disks.json", inventory)
	binary := publicIOAsset(t, env.Shim, g.ShimSHA256)
	dir := "/m5e/shim"
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "mydocker-shim")
	if err := stagePublicExecutorIOShim(path, binary); err != nil {
		t.Fatal("stage original static shim", err)
	}
	publicIOAsset(t, path, g.ShimSHA256)
	env.Shim = path
	return &publicExecutorIOGuest{plain: a, quota: b}
}

// stagePublicExecutorIOShim publishes the checked binary on the guest data disk.
// The fresh file stays private while being written. The final mode is applied
// on that same descriptor so a restrictive operator umask cannot remove other-execute.
func stagePublicExecutorIOShim(path string, binary []byte) (result error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if _, err := file.Write(binary); err != nil {
		return err
	}
	if err := file.Chmod(0555); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Mode() != 0555 || info.Size() != int64(len(binary)) {
		return errors.New("staged static shim has unexpected mode or size")
	}
	return nil
}

// TestPublicExecutorIOStagedShim verifies the projection has the execute bits
// required by the final PID1 check, and that a retry cannot replace the original.
func TestPublicExecutorIOStagedShim(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mydocker-shim")
	if err := stagePublicExecutorIOShim(path, []byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := stagePublicExecutorIOShim(path, []byte("replacement")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second stage error = %v, want existing file", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original" || info.Mode() != 0555 {
		t.Fatalf("original shim mode = %v, data = %q, err = %v", info.Mode(), data, err)
	}
}

// policy selects the exact four-axis controller values verified independently
// from raw io.max and memory.swap.* under the retained original cgroup FD.
func (*publicExecutorIOGuest) policy() *v1.IOPolicy {
	return &v1.IOPolicy{Profile: "managed-oci-io-v1", ReadBytesPerSecond: v1.IOScalar{Value: 1 << 20}, WriteBytesPerSecond: v1.IOScalar{Value: 1 << 20}, ReadIOPS: v1.IOScalar{Value: 64}, WriteIOPS: v1.IOScalar{Value: 64}}
}

// checkIntent verifies the signed actor plan, final adopted receipt and the
// data/whole-disk mappings of all six or seven sources against the guest preflight. It
// independently reads the actual controls on every side of startup and reopen.
func (g *publicExecutorIOGuest) checkIntent(t *testing.T, ctx context.Context, manager *cgroupv2.Manager, actor *slim.StorageActorClient, snapshot rootfulM5WorkspaceSnapshot, guest publicExecutorGuest, label string) {
	t.Helper()
	count := 0
	if g.attached {
		count = 1
	}
	if len(snapshot.Pairs) != 1 || len(snapshot.Workspaces) != count || len(snapshot.Leases) != count {
		t.Fatal("unexpected public Executor I/O inventory")
	}
	pair := snapshot.Pairs[0]
	plan := pair.IOIntent
	if plan == nil || plan.Validate() != nil || plan.SchemaVersion != 3 || plan.Actor == nil || plan.BootID != guest.BootID || len(plan.Sources) != 6+count || (plan.WorkspaceBindingSHA256 != "") != g.attached || len(pair.HostResources) != 12 || !pair.HostResources[11].Adopted || provider.ValidateIOAdmissionReceipt(pair.HostResources[11], *plan) != nil {
		t.Fatal("unproved public Executor I/O intent or adoption")
	}
	if g.intent != nil && !reflect.DeepEqual(g.intent, plan) {
		t.Fatal("I/O original plan changed across lifecycle")
	}
	for _, s := range plan.Sources {
		expected := g.plain
		switch s.Role {
		case "upper", "work", "workspace":
			expected = g.quota
		case "lower", "executor", "spool", "runtime":
		default:
			t.Fatal("unexpected I/O source", s.Role)
		}
		if s.FilesystemUUID != expected.Directory.FilesystemUUID || s.Object.Device != expected.Directory.Device || s.DiskMajor != expected.Disk.Device.Major || s.DiskMinor != expected.Disk.Device.Minor || s.DiskSequence != expected.Disk.DiskSequence || s.SysfsPath != expected.Disk.SysfsPath || s.SysfsDevice != expected.Disk.SysfsDevice || s.SysfsInode != expected.Disk.SysfsInode {
			t.Fatal("I/O source did not resolve to original guest disk", s.Role)
		}
	}
	original := plan.Clone()
	g.intent = &original
	writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, label+"-io-intent.json"), plan)
	publicIOControlsAt(t, ctx, manager, *plan, executorEvidence, label)
	if g.attached {
		g.checkAttachedWorkspace(t, ctx, actor, snapshot, *plan, label)
	}
}

// reopenPublicExecutorIO drops the daemon's original Store and client before
// reopening its configured UDS against the same live actor and state file.
func reopenPublicExecutorIO(t *testing.T, ctx context.Context, h *rootfulDaemonHarness) {
	t.Helper()
	if err := h.Stop(ctx); err != nil {
		t.Fatal("close public daemon before recovery", err)
	}
	if err := h.Start(ctx); err != nil {
		t.Fatal("reopen public daemon with original actor", err)
	}
}

// checkAbsent requires a current observation of the original cgroup after
// normal removal and again after recovery of the retired immutable I/O history.
func (g *publicExecutorIOGuest) checkAbsent(t *testing.T, ctx context.Context, actor *slim.StorageActorClient, cgroup ownership.Receipt, label string) {
	t.Helper()
	if g.intent == nil || cgroup.Kind != ownership.KindAttemptCgroup {
		t.Fatal("missing I/O cleanup originals")
	}
	got, err := actor.ObserveIOCgroup(ctx, provider.IOCgroupRequest{Intent: g.intent.Clone(), Cgroup: cgroup})
	if err != nil || got.Validate() != nil || !got.Verified || got.Presence != provider.PresenceAbsent {
		t.Fatal("original I/O group survives removal", got, err)
	}
	writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, label+"-io-cgroup.json"), got)
}
