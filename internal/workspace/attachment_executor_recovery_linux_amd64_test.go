//go:build linux && amd64

package workspace

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// useQuotaAttachmentSource binds the ordinary mount fixture to the same v2
// data path and source authority as its real directory holder. Only kernel
// mount/namespace calls are modeled, and both mount root spellings must match.
func useQuotaAttachmentSource(t *testing.T, f *attachmentFixture, source ownership.WorkspaceSourceAuthority, sandbox domain.SandboxID, path string) {
	t.Helper()
	f.sourcePath = path
	f.plan.Binding.WorkspaceID = source.WorkspaceID
	f.plan.Binding.Source = source
	f.plan.Binding.SandboxID = sandbox
	for _, r := range []*ownership.Receipt{&f.plan.Init, &f.plan.MountNamespace, &f.plan.Cgroup} {
		r.Attributes["sandbox_id"] = string(sandbox)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st := fixtureStat(file)
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	f.ids[st.Ino] = attachmentIdentity{UUID: source.FilesystemUUID, Inode: source.Data.Inode, Generation: source.Data.Generation, Device: uint64(st.Dev), MountID: 1, UniqueMountID: 10000, Mode: unix.S_IFDIR | 0700, UID: source.UID, GID: source.GID, Magic: unix.EXT4_SUPER_MAGIC}
	f.reopen()
}

// releasedExecutorAttachment exercises the real phase journals through the
// ordinary kernel seam, then constructs the corresponding released daemon row.
func releasedExecutorAttachment(t *testing.T, f *attachmentFixture) state.WorkspaceAttachmentRecord {
	t.Helper()
	ctx := context.Background()
	intent, err := f.store.PlanPin(ctx, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	f.pin = provider.WorkspacePinRequest{Plan: f.plan, Intent: intent}
	pin, err := f.store.EnsurePin(ctx, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	mount := f.mountRequest(pin)
	attached, err := f.store.EnsureMount(ctx, mount)
	if err != nil {
		t.Fatal(err)
	}
	start := len(f.trace)
	tree, root, err := f.store.ExecutorMountProjection(ctx, mount.Observation(), attached)
	if err != nil || tree.Inode != f.plan.Binding.Source.Data.Inode || root != f.sourcePath {
		t.Fatal("attached original projection", err)
	}
	for _, action := range f.trace[start:] {
		if action == "sync" || action == "move" || action == "clone" || action == "unmount" {
			t.Fatal("attached projection changed the journal or mount", action)
		}
	}
	cleanup := f.cleanupRequest(&pin, &mount, &attached)
	f.quiet = true
	m, err := f.store.RemoveMount(ctx, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.store.RemovePin(ctx, provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: m})
	if err != nil {
		t.Fatal(err)
	}
	b := f.plan.Binding
	digest, _ := b.EvidenceDigest()
	mountDigest, _ := m.EvidenceDigest()
	pinDigest, _ := p.EvidenceDigest()
	lease := state.WorkspaceAttachmentRecord{
		SchemaVersion: state.SchemaVersionV1, Revision: 24, WorkspaceID: b.WorkspaceID, WorkspaceGeneration: b.WorkspaceGeneration, SandboxID: b.SandboxID, ContainerID: b.ContainerID, AttemptID: b.AttemptID,
		Owner: b.Owner, Fingerprint: b.Fingerprint, Source: b.Source, Mode: b.Mode, Target: b.Target, State: state.WorkspaceLeaseReleased, EffectsStarted: true, Pin: &pin, Mount: &attached,
		Kernel:  &state.WorkspaceAttachmentKernelJournal{SchemaVersion: 1, PinIntent: &intent, MountIntent: &mount.Intent, CleanupIntent: &cleanup.Intent, MountAbsent: &m, PinAbsent: &p},
		Release: &state.WorkspaceAttachmentReleaseProof{OperationID: cleanup.Intent.OperationID, BindingSHA256: digest, MountAbsentSHA256: mountDigest, PinAbsentSHA256: pinDigest},
	}
	if err = lease.Validate(); err != nil {
		t.Fatal("state fixture dropped release evidence", err)
	}
	return lease
}

// TestExecutorUnpinRecoveryRequiresRealAbsence verifies that completed original
// journals and a released lease still cannot hide a newly appeared pin entry.
func TestExecutorUnpinRecoveryRequiresRealAbsence(t *testing.T) {
	ctx := context.Background()
	f := newAttachmentFixture(t)
	source := f.plan.Binding.Source
	source.SchemaVersion = 2
	source.QuotaSHA256 = strings.Repeat("a", 64)
	previous := filepath.Dir(f.sourcePath)
	next := filepath.Join(filepath.Dir(previous), "quota-data-"+source.Owner.Token)
	if err := os.Rename(previous, next); err != nil {
		t.Fatal(err)
	}
	useQuotaAttachmentSource(t, f, source, f.plan.Binding.SandboxID, filepath.Join(next, "data"))
	lease := releasedExecutorAttachment(t, f)
	before := len(f.trace)
	if err := f.store.VerifyExecutorUnpin(ctx, f.pin, lease); err != nil {
		t.Fatal("original released lease", err)
	}
	for _, action := range f.trace[before:] {
		if action == "unmount" || action == "clone" || action == "move" || action == "sync" {
			t.Fatal("recovery mutated kernel or journal", action)
		}
	}
	if err := os.WriteFile(filepath.Join(f.pinRoot, f.pin.Intent.PinKey), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.store.VerifyExecutorUnpin(ctx, f.pin, lease); err == nil {
		t.Fatal("source receipt hid original pin pathname reappearance")
	}
}

// TestExecutorWorkspaceOriginalQuotaPin models a real journaled attachment
// with its separate live quota pin. A verified init release cannot authorize
// unmount under another lease or namespace. Each owner releases only its own mount.
func TestExecutorWorkspaceOriginalQuotaPin(t *testing.T) {
	ctx := context.Background()
	f := newAttachmentFixture(t)
	source := f.plan.Binding.Source
	source.SchemaVersion, source.QuotaSHA256 = 2, strings.Repeat("a", 64)
	previous := filepath.Dir(f.sourcePath)
	next := filepath.Join(filepath.Dir(previous), "quota-data-"+source.Owner.Token)
	if err := os.Rename(previous, next); err != nil {
		t.Fatal(err)
	}
	useQuotaAttachmentSource(t, f, source, f.plan.Binding.SandboxID, filepath.Join(next, "data"))
	intent, err := f.store.PlanPin(ctx, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	f.pin = provider.WorkspacePinRequest{Plan: f.plan, Intent: intent}
	quota := attachmentMount{ID: 329, Parent: 328, Device: f.ns.Device, Root: "mnt:[600]", Target: filepath.Join(f.dir, "quota", "namespace.pin"), Filesystem: "nsfs", Options: []string{"rw", "nosuid", "nodev", "noexec"}}
	parentRow := attachmentMount{ID: quota.Parent, Device: 90, Target: filepath.Dir(quota.Target), Filesystem: "ext4", Options: []string{"rw"}}
	rows := []attachmentMount{quota, parentRow}
	f.store.ops.host = func() (attachmentHost, error) {
		h, err := f.host()
		h.Mounts = append(h.Mounts, rows...)
		return h, err
	}
	quotaPeer := ExecutorPinPeer{Intent: intent, Path: quota.Target, ParentDevice: parentRow.Device, ParentMountID: quota.Parent, MountID: quota.ID, ReadOriginal: func() error { return nil }}
	scoped := WithExecutorQuotaPin(ctx, quotaPeer)
	if _, err := f.store.EnsurePin(scoped, f.pin); err == nil || f.pinMounted {
		t.Fatal("ordinary attachment store admitted external pin")
	}
	f.store.actorQuota = true
	if _, err := f.store.EnsurePin(ctx, f.pin); err == nil || f.pinMounted {
		t.Fatal("pin without its owner scope was accepted")
	}
	pin, err := f.store.EnsurePin(scoped, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := f.store.EnsurePin(scoped, f.pin)
	if err != nil || !provider.SameWorkspaceKernelReceipt(pin, replay) {
		t.Fatal("pin replay", err)
	}
	peer, err := f.store.ExecutorWorkspacePin(scoped, f.pin, pin)
	if err != nil {
		t.Fatal(err)
	}
	before := f.pinTree
	f.pinTree.UniqueMountID++
	if err := peer.ReadOriginal(); err == nil {
		t.Fatal("reused legacy mount ID passed physical read")
	}
	f.pinTree = before
	different := pin.Clone()
	different.EvidenceSHA256 = strings.Repeat("f", 64)
	if _, err = f.store.ExecutorWorkspacePin(scoped, f.pin, different); err == nil {
		t.Fatal("different receipt supplied a peer")
	}
	for _, point := range []string{"stack", "stack-parent", "third", "parent", "mount-id", "flags", "missing", "epoch", "descriptor"} {
		t.Run(point, func(t *testing.T) {
			p := quotaPeer
			row := quota
			rows = []attachmentMount{quota, parentRow}
			defer func() { rows = []attachmentMount{quota, parentRow} }()
			switch point {
			case "stack":
				row.Filesystem = "ext4"
				rows = append(rows, row)
			case "stack-parent":
				rows = append(rows, parentRow)
			case "third":
				row.Target += "-extra"
				rows = append(rows, row)
			case "parent":
				rows[0].Parent++
			case "mount-id":
				rows[0].ID++
			case "flags":
				rows[0].Options = []string{"rw", "nosuid", "nodev"}
			case "missing":
				rows = nil
			case "epoch":
				p.Intent.BootID = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
			case "descriptor":
				p.ReadOriginal = func() error { return ErrConflict }
			}
			if _, err := f.store.InspectPin(WithExecutorQuotaPin(ctx, p), f.pin); err == nil {
				t.Fatal("unverified peer passed")
			}
		})
	}
	mount := f.mountRequest(pin)
	attached, err := f.store.EnsureMount(scoped, mount)
	if err != nil {
		t.Fatal(err)
	}
	f.quiet = true
	cleanup := f.cleanupRequest(&pin, &mount, &attached)
	// The Executor engine may already own verified init absence. The mount
	// owner must still reject a changed lease or namespace before unmount.
	adopted, err := cleanup.Pin.Plan.Init.Adopt()
	if err != nil {
		t.Fatal(err)
	}
	absence := provider.CleanupObservation{Disposition: provider.CleanupRemoved, After: provider.ResourceObservation{Presence: provider.PresenceAbsent, Verified: true}}
	release, err := absence.Release(cleanup.Intent.OperationID, adopted)
	if err != nil {
		t.Fatal(err)
	}
	original, err := ownership.WorkspaceAcquisitionReceipt(release.Resource)
	if err != nil || !reflect.DeepEqual(original, cleanup.Pin.Plan.Init) {
		t.Fatal("unrelated test init release", err)
	}
	foreignLease := cleanup.Clone()
	foreignLease.Pin.Plan.Binding.Mode = domain.WorkspaceReadOnly
	if _, err := f.store.RemoveMount(scoped, foreignLease); err == nil || !f.mounted || !f.pinMounted {
		t.Fatal("released init authorized a changed lease")
	}
	foreignPeer := quotaPeer
	foreignPeer.Intent.TargetMountNamespace.Inode++
	if _, err := f.store.RemoveMount(WithExecutorQuotaPin(ctx, foreignPeer), cleanup); err == nil || !f.mounted || !f.pinMounted {
		t.Fatal("released init authorized a changed namespace peer")
	}
	gone, err := f.store.RemoveMount(scoped, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.RemovePin(scoped, provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: gone}); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || !reflect.DeepEqual(rows[0], quota) || f.pinMounted || f.mounted || peer.ReadOriginal() == nil {
		t.Fatal("Workspace inverse lacks its separate physical boundary")
	}
}
