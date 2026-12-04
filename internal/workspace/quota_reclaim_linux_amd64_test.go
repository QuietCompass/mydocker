//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/lifecycle"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
)

// TestQuotaWorkspaceReclaimsWrittenData exercises a read/write holder, real
// files and an interrupted bounded walk. Retry must reauthenticate the same
// project and directory, preserve an outside symlink target, and retire once.
func TestQuotaWorkspaceReclaimsWrittenData(t *testing.T) {
	ctx := context.Background()
	f := newQuotaLifecycleFixture(t)
	q := f.sources
	request := sourceRequest(*f.begin.Workspace)
	pub, err := q.Prepare(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(t.TempDir(), "legacy")
	if err = os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	service, err := NewServiceWithQuotaSources(f.store, openWorkspaceTestStore(t, legacy), q)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Create(ctx, f.create); err != nil {
		t.Fatal(err)
	}
	s := q.sources[request.Owner]
	path := filepath.Join(f.root, s.parentName, "data")
	kernel := newAttachmentFixture(t)
	useQuotaAttachmentSource(t, kernel, pub.Source, request.Spec.SandboxID, path)
	holder, err := q.AcquireQuotaWorkspaceData(ctx, kernel.plan.Binding)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "sentinel")
	if err = os.WriteFile(outside, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	err = holder.WithData(ctx, func(data *os.File) error {
		if err := unix.Mkdirat(int(data.Fd()), "persisted", 0700); err != nil {
			return err
		}
		file, err := unix.Openat(int(data.Fd()), "persisted/output", unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
		if err != nil {
			return err
		}
		payload := os.NewFile(uintptr(file), "output")
		_, err = payload.WriteString("E wrote this payload")
		if err = errors.Join(err, payload.Close()); err != nil {
			return err
		}
		return unix.Symlinkat(outside, int(data.Fd()), "symlink")
	})
	if err != nil {
		t.Fatal("authorized write", err)
	}
	if raw, err := os.ReadFile(filepath.Join(path, "persisted", "output")); err != nil || string(raw) != "E wrote this payload" {
		t.Fatal("persistent data", err)
	}

	lease := releasedExecutorAttachment(t, kernel)
	if err = holder.CloseAfterReap(ctx, func(ctx context.Context, b ownership.WorkspaceAttachmentBinding) (ownership.WorkspaceAttachmentCleanupIntent, ownership.WorkspaceMountAbsenceProof, ownership.WorkspacePinAbsenceProof, error) {
		return *lease.Kernel.CleanupIntent, *lease.Kernel.MountAbsent, *lease.Kernel.PinAbsent, kernel.store.VerifyExecutorUnpin(ctx, kernel.pin, lease)
	}); err != nil {
		t.Fatal("original holder closure", err)
	}
	observed, err := holder.ObserveReturn(ctx, kernel.plan.Binding)
	if err != nil || observed.Pin != *lease.Kernel.PinAbsent || observed.Mount != *lease.Kernel.MountAbsent || observed.Intent != *lease.Kernel.CleanupIntent {
		t.Fatal("closed holder readback", err)
	}
	del, err := f.coordinator.BeginWorkspaceDelete(ctx, lifecycle.WorkspaceDeleteRequest{OperationID: "op-quota-nonempty-delete", WorkspaceID: request.WorkspaceID})
	if err != nil || del.DeleteAuthority == nil {
		t.Fatal("delete fence", err)
	}
	auth := *del.DeleteAuthority
	var fence QuotaSourceFence
	err = f.store.View(ctx, func(v state.Reader) error {
		w, err := v.GetWorkspace(request.WorkspaceID)
		if err != nil {
			return err
		}
		op, err := v.GetOperation(auth.DeleteOperationID)
		if err != nil {
			return err
		}
		fence, err = quotaSourceFence(v, w, op)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = q.RemoveQuotaSource(ctx, fence, auth); err == nil {
		t.Fatal("missing original lease accepted")
	}
	fence.Attachments = []state.WorkspaceAttachmentRecord{lease}
	originalSync := q.files.syncFile
	interrupt := errors.New("interrupted after completing the first nested directory")
	q.files.syncFile = func(file *os.File) error {
		if file.Name() == "persisted" {
			return interrupt
		}
		return originalSync(file)
	}
	if _, err = q.RemoveQuotaSource(ctx, fence, auth); !errors.Is(err, interrupt) || f.manager.retires != 0 {
		t.Fatal("partial walk", err)
	}
	q.files.syncFile = originalSync
	if _, err = os.Stat(filepath.Join(path, "persisted", "output")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("walk did not consume the nested payload", err)
	}
	if _, err = os.Stat(filepath.Join(path, "persisted")); err != nil {
		t.Fatal("did not stop before removing the nested directory", err)
	}
	inv, err := q.QuotaSourceInventory(ctx)
	if err != nil || len(inv.Entries) != 1 || inv.Entries[0].Observation.Presence != SourceCleanupPartial || inv.Entries[0].Cleanup == nil || *inv.Entries[0].Cleanup != auth {
		t.Fatal("partial inventory", err)
	}
	if _, err = q.Inspect(ctx, pub); err == nil {
		t.Fatal("partial deletion remained available to a new borrower")
	}
	f.manager.inspectErr = errors.New("kernel project observation unavailable")
	if _, err = q.RemoveQuotaSource(ctx, fence, auth); err == nil || f.manager.retires != 0 {
		t.Fatal("retry skipped project readback")
	}
	f.manager.inspectErr = nil
	if _, err = q.RemoveQuotaSource(ctx, fence, auth); err != nil || f.manager.retires != 1 {
		t.Fatal("same original retry", err)
	}
	if _, err = q.RemoveQuotaSource(ctx, fence, auth); err != nil || f.manager.retires != 1 {
		t.Fatal("fenced retirement replay", err)
	}
	if raw, err := os.ReadFile(outside); err != nil || string(raw) != "preserve" {
		t.Fatal("symlink target changed", err)
	}
	if _, err = os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("charged parent remains", err)
	}
	if err = q.manager.InspectRetired(ctx, s.retired); err != nil || s.retired.Retirement.FromState != storagequota.AllocationDirectoriesPrepared {
		t.Fatal("original retirement", err)
	}
}

// TestQuotaWorkspaceReturnsUnsealedPin checks the original holder and durable
// never-authorized proof for a pin obtained before any Workspace mount intent.
func TestQuotaWorkspaceReturnsUnsealedPin(t *testing.T) {
	ctx := context.Background()
	f := newQuotaLifecycleFixture(t)
	r := sourceRequest(*f.begin.Workspace)
	pub, err := f.sources.Prepare(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	s := f.sources.sources[r.Owner]
	k := newAttachmentFixture(t)
	useQuotaAttachmentSource(t, k, pub.Source, r.Spec.SandboxID, filepath.Join(f.root, s.parentName, "data"))
	intent, err := k.store.PlanPin(ctx, k.plan)
	if err != nil {
		t.Fatal(err)
	}
	k.pin = provider.WorkspacePinRequest{Plan: k.plan, Intent: intent}
	h, err := f.sources.AcquireQuotaWorkspaceData(ctx, k.plan.Binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.ObserveReturn(ctx, k.plan.Binding); err == nil {
		t.Fatal("live source holder appeared closed")
	}
	pin, err := k.store.EnsurePin(ctx, k.pin)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := k.cleanupRequest(&pin, nil, nil)
	k.quiet = true
	m, err := k.store.RemoveMount(ctx, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	p, err := k.store.RemovePin(ctx, provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: m})
	if err != nil {
		t.Fatal(err)
	}
	err = h.CloseAfterReap(ctx, func(context.Context, ownership.WorkspaceAttachmentBinding) (ownership.WorkspaceAttachmentCleanupIntent, ownership.WorkspaceMountAbsenceProof, ownership.WorkspacePinAbsenceProof, error) {
		return cleanup.Intent, m, p, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	closed, err := h.ObserveReturn(ctx, k.plan.Binding)
	if err != nil || closed.Intent != cleanup.Intent || closed.Mount != m || closed.Pin != p || m.Method != ownership.WorkspaceMountNeverAuthorized || closed.Intent.MountIntentSHA256 != "" {
		t.Fatal("original unsealed pin", err)
	}
}
