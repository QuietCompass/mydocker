//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"mydocker/internal/state"
	"reflect"

	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// ExecutorMountProjection returns the object behind the source owner's original
// detached tree after the fixed target, mount intent, ext4 source and complete
// physical pin have again been inspected. PID1 compares this to its own view.
func (s *AttachmentStore) ExecutorMountProjection(ctx context.Context, r provider.WorkspaceMountObservationRequest, expected ownership.Receipt) (object ownership.IOObjectIdentity, root string, resultErr error) {
	err := s.operate(ctx, func(host attachmentHost) error {
		actual, err := s.mountObservation(ctx, r, host, s.observePhase)
		if err != nil {
			return err
		}
		if actual.Receipt == nil || actual.Presence != provider.PresencePresent || !provider.SameWorkspaceKernelReceipt(*actual.Receipt, expected) {
			return errors.New("Workspace projection differs from original mount")
		}
		record, found, err := s.observePhase(r.Pin, "mount-prepared")
		if err != nil || !found || record.Tree == nil {
			return errors.Join(ErrUnknown, err)
		}
		source, err := s.sourceIdentity(ctx, r.Pin.Plan.Binding)
		if err != nil {
			return err
		}
		root, err = s.sourceMountRoot(r.Pin.Plan.Binding, source, host)
		if err != nil {
			return err
		}
		tree := *record.Tree
		object = ownership.IOObjectIdentity{Device: tree.Device, Inode: tree.Inode, MountID: tree.MountID, UniqueMountID: tree.UniqueMountID, UID: tree.UID, GID: tree.GID, Mode: tree.Mode}
		return object.Validate()
	})
	if err != nil {
		return ownership.IOObjectIdentity{}, "", err
	}
	return object, root, nil
}

// VerifyPinRoot checks the opened pin root, its protected name, boot, and
// containing mount namespace at the public Workspace capability boundary.
func (s *AttachmentStore) VerifyPinRoot(ctx context.Context) error {
	if s == nil {
		return ErrUnknown
	}
	return s.operate(ctx, func(attachmentHost) error { return nil })
}

// VerifyExecutorUnpin checks the already-closed original pin without unpinning,
// borrowing the source or recreating a namespace. Current physical pin absence
// and all three original cleanup records must agree with the same Store lease.
func (s *AttachmentStore) VerifyExecutorUnpin(ctx context.Context, pin provider.WorkspacePinRequest, lease state.WorkspaceAttachmentRecord) error {
	if s == nil || pin.Validate() != nil || lease.Validate() != nil || lease.State != state.WorkspaceLeaseReleased || lease.Source.SchemaVersion != 2 || lease.Binding() != pin.Plan.Binding || lease.Kernel == nil {
		return ErrConflict
	}
	k := lease.Kernel
	if k.PinIntent == nil || *k.PinIntent != pin.Intent || k.CleanupIntent == nil || k.MountAbsent == nil || k.PinAbsent == nil {
		return ErrConflict
	}
	return s.operate(ctx, func(host attachmentHost) error {
		if host.Boot != pin.Intent.BootID || host.Namespace != pin.Intent.HostMountNamespace || k.PinAbsent.PinRoot != s.identity.pathIdentity() || k.PinAbsent.ObservationBootID != host.Boot || k.MountAbsent.ObservationBootID != host.Boot {
			return ErrConflict
		}
		if err := s.checkPinIntent(pin, host); err != nil {
			return err
		}
		cleanup, present, err := s.readPhaseWithSync(pin, "cleanup", nil)
		if err != nil || !present || cleanup.Cleanup == nil || cleanup.Cleanup.Intent != *k.CleanupIntent || !reflect.DeepEqual(cleanup.Cleanup.Pin, pin) || !reflect.DeepEqual(cleanup.Cleanup.MountIntent, k.MountIntent) {
			return errors.Join(ErrUnknown, err)
		}
		mount, present, err := s.readPhaseWithSync(pin, "mount-absent", nil)
		if err != nil || !present || mount.Previous != cleanup.Checksum || !reflect.DeepEqual(mount.MountAbsent, k.MountAbsent) {
			return errors.Join(ErrUnknown, err)
		}
		closed, present, err := s.readPhaseWithSync(pin, "pin-absent", nil)
		if err != nil || !present || closed.Previous != mount.Checksum || !reflect.DeepEqual(closed.PinAbsent, k.PinAbsent) {
			return errors.Join(ErrUnknown, err)
		}
		if _, mounted, err := s.leafInventory(ctx, pin, host); err != nil || mounted {
			return errors.Join(ErrUnknown, err)
		}
		return s.verifyReleasedLeaf(pin, nil)
	})
}
