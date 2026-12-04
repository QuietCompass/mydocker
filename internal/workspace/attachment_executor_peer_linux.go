//go:build linux

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// ExecutorPinPeer describes the other original private pin of a single live
// actor attachment. The reader reopens only its owner's protected root/leaf and
// checks the original inode and both kernel mount IDs. It grants no mutation.
type ExecutorPinPeer struct {
	Intent                               ownership.WorkspacePinIntent
	Path                                 string
	ParentDevice, ParentMountID, MountID uint64
	ReadOriginal                         func() error
}

type executorQuotaPinKey struct{}

// WithExecutorQuotaPin scopes the actor's original quota pin to its own Workspace
// operation. Ordinary attachments and observations after retirement have no peer.
func WithExecutorQuotaPin(ctx context.Context, peer ExecutorPinPeer) context.Context {
	return context.WithValue(ctx, executorQuotaPinKey{}, peer)
}

// VerifyParent checks the single private ext4 controller row covering the
// named original root; both the name and retained root FD are checked by VerifyRow.
func (p ExecutorPinPeer) VerifyParent(id, device uint64, filesystem string, optional, options []string) error {
	if id != p.ParentMountID || device == 0 || device != p.ParentDevice || filesystem != "ext4" || len(optional) != 0 || !attachmentHas(options, "rw") || attachmentHas(options, "ro") {
		return ErrConflict
	}
	return nil
}

// VerifyRow compares the actual mount and epoch with the original attachment;
// the caller also requires exactly one row at this path in the complete inventory.
func (p ExecutorPinPeer) VerifyRow(boot string, host, namespace ownership.WorkspaceNamespaceIdentity, id, parent, device uint64, root, target, filesystem string, options, optional []string) error {
	if p.Intent.Validate() != nil || boot != p.Intent.BootID || host != p.Intent.HostMountNamespace || namespace != p.Intent.TargetMountNamespace || p.ParentMountID == 0 || p.MountID == 0 || parent != p.ParentMountID || id != p.MountID || parent == id || device != namespace.Device || target != p.Path || !filepath.IsAbs(target) || filepath.Clean(target) != target || root != "mnt:["+strconv.FormatUint(namespace.Inode, 10)+"]" || filesystem != "nsfs" || len(optional) != 0 || p.ReadOriginal == nil {
		return ErrConflict
	}
	if !attachmentHas(options, "rw") || attachmentHas(options, "ro") || !attachmentHas(options, "nosuid") || !attachmentHas(options, "nodev") || !attachmentHas(options, "noexec") {
		return ErrConflict
	}
	return p.ReadOriginal()
}

// ReadExecutorPinFiles checks both the held and no-follow named root and the
// leaf beneath that held root against the producing owner's complete identities.
// The owner's identity reader includes the regular and unique mount IDs.
func ReadExecutorPinFiles[T comparable](held *os.File, namedRoot, leaf func() (*os.File, error), read func(*os.File) (T, error), root, tree T) (resultErr error) {
	if held == nil {
		return ErrUnknown
	}
	check := func(file *os.File, expected T) error {
		actual, err := read(file)
		if err != nil || actual != expected {
			return errors.Join(ErrConflict, err)
		}
		return nil
	}
	if err := check(held, root); err != nil {
		return err
	}
	named, err := namedRoot()
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	if err := check(named, root); err != nil {
		return err
	}
	file, err := leaf()
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	return check(file, tree)
}

// ExecutorWorkspacePin returns a read-only peer only after the retained pin's
// complete publication chain matches the original actor receipt. Its readback
// never enters the peer owner's inventory or reacquires an attachment lock.
func (s *AttachmentStore) ExecutorWorkspacePin(ctx context.Context, pin provider.WorkspacePinRequest, receipt ownership.Receipt) (peer ExecutorPinPeer, resultErr error) {
	resultErr = s.operate(ctx, func(host attachmentHost) error {
		quota, scoped := ctx.Value(executorQuotaPinKey{}).(ExecutorPinPeer)
		if !s.actorQuota || !scoped || quota.Intent != pin.Intent || pin.Plan.Binding.Source.SchemaVersion != 2 {
			return ErrConflict
		}
		if err := s.checkPinIntent(pin, host); err != nil {
			return err
		}
		observation, err := s.pinObservation(ctx, pin, host, s.observePhase)
		if err != nil || observation.Presence != provider.PresencePresent || observation.Receipt == nil || !provider.SameWorkspaceKernelReceipt(*observation.Receipt, receipt) {
			return errors.Join(ErrConflict, err)
		}
		record, ok, err := s.observePhase(pin, "pin")
		if err != nil || !ok || record.Receipt == nil || !provider.SameWorkspaceKernelReceipt(*record.Receipt, receipt) {
			return errors.Join(ErrConflict, err)
		}
		birth, ok, err := s.observePhase(pin, "pin-prepared")
		if err != nil || !ok || birth.Tree == nil || birth.Checksum != record.Previous {
			return errors.Join(ErrConflict, err)
		}
		root, tree := s.identity, *birth.Tree
		peer = ExecutorPinPeer{Intent: pin.Intent, Path: filepath.Join(s.config.PinRoot, pin.Intent.PinKey), ParentDevice: root.Device, ParentMountID: root.MountID, MountID: tree.MountID,
			ReadOriginal: func() error {
				return ReadExecutorPinFiles(s.root, func() (*os.File, error) { return openAbsoluteDirectory(s.config.PinRoot) }, func() (*os.File, error) { return s.openLeaf(pin) }, s.ops.identity, root, tree)
			}}
		return peer.ReadOriginal()
	})
	if resultErr != nil {
		return ExecutorPinPeer{}, resultErr
	}
	return peer, nil
}
