//go:build linux

package workspace

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// workspaceTarget opens the one fixed directory without symlinks; independent root and target identities remain mandatory.
func workspaceTarget(root int) (*os.File, error) {
	fd, err := unix.Openat(root, "workspace", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/workspace"), nil
}

// sourceMountRoot derives the kernel root spelling only from the operator source root and original Workspace owner.
func (s *AttachmentStore) sourceMountRoot(binding ownership.WorkspaceAttachmentBinding, source attachmentIdentity, host attachmentHost) (string, error) {
	parent := "object-" + binding.Source.Owner.Token
	if binding.Source.SchemaVersion == 2 {
		parent = "quota-data-" + binding.Source.Owner.Token
	}
	path := filepath.Join(s.config.Sources.path, parent, "data")
	var covering *attachmentMount
	for i := range host.Mounts {
		m := &host.Mounts[i]
		if attachmentUnder(m.Target, path) {
			return "", errors.New("workspace source contains an undeclared mount")
		}
		if m.ID == source.MountID {
			covering = m
		}
	}
	if covering == nil || covering.Filesystem != "ext4" || covering.Device != source.Device || !attachmentUnder(path, covering.Target) || attachmentHas(covering.Options, "noexec") || attachmentHas(covering.Options, "ro") || attachmentHas(covering.Super, "ro") {
		return "", ErrUnknown
	}
	relative, err := filepath.Rel(covering.Target, path)
	if err != nil {
		return "", err
	}
	root := filepath.Join(covering.Root, relative)
	for _, m := range host.Mounts {
		if m.Filesystem == "ext4" && m.Device == source.Device && attachmentUnder(m.Root, root) {
			return "", errors.New("workspace source has an undeclared host mount alias")
		}
	}
	return root, nil
}

// openVerifiedPin holds only the previously realized exact nsfs mount and rejects replaced or missing pins in the same boot.
func (s *AttachmentStore) openVerifiedPin(ctx context.Context, pin provider.WorkspacePinRequest, host attachmentHost, read attachmentPhaseReader) (file *os.File, resultErr error) {
	observation, err := s.pinObservation(ctx, pin, host, read)
	if err != nil {
		return nil, err
	}
	if observation.Receipt == nil {
		return nil, ErrUnknown
	}
	prepared, _, err := read(pin, "pin-prepared")
	if err != nil {
		return nil, err
	}
	file, err = s.openLeaf(pin)
	if err != nil {
		return nil, err
	}
	id, err := s.ops.identity(file)
	if err == nil && id != *prepared.Tree {
		err = ErrConflict
	}
	var ns ownership.WorkspaceNamespaceIdentity
	if err == nil {
		ns, err = s.ops.namespace(int(file.Fd()))
		if ns != pin.Intent.TargetMountNamespace {
			err = errors.Join(err, ErrConflict)
		}
	}
	if err != nil {
		return nil, errors.Join(err, s.ops.close(file))
	}
	return file, nil
}

// mountReadback checks the whole target namespace, source identity and independently expected lower directory; it never chooses an arbitrary stacked mount.
func (s *AttachmentStore) mountReadback(ctx context.Context, root int, mounts []attachmentMount, intent ownership.WorkspaceMountIntent, source ownership.WorkspaceSourceAuthority, sourceRoot string, prepared *attachmentRecord) (provider.WorkspaceKernelObservation, error) {
	targetPath := executorMountPath(ctx)
	rootPath := filepath.Dir(targetPath)
	rootMount, found, err := attachmentMountAt(mounts, rootPath)
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	if !found || rootMount.ID != intent.Root.MountID || rootMount.Device != intent.Root.Device || rootMount.Filesystem != "overlay" || !attachmentPrivate(rootMount) {
		return provider.WorkspaceKernelObservation{}, ErrConflict
	}
	target, mounted, err := attachmentMountAt(mounts, targetPath)
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	for _, m := range mounts {
		if m.Target != targetPath && (attachmentUnder(m.Target, targetPath) || (m.Filesystem == "ext4" && attachmentUnder(m.Root, sourceRoot))) {
			return provider.WorkspaceKernelObservation{}, errors.New("workspace namespace contains an extra source or nested mount")
		}
	}
	file, err := workspaceTarget(root)
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	id, err := s.ops.identity(file)
	err = errors.Join(err, s.ops.close(file))
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	if !mounted {
		if id.pathIdentity() != intent.TargetDirectory || id.Mode != unix.S_IFDIR|0o755 || id.UID != 0 || id.GID != 0 {
			return provider.WorkspaceKernelObservation{}, ErrConflict
		}
		return provider.WorkspaceKernelObservation{Presence: provider.PresenceAbsent}, nil
	}
	if prepared == nil || prepared.Tree == nil || prepared.Mount == nil {
		return provider.WorkspaceKernelObservation{}, ErrUnknown
	}
	tree := *prepared.Tree
	if id.Device != tree.Device || id.Inode != tree.Inode || id.MountID != tree.MountID || id.UniqueMountID != tree.UniqueMountID || target.ID != id.MountID || target.Parent != intent.Root.MountID || target.Device != id.Device || target.Root != sourceRoot || target.Filesystem != "ext4" || !attachmentPrivate(target) || !attachmentHas(target.Options, "nosuid") || !attachmentHas(target.Options, "nodev") || attachmentHas(target.Options, "noexec") || attachmentHas(target.Super, "ro") || attachmentHas(target.Options, "ro") != (intent.Mode == domain.WorkspaceReadOnly) || attachmentHas(target.Options, "rw") != (intent.Mode == domain.WorkspaceReadWrite) {
		return provider.WorkspaceKernelObservation{}, ErrConflict
	}
	if err = attachmentSourceMatches(id, source); err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	sha, _ := intent.EvidenceDigest()
	receipt, err := kernelReceipt(prepared.Pin, ownership.KindWorkspaceMount, *prepared, sha)
	if err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	return provider.WorkspaceKernelObservation{Presence: provider.PresencePresent, Receipt: &receipt}, nil
}

// mountObservation reads an existing authorized mount through the durable pin and never creates a missing detached tree.
func (s *AttachmentStore) mountObservation(ctx context.Context, r provider.WorkspaceMountObservationRequest, host attachmentHost, read attachmentPhaseReader) (out provider.WorkspaceKernelObservation, resultErr error) {
	if err := r.Validate(); err != nil {
		return out, err
	}
	if err := s.observePinAuthority(r.Pin, host, read); err != nil {
		return out, err
	}
	source, err := s.sourceIdentity(ctx, r.Pin.Plan.Binding)
	if err != nil {
		return out, err
	}
	sourceRoot, err := s.sourceMountRoot(r.Pin.Plan.Binding, source, host)
	if err != nil {
		return out, err
	}
	prepared, found, err := read(r.Pin, "mount-prepared")
	if err != nil {
		return out, err
	}
	var expected *attachmentRecord
	if found {
		if prepared.Mount == nil || !reflect.DeepEqual(prepared.Mount.Observation(), r) {
			return out, ErrConflict
		}
		expected = &prepared
	}
	if host.Boot != r.Pin.Intent.BootID {
		pin, e := s.pinObservation(ctx, r.Pin, host, read)
		if e != nil {
			return out, e
		}
		if pin.Presence != provider.PresenceAbsent {
			return out, ErrConflict
		}
		return provider.WorkspaceKernelObservation{Presence: provider.PresenceAbsent}, nil
	}
	pin, err := s.pinObservation(ctx, r.Pin, host, read)
	if err != nil {
		return out, err
	}
	if pin.Presence == provider.PresenceAbsent {
		absent, found, e := read(r.Pin, "mount-absent")
		if e != nil {
			return out, e
		}
		cleanup, has, e := read(r.Pin, "cleanup")
		if e != nil {
			return out, e
		}
		if !found || !has || absent.MountAbsent == nil || cleanup.Cleanup == nil || cleanup.Cleanup.MountIntent == nil || *cleanup.Cleanup.MountIntent != r.Intent || absent.Previous != cleanup.Checksum {
			return out, ErrUnknown
		}
		return provider.WorkspaceKernelObservation{Presence: provider.PresenceAbsent}, nil
	}
	ns, err := s.openVerifiedPin(ctx, r.Pin, host, read)
	if err != nil {
		return out, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, s.ops.close(ns))
		if resultErr != nil {
			out = provider.WorkspaceKernelObservation{}
		}
	}()
	err = s.ops.session(ctx, ns, r.Pin.Intent.TargetMountNamespace, r.Intent.Root, func(root int, read func() ([]attachmentMount, error)) error {
		mounts, e := read()
		if e != nil {
			return e
		}
		out, e = s.mountReadback(ctx, root, mounts, r.Intent, r.Pin.Plan.Binding.Source, sourceRoot, expected)
		return e
	})
	return out, err
}

// InspectMount accepts an independently observed creation request while delegating retained authority readback to the same strict observer.
func (s *AttachmentStore) InspectMount(ctx context.Context, r provider.WorkspaceMountRequest) (provider.WorkspaceKernelObservation, error) {
	if err := r.Validate(); err != nil {
		return provider.WorkspaceKernelObservation{}, err
	}
	return s.InspectRetainedMount(ctx, r.Observation())
}

// InspectRetainedMount reads the original saved realization after init exit; it never synthesizes ACK evidence or acquires a missing mount.
func (s *AttachmentStore) InspectRetainedMount(ctx context.Context, r provider.WorkspaceMountObservationRequest) (out provider.WorkspaceKernelObservation, err error) {
	r = r.Clone()
	err = s.operate(ctx, func(h attachmentHost) error {
		var e error
		out, e = s.mountObservation(ctx, r, h, s.readPhase)
		return e
	})
	if err != nil {
		out = provider.WorkspaceKernelObservation{}
	}
	return
}

// EnsureMount applies restrictions to one detached source before atomically attaching it behind the Created gate.
func (s *AttachmentStore) EnsureMount(ctx context.Context, r provider.WorkspaceMountRequest) (result ownership.Receipt, resultErr error) {
	r = r.Clone()
	resultErr = s.operate(ctx, func(host attachmentHost) (err error) {
		if err = r.Validate(); err != nil {
			return err
		}
		if err = s.checkPinIntent(r.Pin, host); err != nil {
			return err
		}
		if err = s.rejectCleanup(r.Pin); err != nil {
			return err
		}
		if r.Intent.Root != workspaceEvidencePath(r.Evidence.Root) || r.Intent.TargetDirectory != workspaceEvidencePath(r.Evidence.Target) {
			return ErrConflict
		}
		obs, err := s.mountObservation(ctx, r.Observation(), host, s.readPhase)
		if err != nil {
			return err
		}
		if obs.Receipt != nil {
			result = *obs.Receipt
			return nil
		}
		if _, found, e := s.readPhase(r.Pin, "mount-prepared"); e != nil {
			return e
		} else if found {
			return provider.MarkRollbackRequired(errors.New("workspace detached mount realization lost; new Attempt required"))
		}
		source, err := s.source(ctx, r.Pin.Plan.Binding)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, s.ops.close(source)) }()
		sourceID, err := s.ops.identity(source)
		if err != nil {
			return err
		}
		if err = attachmentSourceMatches(sourceID, r.Pin.Plan.Binding.Source); err != nil {
			return err
		}
		sourceRoot, err := s.sourceMountRoot(r.Pin.Plan.Binding, sourceID, host)
		if err != nil {
			return err
		}
		tree, err := s.ops.clone(source)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, s.ops.close(tree)) }()
		if err = s.ops.attributes(tree, r.Intent.Mode == domain.WorkspaceReadOnly, false); err != nil {
			return err
		}
		treeID, err := s.ops.identity(tree)
		if err != nil {
			return err
		}
		if treeID.Device != sourceID.Device || treeID.Inode != sourceID.Inode || treeID.Magic != unix.EXT4_SUPER_MAGIC {
			return ErrConflict
		}
		pinPrepared, found, err := s.readPhase(r.Pin, "pin-prepared")
		if err != nil {
			return err
		}
		if !found {
			return ErrUnknown
		}
		prepared, err := s.publishPhase(attachmentRecord{Phase: "mount-prepared", Pin: r.Pin, Root: s.identity, Previous: pinPrepared.Checksum, Tree: &treeID, Mount: &r})
		if err != nil {
			return err
		}
		after, err := s.ops.identity(tree)
		if err != nil || after != treeID {
			return errors.Join(ErrUnknown, err)
		}
		ns, err := s.openVerifiedPin(ctx, r.Pin, host, s.readPhase)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, s.ops.close(ns)) }()
		err = s.ops.session(ctx, ns, r.Pin.Intent.TargetMountNamespace, r.Intent.Root, func(root int, read func() ([]attachmentMount, error)) (e error) {
			mounts, e := read()
			if e != nil {
				return e
			}
			obs, e = s.mountReadback(ctx, root, mounts, r.Intent, r.Pin.Plan.Binding.Source, sourceRoot, nil)
			if e != nil || obs.Presence != provider.PresenceAbsent {
				return errors.Join(ErrConflict, e)
			}
			target, e := workspaceTarget(root)
			if e != nil {
				return e
			}
			defer func() { e = errors.Join(e, s.ops.close(target)) }()
			id, e := s.ops.identity(target)
			if e != nil || id.pathIdentity() != r.Intent.TargetDirectory {
				return errors.Join(ErrConflict, e)
			}
			names, e := target.Readdirnames(1)
			if e != nil && !errors.Is(e, io.EOF) {
				return e
			}
			if len(names) != 0 {
				return ErrConflict
			}
			if e = checkContext(ctx); e != nil {
				return e
			}
			if e = s.ops.move(tree, target); e != nil {
				return e
			}
			mounts, e = read()
			if e != nil {
				return e
			}
			obs, e = s.mountReadback(ctx, root, mounts, r.Intent, r.Pin.Plan.Binding.Source, sourceRoot, &prepared)
			if e != nil {
				return e
			}
			if obs.Receipt == nil {
				return ErrUnknown
			}
			result = *obs.Receipt
			return nil
		})
		if err != nil {
			return err
		}
		afterSource, e := s.ops.identity(source)
		if e != nil || afterSource != sourceID {
			return errors.Join(ErrUnknown, e)
		}
		if _, e = s.sourceIdentity(ctx, r.Pin.Plan.Binding); e != nil {
			return e
		}
		_, err = s.publishPhase(attachmentRecord{Phase: "mount", Pin: r.Pin, Root: s.identity, Previous: prepared.Checksum, Receipt: &result})
		return err
	})
	if resultErr != nil {
		result = ownership.Receipt{}
	}
	return
}

// workspaceEvidencePath projects independently verified ACK object identity into the unchanged state mount intent.
func workspaceEvidencePath(i isolation.RootfsViewObjectIdentity) ownership.WorkspacePathIdentity {
	return ownership.WorkspacePathIdentity{Device: unix.Mkdev(i.DeviceMajor, i.DeviceMinor), Inode: i.Inode, MountID: i.MountID}
}
