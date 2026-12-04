//go:build linux

package workspace

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// cleanupPhase durably closes backend acquisition before an inverse; receipt rediscovery cannot change its original state-authorized high-watermark.
func (s *AttachmentStore) cleanupPhase(r provider.WorkspaceCleanupRequest) (attachmentRecord, error) {
	if err := r.Validate(); err != nil {
		return attachmentRecord{}, err
	}
	old, found, err := s.readPhase(r.Pin, "cleanup")
	if err != nil {
		return old, err
	}
	if found {
		if old.Cleanup == nil || !reflect.DeepEqual(old.Cleanup.Pin, r.Pin) || !reflect.DeepEqual(old.Cleanup.MountIntent, r.MountIntent) || old.Cleanup.Intent != r.Intent {
			return old, ErrConflict
		}
		return old, nil
	}
	if prepared, found, err := s.readPhase(r.Pin, "mount-prepared"); err != nil {
		return old, err
	} else if found && (r.MountIntent == nil || prepared.Mount == nil || prepared.Mount.Intent != *r.MountIntent) {
		return old, ErrConflict
	}
	return s.publishPhase(attachmentRecord{Phase: "cleanup", Pin: r.Pin, Root: s.identity, Cleanup: &r})
}

// quiescent requires the original cgroup live identity whenever a realization exists; reboot and a proven never-realized branch never invent that identity.
func (s *AttachmentStore) quiescent(ctx context.Context, r provider.WorkspaceCleanupRequest, h attachmentHost) (attachmentRecord, bool, error) {
	prepared, found, err := s.readPhase(r.Pin, "pin-prepared")
	if err != nil {
		return prepared, false, err
	}
	if !found {
		if r.MountIntent != nil || r.PinReceipt != nil || r.MountReceipt != nil {
			return prepared, false, ErrUnknown
		}
		if _, mounted, err := s.leafInventory(ctx, r.Pin, h); err != nil {
			return prepared, false, err
		} else if mounted {
			return prepared, false, ErrUnknown
		}
		f, err := s.openLeaf(r.Pin)
		if err == nil {
			return prepared, false, errors.Join(ErrUnknown, s.ops.close(f))
		}
		if !errors.Is(err, unix.ENOENT) {
			return prepared, false, err
		}
		return prepared, false, s.attachmentNoUnknownLeaf(r.Pin)
	}
	if prepared.Cgroup == nil || prepared.Leaf == nil || prepared.Tree == nil {
		return prepared, false, ErrUnknown
	}
	if err = prepared.Cgroup.Validate(); err != nil {
		return prepared, false, err
	}
	if r.PinReceipt != nil {
		expected, e := kernelReceipt(r.Pin, ownership.KindWorkspaceNamespacePin, prepared, "")
		if e != nil {
			return prepared, false, e
		}
		if !provider.SameWorkspaceKernelReceipt(*r.PinReceipt, expected) {
			return prepared, false, ErrConflict
		}
	}
	if r.MountReceipt != nil {
		mount, found, e := s.readPhase(r.Pin, "mount-prepared")
		if e != nil {
			return prepared, false, e
		}
		if !found || mount.Mount == nil || r.MountIntent == nil {
			return prepared, false, ErrConflict
		}
		sha, _ := r.MountIntent.EvidenceDigest()
		expected, e := kernelReceipt(r.Pin, ownership.KindWorkspaceMount, mount, sha)
		if e != nil {
			return prepared, false, e
		}
		if !provider.SameWorkspaceKernelReceipt(*r.MountReceipt, expected) {
			return prepared, false, ErrConflict
		}
	}
	if h.Boot == r.Pin.Intent.BootID {
		if h.Namespace != r.Pin.Intent.HostMountNamespace {
			return prepared, false, ErrConflict
		}
		if err = s.config.Quiescence.VerifyWorkspaceAttemptQuiescent(ctx, r.Pin.Plan, *prepared.Cgroup); err != nil {
			return prepared, false, err
		}
	}
	return prepared, true, nil
}

// cleanupMountReadback normally unmounts only the prepared exact tree and reopens the original lower directory before returning absence.
func (s *AttachmentStore) cleanupMountReadback(ctx context.Context, r provider.WorkspaceCleanupRequest, h attachmentHost, sourceRoot string, remove bool) (resultErr error) {
	if r.MountIntent == nil {
		return nil
	}
	prepared, found, err := s.readPhase(r.Pin, "mount-prepared")
	if err != nil {
		return err
	}
	var expected *attachmentRecord
	if found {
		if prepared.Mount == nil || prepared.Mount.Intent != *r.MountIntent {
			return ErrConflict
		}
		expected = &prepared
	}
	ns, err := s.openVerifiedPin(ctx, r.Pin, h, s.readPhase)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, s.ops.close(ns)) }()
	return s.ops.session(ctx, ns, r.Pin.Intent.TargetMountNamespace, r.MountIntent.Root, func(root int, read func() ([]attachmentMount, error)) error {
		mounts, err := read()
		if err != nil {
			return err
		}
		obs, err := s.mountReadback(ctx, root, mounts, *r.MountIntent, r.Pin.Plan.Binding.Source, sourceRoot, expected)
		if err != nil {
			return err
		}
		if obs.Presence == provider.PresencePresent {
			if !remove {
				return ErrUnknown
			}
			if r.MountReceipt != nil && !provider.SameWorkspaceKernelReceipt(*r.MountReceipt, *obs.Receipt) {
				return ErrConflict
			}
			if err = checkContext(ctx); err != nil {
				return err
			}
			if err = s.ops.unmount(executorMountPath(ctx)); err != nil {
				return err
			}
		}
		mounts, err = read()
		if err != nil {
			return err
		}
		obs, err = s.mountReadback(ctx, root, mounts, *r.MountIntent, r.Pin.Plan.Binding.Source, sourceRoot, expected)
		if err != nil {
			return err
		}
		if obs.Presence != provider.PresenceAbsent {
			return ErrUnknown
		}
		return nil
	})
}

// RemoveMount persists a complete typed absence proof before any caller may release the namespace pin; missing ACK/receipt never fabricates absence.
func (s *AttachmentStore) RemoveMount(ctx context.Context, r provider.WorkspaceCleanupRequest) (result ownership.WorkspaceMountAbsenceProof, resultErr error) {
	r = r.Clone()
	resultErr = s.operate(ctx, func(h attachmentHost) error {
		if err := r.Validate(); err != nil {
			return err
		}
		if err := s.observePinAuthority(r.Pin, h, s.readPhase); err != nil {
			return err
		}
		source, err := s.sourceIdentity(ctx, r.Pin.Plan.Binding)
		if err != nil {
			return err
		}
		sourceRoot, err := s.sourceMountRoot(r.Pin.Plan.Binding, source, h)
		if err != nil {
			return err
		}
		cleanup, err := s.cleanupPhase(r)
		if err != nil {
			return err
		}
		_, realized, err := s.quiescent(ctx, r, h)
		if err != nil {
			return err
		}
		existing, has, err := s.readPhase(r.Pin, "mount-absent")
		if err != nil {
			return err
		}
		if has {
			if existing.MountAbsent == nil || existing.Previous != cleanup.Checksum {
				return ErrConflict
			}
			proof := *existing.MountAbsent
			if err = (provider.WorkspaceUnpinRequest{Cleanup: r, MountAbsent: proof}).Validate(); err != nil {
				return err
			}
			if h.Boot == r.Pin.Intent.BootID && r.MountIntent != nil {
				obs, e := s.pinObservation(ctx, r.Pin, h, s.readPhase)
				if e != nil {
					return e
				}
				if obs.Presence == provider.PresencePresent {
					if e = s.cleanupMountReadback(ctx, r, h, sourceRoot, false); e != nil {
						return e
					}
				}
			}
			result = proof
			return nil
		}
		method := ownership.WorkspaceMountNeverAuthorized
		if h.Boot != r.Pin.Intent.BootID {
			method = ownership.WorkspaceKernelBootChanged
			if _, mounted, e := s.leafInventory(ctx, r.Pin, h); e != nil {
				return e
			} else if mounted {
				return ErrConflict
			}
		} else if r.MountIntent != nil {
			if !realized {
				return ErrUnknown
			}
			method = ownership.WorkspaceMountNamespaceReadback
			if err = s.cleanupMountReadback(ctx, r, h, sourceRoot, true); err != nil {
				return err
			}
		}
		// Revalidate quiescence after the namespace session and before publishing the immutable proof.
		if _, _, err = s.quiescent(ctx, r, h); err != nil {
			return err
		}
		if _, err = s.sourceIdentity(ctx, r.Pin.Plan.Binding); err != nil {
			return err
		}
		c, _ := r.Intent.EvidenceDigest()
		sourceSHA, _ := r.Pin.Plan.Binding.Source.EvidenceDigest()
		evidence, err := ownership.EvidenceDigest(struct {
			Cleanup attachmentRecord
			Source  attachmentIdentity
			Host    attachmentHost
			Method  string
		}{cleanup, source, h, method})
		if err != nil {
			return err
		}
		result = ownership.WorkspaceMountAbsenceProof{SchemaVersion: 1, CleanupIntentSHA256: c, Method: method, ObservationBootID: h.Boot, HostMountNamespace: h.Namespace, TargetMountNamespace: r.Pin.Intent.TargetMountNamespace, SourceSHA256: sourceSHA, SourceVerified: true, MountTableComplete: method != ownership.WorkspaceMountNeverAuthorized, TargetAbsent: method != ownership.WorkspaceMountNeverAuthorized, SourceMountsAbsent: method != ownership.WorkspaceMountNeverAuthorized, EvidenceSHA256: evidence}
		if err = result.Validate(); err != nil {
			return err
		}
		_, err = s.publishPhase(attachmentRecord{Phase: "mount-absent", Pin: r.Pin, Root: s.identity, Previous: cleanup.Checksum, MountAbsent: &result})
		return err
	})
	if resultErr != nil {
		result = ownership.WorkspaceMountAbsenceProof{}
	}
	return
}

// removePinLeaf deletes only the original bare ext4 inode after normal unmount; all comparisons precede unlink and directory durability follows it.
func (s *AttachmentStore) removePinLeaf(pin provider.WorkspacePinRequest, prepared attachmentRecord, h attachmentHost) (err error) {
	f, err := s.openLeaf(pin)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	actual, err := s.ops.identity(f)
	err = errors.Join(err, s.ops.close(f))
	if err != nil {
		return err
	}
	if prepared.Leaf == nil {
		return ErrUnknown
	}
	expected := *prepared.Leaf
	if h.Boot == pin.Intent.BootID {
		if actual != expected {
			return ErrConflict
		}
	} else if !sameStableAttachmentRoot(actual, expected) || actual.Device != s.identity.Device || actual.MountID != s.identity.MountID || actual.UniqueMountID != s.identity.UniqueMountID {
		return ErrConflict
	}
	if actual.Mode != unix.S_IFREG|0o600 || actual.UID != 0 || actual.GID != 0 {
		return ErrConflict
	}
	if err = unix.Unlinkat(int(s.root.Fd()), pin.Intent.PinKey, 0); err != nil {
		return err
	}
	return s.ops.sync(s.root)
}

// RemovePin consumes its own durable mount proof, closes all temporary references, normally unmounts the exact pin and persists a separate typed absence checkpoint.
func (s *AttachmentStore) RemovePin(ctx context.Context, r provider.WorkspaceUnpinRequest) (result ownership.WorkspacePinAbsenceProof, resultErr error) {
	r = r.Clone()
	resultErr = s.operate(ctx, func(h attachmentHost) error {
		if err := r.Validate(); err != nil {
			return err
		}
		if err := s.observePinAuthority(r.Cleanup.Pin, h, s.readPhase); err != nil {
			return err
		}
		source, err := s.sourceIdentity(ctx, r.Cleanup.Pin.Plan.Binding)
		if err != nil {
			return err
		}
		cleanup, err := s.cleanupPhase(r.Cleanup)
		if err != nil {
			return err
		}
		mount, found, err := s.readPhase(r.Cleanup.Pin, "mount-absent")
		if err != nil {
			return err
		}
		if !found || mount.MountAbsent == nil || mount.Previous != cleanup.Checksum || *mount.MountAbsent != r.MountAbsent {
			return ErrConflict
		}
		prepared, realized, err := s.quiescent(ctx, r.Cleanup, h)
		if err != nil {
			return err
		}
		pin := r.Cleanup.Pin
		obs, err := s.pinObservation(ctx, pin, h, s.readPhase)
		if err != nil {
			return err
		}
		old, complete, err := s.readPhase(pin, "pin-absent")
		if err != nil {
			return err
		}
		if complete && (old.PinAbsent == nil || old.Previous != mount.Checksum) {
			return ErrConflict
		}
		if obs.Presence == provider.PresencePresent {
			if complete || !realized || h.Boot != pin.Intent.BootID {
				return ErrConflict
			}
			if r.Cleanup.PinReceipt != nil && !provider.SameWorkspaceKernelReceipt(*r.Cleanup.PinReceipt, *obs.Receipt) {
				return ErrConflict
			}
			if err = checkContext(ctx); err != nil {
				return err
			}
			if err = s.ops.unmount(filepath.Join(s.config.PinRoot, pin.Intent.PinKey)); err != nil {
				return err
			}
		}
		if realized {
			if err = s.removePinLeaf(pin, prepared, h); err != nil {
				return err
			}
		}
		fresh, err := s.ops.host()
		if err != nil {
			return err
		}
		if fresh.Boot != h.Boot || fresh.Namespace != h.Namespace {
			return ErrUnknown
		}
		if _, mounted, e := s.leafInventory(ctx, pin, fresh); e != nil {
			return e
		} else if mounted {
			return ErrUnknown
		}
		if err = s.attachmentNoUnknownLeaf(pin); err != nil {
			return err
		}
		if _, err = s.sourceIdentity(ctx, pin.Plan.Binding); err != nil {
			return err
		}
		if complete {
			result = *old.PinAbsent
			return result.Validate()
		}
		c, _ := r.Cleanup.Intent.EvidenceDigest()
		m, _ := r.MountAbsent.EvidenceDigest()
		sourceSHA, _ := pin.Plan.Binding.Source.EvidenceDigest()
		method := ownership.WorkspacePinInventoryReadback
		if h.Boot != r.MountAbsent.ObservationBootID {
			method = ownership.WorkspaceKernelBootChanged
			if h.Boot == pin.Intent.BootID {
				return ErrConflict
			}
		}
		evidence, err := ownership.EvidenceDigest(struct {
			Cleanup attachmentRecord
			Mount   attachmentRecord
			Host    attachmentHost
			Source  attachmentIdentity
		}{cleanup, mount, fresh, source})
		if err != nil {
			return err
		}
		result = ownership.WorkspacePinAbsenceProof{SchemaVersion: 1, Method: method, CleanupIntentSHA256: c, MountAbsenceSHA256: m, ObservationBootID: h.Boot, HostMountNamespace: h.Namespace, PinRoot: s.identity.pathIdentity(), PinKey: pin.Intent.PinKey, SourceSHA256: sourceSHA, SourceVerified: true, InventoryComplete: true, PinMountAbsent: true, TargetEntryAbsent: true, HelpersClosed: true, ReferencesClosed: true, EvidenceSHA256: evidence}
		if err = result.Validate(); err != nil {
			return err
		}
		_, err = s.publishPhase(attachmentRecord{Phase: "pin-absent", Pin: pin, Root: s.identity, Previous: mount.Checksum, PinAbsent: &result})
		return err
	})
	if resultErr != nil {
		result = ownership.WorkspacePinAbsenceProof{}
	}
	return
}
