//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ReadFreshDirectories borrows the creator's original private parent and fixed
// leaves, returning complete facts for its fresh journal before any labeling.
// It performs only identity, attribute, configuration and journal reads: no
// GETQUOTA, synchronization, mkdir, quota SET or durable record publication.
// The caller must own creation and named-parent validation, keep its lifecycle
// fence held, persist the original result and check its own final Close errors.
// Existing non-quota directories must never be adopted through this method.
func (m *Manager) ReadFreshDirectories(ctx context.Context, reservation Reservation, parent *os.File, leaves []*os.File) (FreshDirectoryObservation, error) {
	if err := reservation.Validate(); err != nil {
		return FreshDirectoryObservation{}, err
	}
	if len(leaves) != directoryCount(reservation.Intent.Policy.Scope) {
		return FreshDirectoryObservation{}, errors.New("fresh quota directory count differs from fixed scope")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var result FreshDirectoryObservation
	err := holdDirectoryFiles(append([]*os.File{parent}, leaves...), func() error {
		if err := m.check(ctx); err != nil {
			return err
		}
		index, err := m.find(reservation)
		if err != nil {
			return err
		}
		state := m.journal.Allocations[index].State
		if state != AllocationReserved && state != AllocationLimitsPrepared {
			return fmt.Errorf("%w: original fresh facts cannot be recaptured after binding or retirement", ErrConflict)
		}
		result, err = m.readFreshDirectorySet(ctx, reservation, parent, leaves)
		if err != nil {
			return err
		}
		return m.check(ctx)
	})
	if err != nil {
		return FreshDirectoryObservation{}, err
	}
	return result, nil
}

// readFreshDirectorySet compares two full graph observations while the caller
// holds all descriptor references and the manager lock. Whole-pass comparison
// detects an earlier inode/attribute change during a later leaf read.
func (m *Manager) readFreshDirectorySet(ctx context.Context, reservation Reservation, parent *os.File, leaves []*os.File) (FreshDirectoryObservation, error) {
	before, err := m.readFreshDirectorySetOnce(ctx, reservation, parent, leaves)
	if err != nil {
		return FreshDirectoryObservation{}, err
	}
	after, err := m.readFreshDirectorySetOnce(ctx, reservation, parent, leaves)
	if err != nil {
		return FreshDirectoryObservation{}, err
	}
	if before != after {
		return FreshDirectoryObservation{}, fmt.Errorf("%w: fresh quota directory graph changed during capture", ErrUnknown)
	}
	return before, nil
}

// readFreshDirectorySetOnce reads original attributes and verifies all held and
// fixed named leaves, ownership, mode, emptiness and complete filesystem epoch.
// Its incomplete binding is only a local comparison input, never an authority.
func (m *Manager) readFreshDirectorySetOnce(ctx context.Context, reservation Reservation, parent *os.File, leaves []*os.File) (FreshDirectoryObservation, error) {
	result := FreshDirectoryObservation{Reservation: reservation}
	var err error
	result.Parent, err = m.readFreshDirectoryFacts(ctx, parent)
	if err != nil {
		return FreshDirectoryObservation{}, err
	}
	for i, leaf := range leaves {
		result.Leaves[i], err = m.readFreshDirectoryFacts(ctx, leaf)
		if err != nil {
			return FreshDirectoryObservation{}, err
		}
		inode := result.Leaves[i].Identity.Inode
		if inode == reservation.Root.Inode || inode == result.Parent.Identity.Inode || (i > 0 && inode == result.Leaves[0].Identity.Inode) {
			return FreshDirectoryObservation{}, fmt.Errorf("%w: fresh quota directories do not have distinct original inodes", ErrUnknown)
		}
	}
	if result.Parent.Identity.Inode == reservation.Root.Inode {
		return FreshDirectoryObservation{}, fmt.Errorf("%w: quota filesystem root cannot be a source/snapshot parent", ErrUnknown)
	}
	if err := m.verifyDirectorySet(ctx, reservation, result.directoryBinding(), parent, leaves, true, false); err != nil {
		return FreshDirectoryObservation{}, err
	}
	confirmedParent, err := m.readFreshDirectoryFacts(ctx, parent)
	if err != nil {
		return FreshDirectoryObservation{}, err
	}
	if confirmedParent != result.Parent {
		return FreshDirectoryObservation{}, fmt.Errorf("%w: original fresh parent changed while checking its leaves", ErrUnknown)
	}
	return result, nil
}

// readFreshDirectoryFacts combines the identity and project reads under the
// enclosing held reference. Only default-project, noninheriting supported flags
// qualify; private ownership and full epoch are verified for the whole set.
func (m *Manager) readFreshDirectoryFacts(ctx context.Context, file *os.File) (FreshDirectoryFacts, error) {
	identity, err := m.readIdentity(file)
	if err != nil {
		return FreshDirectoryFacts{}, err
	}
	if identity.FilesystemUUID != m.identity.FilesystemUUID || identity.Device != m.epoch.Device || identity.MountID != m.epoch.MountID || identity.Inode == 0 || identity.Mode != unix.S_IFDIR|0o700 || identity.UID != uint32(os.Geteuid()) || identity.GID != uint32(os.Getegid()) {
		return FreshDirectoryFacts{}, fmt.Errorf("%w: fresh directory is not private in the original quota filesystem", ErrUnknown)
	}
	var attrs projectAttributes
	err = withQuotaFD(ctx, file, func(fd int) error {
		var err error
		attrs, err = m.abi.readAttributes(fd)
		return err
	})
	if err != nil {
		return FreshDirectoryFacts{}, err
	}
	if attrs.ProjectID != 0 || attrs.Flags&^directoryAllowedInitialFlags != 0 {
		return FreshDirectoryFacts{}, fmt.Errorf("%w: fresh directory has nondefault project attributes", ErrUnknown)
	}
	return FreshDirectoryFacts{
		FilesystemUUID: identity.FilesystemUUID, Identity: DirectoryIdentity{Inode: identity.Inode, Generation: identity.Generation},
		Device: identity.Device, MountID: identity.MountID, UID: identity.UID, GID: identity.GID, Mode: identity.Mode,
		ProjectID: attrs.ProjectID, Flags: attrs.Flags,
	}, nil
}
