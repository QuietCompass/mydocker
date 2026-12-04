//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ReadFreshPrefix borrows a creator's parent and zero or more original fixed
// leaves before any quota binding. Empty leaves mean parent-only, one Snapshot
// leaf must be upper, and the second must be work. All absent suffix names are
// checked without following symlinks; caller-owned control files are permitted.
// Like ReadFreshDirectories, this only reads: no mkdir, journal publication,
// GETQUOTA, SET or synchronization. The creator retains its lifecycle fence,
// validates the named parent, persists each birth and handles its own FD Close.
// Replays must compare already durable facts, never adopt a missing birth record.
func (m *Manager) ReadFreshPrefix(ctx context.Context, reservation Reservation, parent *os.File, leaves []*os.File) (FreshDirectoryPrefixObservation, error) {
	if err := reservation.Validate(); err != nil {
		return FreshDirectoryPrefixObservation{}, err
	}
	if len(leaves) > directoryCount(reservation.Intent.Policy.Scope) {
		return FreshDirectoryPrefixObservation{}, errors.New("fresh quota prefix exceeds fixed scope")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.readFreshPrefix(ctx, reservation, parent, leaves, m.observationGuard())
}

// readFreshPrefix reads the original born prefix with the caller-selected
// ledger guard; callers validate inputs and serialize the active or discovery view.
func (m *Manager) readFreshPrefix(ctx context.Context, reservation Reservation, parent *os.File, leaves []*os.File, guard quotaObservationGuard) (FreshDirectoryPrefixObservation, error) {
	var result FreshDirectoryPrefixObservation
	err := holdDirectoryFiles(append([]*os.File{parent}, leaves...), func() error {
		if err := guard.check(ctx); err != nil {
			return err
		}
		record, err := guard.allocation(reservation)
		if err != nil {
			return err
		}
		state := record.State
		if state != AllocationReserved && state != AllocationLimitsPrepared {
			return fmt.Errorf("%w: original fresh prefix cannot be recaptured after binding or retirement", ErrConflict)
		}
		before, err := m.readFreshPrefixOnce(ctx, reservation, parent, leaves)
		if err != nil {
			return err
		}
		after, err := m.readFreshPrefixOnce(ctx, reservation, parent, leaves)
		if err != nil {
			return err
		}
		if before != after {
			return fmt.Errorf("%w: original fresh prefix changed during capture", ErrUnknown)
		}
		if err := guard.finish(ctx, func() error {
			// Recheck every earlier leaf after the second pass's last attribute
			// read; comparing the captured structs alone cannot observe a change
			// made to upper while work was being read.
			if err := m.verifyDirectorySet(ctx, reservation, before.directoryBinding(), parent, leaves, true, false); err != nil {
				return err
			}
			confirmedParent, err := m.readFreshDirectoryFacts(ctx, parent)
			if err != nil {
				return err
			}
			if confirmedParent != before.Parent {
				return fmt.Errorf("%w: original fresh parent changed after capture", ErrUnknown)
			}
			if err := m.verifyDirectoryNode(parent, before.Parent.Identity, true); err != nil {
				return err
			}
			if err := requireFreshAbsentSuffix(ctx, reservation, parent, len(leaves)); err != nil {
				return err
			}
			return nil
		}); err != nil {
			return err
		}
		result = FreshDirectoryPrefixObservation{Reservation: reservation, Parent: before.Parent, Leaves: before.Leaves, LeafCount: uint32(len(leaves))}
		return nil
	})
	if err != nil {
		return FreshDirectoryPrefixObservation{}, err
	}
	return result, nil
}

// readFreshPrefixOnce reuses the complete held/named identity, epoch, attribute
// and emptiness checks for the observed prefix, including the final parent read.
// The absent suffix is checked on both sides so it cannot hide a later birth.
func (m *Manager) readFreshPrefixOnce(ctx context.Context, reservation Reservation, parent *os.File, leaves []*os.File) (FreshDirectoryObservation, error) {
	if err := requireFreshAbsentSuffix(ctx, reservation, parent, len(leaves)); err != nil {
		return FreshDirectoryObservation{}, err
	}
	result, err := m.readFreshDirectorySetOnce(ctx, reservation, parent, leaves)
	if err != nil {
		return FreshDirectoryObservation{}, err
	}
	if err := requireFreshAbsentSuffix(ctx, reservation, parent, len(leaves)); err != nil {
		return FreshDirectoryObservation{}, err
	}
	return result, nil
}

// requireFreshAbsentSuffix rejects every unobserved fixed leaf name, including
// dangling symlinks or non-directory entries. Only exact ENOENT proves absence;
// the caller holds the verified readable parent FD for the entire operation.
func requireFreshAbsentSuffix(ctx context.Context, reservation Reservation, parent *os.File, count int) error {
	if ctx == nil {
		return errors.New("fresh prefix context is required")
	}
	for i := count; i < directoryCount(reservation.Intent.Policy.Scope); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := directoryLeafName(reservation.Intent.Policy.Scope, i)
		var stat unix.Stat_t
		err := unix.Fstatat(int(parent.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("%w: unobserved fresh leaf %s already exists", ErrUnknown, name)
	}
	return nil
}
