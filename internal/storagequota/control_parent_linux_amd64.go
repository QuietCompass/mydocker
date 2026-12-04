//go:build linux && amd64

package storagequota

import (
	"context"
	"fmt"
	"os"
)

// InspectControlParent compares a creator's already durable full parent birth
// facts throughout an active allocation, including after its leaves are labeled.
// It reads no quota usage and performs no synchronization or writes. The caller
// still holds its lifecycle lock and validates the original parent's name.
func (m *Manager) InspectControlParent(ctx context.Context, reservation Reservation, original FreshDirectoryFacts, parent *os.File) error {
	if err := reservation.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inspectControlParent(ctx, reservation, original, parent, m.observationGuard())
}

// inspectControlParent compares original parent facts with an explicit
// ledger guard; callers validate inputs and retain their active or discovery lock.
func (m *Manager) inspectControlParent(ctx context.Context, reservation Reservation, original FreshDirectoryFacts, parent *os.File, guard quotaObservationGuard) error {
	return holdDirectoryFiles([]*os.File{parent}, func() error {
		if err := guard.check(ctx); err != nil {
			return err
		}
		record, err := guard.allocation(reservation)
		if err != nil {
			return err
		}
		state := record.State
		if state == AllocationRetiring || state == AllocationRetired || original.Identity.Inode == reservation.Root.Inode {
			return fmt.Errorf("%w: control parent is not part of a live creator preparation", ErrConflict)
		}
		verifyParent := func() error {
			current, err := m.readFreshDirectoryFacts(ctx, parent)
			if err != nil {
				return err
			}
			if current != original {
				return fmt.Errorf("%w: original creator control parent changed", ErrUnknown)
			}
			if err := m.verifyDirectoryNode(parent, original.Identity, true); err != nil {
				return err
			}
			return nil
		}
		if err := verifyParent(); err != nil {
			return err
		}
		return guard.finish(ctx, verifyParent)
	})
}
