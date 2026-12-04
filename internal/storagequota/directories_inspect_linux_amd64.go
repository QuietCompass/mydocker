//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// InspectDirectoryPreparation checks only the original directory preparation
// graph for a creator's read-only discovery barrier. Unlike InspectDirectories,
// it never synchronizes or queries charged quota and proves no enforcement or
// capacity result. The caller validates its durable owner/fresh originals and
// final published leaf permissions, and keeps the named parent/lifecycle fence.
func (m *Manager) InspectDirectoryPreparation(ctx context.Context, reservation Reservation, binding DirectoryBinding, parent *os.File, leaves []*os.File) (AllocationState, error) {
	if err := binding.ValidateFor(reservation); err != nil {
		return "", err
	}
	if len(leaves) != directoryCount(reservation.Intent.Policy.Scope) {
		return "", errors.New("quota directory inspection requires the full fixed graph")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inspectDirectoryPreparation(ctx, reservation, binding, parent, leaves, m.observationGuard())
}

// inspectDirectoryPreparation shares the original full-graph checks between
// an active manager and a held recovery inventory, without granting mutation rights.
func (m *Manager) inspectDirectoryPreparation(ctx context.Context, reservation Reservation, binding DirectoryBinding, parent *os.File, leaves []*os.File, guard quotaObservationGuard) (AllocationState, error) {
	var state AllocationState
	err := holdDirectoryFiles(append([]*os.File{parent}, leaves...), func() error {
		if err := guard.check(ctx); err != nil {
			return err
		}
		record, err := guard.allocation(reservation)
		if err != nil {
			return err
		}
		var originalParent FreshDirectoryFacts
		switch record.State {
		case AllocationLimitsPrepared:
			if record.Directories != (DirectoryBinding{}) {
				return fmt.Errorf("%w: limits-only allocation already has a directory binding", ErrUnknown)
			}
			fresh, err := m.readFreshDirectorySet(ctx, reservation, parent, leaves)
			if err != nil {
				return err
			}
			observed := fresh.directoryBinding()
			if observed.Parent != binding.Parent || observed.Leaves != binding.Leaves {
				return fmt.Errorf("%w: original fresh directory graph differs", ErrUnknown)
			}
			originalParent = fresh.Parent
		case AllocationDirectoriesBound, AllocationDirectoriesPrepared:
			if record.Directories != binding {
				return ErrConflict
			}
			originalParent, err = m.readFreshDirectoryFacts(ctx, parent)
			if err != nil {
				return err
			}
			for pass := 0; pass < 2; pass++ {
				if err := m.verifyDirectorySet(ctx, reservation, binding, parent, leaves, record.State == AllocationDirectoriesBound, true); err != nil {
					return err
				}
				if record.State == AllocationDirectoriesPrepared {
					if err := m.verifyPreparedLabels(ctx, reservation, binding, leaves); err != nil {
						return err
					}
				}
				confirmedParent, err := m.readFreshDirectoryFacts(ctx, parent)
				if err != nil {
					return err
				}
				if confirmedParent != originalParent {
					return fmt.Errorf("%w: original control parent changed during directory inspection", ErrUnknown)
				}
				if err := m.verifyDirectoryNode(parent, binding.Parent, true); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("%w: allocation has no live directory preparation stage", ErrConflict)
		}
		if err := guard.finish(ctx, func() error {
			// The last leaf's read may expose a change to an earlier member after
			// its second-pass observation. Recheck the entire original named/held
			// graph and required labels before publishing any preparation stage.
			if err := m.verifyDirectorySet(ctx, reservation, binding, parent, leaves, record.State != AllocationDirectoriesPrepared, record.State != AllocationLimitsPrepared); err != nil {
				return err
			}
			if record.State == AllocationDirectoriesPrepared {
				if err := m.verifyPreparedLabels(ctx, reservation, binding, leaves); err != nil {
					return err
				}
			}
			confirmedParent, err := m.readFreshDirectoryFacts(ctx, parent)
			if err != nil {
				return err
			}
			if confirmedParent != originalParent {
				return fmt.Errorf("%w: original control parent changed after inspection", ErrUnknown)
			}
			if err := m.verifyDirectoryNode(parent, binding.Parent, true); err != nil {
				return err
			}
			return nil
		}); err != nil {
			return err
		}
		state = record.State
		return nil
	})
	if err != nil {
		return "", err
	}
	return state, nil
}
