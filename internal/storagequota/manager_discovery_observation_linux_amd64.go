//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"os"
)

// InspectAllocation returns the exact original reservation from this discovery's
// captured effective next/head ledger. Pending state is only an observation, not
// durable preparation authority. No activation, quota usage read or write occurs.
func (discovery *ManagerDiscovery) InspectAllocation(ctx context.Context, reservation Reservation) (Allocation, error) {
	if err := reservation.Validate(); err != nil {
		return Allocation{}, err
	}
	var result Allocation
	err := discovery.withObservation(ctx, nil, func(m *Manager, guard quotaObservationGuard) error {
		var err error
		result, err = observeAllocation(ctx, reservation, guard)
		return err
	})
	if err != nil {
		return Allocation{}, err
	}
	return result, nil
}

// ReadFreshPrefix observes only an original reserved/limits-prepared creator's
// held parent and fixed born leaves. The same captured ledger, FD/flock and all
// borrowed directories remain retained through the final inventory recheck.
// This grants no mkdir ownership or permission to fill missing birth records.
func (discovery *ManagerDiscovery) ReadFreshPrefix(ctx context.Context, reservation Reservation, parent *os.File, leaves []*os.File) (FreshDirectoryPrefixObservation, error) {
	if err := reservation.Validate(); err != nil {
		return FreshDirectoryPrefixObservation{}, err
	}
	if len(leaves) > directoryCount(reservation.Intent.Policy.Scope) {
		return FreshDirectoryPrefixObservation{}, errors.New("fresh quota prefix exceeds fixed scope")
	}
	var result FreshDirectoryPrefixObservation
	err := discovery.withObservation(ctx, append([]*os.File{parent}, leaves...), func(m *Manager, guard quotaObservationGuard) error {
		var err error
		result, err = m.readFreshPrefix(ctx, reservation, parent, leaves, guard)
		return err
	})
	if err != nil {
		return FreshDirectoryPrefixObservation{}, err
	}
	return result, nil
}

// InspectControlParent compares the creator's durable full parent birth facts
// against the original live allocation in the captured next/head inventory.
// It neither adopts a different ledger nor queries usage or synchronizes files.
func (discovery *ManagerDiscovery) InspectControlParent(ctx context.Context, reservation Reservation, original FreshDirectoryFacts, parent *os.File) error {
	if err := reservation.Validate(); err != nil {
		return err
	}
	return discovery.withObservation(ctx, []*os.File{parent}, func(m *Manager, guard quotaObservationGuard) error {
		return m.inspectControlParent(ctx, reservation, original, parent, guard)
	})
}

// InspectDirectoryPreparation validates the original complete directory graph
// at limits_prepared, directories_bound or directories_prepared, using the same
// read-only checks as Manager. Pending next does not prove durable labeling or
// enforcement. The creator still verifies its owner/fresh records and final mode.
func (discovery *ManagerDiscovery) InspectDirectoryPreparation(ctx context.Context, reservation Reservation, binding DirectoryBinding, parent *os.File, leaves []*os.File) (AllocationState, error) {
	if err := binding.ValidateFor(reservation); err != nil {
		return "", err
	}
	if len(leaves) != directoryCount(reservation.Intent.Policy.Scope) {
		return "", errors.New("quota directory inspection requires the full fixed graph")
	}
	var result AllocationState
	err := discovery.withObservation(ctx, append([]*os.File{parent}, leaves...), func(m *Manager, guard quotaObservationGuard) error {
		var err error
		result, err = m.inspectDirectoryPreparation(ctx, reservation, binding, parent, leaves, guard)
		return err
	})
	if err != nil {
		return "", err
	}
	return result, nil
}

// withObservation serializes all recovery observations with Activate/Close and
// holds the original root and borrowed directory FDs through the last fence.
// Its guard reads the captured effective ledger directly: it never installs a
// journal into the dormant Manager or calls the active Manager.check path.
// Every failure is propagated so typed public callers erase any partial result.
func (discovery *ManagerDiscovery) withObservation(ctx context.Context, files []*os.File, run func(*Manager, quotaObservationGuard) error) error {
	if discovery == nil || discovery.state == nil {
		return errors.New("quota discovery is unavailable")
	}
	if ctx == nil || run == nil {
		return errors.New("quota discovery observation context and callback are required")
	}
	s := discovery.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.manager == nil || s.consumed {
		return ErrReopenRequired
	}
	m := s.manager
	guard := quotaObservationGuard{
		check: func(ctx context.Context) error {
			if err := s.inventory.verify(ctx, m); err != nil {
				return err
			}
			return ctx.Err()
		},
		finish: func(ctx context.Context, finalDirectories func() error) error {
			// Finish configuration reads before the final named-root and
			// directory facts. A later complete guard could conceal a graph
			// mutation from its configuration callbacks, so only original
			// controls, native root-path checks and cancellation may follow.
			if err := s.inventory.verify(ctx, m); err != nil {
				return err
			}
			if err := m.verifyRoot(ctx); err != nil {
				return err
			}
			if finalDirectories != nil {
				if err := finalDirectories(); err != nil {
					return err
				}
			}
			return s.finishObservation(ctx)
		},
		allocation: func(reservation Reservation) (Allocation, error) {
			for _, record := range s.inventory.effective().journal.Allocations {
				if m.reservation(record) == reservation {
					return record, nil
				}
			}
			return Allocation{}, ErrConflict
		},
	}
	return holdDirectoryFiles(append([]*os.File{m.root}, files...), func() error {
		if err := guard.check(ctx); err != nil {
			return err
		}
		if err := run(m, guard); err != nil {
			return err
		}
		return s.finishObservation(ctx)
	})
}

// finishObservation checks retained controls, the native root pathname and
// cancellation after final directory reads. It performs no configuration GET
// and cannot replace the captured graph with newer facts.
func (s *managerDiscoveryState) finishObservation(ctx context.Context) error {
	if err := s.inventory.verifyControls(s.manager); err != nil {
		return err
	}
	return s.manager.verifyObservationRootPath(ctx)
}
