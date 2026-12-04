//go:build linux && amd64

package storagequota

import "context"

// InspectAllocation returns the original full reservation's current durable
// allocation, including retiring/retired tombstones, after two complete manager
// checks. It performs no GETQUOTA, SET, sync or ledger changes. Observing a state
// does not grant permission to prepare or recapture a consumed reservation.
func (m *Manager) InspectAllocation(ctx context.Context, reservation Reservation) (Allocation, error) {
	if err := reservation.Validate(); err != nil {
		return Allocation{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return observeAllocation(ctx, reservation, m.observationGuard())
}

// observeAllocation reads a complete original reservation through the caller's
// explicit ledger guard. It grants no mutation authority to a pending record.
func observeAllocation(ctx context.Context, reservation Reservation, guard quotaObservationGuard) (Allocation, error) {
	if err := guard.check(ctx); err != nil {
		return Allocation{}, err
	}
	result, err := guard.allocation(reservation)
	if err != nil {
		return Allocation{}, err
	}
	if err := guard.finish(ctx, nil); err != nil {
		return Allocation{}, err
	}
	return result, nil
}
