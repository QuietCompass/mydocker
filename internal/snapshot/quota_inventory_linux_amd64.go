//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
)

// QuotaInventory retains the exclusive handle's original allocator and source
// inventories for a wider startup join. The allocator must remain in discovery,
// including for empty stores; activation cannot silently refresh these originals.
func (discovery *QuotaDiscovery) QuotaInventory(ctx context.Context) (QuotaInventory, error) {
	if discovery == nil || discovery.state == nil {
		return QuotaInventory{}, errors.New("quota Snapshot discovery is unavailable")
	}
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return QuotaInventory{}, os.ErrClosed
	}
	if err := discovery.verifyOriginDiscovery(ctx); err != nil {
		return QuotaInventory{}, err
	}
	inventory, err := state.quotaInventory(ctx)
	if err != nil {
		return QuotaInventory{}, err
	}
	if err := discovery.verifyOriginDiscovery(ctx); err != nil {
		return QuotaInventory{}, err
	}
	if err := state.verifyRoots(ctx); err != nil {
		return QuotaInventory{}, err
	}
	if err := state.store.verifyRecoveryOriginals(ctx, state.inventory); err != nil {
		return QuotaInventory{}, err
	}
	return inventory, nil
}
