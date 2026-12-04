//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
)

// managerActivationWitness binds one successful activation to its exact Go
// object and original durable controls. It owns no FDs and survives closing old
// discovery handles; it is an initial handoff witness, not a health baseline.
type managerActivationWitness struct {
	manager   *Manager
	root      *os.File
	identity  directoryIdentity
	epoch     quotaMountEpoch
	config    ManagerConfig
	inventory managerDiscoveryInventory
}

// newManagerActivationWitness detaches the final promoted inventory only after
// Activate has succeeded. Its records retain original bytes/stat without keeping
// discovery-owned FDs or aliasing the Manager's mutable allocation slice.
func newManagerActivationWitness(m *Manager, inventory managerDiscoveryInventory) *managerActivationWitness {
	clone := inventory
	for _, slot := range []struct {
		source *managerDiscoveryRecord
		target **managerDiscoveryRecord
	}{{inventory.owner, &clone.owner}, {inventory.head, &clone.head}, {inventory.next, &clone.next}} {
		if slot.source == nil {
			continue
		}
		record := *slot.source
		record.file = nil
		record.raw = append([]byte(nil), slot.source.raw...)
		record.journal.Allocations = append([]Allocation{}, slot.source.journal.Allocations...)
		*slot.target = &record
	}
	return &managerActivationWitness{manager: m, root: m.root, identity: m.identity, epoch: m.epoch, config: m.config, inventory: clone}
}

// VerifyActivatedManager verifies the exact Manager successfully returned by
// this discovery, including through copied/closed discovery handles. It is only
// for the immediate original handoff: a later legitimate journal transition
// invalidates it. Verification never activates, synchronizes, queries project or
// configuration quotas, updates a baseline, or closes/consumes the active Manager.
func (discovery *ManagerDiscovery) VerifyActivatedManager(ctx context.Context, manager *Manager) error {
	if ctx == nil {
		return errors.New("quota activation verification context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if discovery == nil || discovery.state == nil {
		return errors.New("quota discovery is unavailable")
	}
	s := discovery.state
	s.mu.Lock()
	defer s.mu.Unlock()
	witness := s.activated
	if witness == nil || !s.consumed || s.manager != nil {
		return ErrReopenRequired
	}
	if manager == nil || witness.manager != manager {
		return fmt.Errorf("%w: manager did not originate from this activation", ErrConflict)
	}
	// Discovery Close already uses state.mu -> Manager.mu. Manager operations
	// never acquire discovery state, so verification keeps the same lock order.
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.root == nil || manager.poisoned {
		return ErrReopenRequired
	}
	if manager.root != witness.root || manager.identity != witness.identity || manager.epoch != witness.epoch || manager.config != witness.config || witness.inventory.owner == nil || witness.inventory.head == nil || witness.inventory.next != nil || manager.ownerChecksum != witness.inventory.owner.journal.Checksum || !reflect.DeepEqual(manager.journal, witness.inventory.head.journal) {
		return fmt.Errorf("%w: original activated manager binding changed", ErrUnknown)
	}
	if err := manager.verifyRoot(ctx); err != nil {
		return err
	}
	if err := witness.inventory.verifyControls(manager); err != nil {
		return err
	}
	if err := manager.verifyObservationRootPath(ctx); err != nil {
		return err
	}
	// Root and metadata Close callbacks have all finished. Native stat retains
	// each complete immutable file identity, including ctime/mtime/size, so a
	// late callback cannot replace earlier bytes or an inode after its read.
	if err := witness.inventory.verifyActivatedControlStats(manager); err != nil {
		return err
	}
	return ctx.Err()
}

// verifyActivatedControlStats finishes after all owned Close callbacks with
// only native named-file metadata checks. It does not reread quota configuration
// or accept changed immutable bytes merely because their checksum is valid.
func (inventory managerDiscoveryInventory) verifyActivatedControlStats(m *Manager) error {
	for _, slot := range []struct {
		name   string
		record *managerDiscoveryRecord
	}{{ownerMarkerName, inventory.owner}, {journalName, inventory.head}, {nextJournalName, inventory.next}} {
		var observed unix.Stat_t
		err := unix.Fstatat(int(m.root.Fd()), slot.name, &observed, unix.AT_SYMLINK_NOFOLLOW)
		if slot.record == nil {
			if !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("%w: original activation absence changed: %v", ErrUnknown, err)
			}
			continue
		}
		if err != nil || !sameJournalStat(observed, slot.record.stat) {
			return fmt.Errorf("%w: original activated control changed after close: %v", ErrUnknown, err)
		}
	}
	return nil
}
