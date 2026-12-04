//go:build linux && amd64

package storagequota

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// ManagerDiscovery owns a read-only recovery inventory and its original root
// flock until Activate transfers that same FD to a Manager or Close releases it.
// Copies share one state, so closing an old handle cannot close an activated
// Manager. Discovery neither initializes missing history nor proves durability.
type ManagerDiscovery struct{ state *managerDiscoveryState }

// managerDiscoveryState serializes reads, activation and closure of the one
// retained inventory; failed activation consumes it instead of adopting updates.
type managerDiscoveryState struct {
	mu        sync.Mutex
	manager   *Manager
	inventory managerDiscoveryInventory
	consumed  bool
	activated *managerActivationWitness
}

// managerDiscoveryInventory retains exact original control inodes and bytes;
// slots are owner/head/next, including explicit absence, never a new allocator.
type managerDiscoveryInventory struct {
	owner, head, next *managerDiscoveryRecord
	filesystem        filesystemQuota
	attributes        projectAttributes
}

// DiscoverManager validates the complete existing allocator before any control
// file Sync, pending promotion or GETQUOTA. Callers must finish their global
// read-only recovery gate before Activate, or Close this retained root lock.
func DiscoverManager(ctx context.Context, path string, config ManagerConfig) (*ManagerDiscovery, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("project quota manager requires rootful execution")
	}
	return discoverManagerWithOps(ctx, path, config, readDirectoryIdentity, readManagerEpoch, nativeQuotaABI(), nativeJournalIO())
}

// discoverManagerWithOps injects all ext4/quota/epoch operations while retaining
// actual private-file and flock behavior for ordinary recovery tests.
func discoverManagerWithOps(ctx context.Context, path string, config ManagerConfig, read func(*os.File) (directoryIdentity, error), readEpoch func(*os.File) (quotaMountEpoch, error), abi quotaABI, files journalIO) (discovery *ManagerDiscovery, resultErr error) {
	if ctx == nil {
		return nil, errors.New("quota discovery context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if err := files.validate(); err != nil {
		return nil, err
	}
	if read == nil || readEpoch == nil || abi.quota == nil || abi.ioctl == nil || abi.syncfs == nil {
		return nil, errors.New("quota discovery kernel adapter is incomplete")
	}
	root, err := openQuotaRoot(path)
	if err != nil {
		return nil, err
	}
	m := &Manager{path: path, root: root, config: config, readIdentity: read, readEpoch: readEpoch, abi: abi, files: files}
	state := &managerDiscoveryState{manager: m}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, state.closeOwned())
			discovery = nil
		}
	}()
	m.identity, err = read(root)
	if err != nil {
		return nil, err
	}
	if err := validateManagerRoot(m.identity); err != nil {
		return nil, err
	}
	m.epoch, err = readEpoch(root)
	if err != nil {
		return nil, err
	}
	if err := validateManagerEpoch(m.epoch, m.identity); err != nil {
		return nil, err
	}
	if err := unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("exclusive filesystem quota discovery lock: %w", err)
	}
	if err := m.verifyRoot(ctx); err != nil {
		return nil, err
	}
	state.inventory.filesystem, state.inventory.attributes, err = readDiscoveryConfiguration(ctx, m)
	if err != nil {
		return nil, err
	}
	for _, slot := range []struct {
		name   string
		target **managerDiscoveryRecord
	}{{ownerMarkerName, &state.inventory.owner}, {journalName, &state.inventory.head}, {nextJournalName, &state.inventory.next}} {
		*slot.target, err = openDiscoveryRecord(m, slot.name)
		if err != nil {
			return nil, err
		}
	}
	if err := state.inventory.validateGraph(m); err != nil {
		return nil, err
	}
	if err := state.inventory.verify(ctx, m); err != nil {
		return nil, err
	}
	return &ManagerDiscovery{state: state}, nil
}

// List returns a value copy of the whole original effective ledger: a validated
// pending successor takes precedence over head, but is not yet durable authority.
// Every call rechecks the same captured files/config/epoch without any mutation.
func (discovery *ManagerDiscovery) List(ctx context.Context) ([]Allocation, error) {
	if discovery == nil || discovery.state == nil {
		return nil, errors.New("quota discovery is unavailable")
	}
	s := discovery.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.manager == nil || s.consumed {
		return nil, ErrReopenRequired
	}
	if err := s.inventory.verify(ctx, s.manager); err != nil {
		return nil, err
	}
	return append([]Allocation{}, s.inventory.effective().journal.Allocations...), nil
}

// Activate consumes the one discovery after the caller's global recovery gate.
// It revalidates exact original bytes/inodes before the first sync, synchronizes
// only retained control FDs, and promotes only the originally captured next.
// Any error returns no Manager and closes this discovery; explicit rediscovery
// is required even if an earlier sync/rename may already have taken effect.
func (discovery *ManagerDiscovery) Activate(ctx context.Context) (manager *Manager, resultErr error) {
	if discovery == nil || discovery.state == nil {
		return nil, errors.New("quota discovery is unavailable")
	}
	s := discovery.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.manager == nil || s.consumed {
		return nil, ErrReopenRequired
	}
	s.consumed = true
	m := s.manager
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, s.closeOwned())
			manager = nil
		}
	}()
	active := s.inventory
	if err := active.verify(ctx, m); err != nil {
		return nil, err
	}
	if err := active.syncOriginal(ctx, m, active.owner); err != nil {
		return nil, err
	}
	if active.next != nil {
		if err := active.syncOriginal(ctx, m, active.next); err != nil {
			return nil, err
		}
		if err := active.verify(ctx, m); err != nil {
			return nil, err
		}
		if err := m.files.rename(m.root, active.head == nil); err != nil {
			return nil, err
		}
		// Rename may update ctime, but never the successor's inode, bytes or
		// other stable fields. The old head FD stays retained until cleanup.
		if err := active.next.verifyPromoted(m); err != nil {
			return nil, err
		}
		active.head, active.next = active.next, nil
		if err := active.verify(ctx, m); err != nil {
			return nil, err
		}
		if err := m.files.sync(m.root); err != nil {
			return nil, err
		}
	} else {
		if err := active.syncOriginal(ctx, m, active.head); err != nil {
			return nil, err
		}
	}
	if err := active.verify(ctx, m); err != nil {
		return nil, err
	}
	m.ownerChecksum = active.owner.journal.Checksum
	m.journal = active.head.journal
	if err := s.closeRecords(); err != nil {
		return nil, err
	}
	// Reopen only to compare the same original inode/bytes after owned Close
	// callbacks; this cannot select a replacement head or a newer successor.
	if err := active.verify(ctx, m); err != nil {
		return nil, err
	}
	if err := m.check(ctx); err != nil {
		return nil, err
	}
	if err := active.verifyControls(m); err != nil {
		return nil, err
	}
	// The last temporary control Close may change an earlier control or root.
	// Finish all owned Close callbacks before native original-identity fences;
	// a failed final fence still consumes activation and closes its owned root.
	if err := m.verifyObservationRootPath(ctx); err != nil {
		return nil, err
	}
	if err := active.verifyActivatedControlStats(m); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.activated = newManagerActivationWitness(m, active)
	s.manager = nil
	return m, nil
}

// Close abandons discovery without sync/promotion and releases every owned FD.
// Repeated Close, including through a copy after activation, cannot close the
// Manager that now owns the original root descriptor and filesystem flock.
func (discovery *ManagerDiscovery) Close() error {
	if discovery == nil || discovery.state == nil {
		return nil
	}
	s := discovery.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consumed = true
	return s.closeOwned()
}

// effective selects only the previously validated full successor, preserving
// all historical reservations and tombstones for the caller's global graph gate.
func (inventory managerDiscoveryInventory) effective() *managerDiscoveryRecord {
	if inventory.next != nil {
		return inventory.next
	}
	return inventory.head
}

// validateGraph reproduces only load's read-only legality decisions. It never
// initializes, syncs or promotes a slot, and binds the initial next to owner.
func (inventory managerDiscoveryInventory) validateGraph(m *Manager) error {
	if inventory.owner == nil {
		if inventory.head != nil || inventory.next != nil {
			return fmt.Errorf("%w: quota history exists without original owner", ErrUnknown)
		}
		return ErrUninitialized
	}
	for _, record := range []*managerDiscoveryRecord{inventory.owner, inventory.head, inventory.next} {
		if record != nil {
			if err := m.verifyJournalBinding(record.journal); err != nil {
				return err
			}
		}
	}
	if inventory.owner.journal.Revision != 1 {
		return fmt.Errorf("%w: quota owner is not the original initial document", ErrUnknown)
	}
	if inventory.head == nil {
		if inventory.next == nil {
			return fmt.Errorf("%w: quota owner exists without original history", ErrUnknown)
		}
		if inventory.next.journal.Revision != 1 || !bytes.Equal(inventory.owner.raw, inventory.next.raw) {
			return fmt.Errorf("%w: quota initial successor differs from owner", ErrUnknown)
		}
		return requireFreshFilesystem(m.root, true)
	}
	if inventory.next != nil {
		return inventory.head.journal.successor(inventory.next.journal)
	}
	return nil
}

// verify checks exact presence, held/named inode and original canonical bytes,
// bracketed by root/config/epoch reads. It cannot adopt another valid successor.
func (inventory managerDiscoveryInventory) verify(ctx context.Context, m *Manager) error {
	if err := m.verifyRoot(ctx); err != nil {
		return err
	}
	if err := inventory.validateGraph(m); err != nil {
		return err
	}
	if err := inventory.verifyConfiguration(ctx, m); err != nil {
		return err
	}
	if err := inventory.verifyControls(m); err != nil {
		return err
	}
	if inventory.head == nil {
		if err := requireFreshFilesystem(m.root, true); err != nil {
			return err
		}
	}
	if err := m.verifyRoot(ctx); err != nil {
		return err
	}
	if err := inventory.verifyConfiguration(ctx, m); err != nil {
		return err
	}
	// Configuration reads can observe a concurrent control replacement after
	// the earlier inventory check. End with original controls immediately
	// before callers may sync or rename; never put another config GET here.
	if inventory.head == nil {
		if err := requireFreshFilesystem(m.root, true); err != nil {
			return err
		}
	}
	return inventory.verifyControls(m)
}

// verifyControls is the final original-file fence after root/config reads and
// before any activation effect or Manager handoff. It accepts neither a newer
// valid successor nor a same-byte replacement inode in any original slot.
func (inventory managerDiscoveryInventory) verifyControls(m *Manager) error {
	for _, slot := range []struct {
		name   string
		record *managerDiscoveryRecord
	}{{ownerMarkerName, inventory.owner}, {journalName, inventory.head}, {nextJournalName, inventory.next}} {
		if err := verifyDiscoverySlot(m, slot.name, slot.record); err != nil {
			return err
		}
	}
	return nil
}

// verifyConfiguration keeps the original supported quota format, internal inode,
// grace configuration and control-root attributes across discovery and activation.
func (inventory managerDiscoveryInventory) verifyConfiguration(ctx context.Context, m *Manager) error {
	filesystem, attributes, err := readDiscoveryConfiguration(ctx, m)
	if err != nil {
		return err
	}
	if filesystem != inventory.filesystem || attributes != inventory.attributes {
		return fmt.Errorf("%w: quota discovery configuration changed", ErrUnknown)
	}
	return nil
}

// readDiscoveryConfiguration performs only format/info/state and attribute GETs,
// comparing two complete reads while retaining the actual root FD reference.
func readDiscoveryConfiguration(ctx context.Context, m *Manager) (filesystem filesystemQuota, attributes projectAttributes, resultErr error) {
	resultErr = withQuotaFD(ctx, m.root, func(fd int) error {
		for pass := 0; pass < 2; pass++ {
			fs, err := m.abi.readFilesystem(fd)
			if err != nil {
				return err
			}
			attrs, err := m.abi.readAttributes(fd)
			if err != nil {
				return err
			}
			if attrs.ProjectID != 0 || attrs.Flags&projectInherit != 0 {
				return fmt.Errorf("%w: quota discovery root is not default noninheriting project", ErrUnknown)
			}
			if pass == 0 {
				filesystem, attributes = fs, attrs
			} else if filesystem != fs || attributes != attrs {
				return fmt.Errorf("%w: quota configuration changed during discovery", ErrUnknown)
			}
		}
		return nil
	})
	if resultErr != nil {
		return filesystemQuota{}, projectAttributes{}, resultErr
	}
	return filesystem, attributes, nil
}

// syncOriginal is used only after activation consumes discovery. Each sync
// targets an already-held original FD and is followed by full inventory checks.
func (inventory managerDiscoveryInventory) syncOriginal(ctx context.Context, m *Manager, record *managerDiscoveryRecord) error {
	if err := inventory.verify(ctx, m); err != nil {
		return err
	}
	if record == nil || record.file == nil {
		return fmt.Errorf("%w: original quota sync descriptor unavailable", ErrUnknown)
	}
	if err := m.files.sync(record.file); err != nil {
		return err
	}
	if err := inventory.verify(ctx, m); err != nil {
		return err
	}
	if err := m.files.sync(m.root); err != nil {
		return err
	}
	return inventory.verify(ctx, m)
}

// closeRecords releases all original control files exactly once, joining errors
// even if an earlier Close fails. The root lock remains until transfer or Close.
func (s *managerDiscoveryState) closeRecords() error {
	var result error
	if s.manager == nil {
		return nil
	}
	for _, record := range []*managerDiscoveryRecord{s.inventory.owner, s.inventory.head, s.inventory.next} {
		if record != nil && record.file != nil {
			file := record.file
			record.file = nil
			result = errors.Join(result, s.manager.files.close(file))
		}
	}
	return result
}

// closeOwned invalidates first, then closes all files including the root lock;
// close failures cannot cause a later call to close a reused numeric descriptor.
func (s *managerDiscoveryState) closeOwned() error {
	result := s.closeRecords()
	if s.manager == nil {
		return result
	}
	m := s.manager
	s.manager = nil
	return errors.Join(result, m.Close())
}
