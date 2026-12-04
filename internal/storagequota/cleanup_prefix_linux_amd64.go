//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// InspectCleanupPrefix compares the remaining private fixed leaf prefix with
// the creator's immutable original graph and unchanged allocation stage. It
// allows work, then upper, to have been removed, but never shortens the original
// binding, adopts missing births, reads charged quota or performs writes/Sync.
// The caller holds its lifecycle fence, proves the original parent's name and
// reference release, and owns deletion and borrowed FD Close. A zero-birth graph
// requires nil parent and no leaves; that ledger-only case proves no path absence.
func (m *Manager) InspectCleanupPrefix(ctx context.Context, reservation Reservation, original CleanupDirectoryGraph, parent *os.File, leaves []*os.File) error {
	if err := validateCleanupPrefix(reservation, original, parent, leaves); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return holdDirectoryFiles(cleanupPrefixFiles(parent, leaves), func() error {
		return m.withCleanupControlFence(ctx, func(guard quotaObservationGuard) error {
			return m.inspectCleanupPrefix(ctx, reservation, original, parent, leaves, guard)
		})
	})
}

// withCleanupControlFence pins the active owner's/head's original inode and raw
// bytes for this cleanup observation. The general active guard binds checksums;
// cleanup additionally rejects same-byte replacements during directory reads.
// Owned record Close errors stop success, followed by native slot/root checks.
func (m *Manager) withCleanupControlFence(ctx context.Context, run func(quotaObservationGuard) error) (resultErr error) {
	if err := m.check(ctx); err != nil {
		return err
	}
	var inventory managerDiscoveryInventory
	closeRecords := func() error {
		var closeErr error
		for _, record := range []*managerDiscoveryRecord{inventory.owner, inventory.head, inventory.next} {
			if record != nil && record.file != nil {
				closeErr = errors.Join(closeErr, m.files.close(record.file))
				record.file = nil
			}
		}
		return closeErr
	}
	defer func() { resultErr = errors.Join(resultErr, closeRecords()) }()
	for _, slot := range []struct {
		name   string
		target **managerDiscoveryRecord
	}{{ownerMarkerName, &inventory.owner}, {journalName, &inventory.head}, {nextJournalName, &inventory.next}} {
		record, err := openDiscoveryRecord(m, slot.name)
		if err != nil {
			return err
		}
		*slot.target = record
	}
	if inventory.owner == nil || inventory.head == nil || inventory.next != nil || inventory.owner.journal.Checksum != m.ownerChecksum || inventory.head.journal.Checksum != m.journal.Checksum {
		return fmt.Errorf("%w: cleanup observation lost original active controls", ErrUnknown)
	}
	if err := inventory.validateGraph(m); err != nil {
		return err
	}
	guard := m.observationGuard()
	finish := guard.finish
	guard.finish = func(ctx context.Context, verifyDirectories func() error) error {
		if err := finish(ctx, verifyDirectories); err != nil {
			return err
		}
		return inventory.verifyControls(m)
	}
	if err := run(guard); err != nil {
		return err
	}
	if err := closeRecords(); err != nil {
		return err
	}
	if err := inventory.verifyControls(m); err != nil {
		return err
	}
	if err := m.verifyObservationRootPath(ctx); err != nil {
		return err
	}
	// No adapter callback or owned Close follows this native slot check.
	// It catches a replacement made while a post-Close reader was closing.
	for _, slot := range []struct {
		name   string
		record *managerDiscoveryRecord
	}{{ownerMarkerName, inventory.owner}, {journalName, inventory.head}, {nextJournalName, inventory.next}} {
		var stat unix.Stat_t
		err := unix.Fstatat(int(m.root.Fd()), slot.name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if slot.record == nil {
			if !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("%w: final cleanup absent slot changed: %v", ErrUnknown, err)
			}
		} else if err != nil || !sameJournalStat(stat, slot.record.stat) {
			return fmt.Errorf("%w: final cleanup control identity changed: %v", ErrUnknown, err)
		}
	}
	return ctx.Err()
}

// InspectCleanupPrefix uses the captured effective next/head without activating
// it. Like Manager's observation it grants no deletion or release authority;
// Close/Activate and all original controls remain fenced for the complete read.
func (discovery *ManagerDiscovery) InspectCleanupPrefix(ctx context.Context, reservation Reservation, original CleanupDirectoryGraph, parent *os.File, leaves []*os.File) error {
	if err := validateCleanupPrefix(reservation, original, parent, leaves); err != nil {
		return err
	}
	return discovery.withObservation(ctx, cleanupPrefixFiles(parent, leaves), func(m *Manager, guard quotaObservationGuard) error {
		return m.inspectCleanupPrefix(ctx, reservation, original, parent, leaves, guard)
	})
}

// validateCleanupPrefix rejects holes and attempts to reinterpret a removed
// parent as an unborn one before any ledger or directory observations occur.
func validateCleanupPrefix(reservation Reservation, original CleanupDirectoryGraph, parent *os.File, leaves []*os.File) error {
	if err := original.ValidateFor(reservation); err != nil {
		return err
	}
	if original.BirthCount == 0 {
		if parent != nil || len(leaves) != 0 {
			return fmt.Errorf("%w: zero-birth cleanup graph has directory descriptors", ErrUnknown)
		}
		return nil
	}
	if parent == nil || len(leaves) > int(original.BirthCount)-1 {
		return fmt.Errorf("%w: cleanup prefix exceeds its original births or lacks its parent", ErrUnknown)
	}
	return nil
}

// cleanupPrefixFiles selects only actual borrowed descriptors; zero births do
// not fabricate a nil directory reference or claim the creator's paths absent.
func cleanupPrefixFiles(parent *os.File, leaves []*os.File) []*os.File {
	if parent == nil {
		return nil
	}
	return append([]*os.File{parent}, leaves...)
}

// inspectCleanupPrefix shares versioned private/published directory checks while preserving the
// active or captured ledger guard selected and locked by the public caller.
func (m *Manager) inspectCleanupPrefix(ctx context.Context, reservation Reservation, original CleanupDirectoryGraph, parent *os.File, leaves []*os.File, guard quotaObservationGuard) error {
	return holdDirectoryFiles(cleanupPrefixFiles(parent, leaves), func() error {
		if err := guard.check(ctx); err != nil {
			return err
		}
		record, err := guard.allocation(reservation)
		if err != nil {
			return err
		}
		if record.State != original.FromState || record.Directories != original.Directories || record.Retirement != (RetirementCheckpoint{}) {
			return fmt.Errorf("%w: cleanup graph differs from its original preparation stage", ErrConflict)
		}
		if parent == nil {
			return guard.finish(ctx, nil)
		}
		verify := func() error { return m.verifyCleanupPrefix(ctx, reservation, original, parent, leaves) }
		for pass := 0; pass < 2; pass++ {
			if err := verify(); err != nil {
				return err
			}
		}
		return guard.finish(ctx, verify)
	})
}

// verifyCleanupPrefix checks all remaining held and fixed named inodes against
// full original birth facts and rejects extra names or absent suffix reappearance.
// Only the explicit published layout permits payloads/frozen final upper mode.
// Bound labels may be wholly original or wholly prepared;
// prepared labels must remain exact. All parents remain private/default project.
func (m *Manager) verifyCleanupPrefix(ctx context.Context, reservation Reservation, original CleanupDirectoryGraph, parent *os.File, leaves []*os.File) error {
	if err := m.verifyCleanupParent(ctx, original.Parent, parent); err != nil {
		return err
	}
	if err := m.requireCleanupNames(ctx, reservation, parent, len(leaves)); err != nil {
		return err
	}
	for i, leaf := range leaves {
		if err := m.verifyCleanupGraphLeaf(ctx, reservation, original, i, leaf); err != nil {
			return err
		}
		name := directoryLeafName(reservation.Intent.Policy.Scope, i)
		fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
		})
		if err != nil {
			return err
		}
		named := os.NewFile(uintptr(fd), name)
		if err := errors.Join(m.verifyCleanupGraphLeaf(ctx, reservation, original, i, named), m.files.close(named)); err != nil {
			return err
		}
	}
	if err := m.verifyCleanupParent(ctx, original.Parent, parent); err != nil {
		return err
	}
	return m.requireCleanupNames(ctx, reservation, parent, len(leaves))
}

// verifyCleanupParent compares every durable parent fact and current complete
// boot/mount epoch; current default project alone cannot substitute for its birth.
func (m *Manager) verifyCleanupParent(ctx context.Context, original FreshDirectoryFacts, parent *os.File) error {
	if err := m.verifyDirectoryNode(parent, original.Identity, true); err != nil {
		return err
	}
	facts, err := m.readFreshDirectoryFacts(ctx, parent)
	if err != nil {
		return err
	}
	if facts != original {
		return fmt.Errorf("%w: original cleanup parent birth differs", ErrUnknown)
	}
	return nil
}

// verifyCleanupGraphLeaf preserves private-empty semantics and separately
// checks a published overlay's frozen final permissions and exact prepared
// labels. Payload traversal/removal and reference release belong to the creator.
func (m *Manager) verifyCleanupGraphLeaf(ctx context.Context, reservation Reservation, graph CleanupDirectoryGraph, index int, leaf *os.File) error {
	original := graph.Leaves[index]
	if graph.Layout == CleanupExternalControlsV1 {
		return m.verifyCleanupLeaf(ctx, reservation, graph.FromState, original, leaf)
	}
	if err := m.verifyDirectoryNode(leaf, original.Identity, false); err != nil {
		return err
	}
	identity, err := m.readIdentity(leaf)
	if err != nil {
		return err
	}
	mode := uint32(unix.S_IFDIR | 0o700)
	if index == 0 {
		mode = unix.S_IFDIR | graph.UpperMode
	}
	if identity.FilesystemUUID != original.FilesystemUUID || identity.Device != original.Device || identity.MountID != original.MountID || identity.Inode != original.Identity.Inode || identity.Generation != original.Identity.Generation || identity.Mode != mode || identity.UID != original.UID || identity.GID != original.GID {
		return fmt.Errorf("%w: published cleanup original leaf differs", ErrUnknown)
	}
	return withQuotaFD(ctx, leaf, func(fd int) error {
		attrs, err := m.abi.readAttributes(fd)
		if err != nil {
			return err
		}
		if attrs != (projectAttributes{ProjectID: reservation.ProjectID, Flags: original.Flags | projectInherit}) {
			return fmt.Errorf("%w: published cleanup labels changed", ErrUnknown)
		}
		return nil
	})
}

// verifyCleanupLeaf checks the immutable original identity and private ownership
// plus only the labels permitted by its exact original ledger stage. It opens a
// separate enumeration descriptor for emptiness and propagates every owned Close.
func (m *Manager) verifyCleanupLeaf(ctx context.Context, reservation Reservation, state AllocationState, original FreshDirectoryFacts, leaf *os.File) error {
	if err := m.verifyDirectoryNode(leaf, original.Identity, true); err != nil {
		return err
	}
	identity, err := m.readIdentity(leaf)
	if err != nil {
		return err
	}
	if identity.FilesystemUUID != original.FilesystemUUID || identity.Inode != original.Identity.Inode || identity.Generation != original.Identity.Generation || identity.Device != original.Device || identity.MountID != original.MountID || identity.UID != original.UID || identity.GID != original.GID || identity.Mode != original.Mode {
		return fmt.Errorf("%w: original cleanup leaf birth differs", ErrUnknown)
	}
	if err := m.requireEmptyDirectory(leaf); err != nil {
		return err
	}
	return withQuotaFD(ctx, leaf, func(fd int) error {
		attrs, err := m.abi.readAttributes(fd)
		if err != nil {
			return err
		}
		initial := projectAttributes{ProjectID: original.ProjectID, Flags: original.Flags}
		labeled := projectAttributes{ProjectID: reservation.ProjectID, Flags: original.Flags | projectInherit}
		allowed := attrs == initial && state != AllocationDirectoriesPrepared
		allowed = allowed || attrs == labeled && (state == AllocationDirectoriesBound || state == AllocationDirectoriesPrepared)
		if !allowed {
			return fmt.Errorf("%w: cleanup leaf labels differ from its original stage", ErrUnknown)
		}
		return nil
	})
}

// requireCleanupNames enumerates the exact remaining fixed layout, with an
// independent bounded descriptor and explicit absent suffix checks. No internal
// control names are silently permitted by the external-controls layout.
func (m *Manager) requireCleanupNames(ctx context.Context, reservation Reservation, parent *os.File, count int) (resultErr error) {
	if err := requireFreshAbsentSuffix(ctx, reservation, parent, count); err != nil {
		return err
	}
	fd, err := unix.Openat(int(parent.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "quota-cleanup-parent-entries")
	defer func() { resultErr = errors.Join(resultErr, m.files.close(file)) }()
	names, err := file.Readdirnames(directoryCount(reservation.Intent.Policy.Scope) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(names) != count {
		return fmt.Errorf("%w: cleanup parent has missing or extra entries", ErrUnknown)
	}
	seen := make(map[string]bool, count)
	for _, name := range names {
		allowed := false
		for i := 0; i < count; i++ {
			allowed = allowed || name == directoryLeafName(reservation.Intent.Policy.Scope, i)
		}
		if !allowed || seen[name] {
			return fmt.Errorf("%w: cleanup parent has an unexpected entry", ErrUnknown)
		}
		seen[name] = true
	}
	return ctx.Err()
}
