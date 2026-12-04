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

// PrepareDirectories consumes the source/snapshot creator's original durable
// fresh-leaf records and borrowed private descriptors. That caller alone owns
// mkdir/rmdir, named-parent validation and publication, including Close errors.
// The manager never adopts arbitrary empty trees or creates replacement leaves:
// it first binds the supplied original evidence, then labels only those inodes.
func (m *Manager) PrepareDirectories(ctx context.Context, reservation Reservation, binding DirectoryBinding, parent *os.File, leaves []*os.File) (DirectoryAuthority, error) {
	if err := binding.ValidateFor(reservation); err != nil {
		return DirectoryAuthority{}, err
	}
	if len(leaves) != directoryCount(reservation.Intent.Policy.Scope) {
		return DirectoryAuthority{}, errors.New("quota directory descriptor count differs from fixed scope")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var result DirectoryAuthority
	err := holdDirectoryFiles(append([]*os.File{parent}, leaves...), func() error {
		if err := m.check(ctx); err != nil {
			return err
		}
		index, err := m.find(reservation)
		if err != nil {
			return err
		}
		record := m.journal.Allocations[index]
		if record.State != AllocationLimitsPrepared && record.State != AllocationDirectoriesBound && record.State != AllocationDirectoriesPrepared {
			return fmt.Errorf("%w: quota directory preparation requires live prepared limits", ErrConflict)
		}
		if record.State == AllocationLimitsPrepared {
			observed, err := m.readFreshDirectorySet(ctx, reservation, parent, leaves)
			if err != nil {
				return err
			}
			fresh := observed.directoryBinding()
			if fresh.Parent != binding.Parent || fresh.Leaves != binding.Leaves {
				return fmt.Errorf("%w: original durable fresh binding differs from captured directories", ErrUnknown)
			}
			quota, err := m.inspectPreparedLimits(ctx, record)
			if err != nil {
				return err
			}
			if quota.CurrentBytes != 0 || quota.CurrentInodes != 0 {
				return fmt.Errorf("%w: unbound project already contains charged data", ErrUnknown)
			}
			record.State, record.Directories = AllocationDirectoriesBound, binding
			if err := m.persistDirectoryCheckpoint(ctx, index, record); err != nil {
				return err
			}
		} else if record.Directories != binding {
			return ErrConflict
		}
		if record.State == AllocationDirectoriesBound {
			if err := m.verifyDirectorySet(ctx, reservation, binding, parent, leaves, true, true); err != nil {
				return err
			}
			if _, err := m.inspectPreparedLimits(ctx, record); err != nil {
				return err
			}
			for i, leaf := range leaves {
				if err := m.verifyDirectorySet(ctx, reservation, binding, parent, leaves, true, true); err != nil {
					return err
				}
				expected := projectAttributes{Flags: binding.Leaves[i].InitialFlags}
				if _, err := m.abi.labelDirectory(ctx, leaf, reservation.ProjectID, expected); err != nil {
					return err
				}
			}
			if err := m.syncDirectorySet(parent, leaves); err != nil {
				return err
			}
			if err := m.verifyDirectorySet(ctx, reservation, binding, parent, leaves, true, true); err != nil {
				return err
			}
			if err := m.verifyPreparedLabels(ctx, reservation, binding, leaves); err != nil {
				return err
			}
			quota, err := m.inspectPreparedLimits(ctx, record)
			if err != nil {
				return err
			}
			if quota.CurrentBytes > uint64(reservation.Intent.Policy.AllocatedBytes) || quota.CurrentInodes > uint64(reservation.Intent.Policy.Inodes) || quota.CurrentInodes < uint64(len(leaves)) {
				return fmt.Errorf("%w: initial directory quota baseline is incomplete or exceeds admission", ErrUnknown)
			}
			record.State = AllocationDirectoriesPrepared
			if err := m.persistDirectoryCheckpoint(ctx, index, record); err != nil {
				return err
			}
		}
		authority := DirectoryAuthority{SchemaVersion: 1, Reservation: reservation, Binding: binding}
		if _, err := m.inspectDirectories(ctx, authority, parent, leaves); err != nil {
			return err
		}
		result = authority
		return nil
	})
	if err != nil {
		return DirectoryAuthority{}, err
	}
	return result, nil
}

// InspectDirectories verifies retained prepared authority without relabeling or
// resetting limits. Quota/file synchronization is intentional; this is not a
// zero-I/O query. Mutable leaf UID/GID/mode are checked by the owning source or
// snapshot contract, not compared forever against the initial private leaf mode.
func (m *Manager) InspectDirectories(ctx context.Context, authority DirectoryAuthority, parent *os.File, leaves []*os.File) (LimitObservation, error) {
	if err := authority.Validate(); err != nil {
		return LimitObservation{}, err
	}
	if len(leaves) != directoryCount(authority.Reservation.Intent.Policy.Scope) {
		return LimitObservation{}, errors.New("quota directory descriptor count differs from fixed scope")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var result LimitObservation
	err := holdDirectoryFiles(append([]*os.File{parent}, leaves...), func() error {
		var err error
		result, err = m.inspectDirectories(ctx, authority, parent, leaves)
		return err
	})
	if err != nil {
		return LimitObservation{}, err
	}
	return result, nil
}

// inspectDirectories requires exact original graph and current labels on both
// borrowed and named leaves before returning a quota observation to publication.
func (m *Manager) inspectDirectories(ctx context.Context, authority DirectoryAuthority, parent *os.File, leaves []*os.File) (LimitObservation, error) {
	if err := m.check(ctx); err != nil {
		return LimitObservation{}, err
	}
	index, err := m.find(authority.Reservation)
	if err != nil {
		return LimitObservation{}, err
	}
	record := m.journal.Allocations[index]
	if record.State != AllocationDirectoriesPrepared || record.Directories != authority.Binding {
		return LimitObservation{}, ErrConflict
	}
	if err := m.verifyDirectorySet(ctx, authority.Reservation, authority.Binding, parent, leaves, false, true); err != nil {
		return LimitObservation{}, err
	}
	if err := m.verifyPreparedLabels(ctx, authority.Reservation, authority.Binding, leaves); err != nil {
		return LimitObservation{}, err
	}
	if err := m.syncDirectorySet(parent, leaves); err != nil {
		return LimitObservation{}, err
	}
	quota, err := m.inspectPreparedLimits(ctx, record)
	if err != nil {
		return LimitObservation{}, err
	}
	if err := m.verifyDirectorySet(ctx, authority.Reservation, authority.Binding, parent, leaves, false, true); err != nil {
		return LimitObservation{}, err
	}
	if err := m.verifyPreparedLabels(ctx, authority.Reservation, authority.Binding, leaves); err != nil {
		return LimitObservation{}, err
	}
	if err := m.check(ctx); err != nil {
		return LimitObservation{}, err
	}
	return LimitObservation{Reservation: authority.Reservation, ChargedBytes: quota.CurrentBytes, ChargedInodes: quota.CurrentInodes}, nil
}

// persistDirectoryCheckpoint advances one allocation only; ordinary manager
// persistence fences uncertain writes and verifies the same full successor graph.
func (m *Manager) persistDirectoryCheckpoint(ctx context.Context, index int, record Allocation) error {
	next := m.journal
	next.Allocations = append([]Allocation{}, m.journal.Allocations...)
	next.Allocations[index] = record
	next.Revision++
	next.ParentChecksum = m.journal.Checksum
	sealed, err := sealJournal(next)
	if err != nil {
		return err
	}
	return m.persist(ctx, sealed)
}

// holdDirectoryFiles retains every borrowed os.File reference across the full
// operation; it neither closes the caller's files nor hides Control errors.
func holdDirectoryFiles(files []*os.File, run func() error) error {
	if run == nil {
		return errors.New("quota directory callback is required")
	}
	if len(files) == 0 {
		return run()
	}
	if files[0] == nil {
		return errors.New("quota directory descriptor is required")
	}
	connection, err := files[0].SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	control := connection.Control(func(uintptr) { inner = holdDirectoryFiles(files[1:], run) })
	return errors.Join(inner, control)
}

// directoryLeafName selects fixed source/snapshot child names without accepting
// user paths or changing the caller's staging/publication naming authority.
func directoryLeafName(scope Scope, index int) string {
	if scope == WorkspaceData {
		return "data"
	}
	if index == 0 {
		return "upper"
	}
	return "work"
}

// verifyDirectoryNode compares stable inode/generation and the current complete
// manager epoch while retaining caller-owned descriptors through all reads.
func (m *Manager) verifyDirectoryNode(file *os.File, expected DirectoryIdentity, private bool) error {
	identity, err := m.readIdentity(file)
	if err != nil {
		return err
	}
	if identity.FilesystemUUID != m.identity.FilesystemUUID || identity.Inode != expected.Inode || identity.Generation != expected.Generation || identity.Device != m.epoch.Device || identity.MountID != m.epoch.MountID || identity.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: quota directory identity differs", ErrUnknown)
	}
	if private && (identity.Mode != unix.S_IFDIR|0o700 || identity.UID != uint32(os.Geteuid()) || identity.GID != uint32(os.Getegid())) {
		return fmt.Errorf("%w: unpublished quota directory is not daemon-private", ErrUnknown)
	}
	epoch, err := m.readEpoch(file)
	if err != nil {
		return err
	}
	if epoch != m.epoch {
		return fmt.Errorf("%w: quota directory boot/mount epoch differs", ErrUnknown)
	}
	return nil
}

// verifyDirectorySet preflights every borrowed and named leaf before any labels
// can change, keeping the control parent outside quota and unpublished leaves empty.
func (m *Manager) verifyDirectorySet(ctx context.Context, reservation Reservation, binding DirectoryBinding, parent *os.File, leaves []*os.File, fresh, allowLabeled bool) error {
	if err := m.verifyRoot(ctx); err != nil {
		return err
	}
	if err := m.verifyDirectoryNode(parent, binding.Parent, true); err != nil {
		return err
	}
	if err := withQuotaFD(ctx, parent, func(fd int) error {
		attrs, err := m.abi.readAttributes(fd)
		if err != nil {
			return err
		}
		if attrs.ProjectID != 0 || attrs.Flags&projectInherit != 0 {
			return fmt.Errorf("%w: source/snapshot control parent is quota-inheriting", ErrUnknown)
		}
		return nil
	}); err != nil {
		return err
	}
	for i, leaf := range leaves {
		if err := m.verifyDirectoryNode(leaf, binding.Leaves[i].Identity, fresh); err != nil {
			return err
		}
		name := directoryLeafName(reservation.Intent.Policy.Scope, i)
		fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		named := os.NewFile(uintptr(fd), name)
		if err := errors.Join(m.verifyDirectoryNode(named, binding.Leaves[i].Identity, fresh), m.files.close(named)); err != nil {
			return err
		}
		if fresh {
			if err := m.requireEmptyDirectory(leaf); err != nil {
				return err
			}
		}
		if err := withQuotaFD(ctx, leaf, func(fd int) error {
			attrs, err := m.abi.readAttributes(fd)
			if err != nil {
				return err
			}
			initial := projectAttributes{Flags: binding.Leaves[i].InitialFlags}
			labeled := projectAttributes{Flags: initial.Flags | projectInherit, ProjectID: reservation.ProjectID}
			if attrs != initial && (!allowLabeled || attrs != labeled) {
				return fmt.Errorf("%w: quota directory attributes differ from original binding", ErrUnknown)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err := m.verifyDirectoryNode(parent, binding.Parent, true); err != nil {
		return err
	}
	return m.verifyRoot(ctx)
}

// verifyPreparedLabels never repairs cleared labels, even when inode identity
// still matches: a prepared checkpoint requires exact original project/inheritance.
func (m *Manager) verifyPreparedLabels(ctx context.Context, reservation Reservation, binding DirectoryBinding, leaves []*os.File) error {
	for i, leaf := range leaves {
		if err := withQuotaFD(ctx, leaf, func(fd int) error {
			attrs, err := m.abi.readAttributes(fd)
			if err != nil {
				return err
			}
			want := projectAttributes{Flags: binding.Leaves[i].InitialFlags | projectInherit, ProjectID: reservation.ProjectID}
			if attrs != want {
				return fmt.Errorf("%w: prepared quota directory label changed", ErrUnknown)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// requireEmptyDirectory opens an independent enumeration FD so repeated checks
// cannot reuse a consumed directory offset; only this owned FD is closed here.
func (m *Manager) requireEmptyDirectory(directory *os.File) (resultErr error) {
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "quota-empty-directory")
	defer func() { resultErr = errors.Join(resultErr, m.files.close(file)) }()
	names, err := file.Readdirnames(1)
	if len(names) != 0 {
		return fmt.Errorf("%w: unpublished quota directory is not empty", ErrUnknown)
	}
	if !errors.Is(err, io.EOF) {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}

// syncDirectorySet synchronizes only verified borrowed data/control directories;
// the caller still owns final Close and its publication/recovery barriers.
func (m *Manager) syncDirectorySet(parent *os.File, leaves []*os.File) error {
	for _, leaf := range leaves {
		if err := m.files.sync(leaf); err != nil {
			return err
		}
	}
	return m.files.sync(parent)
}
