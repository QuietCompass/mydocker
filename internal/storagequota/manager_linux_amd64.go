//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// Manager serializes one operator-owned ext4 filesystem's allocation journal.
// It holds flock on the actual filesystem root inode, so different path aliases
// cannot create independent allocators. It never recycles IDs or publishes
// Workspace/snapshot readiness; directory and execution integration is separate.
type Manager struct {
	mu            sync.Mutex
	path          string
	root          *os.File
	identity      directoryIdentity
	epoch         quotaMountEpoch
	config        ManagerConfig
	journal       allocationJournal
	ownerChecksum string
	readIdentity  func(*os.File) (directoryIdentity, error)
	readEpoch     func(*os.File) (quotaMountEpoch, error)
	abi           quotaABI
	files         journalIO
	poisoned      bool
}

// InitializeManager explicitly initializes a fresh dedicated ext4 filesystem
// root, or resumes the same initialized manager. It must run rootful in a prepared
// environment; a retained owner marker or data tree without history is never
// reinitialized. Boot/mount changes require a separate future recovery protocol.
func InitializeManager(ctx context.Context, path string, config ManagerConfig) (*Manager, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("project quota manager requires rootful execution")
	}
	return openManagerWithOps(ctx, path, config, true, readDirectoryIdentity, readManagerEpoch, nativeQuotaABI(), nativeJournalIO())
}

// OpenManager requires an existing valid manager or its complete linked initial
// intent. It never substitutes a new ID range when prior metadata is missing.
func OpenManager(ctx context.Context, path string, config ManagerConfig) (*Manager, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("project quota manager requires rootful execution")
	}
	return openManagerWithOps(ctx, path, config, false, readDirectoryIdentity, readManagerEpoch, nativeQuotaABI(), nativeJournalIO())
}

// openManagerWithOps keeps all real kernel quota and ext4 identity operations
// injectable while ordinary tests exercise actual private file/lock recovery.
func openManagerWithOps(ctx context.Context, path string, config ManagerConfig, initialize bool, read func(*os.File) (directoryIdentity, error), readEpoch func(*os.File) (quotaMountEpoch, error), abi quotaABI, files journalIO) (manager *Manager, resultErr error) {
	return openManagerModeWithOps(ctx, path, config, initialize, nil, read, readEpoch, abi, files)
}

// openManagerModeWithOps shares the original descriptor, exclusive filesystem
// lock and kernel checks; fresh-only initialization never enters journal replay.
func openManagerModeWithOps(ctx context.Context, path string, config ManagerConfig, initialize bool, freshRoot *os.File, read func(*os.File) (directoryIdentity, error), readEpoch func(*os.File) (quotaMountEpoch, error), abi quotaABI, files journalIO) (manager *Manager, resultErr error) {
	if ctx == nil {
		return nil, errors.New("quota manager context is required")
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
		return nil, errors.New("quota manager kernel adapter is incomplete")
	}
	var root *os.File
	var err error
	if freshRoot != nil {
		root, err = openFreshManagerRoot(ctx, freshRoot, path)
	} else {
		root, err = openQuotaRoot(path)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, files.close(root))
			manager = nil
		}
	}()
	identity, err := read(root)
	if err != nil {
		return nil, err
	}
	if err := validateManagerRoot(identity); err != nil {
		return nil, err
	}
	epoch, err := readEpoch(root)
	if err != nil {
		return nil, err
	}
	if err := validateManagerEpoch(epoch, identity); err != nil {
		return nil, err
	}
	if err := unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("exclusive filesystem quota manager lock: %w", err)
	}
	m := &Manager{path: path, root: root, identity: identity, epoch: epoch, config: config, readIdentity: read, readEpoch: readEpoch, abi: abi, files: files}
	if err := m.verifyRoot(ctx); err != nil {
		return nil, err
	}
	if err := m.checkKernelConfig(ctx); err != nil {
		return nil, err
	}
	if freshRoot != nil {
		err = m.initializeFresh(ctx)
	} else {
		err = m.load(ctx, initialize)
	}
	if err != nil {
		return nil, err
	}
	if err := m.verifyRoot(ctx); err != nil {
		return nil, err
	}
	if err := m.checkKernelConfig(ctx); err != nil {
		return nil, err
	}
	return m, nil
}

// validateManagerRoot requires the ext4 filesystem's own inode 2, preventing
// arbitrary subdirectories from becoming independent filesystem-wide allocators.
func validateManagerRoot(identity directoryIdentity) error {
	if identity.Inode != 2 || identity.Mode != unix.S_IFDIR|0o700 || identity.UID != uint32(os.Geteuid()) || identity.Device == 0 || identity.MountID == 0 || !canonicalHex(identity.FilesystemUUID, 16, true) {
		return fmt.Errorf("%w: quota manager root must be the daemon-owned private ext4 filesystem root", ErrUnknown)
	}
	return nil
}

// validateManagerEpoch requires a full boot/unique-mount observation and agrees
// with the independently read ext4 directory's live device and ordinary mount ID.
func validateManagerEpoch(epoch quotaMountEpoch, identity directoryIdentity) error {
	if !canonicalBootID(epoch.BootID) || epoch.UniqueMountID == 0 || epoch.Device == 0 || epoch.MountID == 0 || epoch.Device != identity.Device || epoch.MountID != identity.MountID {
		return fmt.Errorf("%w: quota boot/mount epoch is incomplete or differs from directory identity", ErrUnknown)
	}
	return nil
}

// rootBinding separates persistent UUID/inode/generation from this instance's
// live mount/device numbers; it does not identify an administrator-cloned volume.
func (m *Manager) rootBinding() FilesystemRootIdentity {
	return FilesystemRootIdentity{FilesystemUUID: m.identity.FilesystemUUID, Inode: m.identity.Inode, Generation: m.identity.Generation}
}

// verifyRoot reopens the original no-follow path and compares it to the retained
// current mount/inode before and after effects; no bare path or device is authority.
func (m *Manager) verifyRoot(ctx context.Context) (resultErr error) {
	if ctx == nil {
		return errors.New("quota context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.root == nil {
		return errors.New("quota manager is closed")
	}
	current, err := m.readIdentity(m.root)
	if err != nil {
		return err
	}
	if current != m.identity {
		return fmt.Errorf("%w: retained quota root changed", ErrUnknown)
	}
	epoch, err := m.readEpoch(m.root)
	if err != nil {
		return err
	}
	if epoch != m.epoch {
		return fmt.Errorf("%w: retained quota boot/mount epoch changed", ErrUnknown)
	}
	named, err := openQuotaRoot(m.path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, m.files.close(named)) }()
	observed, err := m.readIdentity(named)
	if err != nil {
		return err
	}
	if observed != m.identity {
		return fmt.Errorf("%w: configured quota root changed", ErrUnknown)
	}
	namedEpoch, err := m.readEpoch(named)
	if err != nil {
		return err
	}
	if namedEpoch != m.epoch {
		return fmt.Errorf("%w: configured quota boot/mount epoch changed", ErrUnknown)
	}
	return validateManagerRoot(observed)
}

// checkKernelConfig performs only configuration/attribute reads, never GETQUOTA.
// The control root must stay outside project inheritance so its journal cannot
// be charged to a workload or blocked by that workload's own quota exhaustion.
func (m *Manager) checkKernelConfig(ctx context.Context) error {
	return withQuotaFD(ctx, m.root, func(fd int) error {
		before, err := m.abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		attrs, err := m.abi.readAttributes(fd)
		if err != nil {
			return err
		}
		if attrs.ProjectID != 0 || attrs.Flags&projectInherit != 0 {
			return fmt.Errorf("%w: quota control root must remain in default noninheriting project", ErrUnknown)
		}
		after, err := m.abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if before != after {
			return fmt.Errorf("%w: quota configuration changed during readback", ErrUnknown)
		}
		return nil
	})
}

// verifyJournalBinding prevents copied journals or operator range changes from
// adopting another manager's project namespace, even when record checksums match.
func (m *Manager) verifyJournalBinding(journal allocationJournal) error {
	if err := journal.validate(); err != nil {
		return err
	}
	if journal.Config != m.config || journal.Root != m.rootBinding() {
		return fmt.Errorf("%w: quota manager or filesystem root binding differs", ErrConflict)
	}
	if journal.Epoch != m.epoch {
		return fmt.Errorf("%w: original quota boot/mount epoch differs; rebind recovery is not implemented", ErrConflict)
	}
	return nil
}

// journalAbsent distinguishes a missing initial pathname from an opened file's
// later ENOENT/Close failure, preserving the underlying errno for diagnostics.
func journalAbsent(err error) bool {
	return errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrUnknown)
}

// verifyOwnerMarker requires the original immutable initial document independently
// of head/next history. A lost ledger cannot be silently reinitialized from zero.
func (m *Manager) verifyOwnerMarker(synchronize bool) error {
	owner, err := readJournal(m.root, ownerMarkerName, m.files, synchronize)
	if err != nil {
		return fmt.Errorf("%w: quota owner marker unavailable: %w", ErrUnknown, err)
	}
	if err := m.verifyJournalBinding(owner); err != nil {
		return err
	}
	if owner.Revision != 1 || owner.Checksum != m.ownerChecksum {
		return fmt.Errorf("%w: original quota owner marker differs", ErrUnknown)
	}
	return nil
}

// load validates both journal slots before resuming a single linked transition;
// malformed/partial files remain explicit errors and are never silently removed.
func (m *Manager) load(ctx context.Context, initialize bool) error {
	owner, ownerErr := readJournal(m.root, ownerMarkerName, m.files, false)
	if ownerErr != nil && !journalAbsent(ownerErr) {
		return ownerErr
	}
	head, headErr := readJournal(m.root, journalName, m.files, false)
	if headErr != nil && !journalAbsent(headErr) {
		return headErr
	}
	next, nextErr := readJournal(m.root, nextJournalName, m.files, false)
	if nextErr != nil && !journalAbsent(nextErr) {
		return nextErr
	}
	if ownerErr != nil {
		if headErr == nil || nextErr == nil {
			return fmt.Errorf("%w: quota history exists without original owner marker", ErrUnknown)
		}
		if !initialize {
			return ErrUninitialized
		}
		return m.initializeFresh(ctx)
	}
	if err := m.verifyJournalBinding(owner); err != nil {
		return err
	}
	if owner.Revision != 1 {
		return fmt.Errorf("%w: quota owner marker is not an initial document", ErrUnknown)
	}
	m.ownerChecksum = owner.Checksum
	if headErr != nil && nextErr != nil {
		return fmt.Errorf("%w: quota owner exists but original history is missing", ErrUnknown)
	}
	if err := m.verifyOwnerMarker(true); err != nil {
		return err
	}
	if headErr == nil {
		if err := m.verifyJournalBinding(head); err != nil {
			return err
		}
		m.journal = head
		if nextErr == nil {
			if err := m.verifyJournalBinding(next); err != nil {
				return err
			}
			if err := head.successor(next); err != nil {
				return err
			}
			if err := m.promote(ctx, next, false); err != nil {
				return err
			}
		}
		verified, err := readJournal(m.root, journalName, m.files, true)
		if err != nil {
			return err
		}
		if verified.Checksum != m.journal.Checksum {
			return fmt.Errorf("%w: quota head changed during reopen", ErrUnknown)
		}
		return nil
	}
	if nextErr == nil {
		if err := m.verifyJournalBinding(next); err != nil {
			return err
		}
		if next.Revision != 1 {
			return fmt.Errorf("%w: previous quota history is missing", ErrUnknown)
		}
		if err := requireFreshFilesystem(m.root, true); err != nil {
			return err
		}
		return m.promote(ctx, next, true)
	}
	return fmt.Errorf("%w: quota history is unavailable", ErrUnknown)
}

// initializeFresh records an independent durable owner before creating the first
// linked journal. Marker-only interruptions remain Unknown on reopen; guessing
// whether they are a fresh initialization or lost old history would reuse IDs.
func (m *Manager) initializeFresh(ctx context.Context) error {
	if err := requireFreshFilesystem(m.root, false); err != nil {
		return err
	}
	if err := m.verifyRoot(ctx); err != nil {
		return err
	}
	initial, err := sealJournal(allocationJournal{SchemaVersion: allocationSchema, Config: m.config, Root: m.rootBinding(), Epoch: m.epoch, Revision: 1, NextProjectID: uint64(m.config.FirstProjectID), Allocations: []Allocation{}})
	if err != nil {
		return err
	}
	if err := writeJournalFile(m.root, ownerMarkerName, initial, m.files); err != nil {
		return err
	}
	if err := m.files.sync(m.root); err != nil {
		return err
	}
	m.ownerChecksum = initial.Checksum
	if err := m.verifyOwnerMarker(true); err != nil {
		return err
	}
	if err := writeNextJournal(m.root, initial, m.files); err != nil {
		return err
	}
	return m.promote(ctx, initial, true)
}

// promote first synchronizes and revalidates the successor, atomically renames
// it and synchronizes the root before publishing the new in-memory journal.
func (m *Manager) promote(ctx context.Context, next allocationJournal, initial bool) error {
	if err := m.verifyRoot(ctx); err != nil {
		return err
	}
	if err := m.verifyJournalBinding(next); err != nil {
		return err
	}
	if err := m.verifyOwnerMarker(false); err != nil {
		return err
	}
	retained, err := readJournal(m.root, nextJournalName, m.files, true)
	if err != nil {
		return err
	}
	if retained.Checksum != next.Checksum {
		return fmt.Errorf("%w: quota successor changed before rename", ErrUnknown)
	}
	if !initial {
		head, err := readJournal(m.root, journalName, m.files, false)
		if err != nil {
			return err
		}
		if head.Checksum != m.journal.Checksum {
			return fmt.Errorf("%w: quota head changed before commit", ErrUnknown)
		}
		if err := head.successor(next); err != nil {
			return err
		}
	}
	if err := m.files.rename(m.root, initial); err != nil {
		return err
	}
	if err := m.files.sync(m.root); err != nil {
		return err
	}
	readback, err := readJournal(m.root, journalName, m.files, false)
	if err != nil {
		return err
	}
	if readback.Checksum != next.Checksum {
		return fmt.Errorf("%w: quota head readback differs", ErrUnknown)
	}
	if err := m.verifyRoot(ctx); err != nil {
		return err
	}
	if err := m.verifyOwnerMarker(false); err != nil {
		return err
	}
	m.journal = next
	return nil
}

// check verifies current private authority and rejects an unexpected pending
// slot while open. After an uncertain write, only a fresh OpenManager may recover.
func (m *Manager) check(ctx context.Context) error {
	if m.poisoned {
		return ErrReopenRequired
	}
	if err := m.verifyRoot(ctx); err != nil {
		return err
	}
	if err := m.verifyOwnerMarker(false); err != nil {
		return err
	}
	head, err := readJournal(m.root, journalName, m.files, false)
	if err != nil {
		return err
	}
	if err := m.verifyJournalBinding(head); err != nil {
		return err
	}
	if head.Checksum != m.journal.Checksum {
		return fmt.Errorf("%w: journal changed outside this manager", ErrUnknown)
	}
	var pending unix.Stat_t
	if err := unix.Fstatat(int(m.root.Fd()), nextJournalName, &pending, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: unexpected quota successor or failed lookup: %v", ErrUnknown, err)
	}
	return m.checkKernelConfig(ctx)
}

// persist commits exactly one linked transition, fencing the current instance
// on any uncertain file effect so a stale in-memory next ID cannot be reused.
func (m *Manager) persist(ctx context.Context, next allocationJournal) error {
	if err := m.journal.successor(next); err != nil {
		return err
	}
	if err := writeNextJournal(m.root, next, m.files); err != nil {
		m.poisoned = true
		return errors.Join(ErrReopenRequired, err)
	}
	if err := m.promote(ctx, next, false); err != nil {
		m.poisoned = true
		return errors.Join(ErrReopenRequired, err)
	}
	return nil
}

// reservation binds a durable record to this manager, including its original
// filesystem/root identity; state is deliberately excluded from immutable identity.
func (m *Manager) reservation(record Allocation) Reservation {
	return Reservation{SchemaVersion: allocationSchema, Config: m.config, Root: m.rootBinding(), Epoch: m.epoch, ProjectID: record.ProjectID, Intent: record.Intent}
}

// Reserve durably assigns a fresh project ID before any GETQUOTA or SETQUOTA.
// Exact operation retries return the original reservation; different requests
// with the same operation are conflicts, and consumed IDs are never recycled.
func (m *Manager) Reserve(ctx context.Context, intent AllocationIntent) (Reservation, error) {
	return m.reserve(ctx, intent, nil)
}

// ReserveFresh appends only a previously unseen operation and owner under the
// original Manager lock. The filesystem acquisition caller must record birth
// before this call; an existing allocation never gains fresh caller authority,
// even after response loss. Existing Reserve keeps its idempotent semantics.
func (m *Manager) ReserveFresh(ctx context.Context, intent AllocationIntent, original ManagerOriginal) (Reservation, error) {
	if err := original.Validate(); err != nil {
		return Reservation{}, err
	}
	return m.reserve(ctx, intent, &original)
}

// ObserveOriginal reads the actual held manager root/config/epoch twice without
// allocation effects. The fresh caller records this binding before ReserveFresh;
// a substituted manager is rejected by that method's atomic comparison.
func (m *Manager) ObserveOriginal(ctx context.Context) (ManagerOriginal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return ManagerOriginal{}, err
	}
	original := m.original()
	if err := m.check(ctx); err != nil {
		return ManagerOriginal{}, err
	}
	return original, original.Validate()
}

// original projects only identities retained by this Manager's original FDs.
func (m *Manager) original() ManagerOriginal {
	return ManagerOriginal{SchemaVersion: 1, Config: m.config, Root: m.rootBinding(), Epoch: m.epoch}
}

// reserve shares the original durable append while enforcing freshness without
// a List/Reserve race. It performs no allocation GETQUOTA or SETQUOTA.
func (m *Manager) reserve(ctx context.Context, intent AllocationIntent, fresh *ManagerOriginal) (Reservation, error) {
	if err := intent.Validate(); err != nil {
		return Reservation{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return Reservation{}, err
	}
	if fresh != nil && *fresh != m.original() {
		return Reservation{}, ErrConflict
	}
	for _, record := range m.journal.Allocations {
		if fresh != nil && (record.Intent.OperationID == intent.OperationID || record.Intent.OwnerToken == intent.OwnerToken) {
			return Reservation{}, ErrConflict
		}
		if record.Intent.OperationID == intent.OperationID {
			if record.Intent != intent {
				return Reservation{}, ErrConflict
			}
			return m.reservation(record), nil
		}
	}
	if m.journal.NextProjectID > uint64(m.config.LastProjectID) {
		return Reservation{}, ErrExhausted
	}
	next := m.journal
	next.Allocations = append(append([]Allocation{}, m.journal.Allocations...), Allocation{ProjectID: uint32(next.NextProjectID), Intent: intent, State: AllocationReserved})
	next.NextProjectID++
	next.Revision++
	next.ParentChecksum = m.journal.Checksum
	sealed, err := sealJournal(next)
	if err != nil {
		return Reservation{}, err
	}
	if err := m.persist(ctx, sealed); err != nil {
		return Reservation{}, err
	}
	return m.reservation(m.journal.Allocations[len(m.journal.Allocations)-1]), nil
}

// find requires exact full reservation binding; a caller cannot substitute a
// later same-ID resource, another manager's range, or a different request digest.
func (m *Manager) find(reservation Reservation) (int, error) {
	if reservation.SchemaVersion != allocationSchema || reservation.Config != m.config || reservation.Root != m.rootBinding() || reservation.Epoch != m.epoch {
		return 0, ErrConflict
	}
	if err := reservation.Intent.Validate(); err != nil {
		return 0, err
	}
	if reservation.ProjectID < m.config.FirstProjectID {
		return 0, ErrConflict
	}
	index := uint64(reservation.ProjectID) - uint64(m.config.FirstProjectID)
	if index >= uint64(len(m.journal.Allocations)) {
		return 0, ErrConflict
	}
	record := m.journal.Allocations[index]
	if m.reservation(record) != reservation {
		return 0, ErrConflict
	}
	return int(index), nil
}

// PrepareLimits consumes a durable reservation, sets/readbacks exact limits,
// and persists only the limits checkpoint. Reopening a previously prepared ID
// never recreates cleared limits or resets usage; that mismatch is an error.
func (m *Manager) PrepareLimits(ctx context.Context, reservation Reservation) (LimitObservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return LimitObservation{}, err
	}
	index, err := m.find(reservation)
	if err != nil {
		return LimitObservation{}, err
	}
	record := m.journal.Allocations[index]
	if _, ok := allocationPreparationSteps(record.State); !ok {
		return LimitObservation{}, fmt.Errorf("%w: retired or retiring allocation cannot prepare limits", ErrConflict)
	}
	var observed quotaRecord
	if record.State == AllocationReserved {
		observed, err = m.abi.prepareLimits(ctx, m.root, record.ProjectID, record.Intent.Policy)
	} else {
		observed, err = m.inspectPreparedLimits(ctx, record)
	}
	if err != nil {
		return LimitObservation{}, err
	}
	if err := m.verifyRoot(ctx); err != nil {
		return LimitObservation{}, err
	}
	if record.State == AllocationReserved {
		next := m.journal
		next.Allocations = append([]Allocation{}, m.journal.Allocations...)
		next.Allocations[index].State = AllocationLimitsPrepared
		next.Revision++
		next.ParentChecksum = m.journal.Checksum
		sealed, err := sealJournal(next)
		if err != nil {
			return LimitObservation{}, err
		}
		if err := m.persist(ctx, sealed); err != nil {
			return LimitObservation{}, err
		}
	}
	return LimitObservation{Reservation: reservation, ChargedBytes: observed.CurrentBytes, ChargedInodes: observed.CurrentInodes}, nil
}

// inspectPreparedLimits refuses external removal or changes instead of calling
// the create helper; an existing prepared allocation must not be silently repaired.
func (m *Manager) inspectPreparedLimits(ctx context.Context, record Allocation) (quotaRecord, error) {
	limits := Limits{AllocatedBytes: record.Intent.Policy.AllocatedBytes, Inodes: record.Intent.Policy.Inodes}
	var result quotaRecord
	err := withQuotaFD(ctx, m.root, func(fd int) error {
		before, err := m.abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if err := m.abi.syncQuota(fd); err != nil {
			return err
		}
		observed, err := m.abi.readRecord(fd, record.ProjectID)
		if err != nil {
			return err
		}
		if !observed.matchesLimits(limits) {
			return fmt.Errorf("%w: prepared project limits changed", ErrUnknown)
		}
		after, err := m.abi.readFilesystem(fd)
		if err != nil {
			return err
		}
		if before != after {
			return fmt.Errorf("%w: quota configuration drifted", ErrUnknown)
		}
		result = observed
		return nil
	})
	if err != nil {
		return quotaRecord{}, err
	}
	return result, nil
}

// List returns an independent copy of durable local checkpoints, without
// asserting that kernel limits, directory labels or workloads are currently ready.
func (m *Manager) List(ctx context.Context) ([]Allocation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.check(ctx); err != nil {
		return nil, err
	}
	return append([]Allocation{}, m.journal.Allocations...), nil
}

// Close releases the retained root and its flock once, even on a close error;
// repeating Close can never close a descriptor subsequently reused by the process.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.root == nil {
		return nil
	}
	root := m.root
	m.root = nil
	return m.files.close(root)
}
