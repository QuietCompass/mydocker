//go:build linux

package mount

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"mydocker/internal/ownership"

	"golang.org/x/sys/unix"
)

const (
	overlaySource = "overlay"
	overlayType   = "overlay"
	overlayFlags  = uintptr(unix.MS_NOSUID | unix.MS_NODEV)
)

// LinuxHostOps binds MountManager to Linux syscalls and the calling mount namespace's procfs view.
type LinuxHostOps struct{}

// Mount invokes the Linux mount syscall with already validated structured arguments.
func (LinuxHostOps) Mount(source, target, filesystemType string, flags uintptr, data string) error {
	return unix.Mount(source, target, filesystemType, flags, data)
}

// Unmount invokes a normal Linux unmount; callers never request lazy or forced teardown.
func (LinuxHostOps) Unmount(target string, flags int) error {
	return unix.Unmount(target, flags)
}

// ReadMountInfo reads a bounded snapshot of the current process mount namespace.
func (LinuxHostOps) ReadMountInfo(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("mountinfo context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return readMountInfoFile(ctx, file)
}

// readMountInfoFile consumes and closes one already opened observation; any
// read, cancellation or Close failure clears the bytes rather than yielding proof.
func readMountInfoFile(ctx context.Context, file io.ReadCloser) (data []byte, resultErr error) {
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			data = nil
		}
	}()
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maximumMountInfoBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maximumMountInfoBytes {
		return nil, errors.New("mountinfo snapshot exceeds the bounded size")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

// ReadMountIdentity resolves a live directory with statx and returns its mount ID and device pair.
func (LinuxHostOps) ReadMountIdentity(ctx context.Context, target string) (MountIdentity, error) {
	if err := contextError(ctx); err != nil {
		return MountIdentity{}, err
	}
	var stat unix.Statx_t
	mask := unix.STATX_TYPE | unix.STATX_MNT_ID
	if err := unix.Statx(unix.AT_FDCWD, target, unix.AT_NO_AUTOMOUNT|unix.AT_SYMLINK_NOFOLLOW, mask, &stat); err != nil {
		return MountIdentity{}, err
	}
	if stat.Mask&uint32(unix.STATX_TYPE|unix.STATX_MNT_ID) != uint32(unix.STATX_TYPE|unix.STATX_MNT_ID) {
		return MountIdentity{}, errors.New("statx did not return type and mount ID")
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return MountIdentity{}, errors.New("mount target is not a directory")
	}
	identity := MountIdentity{MountID: stat.Mnt_id, DeviceMajor: stat.Dev_major, DeviceMinor: stat.Dev_minor}
	if err := identity.Validate(); err != nil {
		return MountIdentity{}, err
	}
	if err := contextError(ctx); err != nil {
		return MountIdentity{}, err
	}
	return identity, nil
}

// Manager owns transient rootfs targets and versioned intents below retained private directories.
// Its mutex serializes same-process mount and cleanup transitions; live mountinfo remains authoritative.
type Manager struct {
	mutex          sync.Mutex
	root           string
	targetRoot     string
	rootDir        *os.File
	targetDir      *os.File
	intentDir      *os.File
	rootIdentity   directoryIdentity
	targetIdentity directoryIdentity
	intentIdentity directoryIdentity
	controlMounts  [3]*mountInfoEntry
	host           HostOps
	quota          QuotaVerifier
	closed         bool
}

// NewManager constructs a production manager backed by Linux mount syscalls and /proc/self/mountinfo.
// It initializes missing fixed targets and intents directories below the existing private root.
func NewManager(root string) (*Manager, error) {
	return NewManagerWithHostOps(root, LinuxHostOps{})
}

// OpenManager opens an existing production layout without creating, changing,
// synchronizing or cleaning directories. Startup callers must keep it quiescent
// until their complete recovery graph has passed; later methods retain their effects.
func OpenManager(root string) (*Manager, error) {
	return OpenManagerWithHostOps(root, LinuxHostOps{})
}

// NewManagerWithHostOps constructs a manager with an injectable host boundary for deterministic tests.
// The root must already exist, be exact mode 0700, and belong to the current effective UID.
// Missing fixed children are initialized and their publication is synchronized.
func NewManagerWithHostOps(root string, host HostOps) (*Manager, error) {
	return openManager(root, host, true)
}

// OpenManagerWithHostOps opens only existing private control directories and
// preserves the original held/named control-mount readback through the supplied
// host. Any failure closes all constructor-owned descriptors without repairing storage.
func OpenManagerWithHostOps(root string, host HostOps) (*Manager, error) {
	return openManager(root, host, false)
}

// openManager shares constructor validation and FD ownership while making
// initialization explicit; the existing-only branch never invokes the child creator.
func openManager(root string, host HostOps, initialize bool) (_ *Manager, resultErr error) {
	if host == nil {
		return nil, errors.New("mount host operations must not be nil")
	}
	if err := validateMountPath("mount root", root); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafeRoot, err)
	}
	rootDir, err := openManagedRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, rootDir.Close())
		}
	}()
	openChild := openPrivateChild
	if initialize {
		openChild = ensurePrivateChild
	}
	targetDir, err := openChild(rootDir, "targets")
	if err != nil {
		return nil, fmt.Errorf("open mount targets: %w", err)
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, targetDir.Close())
		}
	}()
	intentDir, err := openChild(rootDir, "intents")
	if err != nil {
		return nil, fmt.Errorf("open mount intents: %w", err)
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, intentDir.Close())
		}
	}()
	rootIdentity, err := privateDirectoryIdentity(rootDir)
	if err != nil {
		return nil, fmt.Errorf("identify mount root: %w", err)
	}
	targetIdentity, err := privateDirectoryIdentity(targetDir)
	if err != nil {
		return nil, fmt.Errorf("identify mount targets: %w", err)
	}
	intentIdentity, err := privateDirectoryIdentity(intentDir)
	if err != nil {
		return nil, fmt.Errorf("identify mount intents: %w", err)
	}
	manager := &Manager{
		root:           root,
		targetRoot:     filepath.Join(root, "targets"),
		rootDir:        rootDir,
		targetDir:      targetDir,
		intentDir:      intentDir,
		rootIdentity:   rootIdentity,
		targetIdentity: targetIdentity,
		intentIdentity: intentIdentity,
		host:           host,
	}
	if err := manager.captureControlMounts(context.Background()); err != nil {
		return nil, fmt.Errorf("identify operator control mounts: %w", err)
	}
	return manager, nil
}

// Close releases retained directory descriptors after all active manager calls complete; retries are safe.
func (manager *Manager) Close() error {
	if manager == nil {
		return nil
	}
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.closed {
		return nil
	}
	manager.closed = true
	return errors.Join(manager.intentDir.Close(), manager.targetDir.Close(), manager.rootDir.Close())
}

// MountRootfs persists owner intent before applying one OverlayFS mount, then verifies the exact live result including v2 root-access sources and kernel permissions.
// A retry reuses only the original version and evidence; cancellation after verified creation requests normal identity-bound rollback.
func (manager *Manager) MountRootfs(ctx context.Context, owner ownership.OwnerKey, targetID string, spec OverlaySpec) (Record, error) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if err := manager.validateCall(ctx, owner, targetID, spec); err != nil {
		return Record{}, err
	}
	if err := manager.verifyQuotaSpec(ctx, owner, spec); err != nil {
		return Record{}, err
	}
	if spec.Quota != nil {
		if _, ok := manager.quota.(QuotaExposureRecorder); !ok || spec.Quota.SchemaVersion != ExposureQuotaSchemaVersion {
			return Record{}, errors.New("legacy quota mount acquisition is read-only; v4 exposure recorder required")
		}
	}
	target := manager.targetPath(targetID)
	intent, intentErr := readIntent(manager.intentDir, targetID)
	newIntent := false
	if intentErr == nil {
		if intent.Owner != owner || !intent.Spec.Equal(spec) {
			return Record{}, fmt.Errorf("%w: target %q intent differs", ErrForeignOwner, targetID)
		}
		entries, err := manager.readMountEntries(ctx)
		if err != nil {
			return Record{}, err
		}
		inspection, err := manager.inspectKnownIntent(ctx, intent, entries)
		if err != nil {
			return Record{}, err
		}
		switch inspection.Status {
		case StatusMountedOwned, StatusBusy:
			record := *inspection.Record
			record.Reused = true
			return record, nil
		case StatusUnknown:
			return Record{}, fmt.Errorf("%w: %s", ErrUnknownMount, inspection.Detail)
		case StatusAbsent:
			if intent.Spec.Quota != nil {
				return Record{}, errors.New("previous quota mount exposure is retained; remount requires complete reference recovery")
			}
			_, present, err := targetDirectoryIdentity(manager.targetDir, targetID)
			if err != nil {
				return Record{}, err
			}
			if !present {
				if err := createTarget(manager.targetDir, targetID); err != nil {
					return Record{}, err
				}
				identity, _, err := targetDirectoryIdentity(manager.targetDir, targetID)
				if err != nil {
					return Record{}, err
				}
				intent.TargetIdentity = identity
			}
			intent.Phase = intentPhasePrepared
			intent.MountEvidenceSHA256 = ""
			if err := writeIntent(manager.intentDir, intent, true); err != nil {
				return Record{}, fmt.Errorf("refresh mount intent: %w", err)
			}
		}
	} else if !errors.Is(intentErr, os.ErrNotExist) {
		return Record{}, intentErr
	} else {
		entries, err := manager.readMountEntries(ctx)
		if err != nil {
			return Record{}, err
		}
		present, err := targetState(manager.targetDir, targetID)
		if err != nil {
			return Record{}, err
		}
		if present || len(entriesAt(entries, target)) > 0 {
			return Record{}, fmt.Errorf("%w: target %q exists without owned intent", ErrForeignOwner, targetID)
		}
		if err := createTarget(manager.targetDir, targetID); err != nil {
			return Record{}, err
		}
		targetIdentity, targetPresent, err := targetDirectoryIdentity(manager.targetDir, targetID)
		if err != nil {
			return Record{}, err
		}
		if !targetPresent {
			return Record{}, fmt.Errorf("%w: newly created target %q disappeared", ErrUnsafePath, targetID)
		}
		intent = mountIntent{
			SchemaVersion:  schemaForSpec(spec),
			TargetID:       targetID,
			TargetIdentity: targetIdentity,
			Owner:          owner,
			Spec:           spec.Clone(),
			Phase:          intentPhasePrepared,
		}
		if err := writeIntent(manager.intentDir, intent, false); err != nil {
			cleanupErr := removeTargetWithIdentity(manager.targetDir, targetID, targetIdentity)
			return Record{}, errors.Join(fmt.Errorf("publish mount intent: %w", err), cleanupErr)
		}
		newIntent = true
	}
	data, err := overlayMountData(spec)
	if err != nil {
		if newIntent {
			_ = manager.cleanupAbsentIntent(intent)
		}
		return Record{}, err
	}
	if err := manager.verifyManagedDirectories(); err != nil {
		return Record{}, err
	}
	if err := manager.verifyBackingTargetPath(intent); err != nil {
		return Record{}, err
	}
	if err := validateSpecDirectories(spec); err != nil {
		return Record{}, err
	}
	entries, err := manager.readMountEntries(ctx)
	if err != nil {
		return Record{}, err
	}
	if len(entriesAt(entries, target)) != 0 {
		return Record{}, fmt.Errorf("%w: target %q became mounted before the mount syscall", ErrUnknownMount, targetID)
	}
	if err := manager.verifyManagedDirectories(); err != nil {
		return Record{}, err
	}
	if err := manager.verifyBackingTargetPath(intent); err != nil {
		return Record{}, err
	}
	if err := manager.verifyQuotaSpec(ctx, owner, spec); err != nil {
		return Record{}, err
	}
	if err := manager.recordQuotaExposure(ctx, spec); err != nil {
		return Record{}, err
	}
	mountErr := manager.host.Mount(overlaySource, target, overlayType, overlayFlags, data)
	postMountContextErr := contextError(ctx)
	pathErr := manager.verifyManagedDirectories()
	observationContext := context.WithoutCancel(ctx)
	entries, observationErr := manager.readMountEntries(observationContext)
	if mountErr != nil {
		if pathErr != nil {
			return Record{}, errors.Join(fmt.Errorf("mount overlay: %w", mountErr), pathErr, observationErr)
		}
		if observationErr == nil {
			if len(entriesAt(entries, target)) == 0 {
				cleanupErr := manager.cleanupAbsentIntent(intent)
				return Record{}, errors.Join(fmt.Errorf("mount overlay: %w", mountErr), cleanupErr)
			}
			return Record{}, fmt.Errorf("%w: mount syscall failed but target %q is live: %v", ErrUnknownMount, targetID, mountErr)
		}
		return Record{}, errors.Join(fmt.Errorf("mount overlay: %w", mountErr), observationErr)
	}
	if pathErr != nil {
		return Record{}, errors.Join(fmt.Errorf("%w: managed paths changed after mount", ErrUnknownMount), pathErr, observationErr)
	}
	if observationErr != nil {
		return Record{}, fmt.Errorf("%w: verify mounted overlay: %v", ErrUnknownMount, observationErr)
	}
	observation, verifyErr := verifyOverlayObservation(entries, target, spec)
	if verifyErr != nil {
		return Record{}, fmt.Errorf("%w: verify mounted overlay: %v", ErrUnknownMount, verifyErr)
	}
	if err := manager.verifyLiveTargetIdentity(observationContext, spec, &observation); err != nil {
		return Record{}, fmt.Errorf("%w: verify mounted target identity: %v", ErrUnknownMount, err)
	}
	evidence, err := evidenceForObservation(observation)
	if err != nil {
		return Record{}, err
	}
	intent.Phase = intentPhaseMounted
	intent.MountEvidenceSHA256 = evidence
	postMountContextErr = errors.Join(postMountContextErr, contextError(ctx))
	if postMountContextErr != nil {
		rollbackErr := manager.rollbackKnownMount(context.WithoutCancel(ctx), intent)
		return Record{}, errors.Join(postMountContextErr, rollbackErr)
	}
	if err := writeIntent(manager.intentDir, intent, true); err != nil {
		rollbackErr := manager.rollbackKnownMount(context.WithoutCancel(ctx), intent)
		return Record{}, errors.Join(fmt.Errorf("publish mounted state: %w", err), rollbackErr)
	}
	if err := manager.verifyManagedDirectories(); err != nil {
		return Record{}, fmt.Errorf("%w: managed paths changed while publishing mounted state: %v", ErrUnknownMount, err)
	}
	return manager.recordFor(intent, target, observation, false)
}

// Inspect returns every valid intent bound to owner, using one coherent mountinfo snapshot.
// If the owner has no persisted target, it returns a single absent classification.
func (manager *Manager) Inspect(ctx context.Context, owner ownership.OwnerKey) ([]Inspection, error) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if err := manager.validateOwnerCall(ctx, owner); err != nil {
		return nil, err
	}
	entries, err := manager.readMountEntries(ctx)
	if err != nil {
		return nil, err
	}
	targetIDs, err := listIntentNames(manager.intentDir)
	if err != nil {
		return nil, err
	}
	inspections := make([]Inspection, 0)
	for _, targetID := range targetIDs {
		intent, err := readIntent(manager.intentDir, targetID)
		if err != nil || intent.Owner != owner {
			continue
		}
		inspection, _ := manager.inspectKnownIntent(ctx, intent, entries)
		inspections = append(inspections, inspection)
	}
	if len(inspections) == 0 {
		return []Inspection{{Owner: owner, Status: StatusAbsent, Detail: "owner has no managed mount intent"}}, nil
	}
	sort.Slice(inspections, func(left, right int) bool { return inspections[left].TargetID < inspections[right].TargetID })
	return inspections, nil
}

// InspectTarget compares one derived target's intent and live observation without modifying either.
func (manager *Manager) InspectTarget(ctx context.Context, owner ownership.OwnerKey, targetID string) (Inspection, error) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if err := manager.validateOwnerTargetCall(ctx, owner, targetID); err != nil {
		return Inspection{}, err
	}
	entries, err := manager.readMountEntries(ctx)
	if err != nil {
		return Inspection{}, err
	}
	intent, err := readIntent(manager.intentDir, targetID)
	if errors.Is(err, os.ErrNotExist) {
		return manager.inspectWithoutIntent(owner, targetID, entries)
	}
	if err != nil {
		return Inspection{Owner: owner, TargetID: targetID, Target: manager.targetPath(targetID), Status: StatusUnknown, Detail: err.Error()}, nil
	}
	if intent.Owner != owner {
		return Inspection{Owner: owner, TargetID: targetID, Target: manager.targetPath(targetID), Status: StatusUnknown, Detail: ErrForeignOwner.Error()}, nil
	}
	inspection, _ := manager.inspectKnownIntent(ctx, intent, entries)
	return inspection, nil
}

// UnmountAll retries normal unmount in reverse target order for records provably owned by owner.
// Busy or unknown targets remain intact and are returned as errors; no lazy unmount is ever used.
func (manager *Manager) UnmountAll(ctx context.Context, owner ownership.OwnerKey) ([]UnmountResult, error) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if err := manager.validateOwnerCall(ctx, owner); err != nil {
		return nil, err
	}
	targetIDs, err := listIntentNames(manager.intentDir)
	if err != nil {
		return nil, err
	}
	sort.Sort(sort.Reverse(sort.StringSlice(targetIDs)))
	results := make([]UnmountResult, 0)
	var resultErr error
	for _, targetID := range targetIDs {
		if err := contextError(ctx); err != nil {
			return results, errors.Join(resultErr, err)
		}
		intent, err := readIntent(manager.intentDir, targetID)
		if err != nil || intent.Owner != owner {
			continue
		}
		entries, err := manager.readMountEntries(ctx)
		if err != nil {
			resultErr = errors.Join(resultErr, err)
			continue
		}
		inspection, _ := manager.inspectKnownIntent(ctx, intent, entries)
		result := UnmountResult{TargetID: targetID, Before: inspection.Status, After: inspection.Status}
		switch inspection.Status {
		case StatusAbsent:
			if err := manager.cleanupAbsentIntent(intent); err != nil {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, fmt.Errorf("cleanup absent target %q: %w", targetID, err))
			} else {
				result.After = StatusAbsent
			}
		case StatusUnknown:
			resultErr = errors.Join(resultErr, fmt.Errorf("%w: target %q: %s", ErrUnknownMount, targetID, inspection.Detail))
		case StatusMountedOwned, StatusBusy:
			if err := manager.verifyManagedDirectories(); err != nil {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, err)
				break
			}
			freshEntries, observeErr := manager.readMountEntries(ctx)
			if observeErr != nil {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, observeErr)
				break
			}
			freshInspection, _ := manager.inspectKnownIntent(ctx, intent, freshEntries)
			if freshInspection.Status != StatusMountedOwned && freshInspection.Status != StatusBusy {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, fmt.Errorf("%w: target %q changed before unmount: %s", ErrUnknownMount, targetID, freshInspection.Detail))
				break
			}
			if err := manager.verifyManagedDirectories(); err != nil {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, err)
				break
			}
			unmountErr := manager.host.Unmount(manager.targetPath(targetID), 0)
			postPathErr := manager.verifyManagedDirectories()
			if errors.Is(unmountErr, unix.EBUSY) {
				intent.Phase = intentPhaseBusy
				var persistErr error
				if postPathErr == nil {
					persistErr = writeIntent(manager.intentDir, intent, true)
				}
				result.After = StatusBusy
				resultErr = errors.Join(resultErr, fmt.Errorf("%w: target %q", ErrBusy, targetID), postPathErr, persistErr)
				break
			}
			if unmountErr != nil {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, fmt.Errorf("unmount target %q: %w", targetID, unmountErr), postPathErr)
				break
			}
			if postPathErr != nil {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, fmt.Errorf("%w: managed paths changed after unmount", ErrUnknownMount), postPathErr)
				break
			}
			entries, observeErr := manager.readMountEntries(context.WithoutCancel(ctx))
			if observeErr != nil || len(entriesAt(entries, manager.targetPath(targetID))) != 0 {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, fmt.Errorf("%w: target %q remained after unmount", ErrUnknownMount, targetID), observeErr)
				break
			}
			if err := manager.cleanupAbsentIntent(intent); err != nil {
				result.After = StatusUnknown
				resultErr = errors.Join(resultErr, fmt.Errorf("cleanup target %q: %w", targetID, err))
			} else {
				result.After = StatusAbsent
			}
		}
		results = append(results, result)
	}
	return results, resultErr
}

// Recover inventories valid intents and unknown managed-root observations after restart without adopting or deleting them.
func (manager *Manager) Recover(ctx context.Context) ([]Inspection, error) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	return manager.discoverRecovery(ctx)
}

// validateCall applies all owner, target, spec, source-directory, and manager-liveness checks before mutation.
func (manager *Manager) validateCall(ctx context.Context, owner ownership.OwnerKey, targetID string, spec OverlaySpec) error {
	if err := manager.validateOwnerTargetCall(ctx, owner, targetID); err != nil {
		return err
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	if spec.RootAccess != nil {
		if _, ok := manager.host.(RootAccessHostOps); !ok {
			return errors.New("host lacks exact mounted-root access readback")
		}
	}
	if err := validateSpecDirectories(spec); err != nil {
		return err
	}
	target := manager.targetPath(targetID)
	for _, path := range append(append([]string(nil), spec.LowerDirs...), spec.UpperDir, spec.WorkDir) {
		if path == target || strings.HasPrefix(path, target+string(filepath.Separator)) || strings.HasPrefix(target, path+string(filepath.Separator)) {
			return fmt.Errorf("%w: overlay source overlaps its managed target", ErrUnsafePath)
		}
	}
	return nil
}

// validateOwnerCall checks manager liveness, context, and immutable lifecycle ownership.
func (manager *Manager) validateOwnerCall(ctx context.Context, owner ownership.OwnerKey) error {
	if err := manager.validateContextOnly(ctx); err != nil {
		return err
	}
	if err := owner.Validate(); err != nil {
		return fmt.Errorf("mount owner: %w", err)
	}
	return nil
}

// validateOwnerTargetCall extends owner validation with the storage-safe target identity contract.
func (manager *Manager) validateOwnerTargetCall(ctx context.Context, owner ownership.OwnerKey, targetID string) error {
	if err := manager.validateOwnerCall(ctx, owner); err != nil {
		return err
	}
	return validateTargetID(targetID)
}

// validateContextOnly rejects nil/canceled calls, descriptor use after Close, and fixed-path identity drift.
func (manager *Manager) validateContextOnly(ctx context.Context) error {
	if manager == nil || manager.closed {
		return ErrClosed
	}
	if err := contextError(ctx); err != nil {
		return err
	}
	return manager.verifyManagedDirectories()
}

// verifyManagedDirectories reopens root, targets, and intents by their syscall paths and compares
// each device/inode pair with both the retained descriptor and the constructor-time identity.
func (manager *Manager) verifyManagedDirectories() (resultErr error) {
	if err := verifyPrivateDirectoryIdentity("retained mount root", manager.rootDir, manager.rootIdentity); err != nil {
		return err
	}
	if err := verifyPrivateDirectoryIdentity("retained mount targets", manager.targetDir, manager.targetIdentity); err != nil {
		return err
	}
	if err := verifyPrivateDirectoryIdentity("retained mount intents", manager.intentDir, manager.intentIdentity); err != nil {
		return err
	}
	reopenedRoot, err := openManagedRoot(manager.root)
	if err != nil {
		return fmt.Errorf("%w: reopen mount root: %v", ErrUnsafeRoot, err)
	}
	defer func() { resultErr = errors.Join(resultErr, reopenedRoot.Close()) }()
	if err := verifyPrivateDirectoryIdentity("reopened mount root", reopenedRoot, manager.rootIdentity); err != nil {
		return err
	}
	reopenedTargets, err := openPrivateChild(reopenedRoot, "targets")
	if err != nil {
		return fmt.Errorf("%w: reopen mount targets: %v", ErrUnsafeRoot, err)
	}
	defer func() { resultErr = errors.Join(resultErr, reopenedTargets.Close()) }()
	if err := verifyPrivateDirectoryIdentity("reopened mount targets", reopenedTargets, manager.targetIdentity); err != nil {
		return err
	}
	reopenedIntents, err := openPrivateChild(reopenedRoot, "intents")
	if err != nil {
		return fmt.Errorf("%w: reopen mount intents: %v", ErrUnsafeRoot, err)
	}
	defer func() { resultErr = errors.Join(resultErr, reopenedIntents.Close()) }()
	return verifyPrivateDirectoryIdentity("reopened mount intents", reopenedIntents, manager.intentIdentity)
}

// verifyPrivateDirectoryIdentity fails closed when a descriptor no longer names its constructor-time directory.
func verifyPrivateDirectoryIdentity(label string, directory *os.File, expected directoryIdentity) error {
	observed, err := privateDirectoryIdentity(directory)
	if err != nil {
		return fmt.Errorf("%w: %s is unsafe: %v", ErrUnsafeRoot, label, err)
	}
	if observed != expected {
		return fmt.Errorf("%w: %s identity changed from %+v to %+v", ErrUnsafeRoot, label, expected, observed)
	}
	return nil
}

// contextError gives nil contexts an explicit error instead of allowing a panic at a syscall boundary.
func contextError(ctx context.Context) error {
	if ctx == nil {
		return errors.New("mount context must not be nil")
	}
	return ctx.Err()
}

// targetPath derives the only host path associated with a validated target identity.
func (manager *Manager) targetPath(targetID string) string {
	return filepath.Join(manager.targetRoot, targetID)
}

// overlayMountData encodes validated structured options exactly once for the Linux mount syscall.
func overlayMountData(spec OverlaySpec) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	data := "lowerdir=" + strings.Join(spec.LowerDirs, ":") + ",upperdir=" + spec.UpperDir + ",workdir=" + spec.WorkDir
	if len(data) > maximumMountData {
		return "", errors.New("overlay mount data exceeds the bounded size")
	}
	return data, nil
}

// readMountEntries parses one coherent host snapshot after checking context before the observation.
func (manager *Manager) readMountEntries(ctx context.Context) ([]mountInfoEntry, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	data, err := manager.host.ReadMountInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}
	entries, err := parseMountInfo(data)
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// inspectKnownIntent combines one checksum-verified owner intent with an already parsed host snapshot.
// A live mount is owned only when its current kernel identity matches the evidence persisted at creation.
func (manager *Manager) inspectKnownIntent(ctx context.Context, intent mountIntent, entries []mountInfoEntry) (Inspection, error) {
	target := manager.targetPath(intent.TargetID)
	matches := entriesAt(entries, target)
	if len(matches) == 0 {
		identity, present, err := targetDirectoryIdentity(manager.targetDir, intent.TargetID)
		if err != nil {
			return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: StatusUnknown, Detail: err.Error()}, nil
		}
		if present && identity != intent.TargetIdentity {
			return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: StatusUnknown, Detail: "unmounted target directory identity differs from intent"}, nil
		}
		return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: StatusAbsent}, nil
	}
	if intent.Phase == intentPhasePrepared {
		return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: StatusUnknown, Detail: "live mount has only an incomplete prepared intent"}, nil
	}
	if err := manager.verifyQuotaSpec(ctx, intent.Owner, intent.Spec); err != nil {
		return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: StatusUnknown, Detail: err.Error()}, nil
	}
	observation, err := verifyOverlayObservation(entries, target, intent.Spec)
	if err != nil {
		return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: StatusUnknown, Detail: err.Error()}, nil
	}
	if err := manager.verifyLiveTargetIdentity(ctx, intent.Spec, &observation); err != nil {
		return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: StatusUnknown, Detail: err.Error()}, nil
	}
	record, err := manager.recordFor(intent, target, observation, false)
	if err != nil {
		return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: StatusUnknown, Detail: err.Error()}, nil
	}
	status := StatusMountedOwned
	if intent.Phase == intentPhaseBusy {
		status = StatusBusy
	}
	return Inspection{Owner: intent.Owner, TargetID: intent.TargetID, Target: target, Status: status, Record: &record}, nil
}

// inspectWithoutIntent refuses to call an existing directory or mount absent when no owner metadata proves it.
func (manager *Manager) inspectWithoutIntent(owner ownership.OwnerKey, targetID string, entries []mountInfoEntry) (Inspection, error) {
	target := manager.targetPath(targetID)
	present, err := targetState(manager.targetDir, targetID)
	if err != nil {
		return Inspection{Owner: owner, TargetID: targetID, Target: target, Status: StatusUnknown, Detail: err.Error()}, nil
	}
	if present || len(entriesAt(entries, target)) > 0 {
		return Inspection{Owner: owner, TargetID: targetID, Target: target, Status: StatusUnknown, Detail: "target exists without valid owner intent"}, nil
	}
	return Inspection{Owner: owner, TargetID: targetID, Target: target, Status: StatusAbsent}, nil
}

// evidenceForObservation hashes the exact kernel mount identity and verified OverlayFS properties.
func evidenceForObservation(observation overlayObservation) (string, error) {
	return ownership.EvidenceDigest(observation)
}

// recordFor hashes live observation and returns an immutable engine-facing mount record.
// For a persisted live intent, the hash must remain identical to its original mount evidence.
func (manager *Manager) recordFor(intent mountIntent, target string, observation overlayObservation, reused bool) (Record, error) {
	evidence, err := evidenceForObservation(observation)
	if err != nil {
		return Record{}, err
	}
	if intent.MountEvidenceSHA256 != evidence {
		return Record{}, fmt.Errorf("%w: live mount evidence differs from the persisted mount identity", ErrUnknownMount)
	}
	record := Record{
		SchemaVersion:  intent.SchemaVersion,
		TargetID:       intent.TargetID,
		Target:         target,
		Owner:          intent.Owner,
		Spec:           intent.Spec.Clone(),
		EvidenceSHA256: evidence,
		Reused:         reused,
	}
	if observation.RootAccess != nil {
		root := observation.RootAccess.Root
		record.RootIdentity = &root
	}
	if err := record.Validate(); err != nil {
		return Record{}, err
	}
	return record, nil
}

// verifyLiveTargetIdentity cross-checks mountinfo and, for v2 only, exact source ownership plus the actual mounted-root mode/UID from retained descriptors.
func (manager *Manager) verifyLiveTargetIdentity(ctx context.Context, spec OverlaySpec, observation *overlayObservation) error {
	if err := manager.verifyManagedDirectories(); err != nil {
		return err
	}
	observed, err := manager.host.ReadMountIdentity(ctx, observation.Target)
	if err != nil {
		return err
	}
	if observed != observation.MountIdentity {
		return fmt.Errorf("mountinfo identity %+v differs from target identity %+v", observation.MountIdentity, observed)
	}
	if spec.RootAccess != nil {
		if err := validateRootAccessSources(spec); err != nil {
			return err
		}
		host, ok := manager.host.(RootAccessHostOps)
		if !ok {
			return errors.New("host lacks exact mounted-root access readback")
		}
		root, err := host.ReadMountedRootIdentity(ctx, observation.Target)
		if err != nil {
			return err
		}
		if err := root.Validate(); err != nil {
			return err
		}
		if root.MountIdentity != observation.MountIdentity {
			return errors.New("mounted-root readback differs from mountinfo identity")
		}
		if err := validateRootAccessSources(spec); err != nil {
			return err
		}
		observation.RootAccess = &rootAccessObservation{Source: *spec.RootAccess, Root: root}
	}
	if spec.Quota != nil {
		if nilQuotaVerifier(manager.quota) {
			return errors.New("quota mount lacks live Snapshot verifier")
		}
		if err := manager.quota.VerifyQuotaMount(ctx, spec.Clone()); err != nil {
			return err
		}
		value := *spec.Quota
		observation.Quota = &value
	}
	return nil
}

// verifyBackingTargetPath proves the unmounted target name still resolves to its persisted device/inode.
func (manager *Manager) verifyBackingTargetPath(intent mountIntent) (resultErr error) {
	if err := verifyTargetDirectoryIdentity(manager.targetDir, intent.TargetID, intent.TargetIdentity); err != nil {
		return err
	}
	target, err := openDirectoryNoSymlink(manager.targetPath(intent.TargetID))
	if err != nil {
		return fmt.Errorf("%w: reopen target path: %v", ErrUnsafePath, err)
	}
	defer func() { resultErr = errors.Join(resultErr, target.Close()) }()
	observed, err := privateDirectoryIdentity(target)
	if err != nil {
		return fmt.Errorf("%w: reopened target path is unsafe: %v", ErrUnsafePath, err)
	}
	if observed != intent.TargetIdentity {
		return fmt.Errorf("%w: reopened target path identity changed from %+v to %+v", ErrUnsafePath, intent.TargetIdentity, observed)
	}
	return nil
}

// rollbackKnownMount performs a normal unmount only after re-observing the exact newly mounted identity.
// Busy or identity-ambiguous state remains persisted for a safe retry instead of using lazy teardown.
func (manager *Manager) rollbackKnownMount(ctx context.Context, intent mountIntent) error {
	target := manager.targetPath(intent.TargetID)
	if err := manager.verifyManagedDirectories(); err != nil {
		return err
	}
	entries, err := manager.readMountEntries(ctx)
	if err != nil {
		return err
	}
	observation, err := verifyOverlayObservation(entries, target, intent.Spec)
	if err != nil {
		return fmt.Errorf("%w: cannot prove rollback mount: %v", ErrUnknownMount, err)
	}
	if err := manager.verifyLiveTargetIdentity(ctx, intent.Spec, &observation); err != nil {
		return fmt.Errorf("%w: cannot prove rollback target: %v", ErrUnknownMount, err)
	}
	evidence, err := evidenceForObservation(observation)
	if err != nil {
		return err
	}
	if evidence != intent.MountEvidenceSHA256 {
		return fmt.Errorf("%w: rollback mount identity differs from creation", ErrUnknownMount)
	}
	if err := manager.verifyManagedDirectories(); err != nil {
		return err
	}
	if err := manager.host.Unmount(target, 0); err != nil {
		if errors.Is(err, unix.EBUSY) {
			intent.Phase = intentPhaseBusy
			pathErr := manager.verifyManagedDirectories()
			var persistErr error
			if pathErr == nil {
				persistErr = writeIntent(manager.intentDir, intent, true)
			}
			return errors.Join(fmt.Errorf("%w: rollback target %q", ErrBusy, intent.TargetID), pathErr, persistErr)
		}
		return fmt.Errorf("rollback unmount target %q: %w", intent.TargetID, err)
	}
	if err := manager.verifyManagedDirectories(); err != nil {
		return fmt.Errorf("%w: managed paths changed after rollback unmount: %v", ErrUnknownMount, err)
	}
	entries, err = manager.readMountEntries(ctx)
	if err != nil {
		return err
	}
	if len(entriesAt(entries, target)) != 0 {
		return fmt.Errorf("%w: rollback target %q remains mounted", ErrUnknownMount, intent.TargetID)
	}
	return manager.cleanupAbsentIntent(intent)
}

// cleanupAbsentIntent removes legacy empty targets before their intents. Quota
// intents and their original backing targets remain permanently retained even
// after ordinary unmount: another init namespace may hold an inherited copy.
func (manager *Manager) cleanupAbsentIntent(intent mountIntent) error {
	if err := manager.verifyManagedDirectories(); err != nil {
		return err
	}
	_, present, err := targetDirectoryIdentity(manager.targetDir, intent.TargetID)
	if err != nil {
		return err
	}
	if present {
		if err := manager.verifyBackingTargetPath(intent); err != nil {
			return err
		}
		if intent.Spec.Quota != nil {
			return nil
		}
		if err := removeTargetWithIdentity(manager.targetDir, intent.TargetID, intent.TargetIdentity); err != nil {
			return err
		}
	}
	if intent.Spec.Quota != nil {
		return nil
	}
	if err := manager.verifyManagedDirectories(); err != nil {
		return err
	}
	return removeIntent(manager.intentDir, intent.TargetID)
}
