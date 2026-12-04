package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/storagequota"
)

// QuotaObserver verifies original allocation and directory facts without quota
// usage queries, synchronization or mutations. Both an active manager and an
// unactivated ManagerDiscovery implement this boundary; observations do not
// authorize mounts, preparation, deletion or future recovery effects.
type QuotaObserver interface {
	InspectAllocation(context.Context, storagequota.Reservation) (storagequota.Allocation, error)
	ReadFreshPrefix(context.Context, storagequota.Reservation, *os.File, []*os.File) (storagequota.FreshDirectoryPrefixObservation, error)
	InspectControlParent(context.Context, storagequota.Reservation, storagequota.FreshDirectoryFacts, *os.File) error
	InspectDirectoryPreparation(context.Context, storagequota.Reservation, storagequota.DirectoryBinding, *os.File, []*os.File) (storagequota.AllocationState, error)
}

// QuotaManager is the single filesystem allocator borrowed by this creator. It
// owns labels and limits; the snapshotter owns the original directories and
// journals. Mutation methods are never available through a discovery handle.
type QuotaManager interface {
	QuotaObserver
	PrepareLimits(context.Context, storagequota.Reservation) (storagequota.LimitObservation, error)
	PrepareDirectories(context.Context, storagequota.Reservation, storagequota.DirectoryBinding, *os.File, []*os.File) (storagequota.DirectoryAuthority, error)
}

// QuotaRequest selects the quota incarnation before the first data mkdir. The
// reservation carries the original persisted create owner, fingerprint, Sandbox,
// Attempt and complete policy; a legacy incarnation cannot be upgraded in place.
type QuotaRequest struct {
	Key           string
	ParentChainID string
	AttemptID     domain.AttemptID
	Reservation   storagequota.Reservation
}

// Validate requires complete original quota intent independently of live ledger
// membership, which the creator verifies before any filesystem mutation.
func (request QuotaRequest) Validate() error {
	if err := validatePrepareInput(context.Background(), request.Key, request.ParentChainID, request.AttemptID); err != nil {
		return err
	}
	if err := request.Reservation.Validate(); err != nil {
		return err
	}
	if request.Reservation.Intent.Policy.Scope != storagequota.AttemptUpperWork || request.Reservation.Intent.AttemptID != string(request.AttemptID) || request.Key != request.Reservation.Intent.OwnerToken {
		return ErrConflict
	}
	return nil
}

// QuotaPreparation is an internal directory checkpoint with no mountable paths.
// It does not publish Snapshot, MountSpec, a lifecycle receipt or Running. Final
// mount/launch binding and cancellation/retirement require their own protocols.
type QuotaPreparation struct {
	SchemaVersion  uint32
	Key            string
	ParentChainID  string
	AttemptID      domain.AttemptID
	IntentChecksum string
	Authority      storagequota.DirectoryAuthority
}

// NewFileSnapshotterWithQuota borrows an existing manager and exclusively locks
// the original private root before any fixed-directory initialization. Close
// releases that creator gate; it never closes the caller's filesystem manager.
func NewFileSnapshotterWithQuota(root string, chains ChainStore, manager QuotaManager) (*FileSnapshotter, error) {
	if manager == nil || reflect.ValueOf(manager).Kind() == reflect.Pointer && reflect.ValueOf(manager).IsNil() {
		return nil, errors.New("quota snapshotter requires its original filesystem manager")
	}
	if chains == nil {
		return nil, errors.New("quota snapshotter requires a verified chain store")
	}
	gate, err := openQuotaCreatorGate(root)
	if err != nil {
		return nil, err
	}
	if err := gate.initializeLayout(); err != nil {
		return nil, errors.Join(err, gate.close())
	}
	snapshotter := &FileSnapshotter{
		snapshotsRoot: filepath.Join(root, "snapshots"), stagingRoot: filepath.Join(root, ".staging"),
		intentRoot: filepath.Join(root, ".intents"), chains: chains,
		syncDirectoryFn: syncDirectory, publishFn: publishNoReplace,
		locks: make(map[string]*keyLock), quotaManager: manager, quotaGate: gate,
	}
	return snapshotter, nil
}

// PrepareQuota creates and labels the original private upper/work graph and
// durably records its quota checkpoint. Failures retain the same stage and birth
// records. Even success stays in staging and cannot be mounted by ordinary APIs.
func (snapshotter *FileSnapshotter) PrepareQuota(ctx context.Context, request QuotaRequest) (QuotaPreparation, error) {
	return snapshotter.prepareQuotaVersion(ctx, request, privateQuotaIntentVersion)
}

// prepareQuotaVersion shares fresh allocation effects while retaining the exact
// original protocol version; no retry upgrades a private or legacy incarnation.
func (snapshotter *FileSnapshotter) prepareQuotaVersion(ctx context.Context, request QuotaRequest, version uint32) (result QuotaPreparation, resultErr error) {
	if err := contextError(ctx); err != nil {
		return result, err
	}
	if err := request.Validate(); err != nil {
		return result, err
	}
	if snapshotter.quotaManager == nil {
		return result, errors.New("quota snapshot manager is not configured")
	}
	release := snapshotter.lock(request.Key)
	defer release()
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	return snapshotter.prepareQuotaVersionLocked(ctx, request, version)
}

// prepareQuotaVersionLocked is shared by the fresh namespace callback while it
// retains the original key and lifecycle locks through all borrowed source FDs.
func (snapshotter *FileSnapshotter) prepareQuotaVersionLocked(ctx context.Context, request QuotaRequest, version uint32) (result QuotaPreparation, resultErr error) {
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return result, err
	}
	defer func() {
		if resultErr != nil {
			result = QuotaPreparation{}
		}
	}()
	if _, err := snapshotter.resolveParent(ctx, request.ParentChainID); err != nil {
		return result, err
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	control, err := snapshotter.ensureQuotaIntentVersion(ctx, request, version)
	if err != nil {
		return result, err
	}
	if control.Quota.Delete != nil || control.Quota.PublishedDelete != nil {
		return result, ErrConflict
	}
	if err := snapshotter.validateQuotaCreation(ctx, control); err != nil {
		return result, err
	}
	if control.Quota.Publication != nil {
		return quotaPreparation(control), nil
	}
	if err := snapshotter.syncStableControl(control); err != nil {
		return result, err
	}
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return result, err
	}
	var limits storagequota.LimitObservation
	err = snapshotter.creatorEffect(func() error {
		var err error
		limits, err = snapshotter.quotaManager.PrepareLimits(ctx, request.Reservation)
		return err
	})
	if err != nil {
		return result, err
	}
	if limits.Reservation != request.Reservation {
		return result, ErrConflict
	}
	stage, _ := snapshotter.stablePaths(control)
	for index := 0; index < 3; index++ {
		if control.Quota.Fresh[index] != nil {
			continue
		}
		if err := snapshotter.validateQuotaCreation(ctx, control); err != nil {
			return result, err
		}
		if err := snapshotter.createQuotaDirectory(ctx, control, index, stage); err != nil {
			return result, err
		}
	}
	binding, err := quotaDirectoryBinding(control)
	if err != nil {
		return result, err
	}
	err = snapshotter.withQuotaGraph(ctx, control, func(parent *os.File, leaves []*os.File) error {
		if err := snapshotter.verifyQuotaGraph(ctx, control, parent, leaves); err != nil {
			return err
		}
		if err := snapshotter.verifyQuotaNames(stage, parent, leaves); err != nil {
			return err
		}
		if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
			return err
		}
		if err := snapshotter.verifyQuotaGate(); err != nil {
			return err
		}
		var authority storagequota.DirectoryAuthority
		err := snapshotter.creatorEffect(func() error {
			var err error
			authority, err = snapshotter.quotaManager.PrepareDirectories(ctx, request.Reservation, binding, parent, leaves)
			return err
		})
		if err != nil {
			return err
		}
		expected := storagequota.DirectoryAuthority{SchemaVersion: 1, Reservation: request.Reservation, Binding: binding}
		if authority != expected || authority.Validate() != nil {
			return fmt.Errorf("%w: quota manager returned another original directory graph", ErrCorrupt)
		}
		if err := snapshotter.verifyQuotaGraph(ctx, control, parent, leaves); err != nil {
			return err
		}
		if err := snapshotter.verifyQuotaNames(stage, parent, leaves); err != nil {
			return err
		}
		if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
			return err
		}
		prepared := quotaPreparedRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, Authority: authority}
		prepared.Checksum, err = checksumJSON(prepared)
		if err != nil {
			return err
		}
		if err := validateQuotaPreparedRecord(control, prepared); err != nil {
			return err
		}
		if control.Quota.Prepared == nil {
			if err := snapshotter.writeStableRecord(filepath.Join(control.Directory, "quota-prepared.json"), prepared); err != nil {
				return err
			}
			control.Quota.Prepared = &prepared
		} else if *control.Quota.Prepared != prepared {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	if err := snapshotter.syncStableControl(control); err != nil {
		return result, err
	}
	if err := snapshotter.validateQuotaCreation(ctx, control); err != nil {
		return result, err
	}
	return quotaPreparation(control), nil
}

// InspectQuota observes only the original prepared staging checkpoint. It does
// not sync files or GETQUOTA, prove current charged capacity, or grant mount use.
func (snapshotter *FileSnapshotter) InspectQuota(ctx context.Context, request QuotaRequest) (result QuotaPreparation, resultErr error) {
	if err := contextError(ctx); err != nil {
		return QuotaPreparation{}, err
	}
	if err := request.Validate(); err != nil {
		return QuotaPreparation{}, err
	}
	operationGate, gateErr := snapshotter.beginSnapshotOperation()
	if gateErr != nil {
		return QuotaPreparation{}, gateErr
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
		if resultErr != nil {
			result = QuotaPreparation{}
		}
	}()

	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return QuotaPreparation{}, err
	}
	control, err := snapshotter.readStableControl(ctx, request.Key)
	if err != nil {
		return QuotaPreparation{}, err
	}
	if !quotaRequestMatches(control, request) || control.Quota.Delete != nil {
		return QuotaPreparation{}, ErrConflict
	}
	if err := snapshotter.validateQuotaCreation(ctx, control); err != nil {
		return QuotaPreparation{}, err
	}
	if control.Quota.Prepared == nil {
		return QuotaPreparation{}, ErrPending
	}
	return quotaPreparation(control), nil
}

// quotaPreparation projects a validated original checkpoint without exporting
// the pending upper/work paths or implying that quota cleanup has completed.
func quotaPreparation(control *stableControl) QuotaPreparation {
	return QuotaPreparation{SchemaVersion: 1, Key: control.Intent.SnapshotKey, ParentChainID: control.Intent.ParentChainID, AttemptID: control.Intent.AttemptID, IntentChecksum: control.Intent.Checksum, Authority: control.Quota.Prepared.Authority}
}

// quotaRequestMatches compares complete value semantics across record reopen;
// different allocation, owner, fingerprint, policy or protocol cannot reuse this
// key. Only schema 2 has the never-published preparation/cancellation contract.
func quotaRequestMatches(control *stableControl, request QuotaRequest) bool {
	return privateQuotaIntent(control) && quotaCreationRequestMatches(control, request)
}

// quotaCreationRequestMatches compares complete immutable reservation and creator identity.
func quotaCreationRequestMatches(control *stableControl, request QuotaRequest) bool {
	return quotaCreationIntent(control) && control.Quota != nil && control.Intent.SnapshotKey == request.Key && control.Intent.ParentChainID == request.ParentChainID && control.Intent.AttemptID == request.AttemptID && *control.Intent.Quota == request.Reservation
}

// ensureQuotaIntent persists the immutable reservation before any data mkdir.
// It never converts an old generic intent or claims an already present snapshot.
func (snapshotter *FileSnapshotter) ensureQuotaIntent(ctx context.Context, request QuotaRequest) (*stableControl, error) {
	return snapshotter.ensureQuotaIntentVersion(ctx, request, privateQuotaIntentVersion)
}

// ensureQuotaIntentVersion freezes a supported creator protocol before mkdir;
// matching reservation values never authorize switching an existing version.
func (snapshotter *FileSnapshotter) ensureQuotaIntentVersion(ctx context.Context, request QuotaRequest, version uint32) (*stableControl, error) {
	if version != privateQuotaIntentVersion && version != publishedQuotaIntentVersion && version != exposureQuotaIntentVersion && version != namespaceQuotaIntentVersion {
		return nil, ErrConflict
	}
	control, err := snapshotter.readStableControl(ctx, request.Key)
	if err == nil {
		if !quotaCreationRequestMatches(control, request) || control.Intent.SchemaVersion != version {
			return nil, ErrConflict
		}
		return control, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	allocation, err := snapshotter.inspectQuotaAllocation(ctx, request.Reservation)
	if err != nil {
		return nil, err
	}
	if allocation.State != storagequota.AllocationReserved && allocation.State != storagequota.AllocationLimitsPrepared {
		return nil, fmt.Errorf("%w: quota incarnation has no unbound original allocation", ErrConflict)
	}
	if _, err := snapshotter.getLegacy(ctx, request.Key); !errors.Is(err, ErrNotFound) {
		return nil, errors.Join(ErrConflict, err)
	}
	staging, err := recoveryDirectoryNames(snapshotter.stagingRoot, maximumRecoveryEntries, nil)
	if err != nil {
		return nil, err
	}
	for _, name := range staging {
		if validStagingName(name, request.Key) {
			return nil, fmt.Errorf("%w: original key already has a non-quota staging incarnation", ErrConflict)
		}
	}
	names, err := recoveryDirectoryNames(snapshotter.intentRoot, maximumRecoveryEntries, nil)
	if err != nil {
		return nil, err
	}
	if len(names) >= maximumRecoveryEntries {
		return nil, ErrUsageLimit
	}
	stage, err := newStagingName(request.Key)
	if err != nil {
		return nil, err
	}
	directory := filepath.Join(snapshotter.intentRoot, snapshotDirectoryName(request.Key))
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return nil, err
	}
	if err := snapshotter.makeCreatorDirectory(directory); err != nil {
		return nil, err
	}
	identity, err := directoryIdentity(directory, ".")
	if err != nil {
		return nil, err
	}
	reservation := request.Reservation
	control = &stableControl{Directory: directory, Intent: snapshotCreateIntent{SchemaVersion: version, Profile: storagequota.Profile, SnapshotKey: request.Key, ParentChainID: request.ParentChainID, AttemptID: request.AttemptID, StagingName: stage, Control: identity, Quota: &reservation}, Quota: &quotaControl{}}
	control.Intent.Checksum, err = checksumJSON(control.Intent)
	if err != nil {
		return nil, err
	}
	if err := validateCreateIntent(control.Intent); err != nil {
		return nil, err
	}
	if version == exposureQuotaIntentVersion {
		if err := snapshotter.createQuotaExposure(control); err != nil {
			return nil, err
		}
	}
	if version == namespaceQuotaIntentVersion {
		if err := snapshotter.createQuotaNamespaceOrigin(control); err != nil {
			return nil, err
		}
	}
	if err := snapshotter.writeStableRecord(filepath.Join(directory, "intent.json"), control.Intent); err != nil {
		return nil, err
	}
	return control, snapshotter.syncStableControl(control)
}

// createQuotaDirectory records only an inode born under the retained original
// parent FD. A mkdir-to-record interruption stays unknown; existing names are
// never adopted and replacement paths never receive a later child mkdir.
func (snapshotter *FileSnapshotter) createQuotaDirectory(ctx context.Context, control *stableControl, index int, stage string) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	if index != 0 {
		return snapshotter.withQuotaGraph(ctx, control, func(parent *os.File, leaves []*os.File) (actionErr error) {
			if err := snapshotter.verifyQuotaGraph(ctx, control, parent, leaves); err != nil {
				return err
			}
			if err := snapshotter.verifyQuotaNames(stage, parent, leaves); err != nil {
				return err
			}
			if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
				return err
			}
			name := stableDirectoryName(index)
			if err := snapshotter.verifyQuotaGate(); err != nil {
				return err
			}
			if err := snapshotter.makeCreatorDirectoryAt(parent, name); err != nil {
				return err
			}
			leaf, err := openQuotaChild(parent, name)
			if err != nil {
				return err
			}
			defer func() { actionErr = errors.Join(actionErr, leaf.Close()) }()
			return snapshotter.recordQuotaBirth(ctx, control, index, stage, parent, append(leaves, leaf), parent)
		})
	}
	stageRoot, err := openRootAccessDirectory(snapshotter.stagingRoot)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, stageRoot.Close()) }()
	if err := snapshotter.verifyQuotaNames(snapshotter.stagingRoot, stageRoot, nil); err != nil {
		return err
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return err
	}
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return err
	}
	if err := snapshotter.makeCreatorDirectoryAt(stageRoot, control.Intent.StagingName); err != nil {
		return err
	}
	parent, err := openQuotaChild(stageRoot, control.Intent.StagingName)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	if err := snapshotter.recordQuotaBirth(ctx, control, index, stage, parent, nil, stageRoot); err != nil {
		return err
	}
	return snapshotter.verifyQuotaNames(snapshotter.stagingRoot, stageRoot, nil)
}

// openQuotaChild opens one validated fixed relative directory without symlink
// traversal. The caller retains and closes the FD across its entire birth step.
func openQuotaChild(parent *os.File, name string) (*os.File, error) {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return nil, ErrCorrupt
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(parent.Name(), name)), nil
}

// recordQuotaBirth captures and synchronizes the newly born held inode and its
// original parent entry before writing its immutable first record. Earlier birth
// facts and original control records must still match immediately before write.
func (snapshotter *FileSnapshotter) recordQuotaBirth(ctx context.Context, control *stableControl, index int, stage string, parent *os.File, leaves []*os.File, entryParent *os.File) error {
	observation, err := snapshotter.quotaManager.ReadFreshPrefix(ctx, *control.Intent.Quota, parent, leaves)
	if err != nil {
		return err
	}
	if observation.Reservation != *control.Intent.Quota || observation.LeafCount != uint32(index) || len(leaves) != index {
		return ErrConflict
	}
	facts := [3]storagequota.FreshDirectoryFacts{observation.Parent, observation.Leaves[0], observation.Leaves[1]}
	for prior := 0; prior < index; prior++ {
		if control.Quota.Fresh[prior] == nil || control.Quota.Fresh[prior].Directory != facts[prior] {
			return fmt.Errorf("%w: earlier quota birth changed before next record", ErrCorrupt)
		}
	}
	fresh := quotaFreshRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, Directory: facts[index]}
	fresh.Checksum, err = checksumJSON(fresh)
	if err != nil {
		return err
	}
	if err := validateQuotaFreshRecord(control, index, fresh); err != nil {
		return err
	}
	newborn := parent
	if index > 0 {
		newborn = leaves[index-1]
	}
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return err
	}
	if err := snapshotter.syncCreatorFile(newborn); err != nil {
		return errors.Join(ErrDurability, err)
	}
	if err := snapshotter.syncCreatorFile(entryParent); err != nil {
		return errors.Join(ErrDurability, err)
	}
	confirmed, err := snapshotter.quotaManager.ReadFreshPrefix(ctx, *control.Intent.Quota, parent, leaves)
	if err != nil || confirmed != observation {
		return errors.Join(ErrCorrupt, err)
	}
	if err := snapshotter.verifyQuotaNames(stage, parent, leaves); err != nil {
		return err
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return err
	}
	if err := snapshotter.writeStableRecord(filepath.Join(control.Directory, stableFreshName(index)), fresh); err != nil {
		return err
	}
	control.Quota.Fresh[index] = &fresh
	return snapshotter.syncStableControl(control)
}

// withQuotaFiles holds a no-follow parent and its fixed prefix until all work
// and final named-inode checks complete; every owned FD Close error propagates.
func (snapshotter *FileSnapshotter) withQuotaFiles(stage string, count int, action func(*os.File, []*os.File) error) (resultErr error) {
	return snapshotter.withQuotaFilesClosing(stage, count, func(f *os.File) error { return f.Close() }, action)
}

// withQuotaFilesClosing joins every temporary descriptor close before returning;
// the v5 source protocol injects deterministic final-close failures here.
func (snapshotter *FileSnapshotter) withQuotaFilesClosing(stage string, count int, closeFile func(*os.File) error, action func(*os.File, []*os.File) error) (resultErr error) {
	parent, err := openRootAccessDirectory(stage)
	if err != nil {
		return err
	}
	leaves := make([]*os.File, 0, count)
	defer func() {
		for i := len(leaves) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, closeFile(leaves[i]))
		}
		resultErr = errors.Join(resultErr, closeFile(parent))
	}()
	for index := 0; index < count; index++ {
		name := stableDirectoryName(index + 1)
		fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		leaves = append(leaves, os.NewFile(uintptr(fd), filepath.Join(stage, name)))
	}
	if err := snapshotter.verifyQuotaNames(stage, parent, leaves); err != nil {
		return err
	}
	if err := action(parent, leaves); err != nil {
		return err
	}
	return snapshotter.verifyQuotaNames(stage, parent, leaves)
}

// verifyQuotaNames compares held and named private directories at each use;
// the manager independently verifies full ext4 identity, epoch and attributes.
func (snapshotter *FileSnapshotter) verifyQuotaNames(stage string, parent *os.File, leaves []*os.File) error {
	files := append([]*os.File{parent}, leaves...)
	for index, file := range files {
		var held, named unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &held); err != nil {
			return err
		}
		var err error
		if index == 0 {
			err = unix.Lstat(stage, &named)
		} else {
			err = unix.Fstatat(int(parent.Fd()), stableDirectoryName(index), &named, unix.AT_SYMLINK_NOFOLLOW)
		}
		if err != nil {
			return err
		}
		if held.Dev != named.Dev || held.Ino != named.Ino || held.Mode != unix.S_IFDIR|0o700 || named.Mode != held.Mode || held.Uid != uint32(os.Geteuid()) || held.Gid != uint32(os.Getegid()) || named.Uid != held.Uid || named.Gid != held.Gid {
			return fmt.Errorf("%w: original private quota directory was replaced", ErrCorrupt)
		}
	}
	return nil
}

// withQuotaGraph opens only the already recorded original prefix; unrecorded
// names are rejected separately by the full layout check before this call.
func (snapshotter *FileSnapshotter) withQuotaGraph(ctx context.Context, control *stableControl, action func(*os.File, []*os.File) error) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	count := 0
	for i := 1; i < 3; i++ {
		if control.Quota.Fresh[i] != nil {
			count++
		}
	}
	stage, _ := snapshotter.stablePaths(control)
	return snapshotter.withQuotaFiles(stage, count, action)
}

// verifyQuotaGraph compares durable birth originals before any preparation or
// publication. Bound/prepared allocations require their exact original binding;
// current facts can never replace a missing birth record.
func (snapshotter *FileSnapshotter) verifyQuotaGraph(ctx context.Context, control *stableControl, parent *os.File, leaves []*os.File) error {
	return snapshotter.verifyQuotaGraphWithObserver(ctx, control, parent, leaves, snapshotter.quotaManager)
}

// verifyQuotaGraphWithObserver compares the complete creator originals using
// only the supplied observation boundary, including before manager activation.
func (snapshotter *FileSnapshotter) verifyQuotaGraphWithObserver(ctx context.Context, control *stableControl, parent *os.File, leaves []*os.File, observer QuotaObserver) error {
	reservation := *control.Intent.Quota
	if err := observer.InspectControlParent(ctx, reservation, control.Quota.Fresh[0].Directory, parent); err != nil {
		return err
	}
	allocation, err := inspectQuotaAllocationWithObserver(ctx, reservation, observer)
	if err != nil {
		return err
	}
	switch allocation.State {
	case storagequota.AllocationReserved, storagequota.AllocationLimitsPrepared:
		observed, err := observer.ReadFreshPrefix(ctx, reservation, parent, leaves)
		if err != nil {
			return err
		}
		if observed.Reservation != reservation || observed.LeafCount != uint32(len(leaves)) || observed.Parent != control.Quota.Fresh[0].Directory {
			return ErrConflict
		}
		for i := range leaves {
			if observed.Leaves[i] != control.Quota.Fresh[i+1].Directory {
				return fmt.Errorf("%w: original quota leaf birth differs", ErrCorrupt)
			}
		}
		if control.Quota.Prepared != nil {
			return fmt.Errorf("%w: prepared snapshot lost quota preparation", ErrCorrupt)
		}
	case storagequota.AllocationDirectoriesBound, storagequota.AllocationDirectoriesPrepared:
		binding, err := quotaDirectoryBinding(control)
		if err != nil {
			return err
		}
		state, err := observer.InspectDirectoryPreparation(ctx, reservation, binding, parent, leaves)
		if err != nil {
			return err
		}
		if state != allocation.State || allocation.Directories != binding || control.Quota.Prepared != nil && state != storagequota.AllocationDirectoriesPrepared {
			return ErrConflict
		}
	default:
		return fmt.Errorf("%w: quota allocation is no longer active", ErrConflict)
	}
	return observer.InspectControlParent(ctx, reservation, control.Quota.Fresh[0].Directory, parent)
}

// validateQuotaCreation is the read-only whole-graph discovery gate. Known
// quota stages are retained, never published or removed by generic recovery.
func (snapshotter *FileSnapshotter) validateQuotaCreation(ctx context.Context, control *stableControl) error {
	return snapshotter.validateQuotaCreationWithObserver(ctx, control, snapshotter.quotaManager)
}

// validateQuotaCreationWithObserver retains the complete private staging graph
// without requiring a manager that has already synchronized or promoted history.
// Explicit schema 3/4 publication and cleanup dispatch separately; unknown versions
// are rejected before any observer callback.
func (snapshotter *FileSnapshotter) validateQuotaCreationWithObserver(ctx context.Context, control *stableControl, observer QuotaObserver) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	if !quotaCreationIntent(control) || control.Quota == nil || quotaObserverUnavailable(observer) {
		return fmt.Errorf("%w: quota original records or manager are unavailable", ErrCorrupt)
	}
	if publishedQuotaIntent(control) && (control.Quota.Publication != nil || control.Quota.PublishedDelete != nil) {
		_, err := snapshotter.validatePublishedQuota(ctx, control, observer)
		return err
	}
	if namespaceQuotaIntent(control) && control.Quota.NamespaceDelete != nil {
		return snapshotter.validateNamespaceQuotaDeletion(ctx, control, observer)
	}
	if namespaceQuotaIntent(control) && control.Quota.NamespaceRootfsIntent != nil {
		return snapshotter.validateNamespaceRootfs(ctx, control, observer)
	}
	if namespaceQuotaIntent(control) && control.Quota.NamespaceActorRootfsIntent != nil {
		return snapshotter.validateNamespaceActorRootfs(ctx, control, observer)
	}
	if control.Quota.Delete != nil {
		return snapshotter.validateQuotaCleanupWithObserver(ctx, control, observer)
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return err
	}
	defer func() {
		if resultErr == nil {
			resultErr = snapshotter.verifyQuotaOriginals(ctx, control)
		}
	}()
	if _, err := snapshotter.resolveParent(ctx, control.Intent.ParentChainID); err != nil {
		return err
	}
	stage, published := snapshotter.stablePaths(control)
	if exists, err := stablePathExists(published); err != nil || exists {
		return errors.Join(ErrCorrupt, errors.New("quota snapshot cannot be published by the generic protocol"), err)
	}
	exists, err := stablePathExists(stage)
	if err != nil {
		return err
	}
	if !exists {
		if control.Quota.Fresh[0] != nil || control.Quota.Prepared != nil {
			return fmt.Errorf("%w: original quota staging disappeared", ErrCorrupt)
		}
		allocation, err := inspectQuotaAllocationWithObserver(ctx, *control.Intent.Quota, observer)
		if err != nil {
			return err
		}
		if allocation.State != storagequota.AllocationReserved && allocation.State != storagequota.AllocationLimitsPrepared {
			return ErrConflict
		}
		return nil
	}
	if control.Quota.Fresh[0] == nil {
		return fmt.Errorf("%w: quota staging exists without its original birth", ErrCorrupt)
	}
	identity := control.Quota.Fresh[0].Directory
	names, err := recoveryDirectoryNames(stage, 2, &DirectoryIdentity{Name: ".", Device: identity.Device, Inode: identity.Identity.Inode})
	if err != nil {
		return err
	}
	for _, name := range names {
		index := 0
		if name == "upper" {
			index = 1
		} else if name == "work" {
			index = 2
		}
		if index == 0 || control.Quota.Fresh[index] == nil {
			return fmt.Errorf("%w: unknown or unrecorded quota staging child", ErrCorrupt)
		}
	}
	return snapshotter.withQuotaGraph(ctx, control, func(parent *os.File, leaves []*os.File) error {
		return snapshotter.verifyQuotaGraphWithObserver(ctx, control, parent, leaves, observer)
	})
}

// verifyQuotaOriginals reopens the complete immutable control set before and
// after live observations, rejecting added, removed or rewritten evidence and
// respecting the separately admitted private/publication protocol vocabulary.
func (snapshotter *FileSnapshotter) verifyQuotaOriginals(ctx context.Context, control *stableControl) error {
	if !quotaCreationIntent(control) || control.Quota == nil {
		return ErrCorrupt
	}
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return err
	}
	current, err := snapshotter.readStableControl(ctx, control.Intent.SnapshotKey)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, control) {
		return fmt.Errorf("%w: quota original records changed during observation", ErrCorrupt)
	}
	return snapshotter.verifyCreatorGate()
}

// inspectQuotaAllocation rejects a detached allocator response that does not
// identify the complete original create intent and project being observed.
func (snapshotter *FileSnapshotter) inspectQuotaAllocation(ctx context.Context, reservation storagequota.Reservation) (storagequota.Allocation, error) {
	return inspectQuotaAllocationWithObserver(ctx, reservation, snapshotter.quotaManager)
}

// inspectQuotaAllocationWithObserver rejects partial or foreign value responses
// without promoting an unactivated discovery into a mutable manager.
func inspectQuotaAllocationWithObserver(ctx context.Context, reservation storagequota.Reservation, observer QuotaObserver) (storagequota.Allocation, error) {
	if quotaObserverUnavailable(observer) {
		return storagequota.Allocation{}, errors.New("quota observer is unavailable")
	}
	allocation, err := observer.InspectAllocation(ctx, reservation)
	if err != nil {
		return storagequota.Allocation{}, err
	}
	if allocation.ProjectID != reservation.ProjectID || allocation.Intent != reservation.Intent {
		return storagequota.Allocation{}, ErrConflict
	}
	return allocation, nil
}

// quotaObserverUnavailable rejects nil interface values and typed nil observers
// before dispatch; discovery with legacy snapshots may omit this dependency.
func quotaObserverUnavailable(observer QuotaObserver) bool {
	if observer == nil {
		return true
	}
	switch reflect.ValueOf(observer).Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflect.ValueOf(observer).IsNil()
	default:
		return false
	}
}
