package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
)

// ownerMatchesMetadataVersion separates stable creation protocol 3 from the
// unchanged public prepared/root-access schema 2; legacy versions match exactly.
func ownerMatchesMetadataVersion(owner ownerMetadata, metadata snapshotMetadata) bool {
	return owner.SchemaVersion == metadata.SchemaVersion || (owner.SchemaVersion == stableOwnerVersion && metadata.SchemaVersion == 2)
}

// writeStableRecord checks a quota creator's retained root gate before exclusive
// creation; its instance seam supports deterministic ordinary-test write faults.
func (snapshotter *FileSnapshotter) writeStableRecord(path string, value any) error {
	if snapshotter.quotaGate != nil {
		if err := snapshotter.verifyQuotaGate(); err != nil {
			return err
		}
	}
	if snapshotter.stableWriteFn != nil {
		return snapshotter.creatorEffect(func() error { return snapshotter.stableWriteFn(path, value) })
	}
	return snapshotter.writeCreatorJSON(path, value)
}

// stableOwner reconstructs the exact private owner from retained originals;
// no current inode is sampled to fill a missing birth record.
func stableOwner(control *stableControl) (ownerMetadata, error) {
	if control.Fresh[0] == nil {
		return ownerMetadata{}, ErrPending
	}
	i := control.Intent
	owner := ownerMetadata{SchemaVersion: stableOwnerVersion, SnapshotKey: i.SnapshotKey, ParentChainID: i.ParentChainID, AttemptID: i.AttemptID, StagingName: i.StagingName, Directory: control.Fresh[0].Directory, CreationIntent: i.Checksum}
	var err error
	owner.Checksum, err = checksumOwner(owner)
	return owner, err
}

// stablePrepared reconstructs unchanged schema-2 mount metadata only from all
// three original birth records; it never promotes partially recorded inodes.
func stablePrepared(control *stableControl) (snapshotMetadata, error) {
	for _, fresh := range control.Fresh {
		if fresh == nil {
			return snapshotMetadata{}, ErrPending
		}
	}
	i := control.Intent
	metadata := snapshotMetadata{SchemaVersion: 2, SnapshotKey: i.SnapshotKey, ParentChainID: i.ParentChainID, AttemptID: i.AttemptID, State: StatePrepared, Upper: control.Fresh[1].Directory, Work: control.Fresh[2].Directory,
		RootAccess: &RootAccessProof{Profile: RootAccessProfile, Parent: control.Fresh[0].Directory, Upper: control.Fresh[1].Directory, Work: control.Fresh[2].Directory}}
	var err error
	metadata.Checksum, err = checksumSnapshot(metadata)
	return metadata, err
}

// stablePathExists rejects symlinks, foreign ownership and wrong parent modes;
// only a missing original path is absence, never another lookup failure.
func stablePathExists(path string) (bool, error) {
	err := validateOwnedDirectory(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: stable snapshot path: %v", ErrCorrupt, err)
	}
	return true, nil
}

// validateStableCreation proves one complete or recoverable original graph.
// Callers dispatch deletion records first. A mkdir without its original fresh
// record is explicitly unknown; present records never authorize replacement mkdir.
func (snapshotter *FileSnapshotter) validateStableCreation(ctx context.Context, control *stableControl) (string, bool, error) {
	if err := contextError(ctx); err != nil {
		return "", false, err
	}
	stage, published := snapshotter.stablePaths(control)
	stageExists, err := stablePathExists(stage)
	if err != nil {
		return "", false, err
	}
	pubExists, err := stablePathExists(published)
	if err != nil {
		return "", false, err
	}
	if stageExists && pubExists {
		return "", false, fmt.Errorf("%w: both original snapshot locations exist", ErrCorrupt)
	}
	if !stageExists && !pubExists {
		if control.Fresh[0] != nil {
			return "", false, fmt.Errorf("%w: original snapshot parent disappeared", ErrCorrupt)
		}
		return "", false, nil
	}
	if control.Fresh[0] == nil {
		return "", false, fmt.Errorf("%w: snapshot parent exists without original birth record", ErrCorrupt)
	}
	path := stage
	if pubExists {
		path = published
	}
	if err := identityMatches(path, control.Fresh[0].Directory); err != nil {
		return "", false, fmt.Errorf("%w: original snapshot parent: %v", ErrCorrupt, err)
	}
	names, err := recoveryDirectoryNames(path, 4, &control.Fresh[0].Directory)
	if err != nil {
		return "", false, err
	}
	for _, name := range names {
		if name != "owner.json" && name != "metadata.json" && name != "upper" && name != "work" {
			return "", false, fmt.Errorf("%w: unknown snapshot child %q", ErrCorrupt, name)
		}
	}
	owner, ownerErr := readOwner(path)
	if ownerErr != nil && !errors.Is(ownerErr, ErrNotFound) {
		return "", false, ownerErr
	}
	if ownerErr == nil {
		expected, err := stableOwner(control)
		if err != nil {
			return "", false, err
		}
		if owner != expected {
			return "", false, fmt.Errorf("%w: owner differs from original creation intent", ErrCorrupt)
		}
	} else if control.Fresh[1] != nil || pubExists {
		return "", false, fmt.Errorf("%w: original snapshot owner disappeared", ErrCorrupt)
	}
	for index := 1; index <= 2; index++ {
		name := filepath.Join(path, stableDirectoryName(index))
		info, statErr := os.Lstat(name)
		if control.Fresh[index] == nil {
			if !errors.Is(statErr, os.ErrNotExist) {
				return "", false, fmt.Errorf("%w: leaf exists or lookup failed without original birth record: %v", ErrCorrupt, statErr)
			}
			if pubExists {
				return "", false, fmt.Errorf("%w: published snapshot lacks a leaf", ErrCorrupt)
			}
			continue
		}
		if statErr != nil {
			return "", false, fmt.Errorf("%w: original leaf disappeared: %v", ErrCorrupt, statErr)
		}
		mode := uint32(0o700)
		if index == 1 && control.Fresh[2] != nil && info.Mode().Perm() == 0o755 {
			mode = 0o755
		}
		file, err := openRootAccessDirectory(name)
		if err != nil {
			return "", false, err
		}
		if err := errors.Join(verifyRootAccessDirectory(file, control.Fresh[index].Directory, mode), file.Close()); err != nil {
			return "", false, fmt.Errorf("%w: original leaf identity: %v", ErrCorrupt, err)
		}
		if !pubExists {
			if err := requireStableEmptyLeaf(name, control.Fresh[index].Directory, mode); err != nil {
				return "", false, err
			}
		}
	}
	metadata, metadataErr := readPrepared(path)
	if metadataErr != nil && !errors.Is(metadataErr, ErrNotFound) {
		return "", false, metadataErr
	}
	if metadataErr == nil {
		expected, err := stablePrepared(control)
		if err != nil {
			return "", false, err
		}
		if ownerErr != nil || !reflect.DeepEqual(metadata, expected) {
			return "", false, fmt.Errorf("%w: prepared metadata differs from original fresh graph", ErrCorrupt)
		}
		if err := validateRootAccess(path, metadata.RootAccess); err != nil {
			return "", false, fmt.Errorf("%w: stable root access differs: %v", ErrCorrupt, err)
		}
	} else if pubExists {
		return "", false, fmt.Errorf("%w: published snapshot lacks original metadata", ErrCorrupt)
	}
	if _, err := snapshotter.resolveParent(ctx, control.Intent.ParentChainID); err != nil {
		return "", false, err
	}
	return path, pubExists, contextError(ctx)
}

// ensureStableIntent chooses one staging name once and durably records the
// specification before any data directory. Partial control creation is retained.
func (snapshotter *FileSnapshotter) ensureStableIntent(ctx context.Context, key, parent string, attempt domain.AttemptID) (*stableControl, error) {
	control, err := snapshotter.readStableControl(ctx, key)
	if err == nil {
		if control.Quota != nil {
			return nil, fmt.Errorf("%w: quota incarnation cannot use generic preparation", ErrConflict)
		}
		if control.Intent.ParentChainID != parent || control.Intent.AttemptID != attempt {
			return nil, ErrConflict
		}
		return control, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	names, err := recoveryDirectoryNames(snapshotter.intentRoot, maximumRecoveryEntries, nil)
	if err != nil {
		return nil, err
	}
	if len(names) >= maximumRecoveryEntries {
		return nil, fmt.Errorf("%w: stable snapshot identity limit reached", ErrUsageLimit)
	}
	stage, err := newStagingName(key)
	if err != nil {
		return nil, err
	}
	directory := filepath.Join(snapshotter.intentRoot, snapshotDirectoryName(key))
	if err := snapshotter.makeCreatorDirectory(directory); err != nil {
		return nil, err
	}
	identity, err := directoryIdentity(directory, ".")
	if err != nil {
		return nil, err
	}
	control = &stableControl{Directory: directory, Intent: snapshotCreateIntent{SchemaVersion: 1, Profile: stableCreationProfile, SnapshotKey: key, ParentChainID: parent, AttemptID: attempt, StagingName: stage, Control: identity}}
	control.Intent.Checksum, err = checksumJSON(control.Intent)
	if err != nil {
		return nil, err
	}
	if err := snapshotter.writeStableRecord(filepath.Join(directory, "intent.json"), control.Intent); err != nil {
		return nil, err
	}
	if err := snapshotter.syncStableControl(control); err != nil {
		return nil, err
	}
	return control, nil
}

// createStableDirectory captures only an inode created by this exact mkdir call.
// An interrupted mkdir-to-record window is never repaired by sampling old paths.
func (snapshotter *FileSnapshotter) createStableDirectory(ctx context.Context, control *stableControl, index int, path string) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if err := snapshotter.makeCreatorDirectory(path); err != nil {
		return err
	}
	identity, err := directoryIdentity(path, stableDirectoryName(index))
	if err != nil {
		return err
	}
	if err := identityMatches(path, identity); err != nil {
		return err
	}
	if err := snapshotter.syncCreatorDirectory(path); err != nil {
		return fmt.Errorf("%w: synchronize original directory: %v", ErrDurability, err)
	}
	if err := snapshotter.syncCreatorDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: synchronize original directory name: %v", ErrDurability, err)
	}
	fresh := snapshotFreshRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, Directory: identity, InitialMode: 0o700}
	fresh.Checksum, err = checksumJSON(fresh)
	if err != nil {
		return err
	}
	if err := validateFreshRecord(control, index, fresh); err != nil {
		return err
	}
	if err := snapshotter.writeStableRecord(filepath.Join(control.Directory, stableFreshName(index)), fresh); err != nil {
		return err
	}
	control.Fresh[index] = &fresh
	return snapshotter.syncStableControl(control)
}

// prepareStable advances only the original graph and preserves it on every
// failure, including a rename that succeeded despite an error response.
func (snapshotter *FileSnapshotter) prepareStable(ctx context.Context, key, parent string, attempt domain.AttemptID) (Snapshot, error) {
	control, err := snapshotter.ensureStableIntent(ctx, key, parent, attempt)
	if err != nil {
		return Snapshot{}, err
	}
	if handled, _, err := snapshotter.validateStableDeletion(ctx, control); err != nil {
		return Snapshot{}, err
	} else if handled {
		return Snapshot{}, ErrConflict
	}
	if _, _, err := snapshotter.validateStableCreation(ctx, control); err != nil {
		return Snapshot{}, err
	}
	if err := snapshotter.syncStableControl(control); err != nil {
		return Snapshot{}, err
	}
	stage, published := snapshotter.stablePaths(control)
	if control.Fresh[0] == nil {
		if err := snapshotter.createStableDirectory(ctx, control, 0, stage); err != nil {
			return Snapshot{}, err
		}
	}
	path, isPublished, err := snapshotter.validateStableCreation(ctx, control)
	if err != nil {
		return Snapshot{}, err
	}
	if isPublished {
		if err := snapshotter.confirmPublishedDurability(); err != nil {
			return Snapshot{}, err
		}
		return snapshotter.getLegacy(ctx, key)
	}
	owner, err := stableOwner(control)
	if err != nil {
		return Snapshot{}, err
	}
	if _, err := readOwner(path); errors.Is(err, ErrNotFound) {
		if err := snapshotter.writeStableRecord(filepath.Join(path, "owner.json"), owner); err != nil {
			return Snapshot{}, err
		}
		if err := snapshotter.syncCreatorDirectory(path); err != nil {
			return Snapshot{}, fmt.Errorf("%w: synchronize original owner: %v", ErrDurability, err)
		}
	} else if err != nil {
		return Snapshot{}, err
	}
	if err := snapshotter.syncCreatorRecord(filepath.Join(path, "owner.json")); err != nil {
		return Snapshot{}, err
	}
	for index := 1; index <= 2; index++ {
		if control.Fresh[index] == nil {
			if _, _, err := snapshotter.validateStableCreation(ctx, control); err != nil {
				return Snapshot{}, err
			}
			if err := snapshotter.createStableDirectory(ctx, control, index, filepath.Join(path, stableDirectoryName(index))); err != nil {
				return Snapshot{}, err
			}
		}
	}
	if _, _, err := snapshotter.validateStableCreation(ctx, control); err != nil {
		return Snapshot{}, err
	}
	if err := snapshotter.prepareStableUpperMode(path, control); err != nil {
		return Snapshot{}, err
	}
	metadata, err := stablePrepared(control)
	if err != nil {
		return Snapshot{}, err
	}
	if _, err := readPrepared(path); errors.Is(err, ErrNotFound) {
		if err := snapshotter.writeStableRecord(filepath.Join(path, "metadata.json"), metadata); err != nil {
			return Snapshot{}, err
		}
	} else if err != nil {
		return Snapshot{}, err
	}
	if err := snapshotter.syncCreatorRecord(filepath.Join(path, "metadata.json")); err != nil {
		return Snapshot{}, err
	}
	for _, directory := range []string{filepath.Join(path, "upper"), filepath.Join(path, "work"), path} {
		if err := snapshotter.syncCreatorDirectory(directory); err != nil {
			return Snapshot{}, fmt.Errorf("%w: synchronize stable snapshot: %v", ErrDurability, err)
		}
	}
	if _, _, err := snapshotter.validateStableCreation(ctx, control); err != nil {
		return Snapshot{}, err
	}
	if err := contextError(ctx); err != nil {
		return Snapshot{}, err
	}
	if err := snapshotter.creatorEffect(func() error { return snapshotter.publishFn(stage, published) }); err != nil {
		return Snapshot{}, err
	}
	if err := snapshotter.confirmPublishedDurability(); err != nil {
		return Snapshot{}, err
	}
	return snapshotter.getLegacy(ctx, key)
}

// prepareStableUpperMode changes permissions only through the original held
// upper descriptor after rechecking all three fresh inodes at the action boundary.
// It accepts the exact prior 0755 step on retry and joins all owned FD close errors.
func (snapshotter *FileSnapshotter) prepareStableUpperMode(path string, control *stableControl) (resultErr error) {
	if _, err := stablePrepared(control); err != nil {
		return err
	}
	parent, err := openStableDeleteParent(path, control.Fresh[0].Directory)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	upper, err := openStableDeleteChild(parent, "upper")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, upper.Close()) }()
	work, err := openStableDeleteChild(parent, "work")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, work.Close()) }()
	var stat unix.Stat_t
	if err := unix.Fstat(int(upper.Fd()), &stat); err != nil {
		return err
	}
	mode := uint32(0o700)
	if stat.Mode == unix.S_IFDIR|0o755 {
		mode = 0o755
	}
	if err := errors.Join(verifyRootAccessDirectory(upper, control.Fresh[1].Directory, mode),
		verifyRootAccessDirectory(work, control.Fresh[2].Directory, 0o700),
		verifyStableDeleteNamed(parent, "upper", upper), verifyStableDeleteNamed(parent, "work", work),
		identityMatches(path, control.Fresh[0].Directory)); err != nil {
		return fmt.Errorf("%w: original directory changed before root permissions: %v", ErrCorrupt, err)
	}
	if mode != 0o755 {
		if err := snapshotter.creatorEffect(func() error { return unix.Fchmod(int(upper.Fd()), 0o755) }); err != nil {
			return err
		}
	}
	if err := snapshotter.syncCreatorFile(upper); err != nil {
		return fmt.Errorf("%w: synchronize original upper permissions: %v", ErrDurability, err)
	}
	if err := errors.Join(verifyRootAccessDirectory(upper, control.Fresh[1].Directory, 0o755),
		verifyRootAccessDirectory(work, control.Fresh[2].Directory, 0o700),
		verifyStableDeleteNamed(parent, "upper", upper), verifyStableDeleteNamed(parent, "work", work),
		identityMatches(path, control.Fresh[0].Directory)); err != nil {
		return fmt.Errorf("%w: original directory changed after root permissions: %v", ErrCorrupt, err)
	}
	return nil
}

// requireStableEmptyLeaf uses a fresh retained enumeration FD and one-entry
// bound; a huge foreign staging payload cannot allocate an unbounded inventory.
func requireStableEmptyLeaf(path string, identity DirectoryIdentity, mode uint32) (resultErr error) {
	file, err := openRootAccessDirectory(path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	if err := verifyRootAccessDirectory(file, identity, mode); err != nil {
		return err
	}
	names, err := file.Readdirnames(1)
	if len(names) != 0 {
		return fmt.Errorf("%w: unpublished original leaf contains data", ErrCorrupt)
	}
	if !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: cannot prove empty original leaf: %v", ErrCorrupt, err)
	}
	return nil
}

// get distinguishes known pending work from confirmed terminal absence before
// falling through to the unchanged public prepared snapshot projection.
func (snapshotter *FileSnapshotter) get(ctx context.Context, key string) (Snapshot, error) {
	control, err := snapshotter.readStableControl(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return snapshotter.getLegacy(ctx, key)
	}
	if err != nil {
		return Snapshot{}, err
	}
	if publishedQuotaIntent(control) {
		return snapshotter.getPublishedQuota(ctx, control, false)
	}
	if control.Quota != nil {
		if err := snapshotter.validateQuotaCreation(ctx, control); err != nil {
			return Snapshot{}, err
		}
		return Snapshot{}, ErrPending
	}
	handled, deleted, err := snapshotter.validateStableDeletion(ctx, control)
	if err != nil {
		return Snapshot{}, err
	}
	if handled {
		if deleted {
			return Snapshot{}, ErrNotFound
		}
		return Snapshot{}, ErrPending
	}
	_, published, err := snapshotter.validateStableCreation(ctx, control)
	if err != nil {
		return Snapshot{}, err
	}
	if !published {
		return Snapshot{}, ErrPending
	}
	return snapshotter.getLegacy(ctx, key)
}

// verifyStablePublished prevents owner3 from being interpreted as a legacy
// snapshot when its required outside originals are lost or deletion has begun.
func (snapshotter *FileSnapshotter) verifyStablePublished(ctx context.Context, key, directory string) error {
	control, err := snapshotter.readStableControl(ctx, key)
	if err != nil {
		return fmt.Errorf("%w: stable published originals unavailable: %v", ErrCorrupt, err)
	}
	if handled, _, err := snapshotter.validateStableDeletion(ctx, control); err != nil {
		return err
	} else if handled {
		return ErrPending
	}
	path, published, err := snapshotter.validateStableCreation(ctx, control)
	if err != nil {
		return err
	}
	if !published || path != directory {
		return fmt.Errorf("%w: published snapshot differs from stable original location", ErrCorrupt)
	}
	return nil
}
