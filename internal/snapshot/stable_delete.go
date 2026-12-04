package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
)

// snapshotDeletionRecord retains the original creation graph outside the data
// tree before the first unlink. Missing births are explicit nil, not permission
// to adopt an existing directory. Only the fixed original location is removed.
type snapshotDeletionRecord struct {
	SchemaVersion uint32                  `json:"schema_version"`
	Intent        snapshotCreateIntent    `json:"intent"`
	Fresh         [3]*snapshotFreshRecord `json:"fresh"`
	Location      string                  `json:"location"`
	Owner         *ownerMetadata          `json:"owner"`
	Prepared      *snapshotMetadata       `json:"prepared"`
	Checksum      string                  `json:"checksum"`
}

// snapshotDeletedRecord is a permanent key fence tied to the immutable delete
// record. It is never enough without current absence of both original paths.
type snapshotDeletedRecord struct {
	SchemaVersion  uint32 `json:"schema_version"`
	IntentChecksum string `json:"intent_checksum"`
	DeleteChecksum string `json:"delete_checksum"`
	Checksum       string `json:"checksum"`
}

// stableDeleteOps isolates destructive or durability failure boundaries on one
// snapshotter instance. Nil selects production calls; tests use only temporary
// ordinary files, never real mounts or namespace changes.
type stableDeleteOps struct {
	write       func(string, any) error
	unlink      func(int, string, int) error
	close       func(*os.File) error
	synchronize func(*os.File) error
}

// deleteOperations returns a complete local adapter without mutable package
// globals or production fallback after an injected operation reports failure.
func (snapshotter *FileSnapshotter) deleteOperations() stableDeleteOps {
	ops := stableDeleteOps{unlink: unix.Unlinkat, close: func(file *os.File) error { return file.Close() }, synchronize: snapshotter.syncCreatorFile}
	if snapshotter.stableDeleteOps != nil {
		if snapshotter.stableDeleteOps.write != nil {
			ops.write = snapshotter.stableDeleteOps.write
		}
		if snapshotter.stableDeleteOps.unlink != nil {
			ops.unlink = snapshotter.stableDeleteOps.unlink
		}
		if snapshotter.stableDeleteOps.close != nil {
			ops.close = snapshotter.stableDeleteOps.close
		}
	}
	if snapshotter.quotaGate != nil {
		unlink, closeFile := ops.unlink, ops.close
		ops.unlink = func(fd int, name string, flags int) error {
			return snapshotter.creatorEffect(func() error { return unlink(fd, name, flags) })
		}
		ops.close = func(file *os.File) error {
			return errors.Join(closeFile(file), snapshotter.verifyCreatorGate())
		}
	}
	return ops
}

// Cancel consumes the exact original pending creation specification after the
// caller has proved all retaining mounts absent. New intent records are kept
// forever, including never-created cancellation. Legacy published records keep
// their old Remove behavior; legacy absent does not assert new-protocol cleanup.
func (snapshotter *FileSnapshotter) Cancel(ctx context.Context, key, parentChainID string, attemptID domain.AttemptID, mountState MountState) (resultErr error) {
	if err := validatePrepareInput(ctx, key, parentChainID, attemptID); err != nil {
		return err
	}
	if err := validateStableAbsentMount(mountState); err != nil {
		return err
	}
	operationGate, gateErr := snapshotter.beginSnapshotOperation()
	if gateErr != nil {
		return gateErr
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
	}()

	release := snapshotter.lock(key)
	defer release()
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	if snapshotter.quotaGate != nil {
		if err := snapshotter.verifyQuotaGate(); err != nil {
			return err
		}
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return err
	}
	control, err := snapshotter.readStableControl(ctx, key)
	if errors.Is(err, ErrNotFound) {
		legacy, getErr := snapshotter.getLegacy(ctx, key)
		if getErr == nil && !sameSpecification(legacy, parentChainID, attemptID) {
			return ErrConflict
		}
		if getErr != nil && !errors.Is(getErr, ErrNotFound) {
			return getErr
		}
		return snapshotter.removeLegacy(ctx, key)
	}
	if err != nil {
		return err
	}
	if control.Intent.ParentChainID != parentChainID || control.Intent.AttemptID != attemptID {
		return ErrConflict
	}
	if control.Quota != nil {
		return fmt.Errorf("%w: quota cancellation requires original cleanup and retirement evidence", ErrConflict)
	}
	return snapshotter.removeStable(ctx, control)
}

// validateStableAbsentMount preserves the existing authoritative mount contract
// before any cancellation metadata, synchronization or directory mutation.
func validateStableAbsentMount(state MountState) error {
	switch state {
	case MountStateAbsent:
		return nil
	case MountStateMounted:
		return ErrBusy
	default:
		return ErrMountStateUnknown
	}
}

// GetForCleanup verifies original published identity during partial deletion so
// the provider can still compare the complete original receipt. Its returned
// paths are historical cleanup evidence, never execution or mount authority.
// Pending unpublicized state remains ErrPending; only fenced absence is missing.
func (snapshotter *FileSnapshotter) GetForCleanup(ctx context.Context, key string) (result Snapshot, resultErr error) {
	if err := contextError(ctx); err != nil {
		return Snapshot{}, err
	}
	if err := validSnapshotKey(key); err != nil {
		return Snapshot{}, err
	}
	operationGate, gateErr := snapshotter.beginSnapshotOperation()
	if gateErr != nil {
		return Snapshot{}, gateErr
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
		if resultErr != nil {
			result = Snapshot{}
		}
	}()

	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return Snapshot{}, err
	}
	control, err := snapshotter.readStableControl(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return snapshotter.getLegacy(ctx, key)
	}
	if err != nil {
		return Snapshot{}, err
	}
	if publishedQuotaIntent(control) {
		return snapshotter.getPublishedQuota(ctx, control, true)
	}
	if control.Quota != nil {
		return snapshotter.get(ctx, key)
	}
	handled, deleted, err := snapshotter.validateStableDeletion(ctx, control)
	if err != nil {
		return Snapshot{}, err
	}
	if !handled {
		return snapshotter.get(ctx, key)
	}
	if deleted {
		return Snapshot{}, ErrNotFound
	}
	record, err := readSnapshotDeletion(control)
	if err != nil {
		return Snapshot{}, err
	}
	if record.Location != "published" {
		return Snapshot{}, ErrPending
	}
	_, path := snapshotter.stablePaths(control)
	metadata := record.Prepared
	return Snapshot{SchemaVersion: metadata.SchemaVersion, Key: metadata.SnapshotKey, ParentChainID: metadata.ParentChainID, AttemptID: metadata.AttemptID, State: metadata.State, UpperDir: filepath.Join(path, "upper"), WorkDir: filepath.Join(path, "work"), UpperIdentity: metadata.Upper, WorkIdentity: metadata.Work, RootAccess: metadata.RootAccess.Clone()}, nil
}

// readSnapshotDeletion validates immutable original values against the retained
// creation records; deletion never replaces a lost or different fresh record.
func readSnapshotDeletion(control *stableControl) (snapshotDeletionRecord, error) {
	var record snapshotDeletionRecord
	if err := readStableJSON(filepath.Join(control.Directory, "delete.json"), &record); err != nil {
		return record, err
	}
	checksum := record.Checksum
	record.Checksum = ""
	want, err := checksumJSON(record)
	record.Checksum = checksum
	if err != nil || checksum != want || record.SchemaVersion != 1 || record.Intent != control.Intent || !reflect.DeepEqual(record.Fresh, control.Fresh) {
		return snapshotDeletionRecord{}, fmt.Errorf("%w: deletion differs from original stable creation", ErrCorrupt)
	}
	if err := validateSnapshotDeletionGraph(control, record); err != nil {
		return snapshotDeletionRecord{}, err
	}
	return record, nil
}

// validateSnapshotDeletionGraph separates never-created, unpublished and
// published authority and validates all copied controls independently of paths.
func validateSnapshotDeletionGraph(control *stableControl, record snapshotDeletionRecord) error {
	switch record.Location {
	case "none":
		if control.Fresh[0] != nil || record.Owner != nil || record.Prepared != nil {
			return fmt.Errorf("%w: uncreated deletion has original directories", ErrCorrupt)
		}
	case "staging", "published":
		if control.Fresh[0] == nil {
			return fmt.Errorf("%w: deletion lacks original parent birth", ErrCorrupt)
		}
	default:
		return fmt.Errorf("%w: unsupported deletion location", ErrCorrupt)
	}
	if record.Owner != nil {
		owner := *record.Owner
		checksum, err := checksumOwner(owner)
		if err != nil || owner.Checksum != checksum || !validOwnerMetadata(owner) || owner.SchemaVersion != stableOwnerVersion || owner.CreationIntent != control.Intent.Checksum || owner.SnapshotKey != control.Intent.SnapshotKey || owner.ParentChainID != control.Intent.ParentChainID || owner.AttemptID != control.Intent.AttemptID || owner.StagingName != control.Intent.StagingName || control.Fresh[0] == nil || owner.Directory != control.Fresh[0].Directory {
			return fmt.Errorf("%w: deletion owner differs from original creation", ErrCorrupt)
		}
	} else if control.Fresh[1] != nil {
		return fmt.Errorf("%w: leaf birth without original owner", ErrCorrupt)
	}
	if record.Prepared != nil {
		metadata := *record.Prepared
		checksum, err := checksumSnapshot(metadata)
		if err != nil || metadata.Checksum != checksum || !validSnapshotMetadata(metadata) || metadata.SchemaVersion != metadataSchemaVersion || record.Owner == nil || control.Fresh[2] == nil || metadata.SnapshotKey != control.Intent.SnapshotKey || metadata.ParentChainID != control.Intent.ParentChainID || metadata.AttemptID != control.Intent.AttemptID || metadata.Upper != control.Fresh[1].Directory || metadata.Work != control.Fresh[2].Directory || metadata.RootAccess == nil || metadata.RootAccess.Parent != control.Fresh[0].Directory {
			return fmt.Errorf("%w: deletion prepared record differs from original creation", ErrCorrupt)
		}
	}
	if record.Location == "published" && (record.Owner == nil || record.Prepared == nil) {
		return fmt.Errorf("%w: published deletion lacks original publication", ErrCorrupt)
	}
	return nil
}

// readSnapshotDeleted accepts only the terminal fence of this exact original
// delete record; partial or foreign completion never reports absence.
func readSnapshotDeleted(control *stableControl, deletion snapshotDeletionRecord) (bool, error) {
	var record snapshotDeletedRecord
	err := readStableJSON(filepath.Join(control.Directory, "deleted.json"), &record)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	checksum := record.Checksum
	record.Checksum = ""
	want, err := checksumJSON(record)
	if err != nil || checksum != want || record.SchemaVersion != 1 || record.IntentChecksum != control.Intent.Checksum || record.DeleteChecksum != deletion.Checksum {
		return false, fmt.Errorf("%w: terminal snapshot deletion fence differs", ErrCorrupt)
	}
	return true, nil
}

// validateStableDeletion is a read-only discovery/getter gate; it accepts only
// the original remaining deletion suffix and never repairs or synchronizes it.
func (snapshotter *FileSnapshotter) validateStableDeletion(ctx context.Context, control *stableControl) (handled bool, deleted bool, resultErr error) {
	if err := contextError(ctx); err != nil {
		return false, false, err
	}
	record, err := readSnapshotDeletion(control)
	if errors.Is(err, ErrNotFound) {
		if _, err := os.Lstat(filepath.Join(control.Directory, "deleted.json")); !errors.Is(err, os.ErrNotExist) {
			return false, false, fmt.Errorf("%w: terminal deletion lacks original delete record", ErrCorrupt)
		}
		if err := snapshotter.verifyStableDeleteControl(ctx, control); err != nil {
			return false, false, err
		}
		for _, name := range []string{"delete.json", "deleted.json"} {
			if _, err := os.Lstat(filepath.Join(control.Directory, name)); !errors.Is(err, os.ErrNotExist) {
				return false, false, fmt.Errorf("%w: deletion record appeared during discovery", ErrCorrupt)
			}
		}
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	deleted, err = readSnapshotDeleted(control, record)
	if err != nil {
		return true, false, err
	}
	if err := snapshotter.validateStableDeleteRemaining(ctx, control, record, deleted); err != nil {
		return true, false, err
	}
	if err := snapshotter.verifyStableDeleteControl(ctx, control); err != nil {
		return true, false, err
	}
	again, err := readSnapshotDeletion(control)
	if err != nil || !reflect.DeepEqual(again, record) {
		return true, false, fmt.Errorf("%w: deletion record changed during discovery: %v", ErrCorrupt, err)
	}
	final, err := readSnapshotDeleted(control, record)
	if err != nil || final != deleted {
		return true, false, fmt.Errorf("%w: deletion terminal changed during discovery: %v", ErrCorrupt, err)
	}
	return true, deleted, nil
}

// verifyStableDeleteControl reopens the complete retained birth graph after an
// observation so a disappearing parent cannot masquerade as absent controls.
func (snapshotter *FileSnapshotter) verifyStableDeleteControl(ctx context.Context, control *stableControl) error {
	current, err := snapshotter.readStableControl(ctx, control.Intent.SnapshotKey)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err != nil || !reflect.DeepEqual(current, control) {
		return fmt.Errorf("%w: stable creation controls changed during cleanup: %v", ErrCorrupt, err)
	}
	return nil
}

// stablePathAbsent treats only the initial named ENOENT as absence; links,
// foreign directories and every other error retain an explicit cleanup fence.
func stablePathAbsent(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("%w: expected absent original snapshot path %q: %v", ErrCorrupt, path, err)
}

// stableDeleteOrder lists only originally authorized entries, reversing birth
// dependencies and retaining parent ownership controls until both leaves vanish.
func stableDeleteOrder(record snapshotDeletionRecord) []string {
	var names []string
	if record.Fresh[2] != nil {
		names = append(names, "work")
	}
	if record.Fresh[1] != nil {
		names = append(names, "upper")
	}
	if record.Prepared != nil {
		names = append(names, "metadata.json")
	}
	if record.Owner != nil {
		names = append(names, "owner.json")
	}
	return names
}

// validateStableDeleteRemaining permits only a prefix of the fixed deletion
// order to be absent. It rejects unrecorded leaves, lost controls out of order,
// directory replacement and any mount crossing before recursive data deletion.
func (snapshotter *FileSnapshotter) validateStableDeleteRemaining(ctx context.Context, control *stableControl, record snapshotDeletionRecord, deleted bool) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	stage, published := snapshotter.stablePaths(control)
	if deleted || record.Location == "none" {
		return errors.Join(stablePathAbsent(stage), stablePathAbsent(published))
	}
	path, other := stage, published
	if record.Location == "published" {
		path, other = published, stage
	}
	if err := stablePathAbsent(other); err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	parent, err := openStableDeleteParent(path, control.Fresh[0].Directory)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	names, err := stableDeleteNames(parent, 4)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, name := range names {
		present[name] = true
	}
	seenRemaining := false
	for _, name := range stableDeleteOrder(record) {
		if !present[name] {
			if seenRemaining {
				return fmt.Errorf("%w: original cleanup suffix has an unexpected hole", ErrCorrupt)
			}
			continue
		}
		seenRemaining = true
		delete(present, name)
		if name == "owner.json" {
			owner, err := readOwner(path)
			if err != nil || !reflect.DeepEqual(&owner, record.Owner) {
				return fmt.Errorf("%w: remaining snapshot owner differs: %v", ErrCorrupt, err)
			}
		} else if name == "metadata.json" {
			metadata, err := readPrepared(path)
			if err != nil || !reflect.DeepEqual(&metadata, record.Prepared) {
				return fmt.Errorf("%w: remaining snapshot metadata differs: %v", ErrCorrupt, err)
			}
		} else {
			index := 1
			if name == "work" {
				index = 2
			}
			child, err := openStableDeleteChild(parent, name)
			if err != nil {
				return err
			}
			mode := uint32(0o700)
			if name == "upper" {
				var stat unix.Stat_t
				if err := unix.Fstat(int(child.Fd()), &stat); err != nil {
					return errors.Join(err, child.Close())
				}
				if record.Fresh[2] != nil && stat.Mode == unix.S_IFDIR|0o755 {
					mode = 0o755
				}
				if record.Prepared != nil {
					mode = 0o755
				}
			}
			checkErr := verifyRootAccessDirectory(child, record.Fresh[index].Directory, mode)
			if checkErr == nil && record.Location == "staging" {
				var entries []string
				entries, checkErr = stableDeleteNames(child, 1)
				if checkErr == nil && len(entries) != 0 {
					checkErr = fmt.Errorf("%w: pending original leaf contains data", ErrCorrupt)
				}
			}
			if err := errors.Join(checkErr, child.Close()); err != nil {
				return err
			}
		}
	}
	if len(present) != 0 {
		return fmt.Errorf("%w: unexpected remaining snapshot entries", ErrCorrupt)
	}
	return identityMatches(path, control.Fresh[0].Directory)
}

// openStableDeleteChild refuses symlinks and all mount crossings, including
// same-filesystem bind mounts; no fallback follows an unsupported openat2 call.
func openStableDeleteChild(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, fmt.Errorf("%w: open original cleanup directory: %w", ErrCorrupt, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

// openStableDeleteParent binds the original private parent through its managed
// root descriptor and prevents a substituted mount at the original parent name.
func openStableDeleteParent(path string, identity DirectoryIdentity) (*os.File, error) {
	root, err := openRootAccessDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	parent, openErr := openStableDeleteChild(root, filepath.Base(path))
	closeErr := root.Close()
	if err := errors.Join(openErr, closeErr); err != nil {
		if parent != nil {
			err = errors.Join(err, parent.Close())
		}
		return nil, err
	}
	if err := verifyRootAccessDirectory(parent, identity, 0o700); err != nil {
		return nil, errors.Join(err, parent.Close())
	}
	return parent, nil
}

// stableDeleteNames obtains a bounded complete inventory from an independent
// descriptor offset; overflow is an error and never permission to drop a suffix.
func stableDeleteNames(file *os.File, limit int) (names []string, resultErr error) {
	fd, err := unix.Openat(int(file.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	reader := os.NewFile(uintptr(fd), "cleanup-inventory")
	defer func() {
		resultErr = errors.Join(resultErr, reader.Close())
		if resultErr != nil {
			names = nil
		}
	}()
	names, err = reader.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > limit {
		return nil, fmt.Errorf("%w: cleanup directory inventory exceeds bound", ErrCorrupt)
	}
	sort.Strings(names)
	return names, nil
}

// removeStable consumes only original creation authority after its caller holds
// the key/lifecycle locks and has proved absent mounts. No failed action removes
// the outside intent/birth/delete records, and every retry remains on the same key.
func (snapshotter *FileSnapshotter) removeStable(ctx context.Context, control *stableControl) error {
	handled, deleted, err := snapshotter.validateStableDeletion(ctx, control)
	if err != nil {
		return err
	}
	if !handled {
		path, published, err := snapshotter.validateStableCreation(ctx, control)
		if err != nil {
			return err
		}
		record := snapshotDeletionRecord{SchemaVersion: 1, Intent: control.Intent, Fresh: control.Fresh, Location: "none"}
		if path != "" {
			record.Location = "staging"
			if published {
				record.Location = "published"
			}
			owner, err := readOwner(path)
			if err == nil {
				record.Owner = &owner
			} else if !errors.Is(err, ErrNotFound) {
				return err
			}
			metadata, err := readPrepared(path)
			if err == nil {
				record.Prepared = &metadata
			} else if !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		if err := validateSnapshotDeletionGraph(control, record); err != nil {
			return err
		}
		if err := snapshotter.verifyStableDeleteControl(ctx, control); err != nil {
			return err
		}
		again, samePublished, err := snapshotter.validateStableCreation(ctx, control)
		if err != nil || again != path || samePublished != published {
			return fmt.Errorf("%w: creation changed before deletion: %v", ErrCorrupt, err)
		}
		record.Checksum, err = checksumJSON(record)
		if err != nil {
			return err
		}
		if err := snapshotter.writeStableDeletion(control, "delete.json", record); err != nil {
			return err
		}
		if err := snapshotter.syncStableControl(control); err != nil {
			return err
		}
	}
	record, err := readSnapshotDeletion(control)
	if err != nil {
		return err
	}
	if deleted {
		return snapshotter.confirmStableDeleted(ctx, control, record)
	}
	if err := snapshotter.syncStableControl(control); err != nil {
		return err
	}
	if record.Location != "none" {
		if err := snapshotter.checkStableDeletionStep(ctx, control, record); err != nil {
			return err
		}
		if err := snapshotter.preflightStableDeletePayloads(ctx, control, record); err != nil {
			return err
		}
		stage, published := snapshotter.stablePaths(control)
		path := stage
		if record.Location == "published" {
			path = published
		}
		for _, name := range stableDeleteOrder(record) {
			if err := snapshotter.checkStableDeletionStep(ctx, control, record); err != nil {
				return err
			}
			if _, err := os.Lstat(filepath.Join(path, name)); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			parent, err := openStableDeleteParent(path, control.Fresh[0].Directory)
			if err != nil {
				return err
			}
			ops := snapshotter.deleteOperations()
			err = snapshotter.removeStableChild(ctx, parent, name, record, ops)
			if err := errors.Join(err, ops.close(parent)); err != nil {
				return err
			}
			if err := snapshotter.syncCreatorDirectory(path); err != nil {
				return fmt.Errorf("%w: synchronize original cleanup step: %v", ErrDurability, err)
			}
		}
		if err := snapshotter.checkStableDeletionStep(ctx, control, record); err != nil {
			return err
		}
		if _, err := os.Lstat(path); err == nil {
			if err := snapshotter.removeStableParent(ctx, path, control.Fresh[0].Directory); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := snapshotter.checkStableDeletionStep(ctx, control, record); err != nil {
		return err
	}
	if err := snapshotter.confirmStableDeleted(ctx, control, record); err != nil {
		return err
	}
	terminal := snapshotDeletedRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, DeleteChecksum: record.Checksum}
	terminal.Checksum, err = checksumJSON(terminal)
	if err != nil {
		return err
	}
	if err := snapshotter.writeStableDeletion(control, "deleted.json", terminal); err != nil {
		return err
	}
	if err := snapshotter.syncStableControl(control); err != nil {
		return err
	}
	_, complete, err := snapshotter.validateStableDeletion(ctx, control)
	if err != nil {
		return err
	}
	if !complete {
		return fmt.Errorf("%w: deletion terminal fence missing", ErrCorrupt)
	}
	return nil
}

// checkStableDeletionStep rereads complete original controls and the exact delete
// checksum before each mutation, refusing changed cleanup evidence or tree holes.
func (snapshotter *FileSnapshotter) checkStableDeletionStep(ctx context.Context, control *stableControl, expected snapshotDeletionRecord) error {
	if err := snapshotter.verifyStableDeleteControl(ctx, control); err != nil {
		return err
	}
	actual, err := readSnapshotDeletion(control)
	if err != nil || !reflect.DeepEqual(actual, expected) {
		return fmt.Errorf("%w: original deletion record changed: %v", ErrCorrupt, err)
	}
	terminal, err := readSnapshotDeleted(control, actual)
	if err != nil {
		return err
	}
	if terminal {
		return fmt.Errorf("%w: terminal fence appeared during deletion", ErrCorrupt)
	}
	return snapshotter.validateStableDeleteRemaining(ctx, control, expected, false)
}

// confirmStableDeleted synchronizes both rename parents and retained controls,
// then rechecks absence. This also completes retries after an uncertain final sync.
func (snapshotter *FileSnapshotter) confirmStableDeleted(ctx context.Context, control *stableControl, record snapshotDeletionRecord) error {
	if err := snapshotter.validateStableDeleteRemaining(ctx, control, record, true); err != nil {
		return err
	}
	if err := snapshotter.confirmPublishedDurability(); err != nil {
		return err
	}
	if err := snapshotter.syncStableControl(control); err != nil {
		return err
	}
	if err := snapshotter.verifyStableDeleteControl(ctx, control); err != nil {
		return err
	}
	return snapshotter.validateStableDeleteRemaining(ctx, control, record, true)
}

// writeStableDeletion writes one new immutable record using a verified held
// control FD. Exact short writes, sync and Close failures retain bytes and error;
// a retry may read a complete original but cannot overwrite a partial document.
func (snapshotter *FileSnapshotter) writeStableDeletion(control *stableControl, name string, value any) (resultErr error) {
	ops := snapshotter.deleteOperations()
	if snapshotter.stableDeleteOps != nil && snapshotter.stableDeleteOps.write != nil {
		return snapshotter.creatorEffect(func() error { return snapshotter.stableDeleteOps.write(filepath.Join(control.Directory, name), value) })
	}
	if name != "delete.json" && name != "deleted.json" {
		return errors.New("invalid stable delete record name")
	}
	parent, err := openRootAccessDirectory(control.Directory)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, ops.close(parent)) }()
	if err := verifyRootAccessDirectory(parent, control.Intent.Control, 0o700); err != nil {
		return err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if len(encoded) > metadataLimit {
		return errors.New("stable deletion record exceeds bound")
	}
	fd := -1
	err = snapshotter.creatorEffect(func() error {
		var openErr error
		fd, openErr = unix.Openat(int(parent.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		return openErr
	})
	if err != nil {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	writeErr := snapshotter.creatorEffect(func() error {
		n, err := file.Write(encoded)
		if n != len(encoded) && err == nil {
			return io.ErrShortWrite
		}
		return err
	})
	if writeErr == nil {
		writeErr = snapshotter.syncCreatorFile(file)
	}
	if err := errors.Join(writeErr, ops.close(file)); err != nil {
		return fmt.Errorf("%w: write stable deletion record: %v", ErrDurability, err)
	}
	return nil
}

// removeStableChild verifies the original leaf identity again while held, scans
// its complete tree without mount crossings, then deletes only under that FD.
// Metadata content is rechecked through a readable FD at the unlink boundary;
// the earlier prefix validation alone never authorizes a replacement file.
func (snapshotter *FileSnapshotter) removeStableChild(ctx context.Context, parent *os.File, name string, record snapshotDeletionRecord, ops stableDeleteOps) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	if name == "upper" || name == "work" {
		index := 1
		if name == "work" {
			index = 2
		}
		child, err := openStableDeleteChild(parent, name)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, ops.close(child)) }()
		mode := uint32(0o700)
		if name == "upper" {
			var stat unix.Stat_t
			if err := unix.Fstat(int(child.Fd()), &stat); err != nil {
				return err
			}
			if record.Fresh[2] != nil && stat.Mode == unix.S_IFDIR|0o755 {
				mode = 0o755
			}
			if record.Prepared != nil {
				mode = 0o755
			}
		}
		if err := verifyRootAccessDirectory(child, record.Fresh[index].Directory, mode); err != nil {
			return err
		}
		budget := maximumWritableUsageEntries
		if err := scanStableDeleteTree(ctx, child, &budget, 0); err != nil {
			return err
		}
		budget = maximumWritableUsageEntries
		if err := removeStableDeleteContents(ctx, child, ops, &budget, 0); err != nil {
			return err
		}
		if err := verifyStableDeleteNamed(parent, name, child); err != nil {
			return err
		}
		if err := ops.unlink(int(parent.Fd()), name, unix.AT_REMOVEDIR); err != nil {
			return err
		}
		return ops.synchronize(parent)
	}
	file, err := openStableDeleteEntry(parent, name)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, ops.close(file)) }()
	original, err := readStableDeleteMetadata(parent, name, file, record, ops)
	if err != nil {
		return err
	}
	// The readable descriptor has closed successfully. Keep the original
	// O_PATH pin until unlink and reject any post-read inode/content change.
	if err := verifyStableDeleteMetadataIdentity(parent, name, file, original); err != nil {
		return err
	}
	if err := ops.unlink(int(parent.Fd()), name, 0); err != nil {
		return err
	}
	return ops.synchronize(parent)
}

// removeStableParent removes only the now-empty original parent through its
// managed root and keeps its FD alive until after unlink and parent sync.
func (snapshotter *FileSnapshotter) removeStableParent(ctx context.Context, path string, identity DirectoryIdentity) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	ops := snapshotter.deleteOperations()
	root, err := openRootAccessDirectory(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, ops.close(root)) }()
	parent, err := openStableDeleteChild(root, filepath.Base(path))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, ops.close(parent)) }()
	if err := verifyRootAccessDirectory(parent, identity, 0o700); err != nil {
		return err
	}
	names, err := stableDeleteNames(parent, 1)
	if err != nil {
		return err
	}
	if len(names) != 0 {
		return fmt.Errorf("%w: original deletion parent is not empty", ErrCorrupt)
	}
	if err := verifyStableDeleteNamed(root, filepath.Base(path), parent); err != nil {
		return err
	}
	if err := ops.unlink(int(root.Fd()), filepath.Base(path), unix.AT_REMOVEDIR); err != nil {
		return err
	}
	if err := ops.synchronize(root); err != nil {
		return fmt.Errorf("%w: synchronize parent deletion: %v", ErrDurability, err)
	}
	return nil
}

// openStableDeleteEntry obtains a nonreading descriptor for any payload inode,
// including a symlink itself, without opening devices/FIFOs or crossing mounts.
func openStableDeleteEntry(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, fmt.Errorf("%w: payload crossed a mount or changed type: %v", ErrCorrupt, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

// verifyStableDeleteNamed compares the held inode to its no-follow name at the
// action boundary; descriptor identity never comes from an unchecked path string.
func verifyStableDeleteNamed(parent *os.File, name string, file *os.File) error {
	var held, named unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(int(parent.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if held.Dev != named.Dev || held.Ino != named.Ino || held.Mode != named.Mode {
		return fmt.Errorf("%w: cleanup payload inode changed", ErrCorrupt)
	}
	return nil
}

// scanStableDeleteTree rejects known mount crossings anywhere in the current
// payload before its first unlink. Traversal has independent entry/depth bounds;
// cancellation and an unknown suffix preserve the entire current leaf.
func scanStableDeleteTree(ctx context.Context, parent *os.File, budget *uint64, depth int) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if depth > 256 || *budget == 0 {
		return ErrUsageLimit
	}
	names, err := stableDeleteNames(parent, int(*budget))
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := contextError(ctx); err != nil {
			return err
		}
		if *budget == 0 {
			return ErrUsageLimit
		}
		*budget--
		file, err := openStableDeleteEntry(parent, name)
		if err != nil {
			return err
		}
		var stat unix.Stat_t
		err = unix.Fstat(int(file.Fd()), &stat)
		if err == nil {
			err = verifyStableDeleteNamed(parent, name, file)
		}
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
		if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			child, err := openStableDeleteChild(parent, name)
			if err != nil {
				return err
			}
			var opened unix.Stat_t
			err = unix.Fstat(int(child.Fd()), &opened)
			if err == nil && (opened.Dev != stat.Dev || opened.Ino != stat.Ino) {
				err = fmt.Errorf("%w: cleanup subtree changed", ErrCorrupt)
			}
			if err == nil {
				err = scanStableDeleteTree(ctx, child, budget, depth+1)
			}
			if err := errors.Join(err, child.Close()); err != nil {
				return err
			}
		}
	}
	return nil
}

// removeStableDeleteContents rechecks every held payload inode, never follows
// symlinks, and synchronizes deletions through its original parent. Failure can
// leave only a recoverable partial payload beneath the same recorded leaf.
func removeStableDeleteContents(ctx context.Context, parent *os.File, ops stableDeleteOps, budget *uint64, depth int) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if depth > 256 || *budget == 0 {
		return ErrUsageLimit
	}
	names, err := stableDeleteNames(parent, int(*budget))
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := contextError(ctx); err != nil {
			return err
		}
		if *budget == 0 {
			return ErrUsageLimit
		}
		*budget--
		file, err := openStableDeleteEntry(parent, name)
		if err != nil {
			return err
		}
		var stat unix.Stat_t
		err = unix.Fstat(int(file.Fd()), &stat)
		if err == nil {
			err = verifyStableDeleteNamed(parent, name, file)
		}
		if err != nil {
			return errors.Join(err, ops.close(file))
		}
		flags := 0
		if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			child, openErr := openStableDeleteChild(parent, name)
			if openErr != nil {
				return errors.Join(openErr, ops.close(file))
			}
			var opened unix.Stat_t
			err = unix.Fstat(int(child.Fd()), &opened)
			if err == nil && (opened.Dev != stat.Dev || opened.Ino != stat.Ino) {
				err = fmt.Errorf("%w: cleanup subtree changed", ErrCorrupt)
			}
			if err == nil {
				err = removeStableDeleteContents(ctx, child, ops, budget, depth+1)
			}
			err = errors.Join(err, ops.close(child))
			flags = unix.AT_REMOVEDIR
		}
		if err == nil {
			err = verifyStableDeleteNamed(parent, name, file)
		}
		if err == nil {
			err = ops.unlink(int(parent.Fd()), name, flags)
		}
		err = errors.Join(err, ops.close(file))
		if err != nil {
			return err
		}
		if err := ops.synchronize(parent); err != nil {
			return err
		}
	}
	return nil
}

// preflightStableDeletePayloads inspects both original leaves before any data
// unlink, so a known invalid later leaf cannot be discovered only after an
// earlier leaf was removed. Read-only global discovery still excludes mutable
// payloads; this scan runs solely after authoritative absent-mount cleanup.
func (snapshotter *FileSnapshotter) preflightStableDeletePayloads(ctx context.Context, control *stableControl, record snapshotDeletionRecord) (resultErr error) {
	stage, published := snapshotter.stablePaths(control)
	path := stage
	if record.Location == "published" {
		path = published
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	parent, err := openStableDeleteParent(path, control.Fresh[0].Directory)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	budget := maximumWritableUsageEntries
	for _, index := range []int{2, 1} {
		if control.Fresh[index] == nil {
			continue
		}
		name := stableDirectoryName(index)
		var named unix.Stat_t
		if err := unix.Fstatat(int(parent.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
			continue
		} else if err != nil {
			return err
		}
		child, err := openStableDeleteChild(parent, name)
		if err != nil {
			return err
		}
		mode := uint32(0o700)
		if index == 1 && record.Fresh[2] != nil && named.Mode == unix.S_IFDIR|0o755 {
			mode = 0o755
		}
		err = verifyRootAccessDirectory(child, record.Fresh[index].Directory, mode)
		if err == nil {
			err = scanStableDeleteTree(ctx, child, &budget, 0)
		}
		if err := errors.Join(err, child.Close()); err != nil {
			return err
		}
	}
	return nil
}

// readStableDeleteMetadata consumes the exact original control bytes from a
// readable no-follow FD matching the retained O_PATH inode. The reader closes
// before unlink authorization; a read or Close error returns no identity proof.
func readStableDeleteMetadata(parent *os.File, name string, pinned *os.File, record snapshotDeletionRecord, ops stableDeleteOps) (original unix.Stat_t, resultErr error) {
	var value any
	switch name {
	case "owner.json":
		if record.Owner == nil {
			return original, fmt.Errorf("%w: original owner is unavailable at cleanup", ErrCorrupt)
		}
		value = record.Owner
	case "metadata.json":
		if record.Prepared == nil {
			return original, fmt.Errorf("%w: original prepared record is unavailable at cleanup", ErrCorrupt)
		}
		value = record.Prepared
	default:
		return original, fmt.Errorf("%w: unexpected cleanup metadata name", ErrCorrupt)
	}
	expected, err := json.Marshal(value)
	if err != nil {
		return original, err
	}
	expected = append(expected, '\n')
	var parentStat unix.Stat_t
	if err := unix.Fstat(int(parent.Fd()), &parentStat); err != nil {
		return original, err
	}
	if err := unix.Fstat(int(pinned.Fd()), &original); err != nil {
		return original, err
	}
	if original.Mode != unix.S_IFREG|0o600 || original.Uid != uint32(os.Geteuid()) || original.Nlink != 1 || original.Dev != parentStat.Dev || original.Ino == 0 || original.Size <= 0 || original.Size > metadataLimit {
		return unix.Stat_t{}, fmt.Errorf("%w: cleanup metadata is not an original private regular file", ErrCorrupt)
	}
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return unix.Stat_t{}, err
	}
	reader := os.NewFile(uintptr(fd), name)
	defer func() {
		resultErr = errors.Join(resultErr, ops.close(reader))
		if resultErr != nil {
			original = unix.Stat_t{}
		}
	}()
	var opened, after unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil {
		return original, err
	}
	if !sameStableDeleteMetadataStat(original, opened) {
		return original, fmt.Errorf("%w: cleanup metadata changed while opening reader", ErrCorrupt)
	}
	payload, err := io.ReadAll(io.LimitReader(reader, metadataLimit+1))
	if err != nil {
		return original, err
	}
	if int64(len(payload)) != original.Size || !bytes.Equal(payload, expected) {
		return original, fmt.Errorf("%w: cleanup metadata bytes differ from original deletion authority", ErrCorrupt)
	}
	if err := unix.Fstat(fd, &after); err != nil {
		return original, err
	}
	if !sameStableDeleteMetadataStat(original, after) {
		return original, fmt.Errorf("%w: cleanup metadata changed while reading", ErrCorrupt)
	}
	if err := verifyStableDeleteMetadataIdentity(parent, name, pinned, original); err != nil {
		return original, err
	}
	return original, nil
}

// sameStableDeleteMetadataStat ignores only read-induced atime and compares
// immutable control identity, ownership, length and mutation timestamps.
func sameStableDeleteMetadataStat(before, after unix.Stat_t) bool {
	return before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode && before.Uid == after.Uid && before.Gid == after.Gid && before.Nlink == after.Nlink && before.Size == after.Size && before.Mtim == after.Mtim && before.Ctim == after.Ctim
}

// verifyStableDeleteMetadataIdentity fences both the held inode and its named
// entry against the original readable-FD observation immediately before unlink.
func verifyStableDeleteMetadataIdentity(parent *os.File, name string, pinned *os.File, original unix.Stat_t) error {
	var held, named unix.Stat_t
	if err := unix.Fstat(int(pinned.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(int(parent.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameStableDeleteMetadataStat(original, held) || !sameStableDeleteMetadataStat(original, named) {
		return fmt.Errorf("%w: original cleanup metadata inode or contents changed", ErrCorrupt)
	}
	return nil
}
