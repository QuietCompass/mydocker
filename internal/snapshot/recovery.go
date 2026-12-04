package snapshot

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"syscall"
)

// maximumRecoveryEntries bounds each managed inventory independently; exceeding
// it is an explicit recovery error, never permission to inspect only a prefix.
const maximumRecoveryEntries = 65536

// recoveryInventory is an ephemeral observation, not a durable deletion grant.
// Digests bind control bytes and immediate inode identities, excluding mutable
// published upper/work contents. Recovery reobserves it under its lifecycle lock.
type recoveryInventory struct {
	Roots         [3]DirectoryIdentity
	Staging       map[string]string
	Published     map[string]string
	Controls      map[string]string
	LegacyStaging map[string]string
}

// Discover validates the complete managed snapshot inventory without mkdir,
// unlink, chmod, synchronization or publication. Callers must reject its errors
// before any other component recovers; success does not authorize later deletion.
func (snapshotter *FileSnapshotter) Discover(ctx context.Context) (result RecoverReport, resultErr error) {
	if err := contextError(ctx); err != nil {
		return RecoverReport{}, err
	}
	operationGate, gateErr := snapshotter.beginSnapshotOperation()
	if gateErr != nil {
		return RecoverReport{}, gateErr
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
	}()

	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return RecoverReport{}, err
	}
	inventory, report, err := snapshotter.discoverRecovery(ctx)
	if err != nil {
		return report, err
	}
	current, _, err := snapshotter.discoverRecovery(ctx)
	if err == nil && !reflect.DeepEqual(current, inventory) {
		err = fmt.Errorf("%w: snapshot inventory changed during discovery", ErrUnsafeStaging)
	}
	return report, errors.Join(err, snapshotter.verifyCreatorGate())
}

// Recover first validates every staging and published entry, then reobserves
// the complete inventory before each old-protocol staging deletion. Unknown
// evidence blocks cleanup; any later change stops further mutation. Stable
// creation and deletion records are retained for exact operation continuation.
func (snapshotter *FileSnapshotter) Recover(ctx context.Context) (result RecoverReport, resultErr error) {
	if err := contextError(ctx); err != nil {
		return RecoverReport{}, err
	}
	operationGate, gateErr := snapshotter.beginSnapshotOperation()
	if gateErr != nil {
		return RecoverReport{}, gateErr
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
	}()

	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	if snapshotter.quotaGate != nil {
		if err := snapshotter.verifyQuotaGate(); err != nil {
			return RecoverReport{}, err
		}
	}
	inventory, report, err := snapshotter.discoverRecovery(ctx)
	if err != nil {
		return report, err
	}
	names := make([]string, 0, len(inventory.LegacyStaging))
	for name := range inventory.LegacyStaging {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		current, _, err := snapshotter.discoverRecovery(ctx)
		if err != nil {
			return report, err
		}
		if !reflect.DeepEqual(current, inventory) {
			return report, fmt.Errorf("%w: snapshot inventory changed before cleanup", ErrUnsafeStaging)
		}
		if err := contextError(ctx); err != nil {
			return report, err
		}
		directory := filepath.Join(snapshotter.stagingRoot, name)
		digest, err := observeRecoveryDirectory(directory, func() error { return validateRecoverableStaging(directory, name) })
		if err != nil || digest != inventory.Staging[name] {
			return report, fmt.Errorf("%w: staging changed at cleanup: %v", ErrUnsafeStaging, err)
		}
		if err := snapshotter.removeCreatorTree(filepath.Join(snapshotter.stagingRoot, name)); err != nil {
			return report, err
		}
		report.RemovedStaging++
		delete(inventory.Staging, name)
		delete(inventory.LegacyStaging, name)
		if err := snapshotter.syncCreatorDirectory(snapshotter.stagingRoot); err != nil {
			return report, fmt.Errorf("%w: synchronize recovered staging: %v", ErrDurability, err)
		}
	}
	current, _, err := snapshotter.discoverRecovery(ctx)
	if err != nil {
		return report, err
	}
	if !reflect.DeepEqual(current, inventory) {
		return report, fmt.Errorf("%w: snapshot inventory changed during cleanup", ErrUnsafeStaging)
	}
	return report, nil
}

// discoverRecovery inventories all three managed roots while its caller holds
// the lifecycle lock. Stable control originals determine which data paths use
// the new protocol; every remaining entry must prove legacy ownership. No path
// is ignored because its name, intent or partial creation is unrecognized.
func (snapshotter *FileSnapshotter) discoverRecovery(ctx context.Context) (recoveryInventory, RecoverReport, error) {
	return snapshotter.discoverRecoveryWithQuota(ctx, snapshotter.quotaManager)
}

// discoverRecoveryWithQuota consumes only a read-only observer while validating
// every managed entry; the selected allocator is never installed as a manager.
func (snapshotter *FileSnapshotter) discoverRecoveryWithQuota(ctx context.Context, observer QuotaObserver) (recoveryInventory, RecoverReport, error) {
	inventory := recoveryInventory{Staging: make(map[string]string), Published: make(map[string]string), Controls: make(map[string]string), LegacyStaging: make(map[string]string)}
	report := RecoverReport{}
	roots := [3]string{snapshotter.stagingRoot, snapshotter.snapshotsRoot, snapshotter.intentRoot}
	var names [3][]string
	for i, root := range roots {
		if err := contextError(ctx); err != nil {
			return inventory, report, err
		}
		identity, err := directoryIdentity(root, ".")
		if err != nil {
			return inventory, report, fmt.Errorf("%w: managed root: %v", ErrCorrupt, err)
		}
		inventory.Roots[i] = identity
		names[i], err = recoveryDirectoryNames(root, maximumRecoveryEntries, &identity)
		if err != nil {
			return inventory, report, err
		}
	}
	var issues []error
	// Capture staging before any parent-chain callback can observe a later
	// component. The semantic pass below must consume these exact originals,
	// including legacy stages whose leaf identity is not durably recorded.
	initialStaging := make(map[string]string)
	for _, name := range names[0] {
		if err := contextError(ctx); err != nil {
			return inventory, report, err
		}
		digest, err := recoveryDirectoryDigest(filepath.Join(snapshotter.stagingRoot, name))
		if err != nil {
			issues = append(issues, fmt.Errorf("%w: original staging observation %q: %v", ErrUnsafeStaging, name, err))
			continue
		}
		initialStaging[name] = digest
	}
	stableStaging := make(map[string]bool)
	stablePublished := make(map[string]bool)
	for _, name := range names[2] {
		if err := contextError(ctx); err != nil {
			return inventory, report, err
		}
		observation, err := snapshotter.observeStableRecoveryControlWithQuota(ctx, name, observer)
		if err != nil {
			issues = append(issues, fmt.Errorf("%w: stable control %q: %v", ErrCorrupt, name, err))
			continue
		}
		if stableStaging[observation.StagingName] || stablePublished[name] {
			issues = append(issues, fmt.Errorf("%w: stable control paths overlap", ErrCorrupt))
			continue
		}
		stableStaging[observation.StagingName] = true
		stablePublished[name] = true
		inventory.Controls[name] = observation.ControlDigest
		if observation.StagingDigest != "" {
			if observation.StagingDigest != initialStaging[observation.StagingName] {
				issues = append(issues, fmt.Errorf("%w: stable staging changed after original observation", ErrUnsafeStaging))
			}
			inventory.Staging[observation.StagingName] = observation.StagingDigest
		}
		if observation.PublishedDigest != "" {
			inventory.Published[name] = observation.PublishedDigest
		}
		if observation.Verified {
			report.VerifiedSnapshots++
		}
	}
	for _, name := range names[0] {
		if err := contextError(ctx); err != nil {
			return inventory, report, err
		}
		if stableStaging[name] {
			if inventory.Staging[name] == "" {
				issues = append(issues, fmt.Errorf("%w: stable staging appeared during observation", ErrUnsafeStaging))
			}
			continue
		}
		directory := filepath.Join(snapshotter.stagingRoot, name)
		digest, err := observeRecoveryDirectory(directory, func() error {
			if !stagingNamePattern.MatchString(name) {
				return errors.New("staging entry is not strictly named")
			}
			owner, err := readOwner(directory)
			if err != nil {
				return err
			}
			if owner.SchemaVersion != 1 && owner.SchemaVersion != 2 {
				return errors.New("stable staging has no original creation control")
			}
			return validateRecoverableStaging(directory, name)
		})
		if err != nil {
			report.SkippedStaging++
			issues = append(issues, fmt.Errorf("%w: entry %q: %v", ErrUnsafeStaging, name, err))
			continue
		}
		if digest != initialStaging[name] {
			issues = append(issues, fmt.Errorf("%w: legacy staging changed after original observation", ErrUnsafeStaging))
			continue
		}
		inventory.Staging[name] = digest
		inventory.LegacyStaging[name] = digest
	}
	for _, name := range names[1] {
		if err := contextError(ctx); err != nil {
			return inventory, report, err
		}
		if stablePublished[name] {
			if inventory.Published[name] == "" {
				issues = append(issues, fmt.Errorf("%w: stable publication appeared during observation", ErrCorrupt))
			}
			continue
		}
		directory := filepath.Join(snapshotter.snapshotsRoot, name)
		digest, err := observeRecoveryDirectory(directory, func() error {
			if len(name) != 64 || !lowerHex(name) {
				return errors.New("published entry is not strictly named")
			}
			owner, err := readOwner(directory)
			if err != nil {
				return err
			}
			if owner.SchemaVersion != 1 && owner.SchemaVersion != 2 {
				return errors.New("stable publication has no original creation control")
			}
			metadata, err := readPrepared(directory)
			if err != nil {
				return err
			}
			if snapshotDirectoryName(metadata.SnapshotKey) != name {
				return errors.New("published directory differs from snapshot key")
			}
			_, err = snapshotter.get(ctx, metadata.SnapshotKey)
			return err
		})
		if err != nil {
			issues = append(issues, fmt.Errorf("%w: published entry %q: %v", ErrCorrupt, name, err))
			continue
		}
		inventory.Published[name] = digest
		report.VerifiedSnapshots++
	}
	for i, root := range roots {
		after, err := recoveryDirectoryNames(root, maximumRecoveryEntries, &inventory.Roots[i])
		if err != nil || !reflect.DeepEqual(names[i], after) {
			issues = append(issues, fmt.Errorf("%w: managed root changed while discovering: %v", ErrCorrupt, err))
		}
	}
	if len(issues) == 0 {
		// A later chain or quota observation can change an earlier object's
		// originals after its semantic pass. End with a filesystem-only sweep,
		// so no subsequent callback can hide that change behind an old digest.
		if err := snapshotter.verifyRecoveryOriginals(ctx, inventory); err != nil {
			issues = append(issues, err)
		}
	}
	return inventory, report, errors.Join(issues...)
}

// verifyRecoveryOriginals rechecks every captured control byte and immediate
// inode, plus complete root membership, without chain or allocator callbacks.
// Workload payloads remain mutable only where the original protocol allows it.
// This closes late callback windows; callers still keep lifecycle quiescence
// because multiple filesystem reads are not an atomic snapshot against outsiders.
func (snapshotter *FileSnapshotter) verifyRecoveryOriginals(ctx context.Context, inventory recoveryInventory) error {
	for index, group := range []struct {
		root    string
		entries map[string]string
		digest  func(string) (string, error)
	}{
		{snapshotter.stagingRoot, inventory.Staging, recoveryDirectoryDigest},
		{snapshotter.snapshotsRoot, inventory.Published, recoveryDirectoryDigest},
		{snapshotter.intentRoot, inventory.Controls, stableRecoveryControlDigest},
	} {
		if err := contextError(ctx); err != nil {
			return err
		}
		expected := make([]string, 0, len(group.entries))
		for name := range group.entries {
			expected = append(expected, name)
		}
		sort.Strings(expected)
		for pass := 0; pass < 2; pass++ {
			names, err := recoveryDirectoryNames(group.root, maximumRecoveryEntries, &inventory.Roots[index])
			if err != nil || !reflect.DeepEqual(names, expected) {
				return fmt.Errorf("%w: original snapshot inventory membership changed: %v", ErrCorrupt, err)
			}
			for _, name := range expected {
				if err := contextError(ctx); err != nil {
					return err
				}
				digest, err := group.digest(filepath.Join(group.root, name))
				if err != nil || digest != group.entries[name] {
					return fmt.Errorf("%w: original snapshot control or directory changed: %v", ErrCorrupt, err)
				}
			}
		}
	}
	return contextError(ctx)
}

// recoveryDirectoryNames enumerates a complete bounded private directory via
// a retained no-follow descriptor, rechecks its named identity and propagates
// Close failure. The extra entry detects overflow rather than hiding siblings.
func recoveryDirectoryNames(path string, limit int, expected *DirectoryIdentity) (names []string, resultErr error) {
	file, err := openRootAccessDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	identity, err := directoryIdentity(path, ".")
	if err != nil {
		return nil, err
	}
	if expected != nil && identity != *expected {
		return nil, errors.New("managed directory differs from original recovery observation")
	}
	if err := verifyRootAccessDirectory(file, identity, 0o700); err != nil {
		return nil, err
	}
	names, err = file.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > limit {
		return nil, fmt.Errorf("%w: recovery directory exceeds %d entries", ErrCorrupt, limit)
	}
	if err := identityMatches(path, identity); err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// observeRecoveryDirectory binds the validation to the same control bytes and
// immediate inode graph before and after it; upper/work payloads remain mutable
// only for published snapshots, as decided by the supplied protocol validator.
func observeRecoveryDirectory(path string, validate func() error) (string, error) {
	before, err := recoveryDirectoryDigest(path)
	if err != nil {
		return "", err
	}
	if err := validate(); err != nil {
		return "", err
	}
	after, err := recoveryDirectoryDigest(path)
	if err != nil {
		return "", err
	}
	if before != after {
		return "", errors.New("snapshot control or inode identity changed while validating")
	}
	return before, nil
}

// recoveryDirectoryDigest records the parent and four fixed children without
// traversing workload data. Metadata bytes are bounded and read as private,
// single-link records; semantic validation is performed by the caller.
func recoveryDirectoryDigest(path string) (string, error) {
	names, err := recoveryDirectoryNames(path, 4, nil)
	if err != nil {
		return "", err
	}
	// entryObservation intentionally excludes atime, directory size and link
	// count, which can change as allowed published workload contents change.
	type entryObservation struct {
		Name           string
		Device, Inode  uint64
		Mode, UID, GID uint32
		Payload        [sha256.Size]byte
	}
	entries := make([]entryObservation, 0, len(names)+1)
	for _, name := range append([]string{"."}, names...) {
		if name != "." && name != "owner.json" && name != "metadata.json" && name != "upper" && name != "work" {
			return "", errors.New("unexpected snapshot recovery entry")
		}
		entryPath := filepath.Join(path, name)
		info, err := os.Lstat(entryPath)
		if err != nil {
			return "", err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return "", errors.New("snapshot recovery entry lacks Unix identity")
		}
		entry := entryObservation{Name: name, Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, UID: stat.Uid, GID: stat.Gid}
		if name == "owner.json" || name == "metadata.json" {
			payload, err := readMetadataBytes(entryPath)
			if err != nil {
				return "", err
			}
			entry.Payload = sha256.Sum256(payload)
		} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("snapshot recovery directory is not a real directory")
		}
		entries = append(entries, entry)
	}
	return checksumJSON(entries)
}
