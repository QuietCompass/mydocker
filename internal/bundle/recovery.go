//go:build linux

package bundle

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"

	"golang.org/x/sys/unix"
)

// recoveryObject records an observation within one recovery call. Change times
// exclude atime so reads do not invalidate their own evidence; no observation is
// persisted or used as authority across a daemon restart.
type recoveryObject struct {
	Identity fileSnapshot
	GID      uint32
	Links    uint64
	Size     int64
	Modified unix.Timespec
	Changed  unix.Timespec
	Payload  [sha256.Size]byte
}

// recoveryInventory binds complete published and staging membership to the
// original objects read before cleanup. Staging names authorize no action alone.
type recoveryInventory struct {
	published map[string]recoveryObject
	staging   map[string]recoveryObject
	cleanable []string
}

// Discover validates the complete published and staging inventory without
// syncing, creating, deleting, or changing control files. RemovedStaging is
// always zero; any PreservedStaging must stop the caller's recovery actions.
func (builder *Builder) Discover(ctx context.Context) (RecoveryReport, error) {
	if err := contextError(ctx); err != nil {
		return RecoveryReport{}, err
	}
	builder.mu.Lock()
	defer builder.mu.Unlock()
	report, inventory, err := builder.discoverLocked(ctx)
	if err != nil || report.PreservedStaging != 0 {
		return report, err
	}
	confirmed, current, err := builder.discoverLocked(ctx)
	if err == nil && (confirmed.PreservedStaging != 0 || !reflect.DeepEqual(inventory.published, current.published) || !reflect.DeepEqual(inventory.staging, current.staging)) {
		err = fmt.Errorf("%w: bundle inventory changed during discovery", ErrCorrupt)
	}
	return report, err
}

// Recover first discovers all original proof without side effects. Unknown
// staging blocks every cleanup; otherwise each action revalidates the remaining
// complete graph and consumes only an unchanged, owner-proven transaction.
func (builder *Builder) Recover(ctx context.Context) (RecoveryReport, error) {
	if err := contextError(ctx); err != nil {
		return RecoveryReport{}, err
	}
	builder.mu.Lock()
	defer builder.mu.Unlock()
	report, inventory, err := builder.discoverLocked(ctx)
	if err != nil || report.PreservedStaging != 0 {
		return report, err
	}
	for _, name := range inventory.cleanable {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		currentReport, current, err := builder.discoverLocked(ctx)
		if err != nil {
			return report, err
		}
		if currentReport.PreservedStaging != 0 || !reflect.DeepEqual(inventory.published, current.published) || !reflect.DeepEqual(inventory.staging, current.staging) {
			return report, fmt.Errorf("%w: bundle recovery inventory changed before cleanup", ErrCorrupt)
		}
		staging, err := builder.openRecoveryStagingLocked(name, inventory)
		if err != nil {
			return report, err
		}
		if err := builder.removeOwnedStagingLocked(staging); err != nil {
			return report, err
		}
		delete(inventory.staging, name)
		delete(inventory.staging, staging.name)
		delete(inventory.staging, staging.name+"/"+bundleFileName)
		report.RemovedStaging++
	}
	confirmed, remaining, err := builder.discoverLocked(ctx)
	if err != nil {
		return report, err
	}
	if confirmed.PreservedStaging != 0 || !reflect.DeepEqual(inventory.published, remaining.published) || !reflect.DeepEqual(inventory.staging, remaining.staging) {
		return report, fmt.Errorf("%w: bundle inventory changed during cleanup", ErrCorrupt)
	}
	return report, nil
}

// discoverLocked reads every entry under the Builder lock and retains only
// scalar evidence, closing all temporary descriptors before returning.
func (builder *Builder) discoverLocked(ctx context.Context) (RecoveryReport, recoveryInventory, error) {
	report := RecoveryReport{}
	inventory := recoveryInventory{published: make(map[string]recoveryObject), staging: make(map[string]recoveryObject)}
	if err := builder.validateLayoutLocked(); err != nil {
		return report, inventory, err
	}
	entries, err := readDirectoryEntries(builder.publishedDir)
	if err != nil {
		return report, inventory, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return report, inventory, err
		}
		if !entry.IsDir() || !validAttemptKey(entry.Name()) {
			return report, inventory, fmt.Errorf("%w: unexpected published entry %q", ErrCorrupt, entry.Name())
		}
		objects, valid, err := inspectRecoveryDirectory(builder.publishedDir, entry.Name(), "published", entry.Name())
		if err != nil {
			return report, inventory, err
		}
		if !valid {
			return report, inventory, fmt.Errorf("%w: invalid published bundle %q", ErrCorrupt, entry.Name())
		}
		for key, object := range objects {
			inventory.published[key] = object
		}
		report.ValidatedBundles++
	}
	entries, err = readDirectoryEntries(builder.stagingDir)
	if err != nil {
		return report, inventory, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	byName := make(map[string]os.DirEntry, len(entries))
	for _, entry := range entries {
		byName[entry.Name()] = entry
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return report, inventory, err
		}
		name := entry.Name()
		kind, key, nonce, marker := parseStagingName(name, stagingOwnershipSuffix)
		if !marker {
			if _, _, _, stage := parseStagingName(name, stagingDirectorySuffix); stage {
				if _, paired := byName[stagingOwnershipName(name)]; paired {
					continue
				}
			}
			report.PreservedStaging++
			continue
		}
		stageName := kind + "-" + key + "-" + nonce + stagingDirectorySuffix
		stageEntry, hasStage := byName[stageName]
		preserved := 1
		if hasStage {
			preserved++
		}
		object, valid, err := inspectRecoveryMarker(builder.stagingDir, name)
		if err != nil {
			return report, inventory, err
		}
		if !valid {
			report.PreservedStaging += preserved
			continue
		}
		inventory.staging[name] = object
		if hasStage {
			if !stageEntry.IsDir() {
				report.PreservedStaging += preserved
				continue
			}
			objects, valid, err := inspectRecoveryDirectory(builder.stagingDir, stageName, kind, key)
			if err != nil {
				return report, inventory, err
			}
			if !valid {
				report.PreservedStaging += preserved
				continue
			}
			for key, object := range objects {
				inventory.staging[key] = object
			}
		}
		inventory.cleanable = append(inventory.cleanable, name)
	}
	if err := ctx.Err(); err != nil {
		return report, inventory, err
	}
	return report, inventory, builder.validateLayoutLocked()
}

// inspectRecoveryMarker closes the exact empty marker after reading identity;
// malformed ownership is preserved, while descriptor close failure is an error.
func inspectRecoveryMarker(parent *os.File, name string) (_ recoveryObject, valid bool, resultErr error) {
	file, err := openOwnershipMarkerBeneath(int(parent.Fd()), name)
	if err != nil {
		return recoveryObject{}, false, nil
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	if _, err := validateOwnershipMarker(file); err != nil {
		return recoveryObject{}, false, nil
	}
	object, err := observeRecoveryObject(file)
	return object, err == nil, err
}

// inspectRecoveryDirectory verifies the original legacy build/remove shapes
// without interpreting a partial build payload as a completed publication.
// Read and close errors remain errors rather than permission to remove a file.
func inspectRecoveryDirectory(parent *os.File, name, kind, key string) (_ map[string]recoveryObject, valid bool, resultErr error) {
	directory, err := openDirectoryBeneath(int(parent.Fd()), name)
	if err != nil {
		return nil, false, nil
	}
	defer func() { resultErr = errors.Join(resultErr, directory.Close()) }()
	if _, err := validatePrivateDirectory(directory); err != nil {
		return nil, false, nil
	}
	identity, err := observeRecoveryObject(directory)
	if err != nil {
		return nil, false, err
	}
	entries, err := readDirectoryEntries(directory)
	if err != nil {
		return nil, false, err
	}
	if len(entries) > 1 || len(entries) == 0 && kind == "published" || len(entries) == 1 && entries[0].Name() != bundleFileName {
		return nil, false, nil
	}
	objects := map[string]recoveryObject{name: identity}
	if len(entries) == 1 {
		payload, object, valid, err := readRecoveryPayload(directory)
		if err != nil || !valid {
			return nil, false, err
		}
		decoded, decodeErr := decodeBundlePayload(payload)
		if len(payload) > maximumBundleBytes {
			decodeErr = ErrCorrupt
		}
		if decodeErr != nil && kind != "build" || decodeErr == nil && attemptKey(decoded.Owner.AttemptID) != key {
			return nil, false, nil
		}
		objects[name+"/"+bundleFileName] = object
	}
	after, err := observeRecoveryObject(directory)
	if err != nil || after != identity {
		return nil, false, errors.Join(fmt.Errorf("%w: directory changed during discovery", ErrCorrupt), err)
	}
	return objects, true, nil
}

// readRecoveryPayload reads at most the bundle limit plus one byte and records
// full file size and change times, preserving the legacy partial-build rule.
// NONBLOCK ensures an unexpected FIFO cannot stall read-only discovery.
func readRecoveryPayload(directory *os.File) (_ []byte, object recoveryObject, valid bool, resultErr error) {
	descriptor, err := unix.Openat(int(directory.Fd()), bundleFileName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, object, false, nil
	}
	file := os.NewFile(uintptr(descriptor), bundleFileName)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	if err := validatePrivateRegular(file); err != nil {
		return nil, object, false, nil
	}
	object, err = observeRecoveryObject(file)
	if err != nil {
		return nil, object, false, err
	}
	payload, err := io.ReadAll(io.LimitReader(file, maximumBundleBytes+1))
	if err != nil {
		return nil, object, false, err
	}
	after, err := observeRecoveryObject(file)
	if err != nil || after != object {
		return nil, object, false, errors.Join(fmt.Errorf("%w: file changed during discovery", ErrCorrupt), err)
	}
	object.Payload = sha256.Sum256(payload)
	return payload, object, true, nil
}

// observeRecoveryObject captures identity and mutation indicators from a held
// descriptor; it never trusts a pathname or converts absent fields to authority.
func observeRecoveryObject(file *os.File) (recoveryObject, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return recoveryObject{}, err
	}
	return recoveryObject{
		Identity: fileSnapshot{Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, UID: stat.Uid},
		GID:      stat.Gid, Links: uint64(stat.Nlink), Size: stat.Size, Modified: stat.Mtim, Changed: stat.Ctim,
	}, nil
}

// openRecoveryStagingLocked reopens the exact original marker and optional
// directory immediately before cleanup; replacements never inherit authority.
func (builder *Builder) openRecoveryStagingLocked(name string, inventory recoveryInventory) (_ *ownedStaging, resultErr error) {
	kind, key, nonce, _ := parseStagingName(name, stagingOwnershipSuffix)
	stage := &ownedStaging{kind: kind, key: key, name: kind + "-" + key + "-" + nonce + stagingDirectorySuffix, markerName: name}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, closeOwnedStaging(stage))
		}
	}()
	var err error
	stage.marker, err = openOwnershipMarkerBeneath(int(builder.stagingDir.Fd()), name)
	if err != nil {
		return nil, fmt.Errorf("%w: reopen recovery marker: %v", ErrCorrupt, err)
	}
	stage.markerIdentity, err = validateOwnershipMarker(stage.marker)
	observed, observationErr := observeRecoveryObject(stage.marker)
	if err != nil || observationErr != nil || observed != inventory.staging[name] {
		return nil, errors.Join(fmt.Errorf("%w: recovery marker changed", ErrCorrupt), err, observationErr)
	}
	if expected, exists := inventory.staging[stage.name]; exists {
		objects, valid, err := inspectRecoveryDirectory(builder.stagingDir, stage.name, kind, key)
		if err != nil || !valid || objects[stage.name] != expected || objects[stage.name+"/"+bundleFileName] != inventory.staging[stage.name+"/"+bundleFileName] {
			return nil, errors.Join(fmt.Errorf("%w: recovery contents changed", ErrCorrupt), err)
		}
		stage.directory, err = openDirectoryBeneath(int(builder.stagingDir.Fd()), stage.name)
		if err != nil {
			return nil, fmt.Errorf("%w: reopen recovery directory: %v", ErrCorrupt, err)
		}
		stage.directoryIdentity, err = validatePrivateDirectory(stage.directory)
		observed, observationErr := observeRecoveryObject(stage.directory)
		if err != nil || observationErr != nil || observed != expected {
			return nil, errors.Join(fmt.Errorf("%w: recovery directory changed", ErrCorrupt), err, observationErr)
		}
	} else {
		var stat unix.Stat_t
		if err := unix.Fstatat(int(builder.stagingDir.Fd()), stage.name, &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return nil, errors.Join(fmt.Errorf("%w: marker-only recovery gained a directory", ErrCorrupt), err)
		}
	}
	return stage, nil
}
