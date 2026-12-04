package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

const stableOwnerVersion uint32 = 3

// maximumStableControlEntries includes the two disjoint fixed-root metadata
// records; version-specific name allowlists still reject every foreign entry.
const maximumStableControlEntries = 13
const stableCreationProfile = "unbounded-v1"

// snapshotCreateIntent fixes the creation profile and original staging name
// before data mkdir. Schema 1 remains unbounded; schema 2 binds never-published
// quota preparation, schema 3 retains historical publication, and schema 4
// requires mandatory exposure originals. Schema 5 binds a fresh namespace-only
// source. No version upgrades an existing birth.
type snapshotCreateIntent struct {
	SchemaVersion uint32                    `json:"schema_version"`
	Profile       string                    `json:"profile"`
	SnapshotKey   string                    `json:"snapshot_key"`
	ParentChainID string                    `json:"parent_chain_id"`
	AttemptID     domain.AttemptID          `json:"attempt_id"`
	StagingName   string                    `json:"staging_name"`
	Control       DirectoryIdentity         `json:"control"`
	Quota         *storagequota.Reservation `json:"quota,omitempty"`
	Checksum      string                    `json:"checksum"`
}

// snapshotFreshRecord is immutable birth evidence written after this creator's
// mkdir and before children, permission changes or publication. It is not ext4
// generation/project evidence and cannot later become a quota fresh record.
type snapshotFreshRecord struct {
	SchemaVersion  uint32            `json:"schema_version"`
	IntentChecksum string            `json:"intent_checksum"`
	Directory      DirectoryIdentity `json:"directory"`
	InitialMode    uint32            `json:"initial_mode"`
	Checksum       string            `json:"checksum"`
}

// stableControl retains immutable outside-the-data-tree originals. Fresh slots
// are parent, upper, work in creation order; nil means no durable birth record.
// Deletion records are validated separately by the cleanup protocol.
type stableControl struct {
	Directory string
	Intent    snapshotCreateIntent
	Fresh     [3]*snapshotFreshRecord
	Quota     *quotaControl
}

// stableFreshName maps fixed creation phases to immutable original-record names.
func stableFreshName(index int) string {
	return [3]string{"parent.json", "upper.json", "work.json"}[index]
}

// stableDirectoryName keeps the parent proof relative to its own directory and
// each leaf proof relative to the original staging/published parent.
func stableDirectoryName(index int) string { return [3]string{".", "upper", "work"}[index] }

// readStableJSON requires complete canonical private metadata, including explicit
// zero/null fields chosen by the protocol; it never repairs partial documents.
func readStableJSON(path string, destination any) error {
	payload, err := readMetadataBytes(path)
	if err != nil {
		return err
	}
	if err := strictjson.Decode(payload, destination); err != nil {
		return fmt.Errorf("%w: stable snapshot metadata: %v", ErrCorrupt, err)
	}
	if intent, ok := destination.(*snapshotCreateIntent); ok {
		if err := validateCreateIntentVocabulary(payload, intent.SchemaVersion); err != nil {
			return err
		}
	}
	canonical, err := json.Marshal(destination)
	if err != nil || !bytes.Equal(payload, append(canonical, '\n')) {
		return fmt.Errorf("%w: stable snapshot metadata is not complete canonical JSON", ErrCorrupt)
	}
	return nil
}

// validateCreateIntent checks original names, the private control inode and the
// complete profile-specific reservation without adopting a current staging path.
func validateCreateIntent(intent snapshotCreateIntent) error {
	checksum := intent.Checksum
	intent.Checksum = ""
	want, err := checksumJSON(intent)
	if err != nil || checksum != want || validSnapshotKey(intent.SnapshotKey) != nil || !validSHA256Digest(intent.ParentChainID) || intent.AttemptID.Validate() != nil || !validStagingName(intent.StagingName, intent.SnapshotKey) || intent.Control.Name != "." || intent.Control.Device == 0 || intent.Control.Inode == 0 {
		return fmt.Errorf("%w: stable snapshot creation intent is invalid", ErrCorrupt)
	}
	switch intent.SchemaVersion {
	case 1:
		if intent.Profile != stableCreationProfile || intent.Quota != nil {
			return fmt.Errorf("%w: unbounded snapshot intent contains another creation profile", ErrCorrupt)
		}
	case 2, publishedQuotaIntentVersion, exposureQuotaIntentVersion, namespaceQuotaIntentVersion:
		if intent.Profile != storagequota.Profile || intent.Quota == nil || intent.Quota.Validate() != nil || intent.Quota.Intent.Policy.Scope != storagequota.AttemptUpperWork || intent.Quota.Intent.AttemptID != string(intent.AttemptID) || intent.SnapshotKey != intent.Quota.Intent.OwnerToken || intent.Quota.Epoch.Device != intent.Control.Device || intent.Quota.Root.Inode == intent.Control.Inode {
			return fmt.Errorf("%w: quota snapshot intent lacks its original Attempt reservation", ErrCorrupt)
		}
	default:
		return fmt.Errorf("%w: unsupported snapshot creation intent schema", ErrCorrupt)
	}
	return nil
}

// validateCreateIntentVocabulary rejects even explicit null quota vocabulary in
// historical intent bytes; no nil projection can silently change an old schema.
func validateCreateIntentVocabulary(payload []byte, version uint32) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if _, present := fields["quota"]; present && version == 1 {
		return fmt.Errorf("%w: schema-1 snapshot intent contains quota vocabulary", ErrCorrupt)
	}
	return nil
}

// validateFreshRecord links one original birth to its exact intent and prior
// private control/parent identities; zero or overlapping inode graphs are rejected.
func validateFreshRecord(control *stableControl, index int, fresh snapshotFreshRecord) error {
	checksum := fresh.Checksum
	fresh.Checksum = ""
	want, err := checksumJSON(fresh)
	if err != nil || checksum != want || fresh.SchemaVersion != 1 || fresh.IntentChecksum != control.Intent.Checksum || fresh.InitialMode != 0o700 || fresh.Directory.Name != stableDirectoryName(index) || fresh.Directory.Device != control.Intent.Control.Device || fresh.Directory.Inode == 0 || fresh.Directory.Inode == control.Intent.Control.Inode {
		return fmt.Errorf("%w: stable snapshot original directory record is invalid", ErrCorrupt)
	}
	for i := 0; i < index; i++ {
		if control.Fresh[i] == nil || control.Fresh[i].Directory.Inode == fresh.Directory.Inode {
			return fmt.Errorf("%w: stable snapshot birth order or distinct identity differs", ErrCorrupt)
		}
	}
	return nil
}

// readStableControl validates the complete retained control layout and its
// original inode. Only a missing control directory returns ErrNotFound; a lost
// intent or partial record is corrupt rather than permission to start over.
func (snapshotter *FileSnapshotter) readStableControl(ctx context.Context, key string) (*stableControl, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if err := validateOwnedDirectory(snapshotter.intentRoot); err != nil {
		return nil, err
	}
	directory := filepath.Join(snapshotter.intentRoot, snapshotDirectoryName(key))
	if err := validateOwnedDirectory(directory); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("%w: stable snapshot control directory: %v", ErrCorrupt, err)
	}
	names, err := recoveryDirectoryNames(directory, maximumStableControlEntries, nil)
	if err != nil {
		return nil, err
	}
	control := &stableControl{Directory: directory}
	if err := readStableJSON(filepath.Join(directory, "intent.json"), &control.Intent); err != nil {
		return nil, fmt.Errorf("%w: original creation intent unavailable: %v", ErrCorrupt, err)
	}
	if err := validateCreateIntent(control.Intent); err != nil {
		return nil, err
	}
	if control.Intent.SnapshotKey != key {
		return nil, ErrConflict
	}
	if err := identityMatches(directory, control.Intent.Control); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	allowed := map[string]bool{"intent.json": true, "parent.json": true, "upper.json": true, "work.json": true}
	if control.Intent.Quota == nil {
		allowed["delete.json"], allowed["deleted.json"] = true, true
	} else if namespaceQuotaIntent(control) {
		allowed["namespace-rootfs-intent.json"], allowed["namespace-rootfs-ready.json"] = true, true
		allowed["namespace-actor-rootfs-intent.json"], allowed["namespace-actor-rootfs-ready.json"] = true, true
		allowed["quota-prepared.json"] = true
		allowed["namespace-delete.json"], allowed["namespace-removed.json"], allowed["namespace-retired.json"] = true, true, true
		allowed["namespace-origin.json"], allowed["namespace-prepared.json"], allowed["namespace-complete.json"] = true, true, true
	} else if publishedQuotaIntent(control) {
		allowed["quota-prepared.json"], allowed["publication.json"] = true, true
		allowed["publication-delete.json"], allowed["publication-removed.json"], allowed["publication-retired.json"] = true, true, true
	} else {
		allowed["quota-prepared.json"] = true
		allowed["quota-delete.json"], allowed["quota-removed.json"], allowed["quota-retired.json"] = true, true, true
	}
	if control.Intent.SchemaVersion == exposureQuotaIntentVersion {
		allowed["exposure-origin.json"], allowed["exposure-head.json"], allowed["exposure-next.json"] = true, true, true
	}
	for _, name := range names {
		if !allowed[name] {
			return nil, fmt.Errorf("%w: unknown control record %q for original creation profile", ErrCorrupt, name)
		}
	}
	if control.Intent.Quota != nil {
		if err := readQuotaControl(control); err != nil {
			return nil, err
		}
		return control, contextError(ctx)
	}
	for i := 0; i < 3; i++ {
		var fresh snapshotFreshRecord
		err := readStableJSON(filepath.Join(directory, stableFreshName(i)), &fresh)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := validateFreshRecord(control, i, fresh); err != nil {
			return nil, err
		}
		control.Fresh[i] = &fresh
	}
	return control, contextError(ctx)
}

// stablePaths returns only the two paths fixed by the original immutable intent.
func (snapshotter *FileSnapshotter) stablePaths(control *stableControl) (string, string) {
	return filepath.Join(snapshotter.stagingRoot, control.Intent.StagingName), filepath.Join(snapshotter.snapshotsRoot, snapshotDirectoryName(control.Intent.SnapshotKey))
}

// syncStableControl confirms the original files and both private control
// directories before a retry continues creation or reports cleanup durability.
func (snapshotter *FileSnapshotter) syncStableControl(control *stableControl) error {
	if snapshotter.quotaGate != nil {
		if err := snapshotter.verifyQuotaGate(); err != nil {
			return err
		}
	}
	names, err := recoveryDirectoryNames(control.Directory, maximumStableControlEntries, &control.Intent.Control)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := snapshotter.syncCreatorRecord(filepath.Join(control.Directory, name)); err != nil {
			return err
		}
	}
	for _, path := range []string{control.Directory, snapshotter.intentRoot} {
		if err := snapshotter.syncCreatorDirectory(path); err != nil {
			return fmt.Errorf("%w: synchronize stable control: %v", ErrDurability, err)
		}
	}
	current, err := snapshotter.readStableControl(context.Background(), control.Intent.SnapshotKey)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, control) {
		return fmt.Errorf("%w: stable originals changed while synchronizing", ErrCorrupt)
	}
	return nil
}

// syncStableRecord confirms the exact private bytes across a no-follow held FD
// sync and Close. Retry cannot infer file durability from directory fsync alone.
func syncStableRecord(path string) error {
	before, err := readMetadataBytes(path)
	if err != nil {
		return err
	}
	named, err := os.Lstat(path)
	if err != nil {
		return err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	info, statErr := file.Stat()
	if statErr != nil || !sameMetadataObservation(named, info) {
		return errors.Join(fmt.Errorf("%w: original record changed before sync: %v", ErrCorrupt, statErr), file.Close())
	}
	syncErr := file.Sync()
	after, statErr := file.Stat()
	closeErr := file.Close()
	if err := errors.Join(syncErr, statErr, closeErr); err != nil {
		return fmt.Errorf("%w: synchronize original record: %v", ErrDurability, err)
	}
	if !sameMetadataObservation(info, after) {
		return fmt.Errorf("%w: original record changed during sync", ErrCorrupt)
	}
	payload, err := readMetadataBytes(path)
	if err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !sameMetadataObservation(info, current) || !bytes.Equal(before, payload) {
		return fmt.Errorf("%w: original record replaced during sync", ErrCorrupt)
	}
	return nil
}
