//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

// deleteRecord survives parent removal; schema 2 retains the original fresh
// record so cleanup never reconstructs leaf ownership from current emptiness.
type deleteRecord struct {
	SchemaVersion  uint32                               `json:"schema_version"`
	Request        Request                              `json:"request"`
	Authority      ownership.WorkspaceDeleteAuthority   `json:"authority"`
	FilesystemUUID string                               `json:"filesystem_uuid"`
	StorageRoot    ownership.WorkspaceDirectoryIdentity `json:"storage_root"`
	Parent         *ownerRecord                         `json:"parent,omitempty"`
	Source         *ownership.WorkspaceSourceAuthority  `json:"source,omitempty"`
	PartialData    *partialDataRecord                   `json:"partial_data,omitempty"`
	Fresh          *freshRecord                         `json:"fresh,omitempty"`
	Checksum       string                               `json:"checksum"`
}

// UnmarshalJSON preserves the historical delete1 wire and rejects any new
// fresh vocabulary there, including null; delete2 never treats null as evidence.
func (record *deleteRecord) UnmarshalJSON(raw []byte) error {
	type wire deleteRecord
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if fresh, exists := fields["fresh"]; exists && (value.SchemaVersion != 2 || bytes.Equal(bytes.TrimSpace(fresh), []byte("null"))) {
		return ErrUnknown
	}
	*record = deleteRecord(value)
	return nil
}

// partialDataRecord binds an empty unpublished child that may still have daemon ownership before its initial chown.
type partialDataRecord struct {
	Identity ownership.WorkspaceDirectoryIdentity `json:"identity"`
	UID      uint32                               `json:"uid"`
	GID      uint32                               `json:"gid"`
	Mode     uint32                               `json:"mode"`
}

// UnmarshalJSON preserves explicit zero UID/GID evidence for root-owned unpublished data; absent or null observations never become root by default.
func (partial *partialDataRecord) UnmarshalJSON(raw []byte) error {
	type wire partialDataRecord
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for _, key := range []string{"identity", "uid", "gid", "mode"} {
		field, exists := fields[key]
		if !exists || bytes.Equal(bytes.TrimSpace(field), []byte("null")) {
			return errors.New("workspace partial data needs explicit non-null identity, UID, GID and mode")
		}
	}
	*partial = partialDataRecord(value)
	return nil
}

// validPartialData recognizes only private initial ownership, never arbitrary UID or permissions.
func validPartialData(partial partialDataRecord, request Request) bool {
	return partial.Mode == unix.S_IFDIR|0o700 && ((partial.UID == uint32(os.Geteuid()) && partial.GID == uint32(os.Getegid())) || (partial.UID == request.Spec.UID && partial.GID == request.Spec.GID))
}

// Remove consumes a durable lease-free deleting fence, removes only its exact data, and retains an immutable replay journal outside the removed tree.
func (store *FileStore) Remove(ctx context.Context, request Request, expected *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) (proof ownership.WorkspaceSourceAbsenceProof, resultErr error) {
	if err := requireLegacyWorkspaceStorage(request); err != nil {
		return proof, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := validateDelete(request, expected, authority); err != nil {
		return proof, err
	}
	if err := store.verifyRoot(ctx); err != nil {
		return proof, err
	}
	record, err := store.readDelete(request, authority)
	if errors.Is(err, unix.ENOENT) {
		record, err = store.beginDelete(ctx, request, expected, authority)
	}
	if err != nil {
		return proof, err
	}
	if expected != nil && (record.Source == nil || *record.Source != *expected) {
		return proof, ErrConflict
	}
	if err := syncRecord(store.root, deletionName(request), store.syncFile); err != nil {
		return proof, err
	}
	parent, err := openChildDirectory(store.root, parentName(request))
	if err == nil {
		removeErr := store.removeOwnedParent(ctx, parent, record)
		if err := errors.Join(removeErr, parent.Close()); err != nil {
			return proof, err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return proof, err
	}
	if err := store.syncFile(store.root); err != nil {
		return proof, err
	}
	if err := store.verifyRoot(ctx); err != nil {
		return proof, err
	}
	var named unix.Stat_t
	if err := unix.Fstatat(int(store.root.Fd()), parentName(request), &named, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		if err == nil {
			err = ErrUnknown
		}
		return proof, err
	}
	verified, err := store.readDelete(request, authority)
	if err != nil {
		return proof, err
	}
	if verified.Checksum != record.Checksum {
		return proof, ErrUnknown
	}
	digest, err := ownership.EvidenceDigest(struct {
		Authority      ownership.WorkspaceDeleteAuthority   `json:"authority"`
		FilesystemUUID string                               `json:"filesystem_uuid"`
		StorageRoot    ownership.WorkspaceDirectoryIdentity `json:"storage_root"`
		DeleteSHA256   string                               `json:"delete_sha256"`
		ParentAbsent   bool                                 `json:"parent_absent"`
	}{authority, store.identity.FilesystemUUID, store.identity.Stable, record.Checksum, true})
	if err != nil {
		return proof, err
	}
	proof = ownership.WorkspaceSourceAbsenceProof{Authority: authority, EvidenceSHA256: digest}
	return proof, proof.Validate()
}

// validateDelete binds backend mutation to the coordinator's original create owner, immutable source and exact deleting revision.
func validateDelete(request Request, source *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if err := authority.Validate(); err != nil {
		return err
	}
	if authority.WorkspaceID != request.WorkspaceID || authority.Owner != request.Owner {
		return ErrConflict
	}
	if source == nil {
		if authority.SourceSHA256 != "" {
			return ErrConflict
		}
		return nil
	}
	if source.Owner != request.Owner || source.WorkspaceID != request.WorkspaceID || source.UID != request.Spec.UID || source.GID != request.Spec.GID {
		return ErrConflict
	}
	digest, err := source.EvidenceDigest()
	if err != nil {
		return err
	}
	if authority.SourceSHA256 != digest {
		return ErrConflict
	}
	return nil
}

// readDelete checks the complete versioned original cleanup graph, including
// retained fresh evidence after local metadata and data have been removed.
func (store *FileStore) readDelete(request Request, authority ownership.WorkspaceDeleteAuthority) (deleteRecord, error) {
	var record deleteRecord
	if err := readRecord(store.root, deletionName(request), &record); err != nil {
		return record, err
	}
	checksum := record.Checksum
	record.Checksum = ""
	want, err := recordChecksum(record)
	record.Checksum = checksum
	if err != nil || checksum != want || (record.SchemaVersion != 1 && record.SchemaVersion != 2) || record.Request != request || record.Authority != authority || record.FilesystemUUID != store.identity.FilesystemUUID || record.StorageRoot != store.identity.Stable {
		return record, ErrUnknown
	}
	if record.Parent != nil {
		owner := *record.Parent
		old := owner.Checksum
		owner.Checksum = ""
		sum, err := recordChecksum(owner)
		if err != nil || old != sum || owner.SchemaVersion != record.SchemaVersion || owner.Request != request || owner.FilesystemUUID != record.FilesystemUUID || owner.StorageRoot != record.StorageRoot || owner.Parent.Inode == 0 {
			return record, ErrUnknown
		}
	}
	if record.Source != nil {
		source := record.Source
		if source.Validate() != nil || source.Owner != request.Owner || source.WorkspaceID != request.WorkspaceID || source.UID != request.Spec.UID || source.GID != request.Spec.GID || source.StorageRoot != record.StorageRoot || source.FilesystemUUID != record.FilesystemUUID || (record.Parent != nil && source.Parent != record.Parent.Parent) {
			return record, ErrUnknown
		}
	}
	if record.PartialData != nil {
		partial := record.PartialData
		if record.Source != nil || record.Parent == nil || partial.Identity.Inode == 0 || partial.Identity.Inode == record.Parent.Parent.Inode || partial.Identity.Inode == record.StorageRoot.Inode || !validPartialData(*partial, request) {
			return record, ErrUnknown
		}
	}

	return record, validateDeleteFresh(record)
}

// validateDeleteFresh disallows inferred or cross-linked original data in new
// cleanup journals while retaining already-durable legacy partial-data fences.
func validateDeleteFresh(record deleteRecord) error {
	if record.SchemaVersion == 1 {
		if record.Fresh != nil {
			return ErrUnknown
		}
		return nil
	}
	if record.SchemaVersion != 2 || record.Parent == nil || record.Parent.SchemaVersion != freshOwnerSchema {
		return ErrUnknown
	}
	if record.Fresh == nil {
		if record.Source != nil || record.PartialData != nil {
			return ErrUnknown
		}
		return nil
	}
	if err := record.Fresh.validate(*record.Parent); err != nil {
		return err
	}
	if record.Source != nil {
		if record.Source.Data != record.Fresh.Data {
			return ErrUnknown
		}
	} else if record.PartialData == nil || record.PartialData.Identity != record.Fresh.Data {
		return ErrUnknown
	}
	return nil
}

// beginDelete saves original source/fresh identity before any removal; missing
// fresh evidence cannot be replaced by observing a currently empty directory.
func (store *FileStore) beginDelete(ctx context.Context, request Request, expected *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) (record deleteRecord, resultErr error) {
	record = deleteRecord{SchemaVersion: 1, Request: request, Authority: authority, FilesystemUUID: store.identity.FilesystemUUID, StorageRoot: store.identity.Stable}
	if expected != nil {
		copy := *expected
		record.Source = &copy
	}
	parent, err := openChildDirectory(store.root, parentName(request))
	if err == nil {
		defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
		owner, err := store.loadOwner(parent, request)
		if err != nil {
			return record, err
		}
		record.Parent = &owner
		record.SchemaVersion = owner.SchemaVersion
		if err := requireSourceLayout(parent, owner); err != nil {
			return record, err
		}
		source, err := loadPrepared(parent, owner)
		if err == nil {
			if expected != nil && source != *expected {
				return record, ErrConflict
			}
			record.Source = &source
			data, err := store.openVerifiedData(parent, source)
			if err != nil {
				return record, err
			}
			if err := data.Close(); err != nil {
				return record, err
			}
		} else if errors.Is(err, unix.ENOENT) && expected == nil {
			record.PartialData, err = store.unpublishedData(parent, owner)
			if err != nil {
				return record, err
			}
		} else {
			return record, err
		}
		if owner.SchemaVersion == freshOwnerSchema {
			fresh, err := loadFresh(parent, owner)
			if err == nil {
				record.Fresh = &fresh
			} else if !errors.Is(err, unix.ENOENT) || record.Source != nil || record.PartialData != nil {
				return record, errors.Join(ErrUnknown, err)
			}
		}
		if err := validateDeleteFresh(record); err != nil {
			return record, err
		}
		if err := store.verifyParent(ctx, parent, request, owner); err != nil {
			return record, err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return record, err
	}
	if err := store.verifyRoot(ctx); err != nil {
		return record, err
	}
	record.Checksum, err = recordChecksum(record)
	if err != nil {
		return record, err
	}
	return record, writeRecord(store.root, deletionName(request), record, store.syncFile)
}

// unpublishedData requires original fresh evidence for every unconfirmed leaf;
// owner-only absence remains cancellable, but no legacy empty leaf is adopted.
func (store *FileStore) unpublishedData(parent *os.File, owner ownerRecord) (partial *partialDataRecord, resultErr error) {
	var fresh freshRecord
	var freshErr error
	if owner.SchemaVersion == freshOwnerSchema {
		fresh, freshErr = loadFresh(parent, owner)
		if freshErr != nil && !errors.Is(freshErr, unix.ENOENT) {
			return nil, freshErr
		}
	}
	data, err := openChildDirectory(parent, "data")
	if errors.Is(err, unix.ENOENT) {
		if owner.SchemaVersion == freshOwnerSchema && freshErr == nil {
			return nil, ErrUnknown
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, data.Close()) }()
	if owner.SchemaVersion != freshOwnerSchema || freshErr != nil {
		return nil, fmt.Errorf("%w: unpublished data has no original fresh record", ErrUnknown)
	}
	if err := store.verifyUnpublishedFreshData(parent, data, owner, fresh); err != nil {
		return nil, err
	}
	identity, err := store.readIdentity(data)
	if err != nil {
		return nil, err
	}
	names, err := listNames(data)
	if err != nil {
		return nil, err
	}
	result := partialDataRecord{Identity: identity.Stable, UID: identity.UID, GID: identity.GID, Mode: identity.Mode}
	if identity.Stable != fresh.Data || len(names) != 0 || !validPartialData(result, owner.Request) || !store.sameFilesystem(identity) {
		return nil, ErrUnknown
	}

	return &result, nil
}

// verifyDeletingParent uses the retained journal after owner.json removal and refuses any replacement at the derived parent path.
func (store *FileStore) verifyDeletingParent(ctx context.Context, parent *os.File, record deleteRecord) (resultErr error) {
	if err := store.verifyRoot(ctx); err != nil {
		return err
	}
	if record.Parent == nil {
		return ErrUnknown
	}
	named, err := openChildDirectory(store.root, parentName(record.Request))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	for _, file := range []*os.File{parent, named} {
		identity, err := store.readIdentity(file)
		if err != nil {
			return err
		}
		if err := privateControl(identity); err != nil {
			return err
		}
		if !store.sameFilesystem(identity) || identity.Stable != record.Parent.Parent {
			return ErrUnknown
		}
	}
	return nil
}

// removeOwnedParent resumes exact unlink under retained source/fresh authority;
// every still-present metadata record is checked before deleting any data.
func (store *FileStore) removeOwnedParent(ctx context.Context, parent *os.File, record deleteRecord) error {
	if err := store.verifyDeletingParent(ctx, parent, record); err != nil {
		return err
	}
	if err := requireSourceLayout(parent, *record.Parent); err != nil {
		return err
	}
	if err := store.discoverDeletingMetadata(parent, record); err != nil {
		return err
	}
	data, err := openChildDirectory(parent, "data")
	if err == nil {
		var removeErr error
		if record.PartialData != nil {
			removeErr = store.removePartialData(ctx, parent, data, *record.PartialData)
		} else {
			removeErr = store.removeData(ctx, parent, data, record.Source)
		}
		if err := errors.Join(removeErr, data.Close()); err != nil {
			return err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	// The outside journal remains durable after every local control record disappears.
	metadata := []string{"source.json", "owner.json"}
	if record.SchemaVersion == 2 {
		metadata = []string{"source.json", "fresh.json", "owner.json"}
	}
	for _, name := range metadata {
		var value any
		if name == "source.json" {
			var source preparedRecord
			err = readRecord(parent, name, &source)
			value = source
			if err == nil {
				digest := source.Checksum
				source.Checksum = ""
				want, digestErr := recordChecksum(source)
				if digestErr != nil || source.SchemaVersion != 1 || digest != want || record.Source == nil || source.Source != *record.Source {
					return ErrUnknown
				}
			}
		} else if name == "fresh.json" {
			var fresh freshRecord
			err = readRecord(parent, name, &fresh)
			value = fresh
			if err == nil && (record.Fresh == nil || fresh != *record.Fresh) {
				return ErrUnknown
			}
		} else {
			var owner ownerRecord
			err = readRecord(parent, name, &owner)
			value = owner
			if err == nil && (record.Parent == nil || owner != *record.Parent) {
				return ErrUnknown
			}
		}
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		if err := store.verifyDeletingParent(ctx, parent, record); err != nil {
			return err
		}
		if err := unlinkVerifiedRecord(parent, name, value); err != nil {
			return err
		}
		if err := store.syncFile(parent); err != nil {
			return err
		}
	}
	if err := store.verifyDeletingParent(ctx, parent, record); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(store.root.Fd()), parentName(record.Request), unix.AT_REMOVEDIR); err != nil {
		return err
	}
	return store.syncFile(store.root)
}

// unlinkVerifiedRecord rereads exact semantic metadata before its descriptor-relative unlink; only daemon-private control files are accepted.
func unlinkVerifiedRecord(parent *os.File, name string, expected any) error {
	var raw json.RawMessage
	if err := readRecord(parent, name, &raw); err != nil {
		return err
	}
	want, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(raw), want) {
		return ErrUnknown
	}
	return unix.Unlinkat(int(parent.Fd()), name, 0)
}

const workspaceRemovalEntryBudget = 262144

// removeData verifies the exact mutable root, performs a bounded no-follow walk, and checks its named identity again before normal rmdir.
func (store *FileStore) removeData(ctx context.Context, parent, data *os.File, source *ownership.WorkspaceSourceAuthority) error {
	if source == nil {
		return ErrUnknown
	}
	identity, err := store.readIdentity(data)
	if err != nil {
		return err
	}
	if identity.Stable != source.Data || identity.UID != source.UID || identity.GID != source.GID || !store.sameFilesystem(identity) {
		return ErrUnknown
	}
	budget := workspaceRemovalEntryBudget
	if err := store.removeContents(ctx, data, 0, &budget); err != nil {
		return err
	}
	named, err := store.openVerifiedData(parent, *source)
	if err != nil {
		return err
	}
	if err := named.Close(); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(parent.Fd()), "data", unix.AT_REMOVEDIR); err != nil {
		return err
	}
	return store.syncFile(parent)
}

// removeContents bounds work and depth, unlinks symlinks themselves, and refuses every undeclared mount before descending or unlinking.
func (store *FileStore) removeContents(ctx context.Context, directory *os.File, depth int, budget *int) (resultErr error) {
	if depth > 256 {
		return errors.New("workspace deletion exceeds directory-depth bound")
	}
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	reader := os.NewFile(uintptr(fd), directory.Name())
	defer func() { resultErr = errors.Join(resultErr, reader.Close()) }()
	for {
		names, readErr := reader.Readdirnames(256)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		for _, name := range names {
			if err := checkContext(ctx); err != nil {
				return err
			}
			*budget--
			if *budget < 0 {
				return errors.New("workspace deletion exceeds entry budget; exact journal retained")
			}
			var stat unix.Statx_t
			if err := unix.Statx(int(directory.Fd()), name, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID, &stat); err != nil {
				return err
			}
			if stat.Mask&(unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID || stat.Mnt_id != store.identity.MountID {
				return fmt.Errorf("%w: nested mount or incomplete entry identity", ErrUnknown)
			}
			flags := 0
			if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
				child, err := openChildDirectory(directory, name)
				if err != nil {
					return err
				}
				identity, readErr := store.readIdentity(child)
				if readErr == nil && (identity.Stable.Inode != stat.Ino || !store.sameFilesystem(identity)) {
					readErr = ErrUnknown
				}
				if readErr == nil {
					readErr = store.removeContents(ctx, child, depth+1, budget)
				}
				if err := errors.Join(readErr, child.Close()); err != nil {
					return err
				}
				flags = unix.AT_REMOVEDIR
			}
			var current unix.Statx_t
			if err := unix.Statx(int(directory.Fd()), name, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID, &current); err != nil {
				return err
			}
			if current.Mask&(unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID || current.Ino != stat.Ino || current.Mnt_id != stat.Mnt_id || current.Mode&unix.S_IFMT != stat.Mode&unix.S_IFMT {
				return ErrUnknown
			}
			if err := unix.Unlinkat(int(directory.Fd()), name, flags); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	return store.syncFile(directory)
}

// removePartialData removes an exact empty unpublished child and rejects content or identity acquired after its deletion journal.
func (store *FileStore) removePartialData(ctx context.Context, parent, data *os.File, expected partialDataRecord) (resultErr error) {
	if err := checkContext(ctx); err != nil {
		return err
	}
	named, err := openChildDirectory(parent, "data")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	for _, file := range []*os.File{data, named} {
		identity, err := store.readIdentity(file)
		if err != nil {
			return err
		}
		if identity.Stable != expected.Identity || identity.UID != expected.UID || identity.GID != expected.GID || identity.Mode != expected.Mode || !store.sameFilesystem(identity) {
			return ErrUnknown
		}
		names, err := listNames(file)
		if err != nil {
			return err
		}
		if len(names) != 0 {
			return ErrUnknown
		}
	}
	if err := unix.Unlinkat(int(parent.Fd()), "data", unix.AT_REMOVEDIR); err != nil {
		return err
	}
	return store.syncFile(parent)
}
