//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

const freshOwnerSchema uint32 = 2

// freshRecord preserves the original daemon-created data inode before chown or
// source publication. Owner schema 2 is the prior durable fixed-data mkdir intent;
// this record does not claim quota attributes, reservation or mount readiness.
type freshRecord struct {
	SchemaVersion  uint32                               `json:"schema_version"`
	OwnerSHA256    string                               `json:"owner_sha256"`
	FilesystemUUID string                               `json:"filesystem_uuid"`
	StorageRoot    ownership.WorkspaceDirectoryIdentity `json:"storage_root"`
	Parent         ownership.WorkspaceDirectoryIdentity `json:"parent"`
	Data           ownership.WorkspaceDirectoryIdentity `json:"data"`
	InitialUID     uint32                               `json:"initial_uid"`
	InitialGID     uint32                               `json:"initial_gid"`
	InitialMode    uint32                               `json:"initial_mode"`
	Checksum       string                               `json:"checksum"`
}

// UnmarshalJSON requires the complete canonical private fresh wire, including
// explicit zero UID/GID/generation; missing or null evidence never becomes root.
func (record *freshRecord) UnmarshalJSON(raw []byte) error {
	type wire freshRecord
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return errors.Join(ErrUnknown, errors.New("fresh record requires complete canonical fields"), err)
	}
	*record = freshRecord(value)
	return nil
}

// validate binds immutable fresh facts to the original owner; live inode and
// mutable source permissions are checked separately by the store before use.
func (record freshRecord) validate(owner ownerRecord) error {
	checksum := record.Checksum
	record.Checksum = ""
	want, err := recordChecksum(record)
	if err != nil || checksum != want || record.SchemaVersion != 1 || owner.SchemaVersion != freshOwnerSchema || record.OwnerSHA256 != owner.Checksum || record.FilesystemUUID != owner.FilesystemUUID || record.StorageRoot != owner.StorageRoot || record.Parent != owner.Parent {
		return ErrUnknown
	}
	if record.Data.Inode == 0 || record.Data.Inode == record.Parent.Inode || record.Data.Inode == record.StorageRoot.Inode || record.InitialUID != uint32(os.Geteuid()) || record.InitialGID != uint32(os.Getegid()) || record.InitialMode != unix.S_IFDIR|0o700 {
		return ErrUnknown
	}
	return nil
}

// loadFresh reads the original fresh record without syncing or repairing it;
// only absence at the initial metadata open retains ENOENT classification.
func loadFresh(parent *os.File, owner ownerRecord) (freshRecord, error) {
	var record freshRecord
	if err := readRecord(parent, "fresh.json", &record); err != nil {
		return freshRecord{}, err
	}
	if err := record.validate(owner); err != nil {
		return freshRecord{}, err
	}
	return record, nil
}

// requireSourceLayout selects the owner-declared protocol; an extra fresh file
// cannot silently upgrade old source authority or hide behind entry sampling.
func requireSourceLayout(parent *os.File, owner ownerRecord) error {
	if owner.SchemaVersion == freshOwnerSchema {
		return requireLayout(parent, "owner.json", "fresh.json", "source.json", "data")
	}
	if owner.SchemaVersion != 1 {
		return ErrUnknown
	}
	return requireLayout(parent, "owner.json", "source.json", "data")
}

// verifyFreshSource links new-protocol source publication to its original leaf;
// missing fresh evidence after source was read is Unknown, never source absence.
func verifyFreshSource(parent *os.File, owner ownerRecord, source ownership.WorkspaceSourceAuthority) error {
	if owner.SchemaVersion == 1 {
		return nil
	}
	fresh, err := loadFresh(parent, owner)
	if err != nil {
		return fmt.Errorf("%w: prepared fresh record: %v", ErrUnknown, err)
	}
	if source.Data != fresh.Data {
		return ErrUnknown
	}
	return nil
}

// verifyUnpublishedFreshData checks both retained and named original inodes;
// only empty 0700 data with original or requested ownership can resume chown.
func (store *FileStore) verifyUnpublishedFreshData(parent, data *os.File, owner ownerRecord, fresh freshRecord) (resultErr error) {
	if err := fresh.validate(owner); err != nil {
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
		partial := partialDataRecord{Identity: identity.Stable, UID: identity.UID, GID: identity.GID, Mode: identity.Mode}
		if identity.Stable != fresh.Data || !store.sameFilesystem(identity) || !validPartialData(partial, owner.Request) {
			return ErrUnknown
		}
		names, err := listNames(file)
		if err != nil || len(names) != 0 {
			return errors.Join(ErrUnknown, err)
		}
	}
	return nil
}

// verifyCreatedData checks the original named/held inode before the creator
// normalizes umask-restricted permissions, without claiming a durable fresh record.
func (store *FileStore) verifyCreatedData(ctx context.Context, parent, data *os.File, owner ownerRecord, expected directoryIdentity) (resultErr error) {
	if err := store.verifyParent(ctx, parent, owner.Request, owner); err != nil {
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
		if identity != expected || !store.sameFilesystem(identity) {
			return ErrUnknown
		}
	}
	return nil
}

// openFreshData creates data only under a synchronized new owner intent, or
// reopens the exact previously recorded inode. An empty unrecorded leaf is not
// adopted, removed or assigned a replacement fresh record after interruption.
func (store *FileStore) openFreshData(ctx context.Context, parent *os.File, owner ownerRecord) (data *os.File, fresh freshRecord, resultErr error) {
	defer func() {
		if resultErr != nil {
			if data != nil {
				resultErr = errors.Join(resultErr, data.Close())
			}
			data, fresh = nil, freshRecord{}
		}
	}()
	if owner.SchemaVersion != freshOwnerSchema {
		return nil, fresh, fmt.Errorf("%w: legacy unpublished source requires explicit recovery", ErrUnknown)
	}
	fresh, err := loadFresh(parent, owner)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return nil, fresh, err
	}
	if errors.Is(err, unix.ENOENT) {
		var stat unix.Stat_t
		if err := unix.Fstatat(int(parent.Fd()), "data", &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return nil, fresh, fmt.Errorf("%w: unrecorded data leaf: %v", ErrUnknown, err)
		}
		if err := syncRecord(parent, "owner.json", store.syncFile); err != nil {
			return nil, fresh, err
		}
		if err := store.syncFile(store.root); err != nil {
			return nil, fresh, err
		}
		if err := store.verifyParent(ctx, parent, owner.Request, owner); err != nil {
			return nil, fresh, err
		}
		if err := unix.Mkdirat(int(parent.Fd()), "data", 0o700); err != nil {
			return nil, fresh, errors.Join(ErrUnknown, err)
		}
		data, err = openChildDirectory(parent, "data")
		if err != nil {
			return data, fresh, err
		}
		identity, err := store.readIdentity(data)
		if err != nil {
			return data, fresh, err
		}
		if !store.sameFilesystem(identity) || identity.UID != uint32(os.Geteuid()) || identity.GID != uint32(os.Getegid()) {
			return data, fresh, ErrUnknown
		}
		if err := store.verifyCreatedData(ctx, parent, data, owner, identity); err != nil {
			return data, fresh, err
		}
		if err := data.Chmod(0o700); err != nil {
			return data, fresh, err
		}
		fresh = freshRecord{SchemaVersion: 1, OwnerSHA256: owner.Checksum, FilesystemUUID: owner.FilesystemUUID, StorageRoot: owner.StorageRoot, Parent: owner.Parent, Data: identity.Stable, InitialUID: identity.UID, InitialGID: identity.GID, InitialMode: unix.S_IFDIR | 0o700}
		fresh.Checksum, err = recordChecksum(fresh)
		if err != nil {
			return data, fresh, err
		}
		if err := store.verifyUnpublishedFreshData(parent, data, owner, fresh); err != nil {
			return data, fresh, err
		}
		if err := store.syncFile(data); err != nil {
			return data, fresh, err
		}
		if err := store.syncFile(parent); err != nil {
			return data, fresh, err
		}
		if err := store.verifyUnpublishedFreshData(parent, data, owner, fresh); err != nil {
			return data, fresh, err
		}
		if err := store.verifyParent(ctx, parent, owner.Request, owner); err != nil {
			return data, fresh, err
		}
		if err := writeRecord(parent, "fresh.json", fresh, store.syncFile); err != nil {
			return data, fresh, err
		}
	} else {
		data, err = openChildDirectory(parent, "data")
		if err != nil {
			return data, fresh, fmt.Errorf("%w: recorded data leaf: %v", ErrUnknown, err)
		}
	}
	if err := store.verifyUnpublishedFreshData(parent, data, owner, fresh); err != nil {
		return data, fresh, err
	}
	if err := store.syncFile(data); err != nil {
		return data, fresh, err
	}
	for _, name := range []string{"owner.json", "fresh.json"} {
		if err := syncRecord(parent, name, store.syncFile); err != nil {
			return data, fresh, err
		}
	}
	if err := store.syncFile(store.root); err != nil {
		return data, fresh, err
	}
	verified, err := loadFresh(parent, owner)
	if err != nil || verified != fresh {
		return data, fresh, errors.Join(ErrUnknown, err)
	}
	if err := store.verifyUnpublishedFreshData(parent, data, owner, fresh); err != nil {
		return data, fresh, err
	}
	return data, fresh, store.verifyParent(ctx, parent, owner.Request, owner)
}
