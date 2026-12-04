//go:build linux

package workspace

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagepolicy"
)

var (
	ErrUnknown  = errors.New("workspace storage cannot be safely identified")
	ErrConflict = errors.New("workspace storage belongs to a different intent")
	ErrNotFound = errors.New("workspace storage is absent")
)

// Request carries the original Workspace create fingerprint and full immutable
// identity; Fingerprint is internal provenance, never new historical disk wire.
type Request struct {
	Storage     *storagepolicy.Policy        `json:"storage,omitempty"`
	WorkspaceID domain.WorkspaceID           `json:"workspace_id"`
	Spec        domain.WorkspaceSpec         `json:"spec"`
	Owner       ownership.OwnerKey           `json:"owner"`
	Fingerprint operation.RequestFingerprint `json:"-"`
}

// Validate binds the supplied original fingerprint to the complete create
// semantics before reads or mutation; cleanup fingerprints cannot replace it.
func (request Request) Validate() error {
	if request.Storage != nil {
		if err := request.Storage.Validate(); err != nil {
			return err
		}
		if request.Storage.Scope != storagepolicy.WorkspaceData {
			return ErrConflict
		}
	}
	if err := request.WorkspaceID.Validate(); err != nil {
		return err
	}
	if err := request.Spec.Validate(); err != nil {
		return err
	}
	if err := request.Owner.Validate(); err != nil {
		return err
	}
	if request.Owner.Target != (operation.Target{Kind: operation.TargetWorkspace, ID: string(request.WorkspaceID)}) || request.Owner.Generation != domain.InitialGeneration {
		return ErrConflict
	}
	if err := request.Fingerprint.Validate(); err != nil {
		return errors.Join(ErrConflict, err)
	}
	expected, err := sourceCreateFingerprint(request.WorkspaceID, request.Spec)
	if err != nil || expected != request.Fingerprint {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

// FileStore manages ext4 Workspace data behind a private root; it never attaches namespaces or decides lease absence.
type FileStore struct {
	mu           sync.Mutex
	path         string
	root         *os.File
	identity     directoryIdentity
	readIdentity func(*os.File) (directoryIdentity, error)
	syncFile     func(*os.File) error
}

// NewFileStore validates an operator-prepared private ext4 root and retains one exclusive writer lock without creating storage.
func NewFileStore(root string) (*FileStore, error) {
	return newFileStore(root, readDirectoryIdentity, func(file *os.File) error { return file.Sync() })
}

// newFileStore permits ordinary temporary-directory tests to inject only kernel identity and durability readbacks.
func newFileStore(path string, read func(*os.File) (directoryIdentity, error), synchronize func(*os.File) error) (*FileStore, error) {
	if read == nil || synchronize == nil {
		return nil, errors.New("workspace identity and synchronization are required")
	}
	root, err := openAbsoluteDirectory(path)
	if err != nil {
		return nil, err
	}
	identity, err := read(root)
	if err == nil {
		err = privateControl(identity)
	}
	if err == nil {
		err = unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return &FileStore{path: path, root: root, identity: identity, readIdentity: read, syncFile: synchronize}, nil
}

// Close releases the retained storage descriptor and writer lock; repeated calls do not close unrelated reused descriptors.
func (store *FileStore) Close() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.root == nil {
		return nil
	}
	file := store.root
	store.root = nil
	return file.Close()
}

// privateControl requires daemon-private control directories; data contents and data mode are intentionally a separate contract.
func privateControl(identity directoryIdentity) error {
	if identity.UID != uint32(os.Geteuid()) || identity.Mode != unix.S_IFDIR|0o700 {
		return errors.New("workspace control directory must be daemon-owned mode 0700")
	}
	return nil
}

// verifyRoot reopens the configured path and compares the same live mount and stable ext4 identity before each operation.
func (store *FileStore) verifyRoot(ctx context.Context) (resultErr error) {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if store.root == nil {
		return errors.New("workspace store is closed")
	}
	retained, err := store.readIdentity(store.root)
	if err != nil {
		return err
	}
	reopened, err := openAbsoluteDirectory(store.path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, reopened.Close()) }()
	named, err := store.readIdentity(reopened)
	if err != nil {
		return err
	}
	if retained != store.identity || named != store.identity {
		return fmt.Errorf("%w: storage root identity changed", ErrUnknown)
	}
	return privateControl(named)
}

// parentName uses only the validated original owner token, isolating historical delete replay from a new Workspace incarnation.
func parentName(request Request) string { return "object-" + request.Owner.Token }

// deletionName identifies a retained immutable deletion intent outside the removable data/control directory.
func deletionName(request Request) string { return "delete-" + request.Owner.Token + ".json" }

// ownerRecord commits parent authority before creating data; schema 2 also
// requires a durable original fresh inode before chown or source publication.
type ownerRecord struct {
	SchemaVersion  uint32                               `json:"schema_version"`
	Request        Request                              `json:"request"`
	FilesystemUUID string                               `json:"filesystem_uuid"`
	StorageRoot    ownership.WorkspaceDirectoryIdentity `json:"storage_root"`
	Parent         ownership.WorkspaceDirectoryIdentity `json:"parent"`
	Checksum       string                               `json:"checksum"`
}

// preparedRecord commits a complete immutable source identity without hashing mutable Workspace contents.
type preparedRecord struct {
	SchemaVersion uint32                             `json:"schema_version"`
	Source        ownership.WorkspaceSourceAuthority `json:"source"`
	Checksum      string                             `json:"checksum"`
}

// loadOwner checks checksum, original create intent and current root/parent identities before authorizing any child access.
func (store *FileStore) loadOwner(parent *os.File, request Request) (ownerRecord, error) {
	var record ownerRecord
	if err := readRecord(parent, "owner.json", &record); err != nil {
		return record, fmt.Errorf("%w: owner read: %v", ErrUnknown, err)
	}
	checksum := record.Checksum
	record.Checksum = ""
	want, err := recordChecksum(record)
	record.Checksum = checksum
	if err != nil || checksum != want || (record.SchemaVersion != 1 && record.SchemaVersion != freshOwnerSchema) || !record.Request.Equal(request) {
		return record, ErrConflict
	}
	identity, err := store.readIdentity(parent)
	if err != nil {
		return record, err
	}
	if err := privateControl(identity); err != nil {
		return record, err
	}
	if record.FilesystemUUID != store.identity.FilesystemUUID || record.StorageRoot != store.identity.Stable || record.Parent != identity.Stable || !store.sameFilesystem(identity) {
		return record, ErrUnknown
	}
	return record, nil
}

// sameFilesystem excludes undeclared bind mounts as well as different devices during one live operation.
func (store *FileStore) sameFilesystem(identity directoryIdentity) bool {
	return identity.FilesystemUUID == store.identity.FilesystemUUID && identity.Device == store.identity.Device && identity.MountID == store.identity.MountID
}

// loadPrepared verifies the source against its owner and required original fresh
// record; a missing fresh file after source read is never an absent source.
func loadPrepared(parent *os.File, owner ownerRecord) (ownership.WorkspaceSourceAuthority, error) {
	var record preparedRecord
	if err := readRecord(parent, "source.json", &record); err != nil {
		return record.Source, err
	}
	checksum := record.Checksum
	record.Checksum = ""
	want, err := recordChecksum(record)
	if err != nil || record.SchemaVersion != 1 || checksum != want || record.Source.Validate() != nil {
		return record.Source, ErrUnknown
	}
	source := record.Source
	if source.WorkspaceID != owner.Request.WorkspaceID || source.Owner != owner.Request.Owner || source.UID != owner.Request.Spec.UID || source.GID != owner.Request.Spec.GID || source.FilesystemUUID != owner.FilesystemUUID || source.StorageRoot != owner.StorageRoot || source.Parent != owner.Parent {
		return source, ErrConflict
	}
	return source, verifyFreshSource(parent, owner, source)
}

// openVerifiedData returns only a fresh descriptor to the exact persisted source; permission bits remain workload-mutable.
func (store *FileStore) openVerifiedData(parent *os.File, source ownership.WorkspaceSourceAuthority) (*os.File, error) {
	data, err := openChildDirectory(parent, "data")
	if err != nil {
		return nil, err
	}
	identity, err := store.readIdentity(data)
	if err == nil && (identity.Stable != source.Data || identity.UID != source.UID || identity.GID != source.GID || !store.sameFilesystem(identity)) {
		err = ErrUnknown
	}
	if err != nil {
		return nil, errors.Join(err, data.Close())
	}
	return data, nil
}

// Prepare creates or resumes the original owner2/fresh intent; legacy published
// sources replay unchanged, while unknown or unrecorded leaves stay untouched.
func (store *FileStore) Prepare(ctx context.Context, request Request) (source ownership.WorkspaceSourceAuthority, resultErr error) {
	if err := requireLegacyWorkspaceStorage(request); err != nil {
		return source, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	defer func() {
		if resultErr != nil {
			source = ownership.WorkspaceSourceAuthority{}
		}
	}()
	if err := request.Validate(); err != nil {
		return source, err
	}
	if err := store.verifyRoot(ctx); err != nil {
		return source, err
	}
	var deletion unix.Stat_t
	if err := unix.Fstatat(int(store.root.Fd()), deletionName(request), &deletion, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return source, ErrConflict
	} else if !errors.Is(err, unix.ENOENT) {
		return source, err
	}
	created := false
	if err := unix.Mkdirat(int(store.root.Fd()), parentName(request), 0o700); err == nil {
		created = true
	} else if !errors.Is(err, unix.EEXIST) {
		return source, err
	}
	parent, err := openChildDirectory(store.root, parentName(request))
	if err != nil {
		return source, err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	if created {
		if err := parent.Chmod(0o700); err != nil {
			return source, err
		}
		identity, err := store.readIdentity(parent)
		if err != nil {
			return source, err
		}
		if !store.sameFilesystem(identity) {
			return source, ErrUnknown
		}
		owner := ownerRecord{SchemaVersion: freshOwnerSchema, Request: request, FilesystemUUID: identity.FilesystemUUID, StorageRoot: store.identity.Stable, Parent: identity.Stable}
		owner.Checksum, err = recordChecksum(owner)
		if err != nil {
			return source, err
		}
		if err := writeRecord(parent, "owner.json", owner, store.syncFile); err != nil {
			return source, err
		}
		if err := store.syncFile(store.root); err != nil {
			return source, err
		}
	}
	owner, err := store.loadOwner(parent, request)
	if err != nil {
		return source, err
	}
	if err := requireSourceLayout(parent, owner); err != nil {
		return source, err
	}
	source, err = loadPrepared(parent, owner)
	if errors.Is(err, unix.ENOENT) {
		source, err = store.prepareData(ctx, parent, owner)
	}
	if err != nil {
		return source, err
	}
	data, err := store.openVerifiedData(parent, source)
	if err != nil {
		return source, err
	}
	if err := errors.Join(store.syncFile(data), data.Close()); err != nil {
		return source, err
	}
	metadata := []string{"owner.json", "source.json"}
	if owner.SchemaVersion == freshOwnerSchema {
		metadata = append(metadata, "fresh.json")
	}
	for _, name := range metadata {
		if err := syncRecord(parent, name, store.syncFile); err != nil {
			return source, err
		}
	}
	if err := store.syncFile(store.root); err != nil {
		return source, err
	}
	if err := store.verifyPrepared(ctx, parent, request, owner, source); err != nil {
		return source, err
	}
	return source, nil
}

// verifyPrepared reopens the named data and source record after durability work; an unchanged parent cannot conceal replaced data or metadata.
func (store *FileStore) verifyPrepared(ctx context.Context, parent *os.File, request Request, owner ownerRecord, expected ownership.WorkspaceSourceAuthority) error {
	source, err := loadPrepared(parent, owner)
	if err != nil {
		return err
	}
	if source != expected {
		return ErrUnknown
	}
	data, err := store.openVerifiedData(parent, expected)
	if err != nil {
		return err
	}
	if err := data.Close(); err != nil {
		return err
	}
	return store.verifyParent(ctx, parent, request, owner)
}

// prepareData changes ownership only after the original empty inode is durably
// recorded and verified; an interrupted chown reuses that same fresh authority.
func (store *FileStore) prepareData(ctx context.Context, parent *os.File, owner ownerRecord) (source ownership.WorkspaceSourceAuthority, resultErr error) {
	if err := checkContext(ctx); err != nil {
		return source, err
	}
	data, fresh, err := store.openFreshData(ctx, parent, owner)
	if err != nil {
		return source, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, data.Close())
		if resultErr != nil {
			source = ownership.WorkspaceSourceAuthority{}
		}
	}()
	if err := data.Chown(int(owner.Request.Spec.UID), int(owner.Request.Spec.GID)); err != nil {
		return source, err
	}
	if err := data.Chmod(0o700); err != nil {
		return source, err
	}
	identity, err := store.readIdentity(data)
	if err != nil {
		return source, err
	}
	if identity.Stable != fresh.Data || identity.UID != owner.Request.Spec.UID || identity.GID != owner.Request.Spec.GID || identity.Mode != unix.S_IFDIR|0o700 || !store.sameFilesystem(identity) {
		return source, ErrUnknown
	}
	if err := store.syncFile(data); err != nil {
		return source, err
	}
	source = ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: owner.Request.WorkspaceID, Owner: owner.Request.Owner, UID: owner.Request.Spec.UID, GID: owner.Request.Spec.GID, StorageRoot: owner.StorageRoot, Parent: owner.Parent, Data: identity.Stable, FilesystemType: "ext4", FilesystemUUID: owner.FilesystemUUID}
	if err := source.Validate(); err != nil {
		return source, err
	}
	if err := verifyFreshSource(parent, owner, source); err != nil {
		return source, err
	}
	if err := store.verifyUnpublishedFreshData(parent, data, owner, fresh); err != nil {
		return source, err
	}
	if err := store.verifyParent(ctx, parent, owner.Request, owner); err != nil {
		return source, err
	}
	record := preparedRecord{SchemaVersion: 1, Source: source}
	record.Checksum, err = recordChecksum(record)
	if err != nil {
		return source, err
	}
	return source, writeRecord(parent, "source.json", record, store.syncFile)
}

// verifyParent fences root/parent path replacement after descriptor-relative work and propagates final close failures.
func (store *FileStore) verifyParent(ctx context.Context, parent *os.File, request Request, expected ownerRecord) (resultErr error) {
	if err := store.verifyRoot(ctx); err != nil {
		return err
	}
	named, err := openChildDirectory(store.root, parentName(request))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	for _, file := range []*os.File{parent, named} {
		owner, err := store.loadOwner(file, request)
		if err != nil {
			return err
		}
		if owner != expected {
			return ErrUnknown
		}
	}
	return nil
}

// OpenSource opens the exact persisted data directory for a trusted attachment caller; the caller must close it before workload exec.
func (store *FileStore) OpenSource(ctx context.Context, request Request, expected ownership.WorkspaceSourceAuthority) (data *os.File, resultErr error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.openSourceLocked(ctx, request, expected)
}

// openSourceLocked shares exact source reopening with synchronous I/O borrows;
// callers retain store.mu across any use and subsequent source revalidation.
func (store *FileStore) openSourceLocked(ctx context.Context, request Request, expected ownership.WorkspaceSourceAuthority) (data *os.File, resultErr error) {
	if err := requireLegacyWorkspaceStorage(request); err != nil {
		return nil, err
	}
	if err := request.Validate(); err != nil {
		return nil, err
	}
	if err := expected.Validate(); err != nil {
		return nil, err
	}
	if err := store.verifyRoot(ctx); err != nil {
		return nil, err
	}
	var deletion unix.Stat_t
	if err := unix.Fstatat(int(store.root.Fd()), deletionName(request), &deletion, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return nil, ErrConflict
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, err
	}
	parent, err := openChildDirectory(store.root, parentName(request))
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, parent.Close())
		if resultErr != nil && data != nil {
			resultErr = errors.Join(resultErr, data.Close())
			data = nil
		}
	}()
	owner, err := store.loadOwner(parent, request)
	if err != nil {
		return nil, err
	}
	source, err := loadPrepared(parent, owner)
	if err != nil {
		return nil, err
	}
	if source != expected {
		return nil, ErrConflict
	}
	if err := requireSourceLayout(parent, owner); err != nil {
		return nil, err
	}
	data, err = store.openVerifiedData(parent, source)
	if err != nil {
		return nil, err
	}
	return data, store.verifyPrepared(ctx, parent, request, owner, source)
}

// Inspect revalidates a prepared source without changing records or retaining a data descriptor.
func (store *FileStore) Inspect(ctx context.Context, request Request, expected ownership.WorkspaceSourceAuthority) error {
	if err := requireLegacyWorkspaceStorage(request); err != nil {
		return err
	}
	data, err := store.OpenSource(ctx, request, expected)
	if err != nil {
		return err
	}
	return data.Close()
}
