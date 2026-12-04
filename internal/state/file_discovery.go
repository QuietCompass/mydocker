package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// discoveredStateRecord retains the original bounded bytes and complete native
// file identity while its descriptor remains owned by the startup FileStore.
type discoveredStateRecord struct {
	file    *os.File
	stat    unix.Stat_t
	mountID uint64
	raw     []byte
}

// discoveredStateDirectory excludes mutable directory contents and timestamps
// while keeping the exact retained inode, mount and required ownership/mode.
type discoveredStateDirectory struct {
	device, inode, mountID uint64
	mode, uid, gid         uint32
}

// fileStoreDiscovery keeps original disk authority separate from the validated
// final in-memory migration/retention projection visible to recovery readers.
type fileStoreDiscovery struct {
	state     discoveredStateRecord
	lock      discoveredStateRecord
	directory discoveredStateDirectory
	schema    uint32
	projected []byte
	rewrite   bool
}

// OpenFileStoreForStartup opens existing state read-only until the same
// FileStore is explicitly activated. Only simultaneous original state/lock
// absence permits initialization, fenced by exclusive creation of the lock.
func OpenFileStoreForStartup(ctx context.Context, path string) (*FileStore, error) {
	return openFileStoreForStartupWithRetentionAndPrimitives(ctx, path, DefaultRetentionPolicy(), defaultFilePrimitives())
}

// openFileStoreForStartupWithRetentionAndPrimitives exposes the production
// split-open path to ordinary fault tests without replacing its atomic lock opens.
func openFileStoreForStartupWithRetentionAndPrimitives(ctx context.Context, path string, policy RetentionPolicy, files filePrimitives) (*FileStore, error) {
	if ctx == nil {
		return nil, fmt.Errorf("startup state context is nil: %w", ErrInvalidRecord)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateFilePrimitives(files); err != nil {
		return nil, err
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("state file path is empty: %w", ErrInvalidRecord)
	}
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	_, stateErr := files.lstat(absolute)
	if stateErr != nil && !errors.Is(stateErr, os.ErrNotExist) {
		return nil, stateErr
	}
	_, lockErr := files.lstat(stateLockPath(absolute))
	if lockErr != nil && !errors.Is(lockErr, os.ErrNotExist) {
		return nil, lockErr
	}
	if stateErr == nil {
		if lockErr != nil {
			return nil, fmt.Errorf("existing state lacks its original lock: %w", ErrInvalidRecord)
		}
		return discoverExistingFileStore(ctx, absolute, policy, files)
	}
	if lockErr == nil {
		return nil, fmt.Errorf("historical state lock exists without state: %w", ErrInvalidRecord)
	}
	return initializeStartupFileStore(ctx, absolute, policy, files)
}

// acquireStartupStateLock keeps existing discovery strictly free of O_CREAT;
// fresh initialization instead uses O_EXCL so a competing or historical lock
// can never be adopted as proof that missing state belongs to this caller.
func acquireStartupStateLock(path string, fresh bool, files filePrimitives) (*os.File, error) {
	flags := unix.O_RDWR | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if fresh {
		flags |= unix.O_CREAT | unix.O_EXCL
	}
	fd, err := unix.Open(path, flags, uint32(filePermission))
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil, errors.Join(ErrFileStoreLocked, err)
		}
		return nil, errors.Join(ErrInvalidRecord, err)
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err == nil {
		err = validateOwnedRegularFile(path, info, files)
	}
	if err == nil {
		err = validatePathMatchesHandle(path, file, files)
	}
	if err == nil {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			err = errors.Join(ErrFileStoreLocked, err)
		}
	}
	if err == nil {
		err = validatePathMatchesHandle(path, file, files)
	}
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// discoverExistingFileStore retains existing lock, directory and state FDs
// without mkdir, file creation, chmod, synchronization or persisted migration.
func discoverExistingFileStore(ctx context.Context, path string, policy RetentionPolicy, files filePrimitives) (store *FileStore, resultErr error) {
	store = &FileStore{path: path, directoryPath: filepath.Dir(path), stateName: filepath.Base(path), lockPath: stateLockPath(path), files: files, retention: policy}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, store.closeFileStoreLocked())
			store = nil
		}
	}()
	if err := validateStateDirectoryTree(store.directoryPath, files); err != nil {
		return store, err
	}
	var err error
	store.lockHandle, err = acquireStartupStateLock(store.lockPath, false, files)
	if err != nil {
		return store, err
	}
	store.directoryHandle, err = openLockedStateDirectory(store.directoryPath, path, files)
	if err != nil {
		return store, err
	}
	return store, store.captureStartupProjection(ctx)
}

// captureStartupProjection retains one existing state FD on already-owned locks
// and freezes only the validated pure migration/retention projection for View.
func (store *FileStore) captureStartupProjection(ctx context.Context) error {
	fd, err := unix.Openat(int(store.directoryHandle.Fd()), store.stateName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return errors.Join(ErrInvalidRecord, err)
	}
	previous := store.discovery
	discovery := &fileStoreDiscovery{state: discoveredStateRecord{file: os.NewFile(uintptr(fd), store.path)}}
	store.discovery = discovery
	discovery.state, err = captureDiscoveredStateRecord(discovery.state.file, int(store.directoryHandle.Fd()), store.stateName)
	if err != nil {
		return err
	}
	if previous != nil {
		// Fresh publication keeps its original lock/root witness rather than
		// silently establishing a new anchor baseline after durability effects.
		discovery.lock, discovery.directory = previous.lock, previous.directory
	} else {
		discovery.lock, err = captureDiscoveredStateRecord(store.lockHandle, unix.AT_FDCWD, store.lockPath)
		if err != nil {
			return err
		}
		discovery.directory, err = readDiscoveredStateDirectory(int(store.directoryHandle.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
		if err != nil {
			return err
		}
	}
	observedIdentity := fileIdentity{device: uint64(discovery.state.stat.Dev), inode: discovery.state.stat.Ino}
	if previous != nil && (observedIdentity != store.stateIdentity || !bytes.Equal(discovery.state.raw, previous.projected)) {
		return fmt.Errorf("initial published state differs from original candidate: %w", ErrInvalidRecord)
	}
	store.stateIdentity = observedIdentity
	envelope, err := decodeFileEnvelope(discovery.state.raw)
	if err != nil {
		return err
	}
	original, err := memoryDataFromPayload(*envelope.Payload, envelope.SchemaVersion)
	if err != nil {
		return err
	}
	if err := original.validate(); err != nil {
		return err
	}
	projected := original.clone()
	changed, err := projected.applyRetention(store.retention)
	if err != nil {
		return err
	}
	if err := projected.validate(); err != nil {
		return err
	}
	discovery.projected, err = encodeFileData(projected)
	if err != nil {
		return err
	}
	discovery.schema, discovery.rewrite = envelope.SchemaVersion, changed || envelope.SchemaVersion != currentFileSchemaVersion
	store.data = projected
	if err := store.verifyDiscoveredState(ctx); err != nil {
		return err
	}
	return nil
}

// initializeStartupFileStore preserves explicit fresh initialization semantics
// only after exclusive new-lock acquisition and a final locked state-absence
// check; existing lock history is never reinterpreted as an empty database.
func initializeStartupFileStore(ctx context.Context, path string, policy RetentionPolicy, files filePrimitives) (store *FileStore, resultErr error) {
	store = &FileStore{path: path, directoryPath: filepath.Dir(path), stateName: filepath.Base(path), lockPath: stateLockPath(path), files: files, retention: policy, data: newMemoryData()}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, store.closeFileStoreLocked())
			store = nil
		}
	}()
	if err := ctx.Err(); err != nil {
		return store, err
	}
	if err := ensureStateDirectory(store.directoryPath, files); err != nil {
		return store, err
	}
	var err error
	store.lockHandle, err = acquireStartupStateLock(store.lockPath, true, files)
	if err != nil {
		return store, err
	}
	store.directoryHandle, err = openLockedStateDirectory(store.directoryPath, path, files)
	if err != nil {
		return store, err
	}
	if err := ctx.Err(); err != nil {
		return store, err
	}
	discovery := &fileStoreDiscovery{}
	store.discovery = discovery
	discovery.lock, err = captureDiscoveredStateRecord(store.lockHandle, unix.AT_FDCWD, store.lockPath)
	if err != nil {
		return store, err
	}
	discovery.directory, err = readDiscoveredStateDirectory(int(store.directoryHandle.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return store, err
	}
	encoded, err := encodeFileData(store.data)
	if err != nil {
		return store, err
	}
	discovery.projected = encoded
	if err := syncStartupStateAnchor(ctx, store, func() error { return store.verifyFreshStartupAbsence(ctx) }); err != nil {
		return store, err
	}
	var renamed bool
	store.stateIdentity, renamed, err = replaceStartupStateFile(ctx, store.directoryHandle, store.stateName, path, encoded, files, func() error { return store.verifyFreshStartupAbsence(ctx) }, func() error { return store.verifyDiscoveredStateNative(ctx, false) })
	if err != nil {
		if renamed {
			err = errors.Join(ErrDurabilityUncertain, err)
		}
		return store, err
	}
	if err := store.verifyPublishedStartupState(ctx, encoded); err != nil {
		return store, errors.Join(ErrDurabilityUncertain, err)
	}
	if err := store.captureStartupProjection(ctx); err != nil {
		return store, errors.Join(ErrDurabilityUncertain, err)
	}
	return store, nil
}

// verifyFreshStartupAbsence protects a just-created exclusive lock and its
// original root before every initialization effect; newly appeared state is
// never overwritten or silently accepted as this caller's empty database.
func (s *FileStore) verifyFreshStartupAbsence(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateStateDirectoryTree(s.directoryPath, s.files); err != nil {
		return err
	}
	if err := validatePathMatchesHandle(s.directoryPath, s.directoryHandle, s.files); err != nil {
		return err
	}
	if err := validatePathMatchesHandle(s.lockPath, s.lockHandle, s.files); err != nil {
		return err
	}
	if err := s.verifyDiscoveredStateNative(ctx, false); err != nil {
		return err
	}
	var named unix.Stat_t
	if err := unix.Fstatat(int(s.directoryHandle.Fd()), s.stateName, &named, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("new-lock state absence changed: %w: %v", ErrInvalidRecord, err)
	}
	return ctx.Err()
}

// captureDiscoveredStateRecord reads bounded bytes with positional IO and
// compares held/named native facts, retaining the caller's original descriptor.
func captureDiscoveredStateRecord(file *os.File, parentFD int, name string) (record discoveredStateRecord, resultErr error) {
	record.file = file
	if file == nil {
		return record, ErrInvalidRecord
	}
	fd := int(file.Fd())
	if err := unix.Fstat(fd, &record.stat); err != nil {
		return record, err
	}
	if record.stat.Mode&unix.S_IFMT != unix.S_IFREG || record.stat.Mode&0o7777 != 0o600 || record.stat.Nlink == 0 || record.stat.Ino == 0 || record.stat.Size < 0 || record.stat.Size > MaxEnvelopeBytes {
		return record, ErrInvalidRecord
	}
	var extended unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_INO|unix.STATX_MNT_ID, &extended); err != nil {
		return record, err
	}
	if extended.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_INO|unix.STATX_MNT_ID || extended.Mnt_id == 0 || extended.Ino != record.stat.Ino {
		return record, ErrInvalidRecord
	}
	record.mountID = extended.Mnt_id
	var err error
	record.raw, err = io.ReadAll(io.NewSectionReader(file, 0, MaxEnvelopeBytes+1))
	if err != nil || int64(len(record.raw)) != record.stat.Size {
		return record, errors.Join(ErrInvalidRecord, err)
	}
	if err := verifyDiscoveredStateRecord(record, parentFD, name); err != nil {
		return record, err
	}
	return record, nil
}

// sameDiscoveredStateStat excludes read-induced access time while keeping every
// ordinary immutable-file identity, ownership, size and mutation-sensitive time.
func sameDiscoveredStateStat(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// verifyDiscoveredStateRecord rechecks original full bytes and held/named
// stat/mount facts without callbacks, sync or reopening a replacement as authority.
func verifyDiscoveredStateRecord(record discoveredStateRecord, parentFD int, name string) error {
	if record.file == nil {
		return ErrInvalidRecord
	}
	var held, named unix.Stat_t
	if err := unix.Fstat(int(record.file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(parentFD, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameDiscoveredStateStat(record.stat, held) || !sameDiscoveredStateStat(record.stat, named) {
		return fmt.Errorf("original state/lock inode or metadata changed: %w", ErrInvalidRecord)
	}
	var extended unix.Statx_t
	if err := unix.Statx(parentFD, name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_INO|unix.STATX_MNT_ID, &extended); err != nil {
		return err
	}
	if extended.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_INO|unix.STATX_MNT_ID || extended.Ino != record.stat.Ino || extended.Mnt_id != record.mountID {
		return ErrInvalidRecord
	}
	payload, err := io.ReadAll(io.NewSectionReader(record.file, 0, MaxEnvelopeBytes+1))
	if err != nil || !bytes.Equal(payload, record.raw) {
		return errors.Join(ErrInvalidRecord, err)
	}
	if err := unix.Fstat(int(record.file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(parentFD, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameDiscoveredStateStat(record.stat, held) || !sameDiscoveredStateStat(record.stat, named) {
		return ErrInvalidRecord
	}
	return nil
}

// readDiscoveredStateDirectory obtains matching native inode and mount facts
// for one held or named directory without invoking a FileStore primitive.
func readDiscoveredStateDirectory(fd int, path string, flags int) (discoveredStateDirectory, error) {
	var stat unix.Stat_t
	var err error
	if path == "" {
		err = unix.Fstat(fd, &stat)
	} else {
		err = unix.Fstatat(fd, path, &stat, unix.AT_SYMLINK_NOFOLLOW)
	}
	if err != nil {
		return discoveredStateDirectory{}, err
	}
	var extended unix.Statx_t
	if err := unix.Statx(fd, path, flags, unix.STATX_INO|unix.STATX_MNT_ID, &extended); err != nil {
		return discoveredStateDirectory{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Nlink == 0 || extended.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_INO|unix.STATX_MNT_ID || extended.Mnt_id == 0 || extended.Ino != stat.Ino {
		return discoveredStateDirectory{}, ErrInvalidRecord
	}
	return discoveredStateDirectory{device: uint64(stat.Dev), inode: stat.Ino, mountID: extended.Mnt_id, mode: stat.Mode, uid: stat.Uid, gid: stat.Gid}, nil
}

// verifyDiscoveredState ends every read-only View and pre-effect activation
// check with callback-free original state/lock bytes and directory identity.
func (s *FileStore) verifyDiscoveredState(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidRecord
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.discovery == nil {
		return ErrFileStoreNotActivated
	}
	if err := s.validateFilesystemIdentity(); err != nil {
		return err
	}
	return s.verifyDiscoveredStateNative(ctx, true)
}

// verifyDiscoveredStateNative performs the final original root/lock and,
// before replacement, state checks after all injectable metadata callbacks.
func (s *FileStore) verifyDiscoveredStateNative(ctx context.Context, state bool) error {
	discovery := s.discovery
	if discovery == nil {
		return ErrInvalidRecord
	}
	paths, err := absoluteDirectoryChain(s.directoryPath)
	if err != nil {
		return err
	}
	effective := uint32(os.Geteuid())
	for index, path := range paths {
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			return err
		}
		trustedRootAncestor := index != len(paths)-1 && effective != 0 && stat.Uid == 0
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o022 != 0 || (stat.Uid != effective && !trustedRootAncestor) {
			return ErrInvalidRecord
		}
	}
	for _, entry := range []struct {
		fd    int
		path  string
		flags int
	}{{int(s.directoryHandle.Fd()), "", unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW}, {unix.AT_FDCWD, s.directoryPath, unix.AT_SYMLINK_NOFOLLOW}} {
		identity, err := readDiscoveredStateDirectory(entry.fd, entry.path, entry.flags)
		if err != nil || identity != discovery.directory {
			return errors.Join(ErrInvalidRecord, err)
		}
	}
	if err := verifyDiscoveredStateRecord(discovery.lock, unix.AT_FDCWD, s.lockPath); err != nil {
		return err
	}
	if state {
		if err := verifyDiscoveredStateRecord(discovery.state, int(s.directoryHandle.Fd()), s.stateName); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// ActivateDiscovered opens writes on this same FileStore only after its frozen
// recovery projection is durable and all original handles still match. Any
// failure closes the startup instance; normal active stores get an identity-only
// idempotent check. FileStore contains a mutex and must never be copied by value.
func (s *FileStore) ActivateDiscovered(ctx context.Context) (resultErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, s.closeFileStoreLocked())
		}
	}()
	if ctx == nil {
		return fmt.Errorf("state activation context is nil: %w", ErrInvalidRecord)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.unavailableError(); err != nil {
		return err
	}
	if s.discovery == nil {
		if err := s.validateFilesystemIdentity(); err != nil {
			return err
		}
		return ctx.Err()
	}
	if err := s.verifyDiscoveredState(ctx); err != nil {
		return err
	}
	discovery := s.discovery
	projection, err := encodeFileData(s.data)
	if err != nil || !bytes.Equal(projection, discovery.projected) {
		return errors.Join(ErrInvalidRecord, err)
	}
	if err := syncStartupStateAnchor(ctx, s, func() error { return s.verifyDiscoveredState(ctx) }); err != nil {
		return err
	}
	wanted := discovery.state.raw
	var published bool
	if discovery.rewrite {
		identity, renamed, err := replaceStartupStateFile(ctx, s.directoryHandle, s.stateName, s.path, discovery.projected, s.files, func() error { return s.verifyDiscoveredState(ctx) }, func() error { return s.verifyDiscoveredStateNative(ctx, false) })
		if err != nil {
			if renamed {
				err = errors.Join(ErrDurabilityUncertain, err)
			}
			return err
		}
		s.stateIdentity, published, wanted = identity, true, discovery.projected
	} else {
		if err := s.files.syncFile(discovery.state.file); err != nil {
			return errors.Join(ErrDurabilityUncertain, err)
		}
		if err := s.verifyDiscoveredState(ctx); err != nil {
			return err
		}
		if err := syncOpenStateDirectory(s.directoryHandle, s.files); err != nil {
			return errors.Join(ErrDurabilityUncertain, err)
		}
		if err := s.verifyDiscoveredState(ctx); err != nil {
			return err
		}
	}
	original := discovery.state.file
	discovery.state.file = nil
	if err := closeStartupStateFile(original, s.files); err != nil {
		if published {
			err = errors.Join(ErrDurabilityUncertain, err)
		}
		return err
	}
	if err := s.verifyPublishedStartupState(ctx, wanted); err != nil {
		if published {
			err = errors.Join(ErrDurabilityUncertain, err)
		}
		return err
	}
	s.discovery = nil
	return nil
}

// verifyPublishedStartupState validates the exact original or newly published
// frozen bytes after all prior durability/Close callbacks, then closes its own
// reader before finishing native lock/root and published-file stat fences.
func (s *FileStore) verifyPublishedStartupState(ctx context.Context, wanted []byte) (resultErr error) {
	if err := s.validateFilesystemIdentity(); err != nil {
		return err
	}
	fd, err := unix.Openat(int(s.directoryHandle.Fd()), s.stateName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), s.path)
	record, readErr := captureDiscoveredStateRecord(file, int(s.directoryHandle.Fd()), s.stateName)
	closeErr := closeStartupStateFile(file, s.files)
	if err := errors.Join(readErr, closeErr); err != nil {
		return err
	}
	if !bytes.Equal(record.raw, wanted) || (fileIdentity{device: uint64(record.stat.Dev), inode: record.stat.Ino}) != s.stateIdentity {
		return ErrInvalidRecord
	}
	if err := s.verifyDiscoveredStateNative(ctx, false); err != nil {
		return err
	}
	var named unix.Stat_t
	if err := unix.Fstatat(int(s.directoryHandle.Fd()), s.stateName, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameDiscoveredStateStat(record.stat, named) {
		return ErrInvalidRecord
	}
	var extended unix.Statx_t
	if err := unix.Statx(int(s.directoryHandle.Fd()), s.stateName, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_INO|unix.STATX_MNT_ID, &extended); err != nil {
		return err
	}
	if extended.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_INO|unix.STATX_MNT_ID || extended.Ino != record.stat.Ino || extended.Mnt_id != record.mountID {
		return ErrInvalidRecord
	}
	return ctx.Err()
}

// closeStartupStateFile preserves a primitive's Close error and also releases
// a still-owned os.File after injected failure; it never retries a bare reused FD.
func closeStartupStateFile(file *os.File, files filePrimitives) error {
	if file == nil {
		return nil
	}
	err := files.closeFile(file)
	if file.Fd() != ^uintptr(0) {
		err = errors.Join(err, ErrInvalidRecord, file.Close())
	}
	return err
}

// closeFileStoreLocked consumes state discovery and both daemon locks exactly
// once; callers hold the FileStore mutex or have not yet published the instance.
func (s *FileStore) closeFileStoreLocked() error {
	if s.closed {
		return nil
	}
	s.closed = true
	var stateClose error
	if s.discovery != nil {
		original := s.discovery.state.file
		s.discovery.state.file = nil
		stateClose = closeStartupStateFile(original, s.files)
	}
	directoryHandle, lockHandle := s.directoryHandle, s.lockHandle
	s.directoryHandle, s.lockHandle = nil, nil
	return errors.Join(stateClose, releaseLockedStateDirectory(directoryHandle), releaseStateFileLock(lockHandle))
}
