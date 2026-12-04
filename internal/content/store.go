//go:build linux

package content

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	privateDirectoryMode os.FileMode = 0o700
	privateBlobMode      os.FileMode = 0o600
	stagingNonceBytes                = 16
	copyBufferBytes                  = 128 << 10
)

// fileOperations isolates publication and synchronization failures for deterministic durability tests.
type fileOperations struct {
	syncFile        func(*os.File) error
	syncDirectory   func(*os.File) error
	renameNoReplace func(int, string, int, string) error
	randomBytes     func([]byte) error
	recoveryUnlink  func(*os.File, string) error
	recoveryClose   func(*os.File) error
}

// defaultFileOperations binds content publication to Linux fsync, cryptographic randomness, and renameat2 no-replace.
func defaultFileOperations() fileOperations {
	return fileOperations{
		syncFile:        (*os.File).Sync,
		syncDirectory:   (*os.File).Sync,
		renameNoReplace: renameNoReplace,
		randomBytes:     fillRandomBytes,
		recoveryUnlink:  unlinkRecoveryStaging,
		recoveryClose:   (*os.File).Close,
	}
}

// validate rejects a partially injected filesystem boundary before an operation can create staging data.
func (operations fileOperations) validate() error {
	if operations.syncFile == nil || operations.syncDirectory == nil || operations.renameNoReplace == nil || operations.randomBytes == nil || operations.recoveryUnlink == nil || operations.recoveryClose == nil {
		return errors.New("content file operations are incomplete")
	}
	return nil
}

// FileStore owns immutable blobs below one retained owner-only root descriptor.
// Concurrent Put calls may stream independently; renameat2 selects exactly one publisher.
type FileStore struct {
	gate       sync.RWMutex
	mutations  sync.RWMutex
	root       string
	rootDir    *os.File
	blobDir    *os.File
	stagingDir *os.File
	files      fileOperations
	closed     bool
}

var _ BlobReader = (*FileStore)(nil)
var _ BlobWriter = (*FileStore)(nil)
var _ io.Closer = (*FileStore)(nil)

// NewFileStore validates an existing 0700 root, creates only fixed managed subdirectories,
// and retains directory descriptors so later operations never resolve caller paths.
func NewFileStore(root string) (*FileStore, error) {
	return newFileStore(root, defaultFileOperations())
}

// OpenFileStore opens only the complete existing private layout without mkdir,
// chmod, cleanup or synchronization. It does not confirm directory durability;
// startup callers must retain and synchronize their original layout after the
// global discovery gate while keeping lifecycle changes quiescent.
func OpenFileStore(root string) (*FileStore, error) {
	return newFileStoreWithLayout(root, defaultFileOperations(), false)
}

// newFileStore constructs a store with a fault-injectable publication boundary used only by package tests.
func newFileStore(root string, files fileOperations) (*FileStore, error) {
	return newFileStoreWithLayout(root, files, true)
}

// newFileStoreWithLayout shares validation and descriptor ownership between
// initialization and existing-only opening; only initialization may mkdir/Sync.
func newFileStoreWithLayout(root string, files fileOperations, initialize bool) (_ *FileStore, resultErr error) {
	if err := files.validate(); err != nil {
		return nil, err
	}
	if err := validateRootPath(root); err != nil {
		return nil, err
	}
	rootDir, err := openAbsoluteDirectoryNoSymlink(root)
	if err != nil {
		return nil, fmt.Errorf("%w: open content root: %v", ErrUnsafeRoot, err)
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, rootDir.Close())
		}
	}()
	if _, err := validatePrivateDirectory(rootDir); err != nil {
		return nil, fmt.Errorf("%w: content root: %v", ErrUnsafeRoot, err)
	}
	blobsDir, err := managedDirectory(rootDir, "blobs", files, initialize)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, blobsDir.Close())
		}
	}()
	blobDir, err := managedDirectory(blobsDir, "sha256", files, initialize)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, blobDir.Close())
		}
	}()
	stagingDir, err := managedDirectory(rootDir, "staging", files, initialize)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, stagingDir.Close())
		}
	}()
	if err := blobsDir.Close(); err != nil {
		return nil, fmt.Errorf("close content blobs directory: %w", err)
	}
	store := &FileStore{root: root, rootDir: rootDir, blobDir: blobDir, stagingDir: stagingDir, files: files}
	if err := store.validateLayout(); err != nil {
		return nil, err
	}
	return store, nil
}

// Close releases retained directory descriptors after all currently executing store calls finish; repeated calls are safe.
func (store *FileStore) Close() error {
	if store == nil {
		return nil
	}
	store.gate.Lock()
	defer store.gate.Unlock()
	if store.closed {
		return nil
	}
	store.mutations.Lock()
	defer store.mutations.Unlock()
	store.closed = true
	return errors.Join(store.blobDir.Close(), store.stagingDir.Close(), store.rootDir.Close())
}

// Put streams exactly descriptor.Size bytes into a private staging file, validates SHA-256,
// and atomically publishes without replacing an existing digest.
func (store *FileStore) Put(ctx context.Context, descriptor Descriptor, reader io.Reader) (_ PutResult, resultErr error) {
	if err := validateContext(ctx); err != nil {
		return PutResult{}, err
	}
	if err := descriptor.Validate(); err != nil {
		return PutResult{}, err
	}
	if reader == nil {
		return PutResult{}, errors.New("content reader must not be nil")
	}
	if err := store.beginRead(); err != nil {
		return PutResult{}, err
	}
	defer store.gate.RUnlock()
	store.mutations.RLock()
	defer store.mutations.RUnlock()
	if err := store.validateLayout(); err != nil {
		return PutResult{}, err
	}
	if info, err := store.verifyDescriptorLocked(ctx, descriptor); err == nil {
		if err := store.confirmPublishedDurability(); err != nil {
			return PutResult{}, err
		}
		return PutResult{Info: info, Reused: true}, nil
	} else if !errors.Is(err, ErrNotFound) {
		return PutResult{}, err
	}
	encoded, _ := descriptor.Digest.encoded()
	stagingName, err := store.newStagingName(encoded)
	if err != nil {
		return PutResult{}, err
	}
	staging, err := openExclusiveStagingFile(store.stagingDir, stagingName)
	if err != nil {
		return PutResult{}, err
	}
	stagingPresent := true
	stagingClosed := false
	defer func() {
		if !stagingClosed {
			resultErr = errors.Join(resultErr, staging.Close())
		}
		if stagingPresent {
			resultErr = errors.Join(resultErr, store.removeStaging(stagingName))
		}
	}()
	digest, size, err := streamBlob(ctx, staging, reader, descriptor.Size)
	if err != nil {
		return PutResult{}, err
	}
	if size != descriptor.Size || digest != encoded {
		return PutResult{}, fmt.Errorf("%w: got size=%d sha256=%s, want size=%d sha256=%s", ErrContentMismatch, size, digest, descriptor.Size, encoded)
	}
	if err := ctx.Err(); err != nil {
		return PutResult{}, err
	}
	if err := store.files.syncFile(staging); err != nil {
		return PutResult{}, fmt.Errorf("synchronize staged content: %w", err)
	}
	if err := staging.Close(); err != nil {
		stagingClosed = true
		return PutResult{}, fmt.Errorf("close staged content: %w", err)
	}
	stagingClosed = true
	if err := ctx.Err(); err != nil {
		return PutResult{}, err
	}
	err = store.files.renameNoReplace(int(store.stagingDir.Fd()), stagingName, int(store.blobDir.Fd()), encoded)
	if errors.Is(err, unix.EEXIST) {
		if cleanupErr := store.removeStaging(stagingName); cleanupErr != nil {
			return PutResult{}, cleanupErr
		}
		stagingPresent = false
		info, verifyErr := store.verifyDescriptorLocked(ctx, descriptor)
		if verifyErr != nil {
			return PutResult{}, verifyErr
		}
		if err := store.confirmPublishedDurability(); err != nil {
			return PutResult{}, err
		}
		return PutResult{Info: info, Reused: true}, nil
	}
	if err != nil {
		return PutResult{}, fmt.Errorf("publish content without replacement: %w", err)
	}
	stagingPresent = false
	if err := store.files.syncDirectory(store.blobDir); err != nil {
		return PutResult{}, fmt.Errorf("%w: synchronize published blob directory: %v", ErrDurability, err)
	}
	if err := store.files.syncDirectory(store.stagingDir); err != nil {
		return PutResult{}, fmt.Errorf("%w: synchronize staging rename: %v", ErrDurability, err)
	}
	return PutResult{Info: Info{Digest: descriptor.Digest, Size: descriptor.Size}}, nil
}

// Open returns a read-only descriptor for one securely opened published blob; callers own the returned close operation.
func (store *FileStore) Open(ctx context.Context, digest Digest) (io.ReadCloser, error) {
	if err := validateContext(ctx); err != nil {
		return nil, err
	}
	if err := digest.Validate(); err != nil {
		return nil, err
	}
	if err := store.beginRead(); err != nil {
		return nil, err
	}
	defer store.gate.RUnlock()
	store.mutations.RLock()
	defer store.mutations.RUnlock()
	if err := store.validateLayout(); err != nil {
		return nil, err
	}
	file, _, err := store.openPublished(digest)
	if err != nil {
		return nil, err
	}
	return file, nil
}

// Stat returns the byte size of one securely opened published digest without treating its path as authority.
func (store *FileStore) Stat(ctx context.Context, digest Digest) (Info, error) {
	if err := validateContext(ctx); err != nil {
		return Info{}, err
	}
	if err := digest.Validate(); err != nil {
		return Info{}, err
	}
	if err := store.beginRead(); err != nil {
		return Info{}, err
	}
	defer store.gate.RUnlock()
	store.mutations.RLock()
	defer store.mutations.RUnlock()
	if err := store.validateLayout(); err != nil {
		return Info{}, err
	}
	file, snapshot, err := store.openPublished(digest)
	if err != nil {
		return Info{}, err
	}
	closeErr := file.Close()
	if closeErr != nil {
		return Info{}, fmt.Errorf("close published content after stat: %w", closeErr)
	}
	return Info{Digest: digest, Size: snapshot.size}, nil
}

// Verify securely opens and rehashes a published blob, proving both descriptor size and SHA-256 content.
func (store *FileStore) Verify(ctx context.Context, descriptor Descriptor) (Info, error) {
	if err := validateContext(ctx); err != nil {
		return Info{}, err
	}
	if err := descriptor.Validate(); err != nil {
		return Info{}, err
	}
	if err := store.beginRead(); err != nil {
		return Info{}, err
	}
	defer store.gate.RUnlock()
	store.mutations.RLock()
	defer store.mutations.RUnlock()
	if err := store.validateLayout(); err != nil {
		return Info{}, err
	}
	return store.verifyDescriptorLocked(ctx, descriptor)
}

// Delete rehashes one exact digest immediately before unlink and never performs reference discovery or recursive cleanup.
func (store *FileStore) Delete(ctx context.Context, digest Digest) error {
	if err := validateContext(ctx); err != nil {
		return err
	}
	if err := digest.Validate(); err != nil {
		return err
	}
	if err := store.beginRead(); err != nil {
		return err
	}
	defer store.gate.RUnlock()
	store.mutations.Lock()
	defer store.mutations.Unlock()
	if err := store.validateLayout(); err != nil {
		return err
	}
	file, before, err := store.openPublished(digest)
	if err != nil {
		return err
	}
	encoded, _ := digest.encoded()
	if _, err := verifyOpenedDigest(ctx, file, digest, nil); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := validatePathStillNames(store.blobDir, encoded, before); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close verified content before delete: %w", err)
	}
	if err := unix.Unlinkat(int(store.blobDir.Fd()), encoded, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ErrNotFound
		}
		return fmt.Errorf("delete verified content: %w", err)
	}
	if err := store.files.syncDirectory(store.blobDir); err != nil {
		return fmt.Errorf("%w: synchronize content deletion: %v", ErrDurability, err)
	}
	return nil
}

// Recover discovers the complete original blob/staging inventory before any
// cleanup. Unknown entries block every unlink; partial failures retain actual
// removal counts and close only the temporary discovery's own descriptors.
func (store *FileStore) Recover(ctx context.Context) (report RecoveryReport, resultErr error) {
	discovery, err := store.Discover(ctx)
	if err != nil {
		return report, err
	}
	defer func() { resultErr = errors.Join(resultErr, discovery.Close()) }()
	return discovery.Recover(ctx)
}

// beginRead holds the close gate for one complete operation and rejects nil or closed stores.
func (store *FileStore) beginRead() error {
	if store == nil {
		return ErrClosed
	}
	store.gate.RLock()
	if store.closed {
		store.gate.RUnlock()
		return ErrClosed
	}
	return nil
}

// validateLayout proves retained descriptors and configured paths still name the original private directory hierarchy.
func (store *FileStore) validateLayout() error {
	rootSnapshot, err := validatePrivateDirectory(store.rootDir)
	if err != nil {
		return fmt.Errorf("%w: retained root: %v", ErrUnsafeRoot, err)
	}
	if _, err := validatePrivateDirectory(store.blobDir); err != nil {
		return fmt.Errorf("%w: retained blob directory: %v", ErrUnsafeRoot, err)
	}
	if _, err := validatePrivateDirectory(store.stagingDir); err != nil {
		return fmt.Errorf("%w: retained staging directory: %v", ErrUnsafeRoot, err)
	}
	if err := validateManagedDirectory(store.rootDir, "blobs"); err != nil {
		return err
	}
	freshRoot, err := openAbsoluteDirectoryNoSymlink(store.root)
	if err != nil {
		return fmt.Errorf("%w: reopen content root: %v", ErrUnsafeRoot, err)
	}
	freshRootSnapshot, validateErr := validatePrivateDirectory(freshRoot)
	closeErr := freshRoot.Close()
	if validateErr != nil || closeErr != nil {
		return errors.Join(fmt.Errorf("%w: revalidate content root: %v", ErrUnsafeRoot, validateErr), closeErr)
	}
	if !rootSnapshot.sameObject(freshRootSnapshot) {
		return fmt.Errorf("%w: configured root identity changed", ErrUnsafeRoot)
	}
	if err := validateManagedBinding(store.rootDir, "blobs/sha256", store.blobDir); err != nil {
		return err
	}
	return validateManagedBinding(store.rootDir, "staging", store.stagingDir)
}

// verifyDescriptorLocked rehashes an already published descriptor while the caller holds both store read locks.
func (store *FileStore) verifyDescriptorLocked(ctx context.Context, descriptor Descriptor) (Info, error) {
	file, snapshot, err := store.openPublished(descriptor.Digest)
	if err != nil {
		return Info{}, err
	}
	info, verifyErr := verifyOpenedDigest(ctx, file, descriptor.Digest, &descriptor.Size)
	var bindingErr error
	if verifyErr == nil {
		encoded, _ := descriptor.Digest.encoded()
		bindingErr = validatePathStillNames(store.blobDir, encoded, snapshot)
	}
	closeErr := file.Close()
	if verifyErr != nil || bindingErr != nil || closeErr != nil {
		return Info{}, errors.Join(verifyErr, bindingErr, closeErr)
	}
	return info, nil
}

// openPublished opens the digest-derived final component with O_NOFOLLOW and proves its owner-only regular-file identity.
func (store *FileStore) openPublished(digest Digest) (*os.File, fileSnapshot, error) {
	encoded, err := digest.encoded()
	if err != nil {
		return nil, fileSnapshot{}, err
	}
	descriptor, err := unix.Openat(int(store.blobDir.Fd()), encoded, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fileSnapshot{}, ErrNotFound
		}
		return nil, fileSnapshot{}, fmt.Errorf("%w: open published digest: %v", ErrInvalidBlob, err)
	}
	file := os.NewFile(uintptr(descriptor), encoded)
	snapshot, err := inspectOwnedRegular(file, privateBlobMode)
	if err != nil {
		return nil, fileSnapshot{}, errors.Join(fmt.Errorf("%w: %v", ErrInvalidBlob, err), file.Close())
	}
	if err := validatePathStillNames(store.blobDir, encoded, snapshot); err != nil {
		return nil, fileSnapshot{}, errors.Join(err, file.Close())
	}
	return file, snapshot, nil
}

// newStagingName creates one exact-rule name containing the destination digest and an unpredictable collision-resistant nonce.
func (store *FileStore) newStagingName(encodedDigest string) (string, error) {
	nonce := make([]byte, stagingNonceBytes)
	if err := store.files.randomBytes(nonce); err != nil {
		return "", fmt.Errorf("create content staging identity: %w", err)
	}
	return "put-" + encodedDigest + "-" + hex.EncodeToString(nonce) + ".tmp", nil
}

// removeStaging unlinks one exact staging name and synchronizes its directory; absence is an idempotent success.
func (store *FileStore) removeStaging(name string) error {
	if !validStagingName(name) {
		return errors.New("refusing to remove content outside the staging naming rule")
	}
	err := unix.Unlinkat(int(store.stagingDir.Fd()), name, 0)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove staged content: %w", err)
	}
	if err == nil {
		if syncErr := store.files.syncDirectory(store.stagingDir); syncErr != nil {
			return fmt.Errorf("%w: synchronize staged-content cleanup: %v", ErrDurability, syncErr)
		}
	}
	return nil
}

// confirmPublishedDurability synchronizes both sides of a prior no-replace rename so an exact retry can close an uncertain commit window.
func (store *FileStore) confirmPublishedDurability() error {
	if err := store.files.syncDirectory(store.blobDir); err != nil {
		return fmt.Errorf("%w: confirm published blob directory: %v", ErrDurability, err)
	}
	if err := store.files.syncDirectory(store.stagingDir); err != nil {
		return fmt.Errorf("%w: confirm staging rename: %v", ErrDurability, err)
	}
	return nil
}

// validateRootPath rejects empty, relative, root, noncanonical, or NUL-containing managed roots before opening them.
func validateRootPath(root string) error {
	if root == "" || strings.ContainsRune(root, '\x00') || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == string(filepath.Separator) {
		return fmt.Errorf("%w: root must be a clean absolute non-root path", ErrUnsafeRoot)
	}
	return nil
}

// openAbsoluteDirectoryNoSymlink resolves every root component beneath slash with openat2 and refuses symbolic or magic links.
func openAbsoluteDirectoryNoSymlink(path string) (*os.File, error) {
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(rootFD)
	relative := strings.TrimPrefix(path, string(filepath.Separator))
	return openDirectoryBeneathFD(rootFD, relative)
}

// openDirectoryBeneath opens one canonical relative directory without following symlinks or escaping its parent descriptor.
func openDirectoryBeneath(parentFD int, relative string) (*os.File, error) {
	return openDirectoryBeneathFD(parentFD, relative)
}

// openDirectoryBeneathFD performs the openat2 call shared by retained os.File and raw root descriptors.
func openDirectoryBeneathFD(parentFD int, relative string) (*os.File, error) {
	if relative == "" || filepath.IsAbs(relative) || filepath.Clean(relative) != relative || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("unsafe relative directory %q", relative)
	}
	descriptor, err := unix.Openat2(parentFD, relative, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(descriptor), relative), nil
}

// ensureManagedDirectory creates or reopens one fixed 0700 child, validates it,
// and synchronizes its parent even after EEXIST so a retry closes an uncertain
// prior mkdir durability window.
func ensureManagedDirectory(parent *os.File, name string, files fileOperations) (*os.File, error) {
	return managedDirectory(parent, name, files, true)
}

// managedDirectory opens and validates one fixed child. Initialization also
// creates it if absent and confirms its parent even after an earlier mkdir.
func managedDirectory(parent *os.File, name string, files fileOperations, initialize bool) (*os.File, error) {
	if initialize {
		err := unix.Mkdirat(int(parent.Fd()), name, uint32(privateDirectoryMode.Perm()))
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("create managed content directory %q: %w", name, err)
		}
	}
	directory, err := openDirectoryBeneath(int(parent.Fd()), name)
	if err != nil {
		return nil, fmt.Errorf("%w: open managed content directory %q: %v", ErrUnsafeRoot, name, err)
	}
	if _, err := validatePrivateDirectory(directory); err != nil {
		return nil, errors.Join(fmt.Errorf("%w: managed directory %q: %v", ErrUnsafeRoot, name, err), directory.Close())
	}
	if initialize {
		if err := files.syncDirectory(parent); err != nil {
			return nil, errors.Join(fmt.Errorf("%w: synchronize managed directory %q: %v", ErrDurability, name, err), directory.Close())
		}
	}
	return directory, nil
}

// validateManagedBinding proves a retained directory is still reachable at its fixed relative path under the retained root.
func validateManagedBinding(root *os.File, relative string, retained *os.File) error {
	fresh, err := openDirectoryBeneath(int(root.Fd()), relative)
	if err != nil {
		return fmt.Errorf("%w: reopen managed directory %q: %v", ErrUnsafeRoot, relative, err)
	}
	freshSnapshot, freshErr := validatePrivateDirectory(fresh)
	closeErr := fresh.Close()
	retainedSnapshot, retainedErr := validatePrivateDirectory(retained)
	if freshErr != nil || retainedErr != nil || closeErr != nil {
		return errors.Join(fmt.Errorf("%w: validate managed directory %q: %v", ErrUnsafeRoot, relative, errors.Join(freshErr, retainedErr)), closeErr)
	}
	if !freshSnapshot.sameObject(retainedSnapshot) {
		return fmt.Errorf("%w: managed directory %q identity changed", ErrUnsafeRoot, relative)
	}
	return nil
}

// validateManagedDirectory proves a fixed intermediate directory remains owner-only before traversing it.
func validateManagedDirectory(root *os.File, relative string) error {
	directory, err := openDirectoryBeneath(int(root.Fd()), relative)
	if err != nil {
		return fmt.Errorf("%w: reopen managed directory %q: %v", ErrUnsafeRoot, relative, err)
	}
	_, validateErr := validatePrivateDirectory(directory)
	closeErr := directory.Close()
	if validateErr != nil || closeErr != nil {
		return errors.Join(fmt.Errorf("%w: validate managed directory %q: %v", ErrUnsafeRoot, relative, validateErr), closeErr)
	}
	return nil
}

// fileSnapshot captures the identity and mutation-sensitive facts needed across validation and hashing.
type fileSnapshot struct {
	device      uint64
	inode       uint64
	size        int64
	mode        uint32
	uid         uint32
	links       uint64
	modifiedSec int64
	modifiedNS  int64
	changedSec  int64
	changedNS   int64
}

// equal reports whether two observations name the same unchanged filesystem object.
func (snapshot fileSnapshot) equal(other fileSnapshot) bool {
	return snapshot == other
}

// sameObject compares stable directory identity while allowing concurrent child-entry metadata changes.
func (snapshot fileSnapshot) sameObject(other fileSnapshot) bool {
	return snapshot.device == other.device && snapshot.inode == other.inode && snapshot.mode == other.mode && snapshot.uid == other.uid
}

// snapshotFromStat converts Linux stat evidence into a comparable owner and mutation identity.
func snapshotFromStat(stat unix.Stat_t) fileSnapshot {
	return fileSnapshot{
		device: uint64(stat.Dev), inode: stat.Ino, size: stat.Size, mode: stat.Mode, uid: stat.Uid, links: stat.Nlink,
		modifiedSec: stat.Mtim.Sec, modifiedNS: stat.Mtim.Nsec, changedSec: stat.Ctim.Sec, changedNS: stat.Ctim.Nsec,
	}
}

// validatePrivateDirectory requires an exact 0700 real directory owned by the effective daemon uid.
func validatePrivateDirectory(directory *os.File) (fileSnapshot, error) {
	var stat unix.Stat_t
	if directory == nil {
		return fileSnapshot{}, errors.New("directory descriptor is nil")
	}
	if err := unix.Fstat(int(directory.Fd()), &stat); err != nil {
		return fileSnapshot{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fileSnapshot{}, errors.New("path is not a directory")
	}
	if os.FileMode(stat.Mode).Perm() != privateDirectoryMode || stat.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0 {
		return fileSnapshot{}, fmt.Errorf("directory mode must be exactly %04o", privateDirectoryMode)
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fileSnapshot{}, fmt.Errorf("directory uid %d differs from daemon uid %d", stat.Uid, os.Geteuid())
	}
	return snapshotFromStat(stat), nil
}

// inspectOwnedRegular validates one opened 0600, single-link regular file owned by the effective daemon uid.
func inspectOwnedRegular(file *os.File, expectedMode os.FileMode) (fileSnapshot, error) {
	var stat unix.Stat_t
	if file == nil {
		return fileSnapshot{}, errors.New("file descriptor is nil")
	}
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return fileSnapshot{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return fileSnapshot{}, errors.New("entry is not a regular file")
	}
	if os.FileMode(stat.Mode).Perm() != expectedMode || stat.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0 {
		return fileSnapshot{}, fmt.Errorf("regular-file mode must be exactly %04o", expectedMode)
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fileSnapshot{}, fmt.Errorf("regular-file uid %d differs from daemon uid %d", stat.Uid, os.Geteuid())
	}
	if stat.Nlink != 1 {
		return fileSnapshot{}, fmt.Errorf("regular file must have one link, found %d", stat.Nlink)
	}
	return snapshotFromStat(stat), nil
}

// inspectOwnedRegularAt opens one staging entry without following its final component and validates private ownership.
func inspectOwnedRegularAt(directory *os.File, name string, expectedMode os.FileMode) (fileSnapshot, error) {
	descriptor, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fileSnapshot{}, err
	}
	file := os.NewFile(uintptr(descriptor), name)
	snapshot, inspectErr := inspectOwnedRegular(file, expectedMode)
	closeErr := file.Close()
	return snapshot, errors.Join(inspectErr, closeErr)
}

// validatePathStillNames compares a no-follow path observation with an already opened file before mutation.
func validatePathStillNames(directory *os.File, name string, expected fileSnapshot) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(int(directory.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ErrNotFound
		}
		return fmt.Errorf("%w: re-inspect content path: %v", ErrInvalidBlob, err)
	}
	current := snapshotFromStat(stat)
	if !current.equal(expected) {
		return fmt.Errorf("%w: content path changed during verification", ErrInvalidBlob)
	}
	return nil
}

// openExclusiveStagingFile creates one 0600 no-follow regular file beneath the retained staging descriptor.
func openExclusiveStagingFile(directory *os.File, name string) (*os.File, error) {
	descriptor, err := unix.Openat(int(directory.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(privateBlobMode.Perm()))
	if err != nil {
		return nil, fmt.Errorf("create content staging file: %w", err)
	}
	file := os.NewFile(uintptr(descriptor), name)
	if _, err := inspectOwnedRegular(file, privateBlobMode); err != nil {
		return nil, errors.Join(fmt.Errorf("validate content staging file: %w", err), file.Close())
	}
	return file, nil
}

// streamBlob copies a bounded exact-size stream while hashing and observing context cancellation between reads.
func streamBlob(ctx context.Context, destination *os.File, source io.Reader, expectedSize int64) (string, int64, error) {
	hasher := sha256.New()
	buffer := make([]byte, copyBufferBytes)
	var total int64
	emptyReads := 0
	for {
		if err := ctx.Err(); err != nil {
			return "", total, err
		}
		count, readErr := source.Read(buffer)
		if count < 0 || count > len(buffer) {
			return "", total, fmt.Errorf("content reader returned invalid byte count %d", count)
		}
		if err := ctx.Err(); err != nil {
			return "", total, err
		}
		if count > 0 {
			emptyReads = 0
			if int64(count) > expectedSize-total {
				return "", total + int64(count), fmt.Errorf("%w: stream exceeds expected size %d", ErrContentMismatch, expectedSize)
			}
			if err := writeAndHash(destination, hasher, buffer[:count]); err != nil {
				return "", total, err
			}
			total += int64(count)
		} else if readErr == nil {
			emptyReads++
			if emptyReads >= 100 {
				return "", total, io.ErrNoProgress
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "", total, fmt.Errorf("read content stream: %w", readErr)
		}
	}
	return hex.EncodeToString(hasher.Sum(nil)), total, nil
}

// writeAndHash commits each complete chunk to staging and updates its SHA-256 only after the write succeeds.
func writeAndHash(destination *os.File, hasher hash.Hash, payload []byte) error {
	written := 0
	for written < len(payload) {
		count, err := destination.Write(payload[written:])
		if count > 0 {
			if _, hashErr := hasher.Write(payload[written : written+count]); hashErr != nil {
				return hashErr
			}
			written += count
		}
		if err != nil {
			return fmt.Errorf("write staged content: %w", err)
		}
		if count == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// verifyOpenedDigest hashes one stable opened file, checks an optional expected size, and detects concurrent mutation.
func verifyOpenedDigest(ctx context.Context, file *os.File, digest Digest, expectedSize *int64) (Info, error) {
	before, err := inspectOwnedRegular(file, privateBlobMode)
	if err != nil {
		return Info{}, fmt.Errorf("%w: %v", ErrInvalidBlob, err)
	}
	if expectedSize != nil && before.size != *expectedSize {
		return Info{}, fmt.Errorf("%w: published size=%d want=%d", ErrContentMismatch, before.size, *expectedSize)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return Info{}, fmt.Errorf("seek published content: %w", err)
	}
	hasher := sha256.New()
	buffer := make([]byte, copyBufferBytes)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return Info{}, err
		}
		count, readErr := file.Read(buffer)
		if err := ctx.Err(); err != nil {
			return Info{}, err
		}
		if count > 0 {
			_, _ = hasher.Write(buffer[:count])
			total += int64(count)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return Info{}, fmt.Errorf("read published content: %w", readErr)
		}
	}
	after, err := inspectOwnedRegular(file, privateBlobMode)
	if err != nil {
		return Info{}, fmt.Errorf("%w: %v", ErrInvalidBlob, err)
	}
	if !before.equal(after) || total != after.size {
		return Info{}, fmt.Errorf("%w: published content changed during verification", ErrInvalidBlob)
	}
	encoded, _ := digest.encoded()
	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != encoded {
		return Info{}, fmt.Errorf("%w: published sha256=%s want=%s", ErrContentMismatch, actual, encoded)
	}
	return Info{Digest: digest, Size: total}, nil
}

// validStagingName recognizes only put-<digest-hex>-<128-bit-nonce>.tmp names generated by this package.
func validStagingName(name string) bool {
	const prefix = "put-"
	const suffix = ".tmp"
	const digestLength = 64
	const nonceLength = stagingNonceBytes * 2
	wantLength := len(prefix) + digestLength + 1 + nonceLength + len(suffix)
	if len(name) != wantLength || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return false
	}
	digestStart := len(prefix)
	digestEnd := digestStart + digestLength
	nonceStart := digestEnd + 1
	nonceEnd := nonceStart + nonceLength
	return name[digestEnd] == '-' && isLowerHex(name[digestStart:digestEnd]) && isLowerHex(name[nonceStart:nonceEnd])
}

// reopenDirectory obtains an independent read offset for directory enumeration without resolving a host path.
func reopenDirectory(directory *os.File) (*os.File, error) {
	descriptor, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("reopen managed content directory: %w", err)
	}
	return os.NewFile(uintptr(descriptor), directory.Name()), nil
}

// renameNoReplace atomically publishes one staging name only when the digest path does not already exist.
func renameNoReplace(oldDirectory int, oldName string, newDirectory int, newName string) error {
	return unix.Renameat2(oldDirectory, oldName, newDirectory, newName, unix.RENAME_NOREPLACE)
}

// fillRandomBytes obtains an unpredictable staging nonce and rejects partial entropy reads.
func fillRandomBytes(destination []byte) error {
	_, err := io.ReadFull(cryptorand.Reader, destination)
	return err
}

// validateContext rejects nil or canceled operation contexts before filesystem access.
func validateContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("content operation context must not be nil")
	}
	return ctx.Err()
}

// ownerUIDFromFileInfo documents the Linux ownership extraction expected by tests that construct unsafe filesystem entries.
func ownerUIDFromFileInfo(info os.FileInfo) (uint32, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("Linux ownership metadata is unavailable")
	}
	return stat.Uid, nil
}
