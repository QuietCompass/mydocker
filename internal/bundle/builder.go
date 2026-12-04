//go:build linux

package bundle

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
)

const (
	privateDirectoryMode   os.FileMode = 0o700
	privateBundleMode      os.FileMode = 0o600
	maximumBundleBytes                 = 1 << 20
	maximumRecoveryEntries             = 65536
	stagingNonceBytes                  = 16
	bundleFileName                     = "bundle.json"
	publishedDirectoryName             = "published"
	stagingDirectoryName               = "staging"
	stagingDirectorySuffix             = ".tmp"
	stagingOwnershipSuffix             = ".owner"
)

// fileOperations isolates the atomic publication and durability boundaries so
// package tests can inject deterministic failures without privileged actions,
// including late errors while closing actual temporary read descriptors.
type fileOperations struct {
	syncFile        func(*os.File) error
	syncDirectory   func(*os.File) error
	renameNoReplace func(int, string, int, string) error
	randomBytes     func([]byte) error
	writeAll        func(*os.File, []byte) error
	closeRead       func(*os.File) error
}

// defaultFileOperations binds production publication to Linux no-replace
// rename, cryptographic staging names, complete writes, fsync and actual Close.
func defaultFileOperations() fileOperations {
	return fileOperations{
		syncFile:        (*os.File).Sync,
		syncDirectory:   (*os.File).Sync,
		renameNoReplace: renameNoReplace,
		randomBytes:     fillRandomBytes,
		writeAll:        writeAll,
		closeRead:       (*os.File).Close,
	}
}

// validate rejects a partially injected filesystem boundary before it can mutate storage.
func (operations fileOperations) validate() error {
	if operations.syncFile == nil || operations.syncDirectory == nil || operations.renameNoReplace == nil || operations.randomBytes == nil || operations.writeAll == nil || operations.closeRead == nil {
		return errors.New("bundle file operations are incomplete")
	}
	return nil
}

// fileSnapshot captures stable directory identity and ownership used to prove
// that retained descriptors remain bound to configured paths.
type fileSnapshot struct {
	Device uint64
	Inode  uint64
	Mode   uint32
	UID    uint32
}

// ownedStaging retains both halves of one staging transaction. The sibling
// marker is made durable before a directory can be created or renamed into
// place, so its exact name is persistent owner and build/remove phase proof.
type ownedStaging struct {
	kind              string
	key               string
	name              string
	markerName        string
	directory         *os.File
	directoryIdentity fileSnapshot
	marker            *os.File
	markerIdentity    fileSnapshot
}

// sameObject reports whether two observations prove the same directory and security policy.
func (snapshot fileSnapshot) sameObject(other fileSnapshot) bool {
	return snapshot == other
}

// Builder owns per-Attempt realized bundle directories below retained private
// directory descriptors. Calls are serialized with Close and recovery.
type Builder struct {
	mu           sync.Mutex
	root         string
	rootDir      *os.File
	publishedDir *os.File
	stagingDir   *os.File
	rootIdentity fileSnapshot
	files        fileOperations
	closed       bool
}

// NewBuilder validates an existing exact-0700, current-euid-owned root and
// creates only the fixed published and staging subdirectories.
func NewBuilder(root string) (*Builder, error) {
	return newBuilder(root, defaultFileOperations())
}

// OpenBuilder opens an existing private root, published and staging directories
// without creation, synchronization, permission changes or cleanup. Startup callers
// keep the returned builder quiescent until their complete recovery graph has passed.
func OpenBuilder(root string) (*Builder, error) {
	return openBuilder(root, defaultFileOperations(), false)
}

// newBuilder preserves initialization with fault-injectable publication and
// synchronization operations for package tests.
func newBuilder(root string, files fileOperations) (*Builder, error) {
	return openBuilder(root, files, true)
}

// openBuilder shares constructor validation and closes every owned FD on error;
// only explicit initialization may create or synchronize fixed child directories.
func openBuilder(root string, files fileOperations, initialize bool) (_ *Builder, resultErr error) {
	if err := files.validate(); err != nil {
		return nil, err
	}
	if err := validateRootPath(root); err != nil {
		return nil, err
	}
	rootDir, err := openAbsoluteDirectoryNoSymlink(root)
	if err != nil {
		return nil, fmt.Errorf("%w: open root: %v", ErrUnsafeRoot, err)
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, rootDir.Close())
		}
	}()
	rootIdentity, err := validatePrivateDirectory(rootDir)
	if err != nil {
		return nil, fmt.Errorf("%w: root: %v", ErrUnsafeRoot, err)
	}
	openChild := func(name string) (*os.File, error) {
		if initialize {
			return ensureManagedDirectory(rootDir, name, files)
		}
		return openManagedDirectory(rootDir, name)
	}
	publishedDir, err := openChild(publishedDirectoryName)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, publishedDir.Close())
		}
	}()
	stagingDir, err := openChild(stagingDirectoryName)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, stagingDir.Close())
		}
	}()
	builder := &Builder{
		root: root, rootDir: rootDir, publishedDir: publishedDir, stagingDir: stagingDir,
		rootIdentity: rootIdentity, files: files,
	}
	if err := builder.validateLayoutLocked(); err != nil {
		return nil, err
	}
	return builder, nil
}

// Close releases retained descriptors after all earlier calls finish; repeated calls are safe.
func (builder *Builder) Close() error {
	if builder == nil {
		return nil
	}
	builder.mu.Lock()
	defer builder.mu.Unlock()
	if builder.closed {
		return nil
	}
	builder.closed = true
	return errors.Join(builder.publishedDir.Close(), builder.stagingDir.Close(), builder.rootDir.Close())
}

// Build validates live managed-rootfs containment, writes one private staging
// bundle, synchronizes it, and atomically publishes with no replacement.
// Exact retries verify and reuse the existing bundle; changed input conflicts.
func (builder *Builder) Build(ctx context.Context, input Input) (_ BuildResult, resultErr error) {
	if err := contextError(ctx); err != nil {
		return BuildResult{}, err
	}
	expected, err := bundleFromInput(input)
	if err != nil {
		return BuildResult{}, err
	}
	builder.mu.Lock()
	defer builder.mu.Unlock()
	if err := builder.validateLayoutLocked(); err != nil {
		return BuildResult{}, err
	}
	if err := validateLiveRootFS(input.RootFS, builder.files.closeRead); err != nil {
		return BuildResult{}, err
	}
	if existing, err := builder.getLocked(ctx, input.AttemptID); err == nil {
		if err := builder.confirmPublicationLocked(); err != nil {
			return BuildResult{}, err
		}
		if !bundlesEqual(existing, expected) {
			return BuildResult{}, ErrConflict
		}
		return BuildResult{Bundle: cloneBundle(existing), Reused: true}, nil
	} else if !errors.Is(err, ErrNotFound) {
		return BuildResult{}, err
	}
	payload, err := json.Marshal(expected)
	if err != nil {
		return BuildResult{}, err
	}
	payload = append(payload, '\n')
	key := attemptKey(input.AttemptID)
	staging, err := builder.createStagingLocked("build", key)
	if err != nil {
		return BuildResult{}, err
	}
	cleanupBeforePublication := true
	defer func() {
		if staging == nil {
			return
		}
		if cleanupBeforePublication {
			resultErr = errors.Join(resultErr, builder.removeOwnedStagingLocked(staging))
			return
		}
		resultErr = errors.Join(resultErr, closeOwnedStaging(staging))
	}()
	fileDescriptor, err := unix.Openat(int(staging.directory.Fd()), bundleFileName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(privateBundleMode.Perm()))
	if err != nil {
		return BuildResult{}, fmt.Errorf("create staged bundle: %w", err)
	}
	file := os.NewFile(uintptr(fileDescriptor), bundleFileName)
	if err := builder.files.writeAll(file, payload); err != nil {
		return BuildResult{}, errors.Join(fmt.Errorf("write staged bundle: %w", err), file.Close())
	}
	if err := builder.files.syncFile(file); err != nil {
		return BuildResult{}, errors.Join(ErrDurability, fmt.Errorf("synchronize staged bundle: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return BuildResult{}, fmt.Errorf("close staged bundle: %w", err)
	}
	if err := builder.files.syncDirectory(staging.directory); err != nil {
		return BuildResult{}, errors.Join(ErrDurability, fmt.Errorf("synchronize staging contents: %w", err))
	}
	err = builder.files.renameNoReplace(int(builder.stagingDir.Fd()), staging.name, int(builder.publishedDir.Fd()), key)
	if errors.Is(err, unix.EEXIST) {
		if cleanupErr := builder.removeOwnedStagingLocked(staging); cleanupErr != nil {
			return BuildResult{}, cleanupErr
		}
		staging = nil
		existing, getErr := builder.getLocked(ctx, input.AttemptID)
		if getErr != nil {
			return BuildResult{}, getErr
		}
		if confirmErr := builder.confirmPublicationLocked(); confirmErr != nil {
			return BuildResult{}, confirmErr
		}
		if !bundlesEqual(existing, expected) {
			return BuildResult{}, ErrConflict
		}
		return BuildResult{Bundle: cloneBundle(existing), Reused: true}, nil
	}
	if err != nil {
		return BuildResult{}, fmt.Errorf("publish bundle: %w", err)
	}
	cleanupBeforePublication = false
	if err := staging.directory.Close(); err != nil {
		staging.directory = nil
		return BuildResult{}, fmt.Errorf("close published staging descriptor: %w", err)
	}
	staging.directory = nil
	if err := builder.confirmPublicationLocked(); err != nil {
		return BuildResult{}, err
	}
	if err := builder.removeOwnershipMarkerLocked(staging.markerName, staging.marker, staging.markerIdentity); err != nil {
		staging.marker = nil
		return BuildResult{}, err
	}
	staging.marker = nil
	staging = nil
	return BuildResult{Bundle: cloneBundle(expected)}, nil
}

// Get returns one checksum- and owner-verified published bundle without using
// a caller-provided path as authority.
func (builder *Builder) Get(ctx context.Context, attemptID domain.AttemptID) (Bundle, error) {
	if err := contextError(ctx); err != nil {
		return Bundle{}, err
	}
	if err := attemptID.Validate(); err != nil {
		return Bundle{}, err
	}
	builder.mu.Lock()
	defer builder.mu.Unlock()
	if err := builder.validateLayoutLocked(); err != nil {
		return Bundle{}, err
	}
	bundle, err := builder.getLocked(ctx, attemptID)
	return cloneBundle(bundle), err
}

// Remove atomically withdraws one exact owner bundle only after explicit
// runtime-not-using evidence. Absence is idempotent, but the precondition is
// still required so callers cannot accidentally bypass the coordination rule.
func (builder *Builder) Remove(ctx context.Context, attemptID domain.AttemptID, precondition RuntimeUsePrecondition) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	if err := attemptID.Validate(); err != nil {
		return err
	}
	if !precondition.NotInUse || !validSHA256Digest(precondition.EvidenceSHA256) {
		return ErrBusy
	}
	builder.mu.Lock()
	defer builder.mu.Unlock()
	if err := builder.validateLayoutLocked(); err != nil {
		return err
	}
	key := attemptKey(attemptID)
	ownedDirectory, err := openDirectoryBeneath(int(builder.publishedDir.Fd()), key)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: open bundle for removal: %v", ErrCorrupt, err)
	}
	ownedIdentity, err := validatePrivateDirectory(ownedDirectory)
	if err != nil {
		return errors.Join(fmt.Errorf("%w: removal owner directory: %v", ErrCorrupt, err), ownedDirectory.Close())
	}
	ownedBundle, err := readBundleDirectory(ownedDirectory, builder.files.closeRead)
	if err != nil || ownedBundle.Owner.AttemptID != attemptID {
		return errors.Join(fmt.Errorf("%w: removal owner: %v", ErrCorrupt, err), ownedDirectory.Close())
	}
	if precondition.EvidenceSHA256 != ownedBundle.ChecksumSHA256 {
		return errors.Join(ErrBusy, errors.New("runtime-use evidence does not identify the published bundle"), ownedDirectory.Close())
	}
	staging, err := builder.createStagingOwnershipLocked("remove", key)
	if err != nil {
		return errors.Join(err, ownedDirectory.Close())
	}
	cleanupBeforeWithdrawal := true
	defer func() {
		if staging == nil {
			return
		}
		if cleanupBeforeWithdrawal {
			resultErr = errors.Join(resultErr, builder.removeOwnedStagingLocked(staging))
			return
		}
		resultErr = errors.Join(resultErr, closeOwnedStaging(staging))
	}()
	if err := builder.files.renameNoReplace(int(builder.publishedDir.Fd()), key, int(builder.stagingDir.Fd()), staging.name); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ownedDirectory.Close()
		}
		return errors.Join(fmt.Errorf("withdraw bundle before removal: %w", err), ownedDirectory.Close())
	}
	cleanupBeforeWithdrawal = false
	staging.directory = ownedDirectory
	staging.directoryIdentity = ownedIdentity
	if err := builder.confirmPublicationLocked(); err != nil {
		return err
	}
	stageDir, err := openDirectoryBeneath(int(builder.stagingDir.Fd()), staging.name)
	if err != nil {
		return fmt.Errorf("%w: reopen withdrawn bundle: %v", ErrCorrupt, err)
	}
	stageIdentity, err := validatePrivateDirectory(stageDir)
	if err != nil || !stageIdentity.sameObject(ownedIdentity) {
		return errors.Join(fmt.Errorf("%w: withdrawn bundle directory identity changed: %v", ErrCorrupt, err), stageDir.Close())
	}
	staged, err := readBundleDirectory(stageDir, builder.files.closeRead)
	if err != nil || staged.Owner.AttemptID != attemptID {
		return errors.Join(fmt.Errorf("%w: withdrawn bundle owner: %v", ErrCorrupt, err), stageDir.Close())
	}
	if err := stageDir.Close(); err != nil {
		return err
	}
	if err := builder.removeOwnedStagingLocked(staging); err != nil {
		return err
	}
	staging = nil
	return nil
}

// getLocked resolves one Attempt through its derived key while the Builder mutex is held.
func (builder *Builder) getLocked(ctx context.Context, attemptID domain.AttemptID) (Bundle, error) {
	if err := ctx.Err(); err != nil {
		return Bundle{}, err
	}
	bundle, err := builder.getByKeyLocked(attemptKey(attemptID))
	if err != nil {
		return Bundle{}, err
	}
	if bundle.Owner.AttemptID != attemptID {
		return Bundle{}, fmt.Errorf("%w: derived key owner mismatch", ErrCorrupt)
	}
	return bundle, nil
}

// getByKeyLocked validates the sole published bundle and returns no value if
// either its file or temporary owner-directory reference cannot be closed.
func (builder *Builder) getByKeyLocked(key string) (result Bundle, resultErr error) {
	directory, err := openDirectoryBeneath(int(builder.publishedDir.Fd()), key)
	if errors.Is(err, unix.ENOENT) {
		return Bundle{}, ErrNotFound
	}
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: open published bundle: %v", ErrCorrupt, err)
	}
	defer func() {
		resultErr = errors.Join(resultErr, closeTemporaryReference(directory, builder.files.closeRead))
		if resultErr != nil {
			result = Bundle{}
		}
	}()
	if _, err := validatePrivateDirectory(directory); err != nil {
		return Bundle{}, fmt.Errorf("%w: published directory: %v", ErrCorrupt, err)
	}
	bundle, err := readBundleDirectory(directory, builder.files.closeRead)
	if err != nil {
		return Bundle{}, err
	}
	if attemptKey(bundle.Owner.AttemptID) != key {
		return Bundle{}, fmt.Errorf("%w: owner does not match published key", ErrCorrupt)
	}
	return bundle, nil
}

// createStagingLocked creates a durable ownership marker before its private
// build directory, closing the only crash window that could leave an
// unrecognizable empty or partially written directory.
func (builder *Builder) createStagingLocked(kind, key string) (*ownedStaging, error) {
	staging, err := builder.createStagingOwnershipLocked(kind, key)
	if err != nil {
		return nil, err
	}
	if err := unix.Mkdirat(int(builder.stagingDir.Fd()), staging.name, uint32(privateDirectoryMode.Perm())); err != nil {
		return nil, errors.Join(fmt.Errorf("create bundle staging directory: %w", err), builder.removeOwnedStagingLocked(staging))
	}
	directory, err := openDirectoryBeneath(int(builder.stagingDir.Fd()), staging.name)
	if err != nil {
		return nil, errors.Join(err, closeOwnedStaging(staging))
	}
	identity, err := validatePrivateDirectory(directory)
	if err != nil {
		staging.directory = directory
		return nil, errors.Join(err, closeOwnedStaging(staging))
	}
	staging.directory = directory
	staging.directoryIdentity = identity
	if err := builder.files.syncDirectory(builder.stagingDir); err != nil {
		return nil, errors.Join(ErrDurability, fmt.Errorf("synchronize staging directory creation: %w", err), builder.removeOwnedStagingLocked(staging))
	}
	return staging, nil
}

// createStagingOwnershipLocked atomically creates and durably records an empty
// sibling marker whose filename binds the operation kind, Attempt key, nonce,
// and future staging directory name. No directory mutation follows a failed
// marker synchronization.
func (builder *Builder) createStagingOwnershipLocked(kind, key string) (*ownedStaging, error) {
	if kind != "build" && kind != "remove" || !validAttemptKey(key) {
		return nil, errors.New("invalid bundle staging ownership identity")
	}
	for attempts := 0; attempts < 8; attempts++ {
		name, err := builder.unusedStagingNameLocked(kind, key)
		if err != nil {
			return nil, err
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(int(builder.stagingDir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			continue
		} else if !errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("check bundle staging directory name: %w", err)
		}
		markerName := stagingOwnershipName(name)
		descriptor, err := unix.Openat(int(builder.stagingDir.Fd()), markerName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(privateBundleMode.Perm()))
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("create bundle staging ownership marker: %w", err)
		}
		marker := os.NewFile(uintptr(descriptor), markerName)
		markerIdentity, err := validateOwnershipMarker(marker)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("validate bundle staging ownership marker: %w", err), marker.Close())
		}
		staging := &ownedStaging{kind: kind, key: key, name: name, markerName: markerName, marker: marker, markerIdentity: markerIdentity}
		if err := builder.files.syncFile(marker); err != nil {
			return nil, errors.Join(ErrDurability, fmt.Errorf("synchronize bundle staging ownership marker: %w", err), builder.removeOwnedStagingLocked(staging))
		}
		if err := builder.files.syncDirectory(builder.stagingDir); err != nil {
			return nil, errors.Join(ErrDurability, fmt.Errorf("synchronize bundle staging ownership publication: %w", err), builder.removeOwnedStagingLocked(staging))
		}
		return staging, nil
	}
	return nil, errors.New("could not allocate a unique bundle staging ownership marker")
}

// unusedStagingNameLocked obtains a bounded cryptographic staging name; existence is resolved by the mutating syscall.
func (builder *Builder) unusedStagingNameLocked(kind, key string) (string, error) {
	nonce := make([]byte, stagingNonceBytes)
	if err := builder.files.randomBytes(nonce); err != nil {
		return "", fmt.Errorf("obtain bundle staging nonce: %w", err)
	}
	return kind + "-" + key + "-" + hex.EncodeToString(nonce) + stagingDirectorySuffix, nil
}

// removeOwnedStagingLocked removes the retained directory first and its owner
// marker last. If directory cleanup is uncertain, the marker remains durable
// so restart recovery can safely retry instead of mistaking the path as foreign.
func (builder *Builder) removeOwnedStagingLocked(staging *ownedStaging) error {
	if staging == nil {
		return nil
	}
	if staging.directory != nil {
		if err := builder.removeFreshStagingDirectoryLocked(staging.name, staging.directory, staging.directoryIdentity); err != nil {
			staging.directory = nil
			markerCloseErr := error(nil)
			if staging.marker != nil {
				markerCloseErr = staging.marker.Close()
				staging.marker = nil
			}
			return errors.Join(err, markerCloseErr)
		}
		staging.directory = nil
	}
	if staging.marker == nil {
		return nil
	}
	err := builder.removeOwnershipMarkerLocked(staging.markerName, staging.marker, staging.markerIdentity)
	staging.marker = nil
	return err
}

// removeFreshStagingDirectoryLocked removes only the exact retained private
// directory created or verified by this Builder, never an unresolved recursive path.
func (builder *Builder) removeFreshStagingDirectoryLocked(name string, directory *os.File, expected fileSnapshot) error {
	if directory == nil {
		return nil
	}
	actual, err := validatePrivateDirectory(directory)
	if err != nil || !actual.sameObject(expected) {
		return errors.Join(fmt.Errorf("%w: staging directory identity changed", ErrCorrupt), directory.Close())
	}
	bound, err := openDirectoryBeneath(int(builder.stagingDir.Fd()), name)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return directory.Close()
		}
		return errors.Join(err, directory.Close())
	}
	boundIdentity, boundErr := validatePrivateDirectory(bound)
	closeBoundErr := bound.Close()
	if boundErr != nil || closeBoundErr != nil || !boundIdentity.sameObject(expected) {
		return errors.Join(fmt.Errorf("%w: staging name no longer identifies retained directory", ErrCorrupt), boundErr, closeBoundErr, directory.Close())
	}
	entries, err := readDirectoryEntries(directory)
	if err != nil {
		return errors.Join(err, directory.Close())
	}
	if len(entries) > 1 || len(entries) == 1 && entries[0].Name() != bundleFileName {
		return errors.Join(fmt.Errorf("%w: staging directory contains unexpected entries", ErrCorrupt), directory.Close())
	}
	if len(entries) == 1 {
		if err := validatePrivateRegularAt(directory, bundleFileName); err != nil {
			return errors.Join(fmt.Errorf("%w: staged file: %v", ErrCorrupt, err), directory.Close())
		}
		if err := unix.Unlinkat(int(directory.Fd()), bundleFileName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return errors.Join(fmt.Errorf("remove staged bundle file: %w", err), directory.Close())
		}
		if err := builder.files.syncDirectory(directory); err != nil {
			return errors.Join(ErrDurability, fmt.Errorf("synchronize staged file removal: %w", err), directory.Close())
		}
	}
	if err := directory.Close(); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(builder.stagingDir.Fd()), name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove bundle staging directory: %w", err)
	}
	if err := builder.files.syncDirectory(builder.stagingDir); err != nil {
		return errors.Join(ErrDurability, fmt.Errorf("synchronize staging removal: %w", err))
	}
	return nil
}

// removeOwnershipMarkerLocked unlinks one exact retained empty marker and
// synchronizes the parent; malformed, rebound, or nonempty proof is preserved.
func (builder *Builder) removeOwnershipMarkerLocked(name string, marker *os.File, expected fileSnapshot) error {
	if marker == nil {
		return nil
	}
	actual, err := validateOwnershipMarker(marker)
	if err != nil || !actual.sameObject(expected) {
		return errors.Join(fmt.Errorf("%w: staging ownership marker identity changed", ErrCorrupt), err, marker.Close())
	}
	bound, err := openOwnershipMarkerBeneath(int(builder.stagingDir.Fd()), name)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return marker.Close()
		}
		return errors.Join(err, marker.Close())
	}
	boundIdentity, boundErr := validateOwnershipMarker(bound)
	closeBoundErr := bound.Close()
	if boundErr != nil || closeBoundErr != nil || !boundIdentity.sameObject(expected) {
		return errors.Join(fmt.Errorf("%w: staging ownership marker name changed", ErrCorrupt), boundErr, closeBoundErr, marker.Close())
	}
	if err := marker.Close(); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(builder.stagingDir.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove bundle staging ownership marker: %w", err)
	}
	if err := builder.files.syncDirectory(builder.stagingDir); err != nil {
		return errors.Join(ErrDurability, fmt.Errorf("synchronize staging ownership removal: %w", err))
	}
	return nil
}

// closeOwnedStaging releases retained descriptors without deleting durable
// proof, which is required after a rename whose synchronization is uncertain.
func closeOwnedStaging(staging *ownedStaging) error {
	if staging == nil {
		return nil
	}
	var resultErr error
	if staging.directory != nil {
		resultErr = errors.Join(resultErr, staging.directory.Close())
		staging.directory = nil
	}
	if staging.marker != nil {
		resultErr = errors.Join(resultErr, staging.marker.Close())
		staging.marker = nil
	}
	return resultErr
}

// confirmPublicationLocked closes both directory durability windows of a prior staging-to-published rename.
func (builder *Builder) confirmPublicationLocked() error {
	if err := builder.files.syncDirectory(builder.publishedDir); err != nil {
		return errors.Join(ErrDurability, fmt.Errorf("synchronize published bundles: %w", err))
	}
	if err := builder.files.syncDirectory(builder.stagingDir); err != nil {
		return errors.Join(ErrDurability, fmt.Errorf("synchronize bundle staging: %w", err))
	}
	return nil
}

// validateLayoutLocked proves retained root and fixed child descriptors still name exact private directories.
func (builder *Builder) validateLayoutLocked() error {
	if builder == nil || builder.closed {
		return ErrClosed
	}
	rootIdentity, err := validatePrivateDirectory(builder.rootDir)
	if err != nil || !rootIdentity.sameObject(builder.rootIdentity) {
		return fmt.Errorf("%w: retained root identity changed", ErrUnsafeRoot)
	}
	freshRoot, err := openAbsoluteDirectoryNoSymlink(builder.root)
	if err != nil {
		return fmt.Errorf("%w: reopen root: %v", ErrUnsafeRoot, err)
	}
	freshIdentity, freshErr := validatePrivateDirectory(freshRoot)
	closeErr := freshRoot.Close()
	if freshErr != nil || closeErr != nil || !freshIdentity.sameObject(builder.rootIdentity) {
		return errors.Join(fmt.Errorf("%w: configured root binding changed", ErrUnsafeRoot), freshErr, closeErr)
	}
	if err := validateManagedBinding(builder.rootDir, publishedDirectoryName, builder.publishedDir); err != nil {
		return err
	}
	return validateManagedBinding(builder.rootDir, stagingDirectoryName, builder.stagingDir)
}

// validateLiveRootFS proves the declared managed root is private and the target
// currently resolves beneath it without symbolic or magic links. Both temporary
// descriptors must close successfully before the result can authorize publication.
func validateLiveRootFS(identity RootFSIdentity, closeRead func(*os.File) error) (resultErr error) {
	if err := identity.validate(); err != nil {
		return err
	}
	root, err := openAbsoluteDirectoryNoSymlink(identity.ManagedRoot)
	if err != nil {
		return fmt.Errorf("%w: open rootfs managed root: %v", ErrUnsafeRoot, err)
	}
	defer func() { resultErr = errors.Join(resultErr, closeTemporaryReference(root, closeRead)) }()
	if _, err := validatePrivateDirectory(root); err != nil {
		return fmt.Errorf("%w: rootfs managed root: %v", ErrUnsafeRoot, err)
	}
	relative, _ := filepath.Rel(identity.ManagedRoot, identity.Path)
	target, err := openDirectoryBeneath(int(root.Fd()), relative)
	if err != nil {
		return fmt.Errorf("%w: open rootfs target: %v", ErrUnsafeRoot, err)
	}
	return closeTemporaryReference(target, closeRead)
}

// readBundleDirectory checks the sole private file and its exact versioned
// vocabulary before checksum validation, preserving v1 recovery and cleanup.
// A late file close error invalidates the decoded result and preserves primary errors.
func readBundleDirectory(directory *os.File, closeRead func(*os.File) error) (result Bundle, resultErr error) {
	entries, err := readDirectoryEntries(directory)
	if err != nil {
		return Bundle{}, err
	}
	if len(entries) != 1 || entries[0].Name() != bundleFileName {
		return Bundle{}, fmt.Errorf("%w: owner directory must contain exactly bundle.json", ErrCorrupt)
	}
	descriptor, err := unix.Openat(int(directory.Fd()), bundleFileName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: open bundle file: %v", ErrCorrupt, err)
	}
	file := os.NewFile(uintptr(descriptor), bundleFileName)
	defer func() {
		resultErr = errors.Join(resultErr, closeTemporaryReference(file, closeRead))
		if resultErr != nil {
			result = Bundle{}
		}
	}()
	if err := validatePrivateRegular(file); err != nil {
		return Bundle{}, fmt.Errorf("%w: bundle file: %v", ErrCorrupt, err)
	}
	payload, err := io.ReadAll(io.LimitReader(file, maximumBundleBytes+1))
	if err != nil {
		return Bundle{}, err
	}
	if len(payload) > maximumBundleBytes {
		return Bundle{}, fmt.Errorf("%w: bundle exceeds size limit", ErrCorrupt)
	}
	return decodeBundlePayload(payload)
}

// readDirectoryEntries obtains an independent directory offset and returns a bounded complete listing.
func readDirectoryEntries(directory *os.File) ([]os.DirEntry, error) {
	descriptor, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	reopened := os.NewFile(uintptr(descriptor), directory.Name())
	entries, readErr := reopened.ReadDir(maximumRecoveryEntries + 1)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if len(entries) > maximumRecoveryEntries {
		readErr = fmt.Errorf("%w: directory exceeds recovery entry limit", ErrCorrupt)
	}
	closeErr := reopened.Close()
	return entries, errors.Join(readErr, closeErr)
}

// validateRootPath rejects noncanonical, root, relative, empty, or NUL-bearing configured paths.
func validateRootPath(root string) error {
	if root == "" || strings.ContainsRune(root, '\x00') || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == string(filepath.Separator) {
		return fmt.Errorf("%w: root must be a clean absolute non-root path", ErrUnsafeRoot)
	}
	return nil
}

// openAbsoluteDirectoryNoSymlink resolves a configured absolute directory
// beneath slash without links, propagating the temporary root descriptor close
// before allowing the caller to use the opened target as identity evidence.
func openAbsoluteDirectoryNoSymlink(path string) (*os.File, error) {
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	directory, openErr := openDirectoryBeneath(rootFD, strings.TrimPrefix(path, string(filepath.Separator)))
	closeErr := unix.Close(rootFD)
	if openErr != nil || closeErr != nil {
		if directory != nil {
			closeErr = errors.Join(closeErr, directory.Close())
		}
		return nil, errors.Join(openErr, closeErr)
	}
	return directory, nil
}

// openDirectoryBeneath opens a canonical relative directory without following links or escaping its parent descriptor.
func openDirectoryBeneath(parentFD int, relative string) (*os.File, error) {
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

// ensureManagedDirectory creates or reopens one fixed private child and synchronizes the parent even after EEXIST.
func ensureManagedDirectory(parent *os.File, name string, files fileOperations) (*os.File, error) {
	err := unix.Mkdirat(int(parent.Fd()), name, uint32(privateDirectoryMode.Perm()))
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, fmt.Errorf("create managed bundle directory %q: %w", name, err)
	}
	directory, err := openManagedDirectory(parent, name)
	if err != nil {
		return nil, err
	}
	if err := files.syncDirectory(parent); err != nil {
		return nil, errors.Join(ErrDurability, fmt.Errorf("synchronize managed directory %q: %w", name, err), directory.Close())
	}
	return directory, nil
}

// openManagedDirectory opens one existing fixed private child without effects,
// rejecting symlinks or invalid ownership and closing its descriptor on failure.
func openManagedDirectory(parent *os.File, name string) (*os.File, error) {
	directory, err := openDirectoryBeneath(int(parent.Fd()), name)
	if err != nil {
		return nil, fmt.Errorf("%w: open managed directory %q: %v", ErrUnsafeRoot, name, err)
	}
	if _, err := validatePrivateDirectory(directory); err != nil {
		return nil, errors.Join(fmt.Errorf("%w: managed directory %q: %v", ErrUnsafeRoot, name, err), directory.Close())
	}
	return directory, nil
}

// validateManagedBinding compares a fresh fixed-child observation with the retained descriptor identity.
func validateManagedBinding(root *os.File, name string, retained *os.File) error {
	fresh, err := openDirectoryBeneath(int(root.Fd()), name)
	if err != nil {
		return fmt.Errorf("%w: reopen managed directory %q: %v", ErrUnsafeRoot, name, err)
	}
	freshIdentity, freshErr := validatePrivateDirectory(fresh)
	closeErr := fresh.Close()
	retainedIdentity, retainedErr := validatePrivateDirectory(retained)
	if freshErr != nil || retainedErr != nil || closeErr != nil || !freshIdentity.sameObject(retainedIdentity) {
		return errors.Join(fmt.Errorf("%w: managed directory %q identity changed", ErrUnsafeRoot, name), freshErr, retainedErr, closeErr)
	}
	return nil
}

// validatePrivateDirectory requires an exact 0700 real directory owned by the effective daemon uid.
func validatePrivateDirectory(directory *os.File) (fileSnapshot, error) {
	if directory == nil {
		return fileSnapshot{}, errors.New("directory descriptor is nil")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(directory.Fd()), &stat); err != nil {
		return fileSnapshot{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || os.FileMode(stat.Mode).Perm() != privateDirectoryMode || stat.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0 {
		return fileSnapshot{}, errors.New("directory must be a real exact-0700 directory")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fileSnapshot{}, fmt.Errorf("directory uid %d differs from daemon uid %d", stat.Uid, os.Geteuid())
	}
	return fileSnapshot{Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, UID: stat.Uid}, nil
}

// validatePrivateRegular requires one exact-0600, single-link regular file owned by the effective daemon uid.
func validatePrivateRegular(file *os.File) error {
	if file == nil {
		return errors.New("file descriptor is nil")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || os.FileMode(stat.Mode).Perm() != privateBundleMode || stat.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0 || stat.Nlink != 1 {
		return errors.New("bundle must be an exact-0600 single-link regular file")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("bundle uid %d differs from daemon uid %d", stat.Uid, os.Geteuid())
	}
	return nil
}

// validateOwnershipMarker requires the atomic zero-length regular-file shape
// used as durable staging authority and returns its stable binding identity.
func validateOwnershipMarker(marker *os.File) (fileSnapshot, error) {
	if err := validatePrivateRegular(marker); err != nil {
		return fileSnapshot{}, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(marker.Fd()), &stat); err != nil {
		return fileSnapshot{}, err
	}
	if stat.Size != 0 {
		return fileSnapshot{}, errors.New("ownership marker must be empty")
	}
	return fileSnapshot{Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, UID: stat.Uid}, nil
}

// openOwnershipMarkerBeneath opens an exact marker without following links or
// accepting a directory, FIFO, device, or other attacker-controlled type.
func openOwnershipMarkerBeneath(parentFD int, name string) (*os.File, error) {
	if _, _, _, ok := parseStagingName(name, stagingOwnershipSuffix); !ok {
		return nil, fmt.Errorf("unsafe staging ownership marker name %q", name)
	}
	descriptor, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(descriptor), name), nil
}

// validatePrivateRegularAt safely opens and validates one exact file below a retained directory.
func validatePrivateRegularAt(directory *os.File, name string) error {
	descriptor, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(descriptor), name)
	return errors.Join(validatePrivateRegular(file), file.Close())
}

// attemptKey derives a filesystem-safe non-secret key without treating the caller's Attempt ID as a path.
func attemptKey(attemptID domain.AttemptID) string {
	digest := sha256.Sum256([]byte(attemptID))
	return hex.EncodeToString(digest[:])
}

// validAttemptKey recognizes only the fixed lowercase SHA-256 pathname used for published owners.
func validAttemptKey(key string) bool {
	if len(key) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(key)
	return err == nil && strings.ToLower(key) == key
}

// parseStagingName parses an exact build/remove directory or marker name and
// returns the operation phase, Attempt key, and 128-bit lowercase nonce.
func parseStagingName(name, suffix string) (string, string, string, bool) {
	if suffix != stagingDirectorySuffix && suffix != stagingOwnershipSuffix || !strings.HasSuffix(name, suffix) {
		return "", "", "", false
	}
	trimmed := strings.TrimSuffix(name, suffix)
	parts := strings.Split(trimmed, "-")
	if len(parts) != 3 || parts[0] != "build" && parts[0] != "remove" || !validAttemptKey(parts[1]) || len(parts[2]) != stagingNonceBytes*2 || strings.ToLower(parts[2]) != parts[2] {
		return "", "", "", false
	}
	if _, err := hex.DecodeString(parts[2]); err != nil {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// stagingAttemptKey parses only build/remove directory names containing a
// valid Attempt key and 128-bit lowercase nonce.
func stagingAttemptKey(name string) (string, bool) {
	_, key, _, ok := parseStagingName(name, stagingDirectorySuffix)
	return key, ok
}

// stagingOwnershipName derives the sibling marker name for one exact staging
// directory; invalid input maps to an empty name and cannot authorize cleanup.
func stagingOwnershipName(stageName string) string {
	kind, key, nonce, ok := parseStagingName(stageName, stagingDirectorySuffix)
	if !ok {
		return ""
	}
	return kind + "-" + key + "-" + nonce + stagingOwnershipSuffix
}

// bundlesEqual compares deterministic checksum-bound values without aliasing caller slices.
func bundlesEqual(left, right Bundle) bool {
	leftPayload, leftErr := json.Marshal(left)
	rightPayload, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftPayload) == string(rightPayload)
}

// renameNoReplace atomically publishes or withdraws an owner directory without replacing another entry.
func renameNoReplace(oldDirectory int, oldName string, newDirectory int, newName string) error {
	return unix.Renameat2(oldDirectory, oldName, newDirectory, newName, unix.RENAME_NOREPLACE)
}

// fillRandomBytes obtains an unpredictable nonce and rejects partial entropy reads.
func fillRandomBytes(destination []byte) error {
	_, err := io.ReadFull(cryptorand.Reader, destination)
	return err
}

// writeAll writes the complete canonical bundle payload or reports a short write.
func writeAll(file *os.File, payload []byte) error {
	for len(payload) > 0 {
		written, err := file.Write(payload)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		payload = payload[written:]
	}
	return nil
}

// contextError rejects nil or canceled operation contexts before filesystem access.
func contextError(ctx context.Context) error {
	if ctx == nil {
		return errors.New("bundle operation context must not be nil")
	}
	return ctx.Err()
}

// closeTemporaryReference reports an unconfirmed reference release without
// retrying close on a possibly reused descriptor. Actor callers must retain
// Unknown ownership on this error rather than infer last-reference closure.
func closeTemporaryReference(file *os.File, closeRead func(*os.File) error) error {
	if err := closeRead(file); err != nil {
		return errors.Join(ErrReferenceClosure, err)
	}
	return nil
}
