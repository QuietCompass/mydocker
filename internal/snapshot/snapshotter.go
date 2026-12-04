package snapshot

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"mydocker/internal/domain"
	"mydocker/internal/unpack"
)

// FileSnapshotter atomically manages durable per-Attempt upper/work directories below one private root.
type FileSnapshotter struct {
	snapshotsRoot    string
	stagingRoot      string
	intentRoot       string
	chains           ChainStore
	syncDirectoryFn  func(string) error
	publishFn        func(string, string) error
	stableWriteFn    func(string, any) error
	exposureRenameFn func(int, string, int, string) error
	stableDeleteOps  *stableDeleteOps
	quotaManager     QuotaManager
	namespaceBorn    map[string]string
	quotaGate        *quotaCreatorGate
	lifecycle        sync.RWMutex
	mu               sync.Mutex
	locks            map[string]*keyLock
}

// keyLock serializes publication by snapshot key and is removed once no operation retains it.
type keyLock struct {
	mu   sync.Mutex
	refs int
}

// NewFileSnapshotter validates one clean daemon-owned root and durably initializes its fixed managed children.
func NewFileSnapshotter(root string, chains ChainStore) (*FileSnapshotter, error) {
	return newFileSnapshotter(root, chains, syncDirectory, publishNoReplace)
}

// OpenFileSnapshotter opens only an existing complete private layout without
// mkdir, Sync or publication. It uses the ordinary transient SH gate and rejects
// a live quota EX creator. Startup callers own the later full-inventory gate and
// original-directory durability barrier before allowing recovery or creation.
func OpenFileSnapshotter(root string, chains ChainStore) (*FileSnapshotter, error) {
	return constructFileSnapshotter(root, chains, syncDirectory, publishNoReplace, false)
}

// newFileSnapshotter constructs a file snapshotter with injectable durability
// and publication boundaries used only by deterministic package tests.
func newFileSnapshotter(root string, chains ChainStore, synchronize func(string) error, publish func(string, string) error) (*FileSnapshotter, error) {
	return constructFileSnapshotter(root, chains, synchronize, publish, true)
}

// constructFileSnapshotter shares validation and lock ownership between explicit
// initialization and existing-only startup; only initialization may mkdir or Sync.
// Injected effect functions are retained for later normal lifecycle operations.
func constructFileSnapshotter(root string, chains ChainStore, synchronize func(string) error, publish func(string, string) error, initialize bool) (result *FileSnapshotter, resultErr error) {
	if chains == nil {
		return nil, errors.New("snapshotter requires a verified chain store")
	}
	if synchronize == nil || publish == nil {
		return nil, errors.New("snapshotter requires synchronization and atomic publication functions")
	}
	absolute, err := validateSnapshotRoot(root)
	if err != nil {
		return nil, err
	}
	operationGate, err := openSnapshotOperationGate(absolute)
	if err != nil {
		return nil, err
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
		if resultErr != nil {
			result = nil
		}
	}()
	snapshotter := &FileSnapshotter{
		snapshotsRoot:   filepath.Join(absolute, "snapshots"),
		stagingRoot:     filepath.Join(absolute, ".staging"),
		intentRoot:      filepath.Join(absolute, ".intents"),
		chains:          chains,
		syncDirectoryFn: synchronize,
		publishFn:       publish,
		locks:           make(map[string]*keyLock),
	}
	for _, directory := range []string{snapshotter.snapshotsRoot, snapshotter.stagingRoot, snapshotter.intentRoot} {
		if initialize {
			if err := os.Mkdir(directory, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, err
			}
		}
		if err := validateOwnedDirectory(directory); err != nil {
			return nil, err
		}
	}
	if initialize {
		if err := snapshotter.syncCreatorDirectory(absolute); err != nil {
			return nil, fmt.Errorf("%w: synchronize snapshot layout: %v", ErrDurability, err)
		}
	}
	return snapshotter, nil
}

// Prepare verifies the immutable parent and atomically publishes one Attempt-owned upper/work pair.
// Repeating the exact unbounded specification is idempotent; quota incarnations
// require their own request and cannot be adopted by this legacy entry point.
func (snapshotter *FileSnapshotter) Prepare(ctx context.Context, key, parentChainID string, attemptID domain.AttemptID) (result Snapshot, resultErr error) {
	if err := validatePrepareInput(ctx, key, parentChainID, attemptID); err != nil {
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

	if _, err := snapshotter.resolveParent(ctx, parentChainID); err != nil {
		return Snapshot{}, err
	}
	release := snapshotter.lock(key)
	defer release()
	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if snapshotter.quotaGate != nil {
		if err := snapshotter.verifyQuotaGate(); err != nil {
			return Snapshot{}, err
		}
	}
	if control, err := snapshotter.readStableControl(ctx, key); err == nil && control.Intent.Quota != nil {
		return Snapshot{}, ErrConflict
	} else if err != nil && !errors.Is(err, ErrNotFound) {
		return Snapshot{}, err
	}
	if existing, err := snapshotter.get(ctx, key); err == nil {
		if !sameSpecification(existing, parentChainID, attemptID) {
			return Snapshot{}, ErrConflict
		}
		if err := snapshotter.confirmPublishedDurability(); err != nil {
			return Snapshot{}, err
		}
		return existing, nil
	} else if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrPending) {
		return Snapshot{}, err
	}
	return snapshotter.prepareNew(ctx, key, parentChainID, attemptID)
}

// Get returns one published snapshot only after its owner, parent chain, exact layout, and directory identities verify.
func (snapshotter *FileSnapshotter) Get(ctx context.Context, key string) (result Snapshot, resultErr error) {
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
	return snapshotter.get(ctx, key)
}

// Mounts returns a structured OverlayFS description only for a snapshot and
// lower chain that still verify. Published quota additionally requires current
// synchronized limit/label readback before exposing its original paths.
func (snapshotter *FileSnapshotter) Mounts(ctx context.Context, key string) (result MountSpec, resultErr error) {
	if err := contextError(ctx); err != nil {
		return MountSpec{}, err
	}
	if err := validSnapshotKey(key); err != nil {
		return MountSpec{}, err
	}
	operationGate, gateErr := snapshotter.beginSnapshotOperation()
	if gateErr != nil {
		return MountSpec{}, gateErr
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
		if resultErr != nil {
			result = MountSpec{}
		}
	}()

	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return MountSpec{}, err
	}
	snapshot, err := snapshotter.get(ctx, key)
	if err != nil {
		return MountSpec{}, err
	}
	if snapshot.Quota != nil {
		if err := snapshotter.inspectQuotaMount(ctx, key); err != nil {
			return MountSpec{}, err
		}
	}
	parent, err := snapshotter.resolveParent(ctx, snapshot.ParentChainID)
	if err != nil {
		return MountSpec{}, err
	}
	return MountSpec{Filesystem: FilesystemOverlay, SnapshotKey: snapshot.Key,
		ParentChainID: snapshot.ParentChainID, AttemptID: snapshot.AttemptID,
		LowerDirs: []string{parent.RootFS}, UpperDir: snapshot.UpperDir,
		WorkDir: snapshot.WorkDir, Options: []MountOption{}, RootAccess: snapshot.RootAccess.Clone(), Quota: snapshot.Quota}, nil
}

// Usage verifies the snapshot before and after a unique-inode walk and counts only the writable upper directory.
func (snapshotter *FileSnapshotter) Usage(ctx context.Context, key string) (result Usage, resultErr error) {
	if err := contextError(ctx); err != nil {
		return Usage{}, err
	}
	if err := validSnapshotKey(key); err != nil {
		return Usage{}, err
	}
	operationGate, gateErr := snapshotter.beginSnapshotOperation()
	if gateErr != nil {
		return Usage{}, gateErr
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
		if resultErr != nil {
			result = Usage{}
		}
	}()

	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return Usage{}, err
	}
	snapshot, err := snapshotter.get(ctx, key)
	if err != nil {
		return Usage{}, err
	}
	usage, err := writableUsage(ctx, snapshot.UpperDir)
	if err != nil {
		return Usage{}, err
	}
	if _, err := snapshotter.get(ctx, key); err != nil {
		return Usage{}, err
	}
	return usage, nil
}

// Remove deletes a verified snapshot only when the caller supplies an authoritative absent-mount observation.
// Missing snapshots are idempotent only after the same safety precondition is satisfied.
func (snapshotter *FileSnapshotter) Remove(ctx context.Context, key string, mountState MountState) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	if err := validSnapshotKey(key); err != nil {
		return err
	}
	switch mountState {
	case MountStateMounted:
		return ErrBusy
	case MountStateAbsent:
	case MountStateUnknown:
		return ErrMountStateUnknown
	default:
		return fmt.Errorf("%w: unsupported observation %q", ErrMountStateUnknown, mountState)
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
	if err == nil {
		if control.Quota != nil {
			return fmt.Errorf("%w: quota cancellation and retirement require their original cleanup protocol", ErrConflict)
		}
		return snapshotter.removeStable(ctx, control)
	}
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	return snapshotter.removeLegacy(ctx, key)
}

// removeLegacy preserves historical v1/v2 removal under the caller's key and
// lifecycle locks and already-validated absent mount observation.
func (snapshotter *FileSnapshotter) removeLegacy(ctx context.Context, key string) error {
	snapshot, err := snapshotter.getLegacy(ctx, key)
	if errors.Is(err, ErrNotFound) {
		if err := snapshotter.syncCreatorDirectory(snapshotter.snapshotsRoot); err != nil {
			return fmt.Errorf("%w: confirm absent snapshot: %v", ErrDurability, err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if err := contextError(ctx); err != nil {
		return err
	}
	directory := filepath.Dir(snapshot.UpperDir)
	if err := snapshotter.removeCreatorTree(directory); err != nil {
		return err
	}
	if err := snapshotter.syncCreatorDirectory(snapshotter.snapshotsRoot); err != nil {
		return fmt.Errorf("%w: synchronize removed snapshot: %v", ErrDurability, err)
	}
	return nil
}

// prepareNew resumes the immutable per-key intent; a failure preserves the
// same staging and original inodes for exact continuation or explicit cancellation.
func (snapshotter *FileSnapshotter) prepareNew(ctx context.Context, key, parentChainID string, attemptID domain.AttemptID) (Snapshot, error) {
	return snapshotter.prepareStable(ctx, key, parentChainID, attemptID)
}

// getLegacy verifies complete published metadata under the caller lifecycle lock;
// stable owners additionally require their retained external original creation graph.
func (snapshotter *FileSnapshotter) getLegacy(ctx context.Context, key string) (Snapshot, error) {
	if err := contextError(ctx); err != nil {
		return Snapshot{}, err
	}
	if err := validSnapshotKey(key); err != nil {
		return Snapshot{}, err
	}
	if err := validateOwnedDirectory(snapshotter.snapshotsRoot); err != nil {
		return Snapshot{}, fmt.Errorf("%w: snapshots root: %v", ErrCorrupt, err)
	}
	directory := filepath.Join(snapshotter.snapshotsRoot, snapshotDirectoryName(key))
	if err := validateOwnedDirectory(directory); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Snapshot{}, ErrNotFound
		}
		return Snapshot{}, fmt.Errorf("%w: snapshot directory: %v", ErrCorrupt, err)
	}
	if err := validateSnapshotLayout(directory); err != nil {
		return Snapshot{}, err
	}
	owner, err := readOwner(directory)
	if err != nil {
		return Snapshot{}, err
	}
	metadata, err := readPrepared(directory)
	if err != nil {
		return Snapshot{}, err
	}
	if !ownerMatchesMetadataVersion(owner, metadata) || owner.SnapshotKey != key || metadata.SnapshotKey != key || owner.ParentChainID != metadata.ParentChainID ||
		owner.AttemptID != metadata.AttemptID || snapshotDirectoryName(key) != filepath.Base(directory) {
		return Snapshot{}, fmt.Errorf("%w: owner and prepared identities differ", ErrCorrupt)
	}
	if err := identityMatches(directory, owner.Directory); err != nil {
		return Snapshot{}, fmt.Errorf("%w: snapshot directory identity: %v", ErrCorrupt, err)
	}
	if owner.SchemaVersion == stableOwnerVersion {
		if err := snapshotter.verifyStablePublished(ctx, key, directory); err != nil {
			return Snapshot{}, err
		}
	}
	upper, work := filepath.Join(directory, "upper"), filepath.Join(directory, "work")
	if err := validateSnapshotUpper(directory, owner, metadata); err != nil {
		return Snapshot{}, fmt.Errorf("%w: upper directory identity: %v", ErrCorrupt, err)
	}
	if err := identityMatches(work, metadata.Work); err != nil {
		return Snapshot{}, fmt.Errorf("%w: work directory identity: %v", ErrCorrupt, err)
	}
	if _, err := snapshotter.resolveParent(ctx, metadata.ParentChainID); err != nil {
		return Snapshot{}, err
	}
	return Snapshot{SchemaVersion: metadata.SchemaVersion, Key: key, ParentChainID: metadata.ParentChainID,
		AttemptID: metadata.AttemptID, State: metadata.State, UpperDir: upper, WorkDir: work,
		UpperIdentity: metadata.Upper, WorkIdentity: metadata.Work, RootAccess: metadata.RootAccess.Clone()}, nil
}

// resolveParent asks the unpack boundary to verify and then return the exact immutable lower-chain identity.
func (snapshotter *FileSnapshotter) resolveParent(ctx context.Context, parentChainID string) (unpack.Chain, error) {
	if err := contextError(ctx); err != nil {
		return unpack.Chain{}, err
	}
	if !validSHA256Digest(parentChainID) {
		return unpack.Chain{}, fmt.Errorf("parent chain ID %q is invalid", parentChainID)
	}
	if err := snapshotter.chains.Verify(ctx, parentChainID); err != nil {
		return unpack.Chain{}, fmt.Errorf("verify parent chain: %w", err)
	}
	chain, err := snapshotter.chains.Get(ctx, parentChainID)
	if err != nil {
		return unpack.Chain{}, fmt.Errorf("get parent chain: %w", err)
	}
	if chain.ID != parentChainID || chain.RootFS == "" || !filepath.IsAbs(chain.RootFS) || filepath.Clean(chain.RootFS) != chain.RootFS {
		return unpack.Chain{}, fmt.Errorf("%w: parent chain returned an inconsistent identity or rootfs", ErrCorrupt)
	}
	info, err := os.Lstat(chain.RootFS)
	if err != nil {
		return unpack.Chain{}, fmt.Errorf("%w: inspect parent rootfs: %v", ErrCorrupt, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return unpack.Chain{}, fmt.Errorf("%w: parent rootfs is not a real directory", ErrCorrupt)
	}
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return unpack.Chain{}, err
	}
	return chain, nil
}

// confirmPublishedDurability synchronizes both rename parents so a retry cannot hide an uncertain publication.
func (snapshotter *FileSnapshotter) confirmPublishedDurability() error {
	if err := snapshotter.syncCreatorDirectory(snapshotter.snapshotsRoot); err != nil {
		return fmt.Errorf("%w: synchronize published snapshots: %v", ErrDurability, err)
	}
	if err := snapshotter.syncCreatorDirectory(snapshotter.stagingRoot); err != nil {
		return fmt.Errorf("%w: synchronize staging rename: %v", ErrDurability, err)
	}
	return nil
}

// validatePrepareInput rejects malformed identities before parent verification or filesystem mutation.
func validatePrepareInput(ctx context.Context, key, parentChainID string, attemptID domain.AttemptID) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if err := validSnapshotKey(key); err != nil {
		return err
	}
	if !validSHA256Digest(parentChainID) {
		return fmt.Errorf("parent chain ID %q is invalid", parentChainID)
	}
	return attemptID.Validate()
}

// sameSpecification compares the immutable parent and Attempt owner bound to one snapshot key.
func sameSpecification(snapshot Snapshot, parentChainID string, attemptID domain.AttemptID) bool {
	return snapshot.ParentChainID == parentChainID && snapshot.AttemptID == attemptID && snapshot.State == StatePrepared
}

// validateSnapshotRoot requires a clean absolute non-root path resolving directly to a private daemon-owned directory.
func validateSnapshotRoot(root string) (string, error) {
	if root == "" || !filepath.IsAbs(root) {
		return "", errors.New("snapshot root must be an absolute path")
	}
	clean := filepath.Clean(root)
	if clean != root {
		return "", errors.New("snapshot root must already be a clean path")
	}
	if clean == string(filepath.Separator) {
		return "", errors.New("snapshot root must not be filesystem root")
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("snapshot root: %w", err)
	}
	if resolved != clean {
		return "", errors.New("snapshot root must not contain symlink path components")
	}
	if err := validateOwnedDirectory(clean); err != nil {
		return "", fmt.Errorf("snapshot root: %w", err)
	}
	return clean, nil
}

// newStagingName creates a collision-resistant strict name bound to the hash of one validated snapshot key.
func newStagingName(key string) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return "snapshot-" + snapshotDirectoryName(key) + "-" + hex.EncodeToString(random[:]), nil
}

// lowerHex reports whether every rune is one lowercase hexadecimal digit.
func lowerHex(value string) bool {
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return value != ""
}

// lock returns a release function for one snapshot-key mutex and prunes it after the final user exits.
func (snapshotter *FileSnapshotter) lock(key string) func() {
	snapshotter.mu.Lock()
	entry := snapshotter.locks[key]
	if entry == nil {
		entry = &keyLock{}
		snapshotter.locks[key] = entry
	}
	entry.refs++
	snapshotter.mu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		snapshotter.mu.Lock()
		entry.refs--
		if entry.refs == 0 && snapshotter.locks[key] == entry {
			delete(snapshotter.locks, key)
		}
		snapshotter.mu.Unlock()
	}
}
