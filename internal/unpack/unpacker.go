package unpack

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"mydocker/internal/content"
)

// FileUnpacker materializes verified content blobs below one owner-only unpack root.
type FileUnpacker struct {
	chainsRoot      string
	stagingRoot     string
	blobs           content.BlobReader
	syncDirectoryFn func(string) error
	lifecycle       sync.RWMutex
	mu              sync.Mutex
	locks           map[string]*chainLock
}

// chainLock serializes one chain publication while allowing unrelated chains to unpack concurrently.
type chainLock struct {
	mu   sync.Mutex
	refs int
}

// NewFileUnpacker validates one daemon-owned unpack root and initializes its private chain and staging directories.
func NewFileUnpacker(root string, blobs content.BlobReader) (*FileUnpacker, error) {
	return newFileUnpacker(root, blobs, syncDirectory)
}

// OpenFileUnpacker opens only a complete existing private layout without mkdir,
// chmod, cleanup or synchronization. It does not confirm directory durability;
// startup callers retain and synchronize original layout descriptors after the
// global discovery gate while keeping lifecycle changes quiescent.
func OpenFileUnpacker(root string, blobs content.BlobReader) (*FileUnpacker, error) {
	return newFileUnpackerWithLayout(root, blobs, syncDirectory, false)
}

// newFileUnpacker constructs the managed layout with an injectable directory
// synchronization boundary used by durability-focused package tests.
func newFileUnpacker(root string, blobs content.BlobReader, synchronize func(string) error) (*FileUnpacker, error) {
	return newFileUnpackerWithLayout(root, blobs, synchronize, true)
}

// newFileUnpackerWithLayout shares existing-layout validation with initialization;
// only the latter may create fixed directories or confirm parent durability.
func newFileUnpackerWithLayout(root string, blobs content.BlobReader, synchronize func(string) error, initialize bool) (*FileUnpacker, error) {
	if blobs == nil {
		return nil, errors.New("unpacker requires a content blob reader")
	}
	if synchronize == nil {
		return nil, errors.New("unpacker requires a directory synchronization function")
	}
	absolute, err := validateUnpackRoot(root)
	if err != nil {
		return nil, err
	}
	unpacker := &FileUnpacker{chainsRoot: filepath.Join(absolute, "chains"),
		stagingRoot: filepath.Join(absolute, ".staging"), blobs: blobs,
		syncDirectoryFn: synchronize, locks: make(map[string]*chainLock)}
	for _, directory := range []string{unpacker.chainsRoot, unpacker.stagingRoot} {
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
		if err := unpacker.syncDirectoryFn(absolute); err != nil {
			return nil, fmt.Errorf("%w: synchronize unpack directory layout: %v", ErrDurability, err)
		}
	}
	return unpacker, nil
}

// Unpack verifies a content blob, checks its uncompressed diffID, and atomically publishes its immutable parent-plus-layer chain.
func (unpacker *FileUnpacker) Unpack(ctx context.Context, parentChainID string, descriptor content.Descriptor, expectedDiffID string) (Chain, error) {
	if err := contextError(ctx); err != nil {
		return Chain{}, err
	}
	if parentChainID != "" && !validSHA256Digest(parentChainID) {
		return Chain{}, fmt.Errorf("parent chain ID %q is invalid", parentChainID)
	}
	if err := descriptor.Validate(); err != nil {
		return Chain{}, fmt.Errorf("layer descriptor: %w", err)
	}
	descriptorID := string(descriptor.Digest)
	if !validSHA256Digest(expectedDiffID) {
		return Chain{}, fmt.Errorf("expected diff ID %q is invalid", expectedDiffID)
	}
	gzipped, err := mediaTypeCompression(descriptor.MediaType)
	if err != nil {
		return Chain{}, err
	}
	chainID, err := DeriveChainID(parentChainID, expectedDiffID)
	if err != nil {
		return Chain{}, err
	}
	release := unpacker.lock(chainID)
	defer release()
	unpacker.lifecycle.RLock()
	defer unpacker.lifecycle.RUnlock()
	if existing, err := unpacker.get(ctx, chainID, make(map[string]struct{})); err == nil {
		if !sameFilesystemIdentity(existing, parentChainID, expectedDiffID) {
			return Chain{}, ErrConflict
		}
		if sameDescriptorSource(existing, descriptor) {
			if err := unpacker.confirmPublishedDurability(); err != nil {
				return Chain{}, err
			}
			return existing, nil
		}
	} else if !errors.Is(err, ErrNotFound) {
		return Chain{}, err
	}
	if parentChainID != "" {
		if _, err := unpacker.get(ctx, parentChainID, make(map[string]struct{})); err != nil {
			return Chain{}, fmt.Errorf("parent chain: %w", err)
		}
	}
	stored, err := unpacker.blobs.Verify(ctx, descriptor)
	if err != nil {
		return Chain{}, fmt.Errorf("verify layer blob: %w", err)
	}
	if string(stored.Digest) != descriptorID || stored.Size != descriptor.Size {
		return Chain{}, ErrConflict
	}
	input, err := unpacker.blobs.Open(ctx, descriptor.Digest)
	if err != nil {
		return Chain{}, fmt.Errorf("open verified layer blob: %w", err)
	}
	defer input.Close()
	return unpacker.unpackLocked(ctx, parentChainID, chainID, descriptor, expectedDiffID, gzipped, input)
}

// Get returns a fully verified immutable chain and refuses partial or externally modified directories.
func (unpacker *FileUnpacker) Get(ctx context.Context, chainID string) (Chain, error) {
	unpacker.lifecycle.RLock()
	defer unpacker.lifecycle.RUnlock()
	return unpacker.get(ctx, chainID, make(map[string]struct{}))
}

// get validates a chain and every declared parent so published chains are always complete materialized views.
func (unpacker *FileUnpacker) get(ctx context.Context, chainID string, seen map[string]struct{}) (Chain, error) {
	if err := contextError(ctx); err != nil {
		return Chain{}, err
	}
	if _, duplicate := seen[chainID]; duplicate {
		return Chain{}, fmt.Errorf("%w: cyclic parent chain", ErrCorrupt)
	}
	seen[chainID] = struct{}{}
	defer delete(seen, chainID)
	hexID, err := chainHex(chainID)
	if err != nil {
		return Chain{}, err
	}
	chainPath := filepath.Join(unpacker.chainsRoot, hexID)
	if err := validateOwnedDirectory(unpacker.chainsRoot); err != nil {
		return Chain{}, fmt.Errorf("%w: chains root: %v", ErrCorrupt, err)
	}
	if err := validateOwnedDirectory(chainPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Chain{}, ErrNotFound
		}
		return Chain{}, fmt.Errorf("%w: chain directory: %v", ErrCorrupt, err)
	}
	if err := validateChainLayout(chainPath); err != nil {
		return Chain{}, err
	}
	metadata, err := readMetadata(chainPath)
	if err != nil {
		return Chain{}, err
	}
	if metadata.ID != chainID {
		return Chain{}, fmt.Errorf("%w: chain directory does not match metadata identity", ErrCorrupt)
	}
	rootfs := filepath.Join(chainPath, "rootfs")
	if err := validateOwnedDirectory(rootfs); err != nil {
		return Chain{}, fmt.Errorf("%w: rootfs ownership: %v", ErrCorrupt, err)
	}
	hash, err := rootfsHash(rootfs)
	if err != nil || hash != metadata.RootFSHash {
		return Chain{}, fmt.Errorf("%w: rootfs manifest differs", ErrCorrupt)
	}
	chain := chainFromMetadata(chainPath, metadata)
	if metadata.ParentID != "" {
		if _, err := unpacker.get(ctx, metadata.ParentID, seen); err != nil {
			return Chain{}, fmt.Errorf("%w: parent chain %s: %v", ErrCorrupt, metadata.ParentID, err)
		}
	}
	return chain, nil
}

// Verify performs the same complete immutable-chain validation as Get without exposing new mutable state.
func (unpacker *FileUnpacker) Verify(ctx context.Context, chainID string) error {
	_, err := unpacker.Get(ctx, chainID)
	return err
}

// Usage verifies one immutable chain before and after a unique-inode walk and
// returns bounded apparent and allocated rootfs storage without exposing paths.
func (unpacker *FileUnpacker) Usage(ctx context.Context, chainID string) (Usage, error) {
	unpacker.lifecycle.RLock()
	defer unpacker.lifecycle.RUnlock()
	chain, err := unpacker.get(ctx, chainID, make(map[string]struct{}))
	if err != nil {
		return Usage{}, err
	}
	usage, err := rootfsUsage(ctx, chain.RootFS)
	if err != nil {
		return Usage{}, err
	}
	if _, err := unpacker.get(ctx, chainID, make(map[string]struct{})); err != nil {
		return Usage{}, err
	}
	return usage, nil
}

// Recover validates the complete original unpack inventory before deleting any
// stale staging, and reports completed removals even when later checks fail.
func (unpacker *FileUnpacker) Recover(ctx context.Context) (report RecoverReport, resultErr error) {
	discovery, err := unpacker.Discover(ctx)
	if err != nil {
		return report, err
	}
	defer func() { resultErr = errors.Join(resultErr, discovery.Close()) }()
	return discovery.Recover(ctx)
}

// Remove deletes one verified chain only when no verified published child retains it as a parent.
func (unpacker *FileUnpacker) Remove(ctx context.Context, chainID string) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	release := unpacker.lock(chainID)
	defer release()
	unpacker.lifecycle.Lock()
	defer unpacker.lifecycle.Unlock()
	chain, err := unpacker.get(ctx, chainID, make(map[string]struct{}))
	if err != nil {
		return err
	}
	children, err := unpacker.publishedChildren(ctx, chain.ID)
	if err != nil {
		return err
	}
	if len(children) != 0 {
		return fmt.Errorf("%w: %v", ErrInUse, children)
	}
	if err := removeTree(filepath.Dir(chain.RootFS)); err != nil {
		return err
	}
	if err := unpacker.syncDirectoryFn(unpacker.chainsRoot); err != nil {
		return fmt.Errorf("%w: synchronize removed chain: %v", ErrDurability, err)
	}
	return nil
}

// validateChainLayout rejects extra or missing top-level chain entries before their names can affect verification.
func validateChainLayout(chainPath string) error {
	entries, err := os.ReadDir(chainPath)
	if err != nil {
		return fmt.Errorf("%w: read chain layout: %v", ErrCorrupt, err)
	}
	if len(entries) != 2 {
		return fmt.Errorf("%w: chain has unexpected top-level entries", ErrCorrupt)
	}
	foundMetadata, foundRootFS := false, false
	for _, entry := range entries {
		switch entry.Name() {
		case "metadata.json":
			foundMetadata = true
		case "rootfs":
			foundRootFS = true
		default:
			return fmt.Errorf("%w: unexpected chain entry %q", ErrCorrupt, entry.Name())
		}
	}
	if !foundMetadata || !foundRootFS {
		return fmt.Errorf("%w: incomplete chain layout", ErrCorrupt)
	}
	return nil
}

// unpackLocked performs one chain construction after per-chain duplicate publication has been excluded.
func (unpacker *FileUnpacker) unpackLocked(ctx context.Context, parentID, chainID string, descriptor content.Descriptor, expectedDiffID string, gzipped bool, input io.Reader) (Chain, error) {
	staging, err := os.MkdirTemp(unpacker.stagingRoot, "chain-")
	if err != nil {
		return Chain{}, err
	}
	defer removeTree(staging)
	if err := os.Chmod(staging, 0o700); err != nil {
		return Chain{}, err
	}
	rootfs := filepath.Join(staging, "rootfs")
	if err := os.Mkdir(rootfs, 0o700); err != nil {
		return Chain{}, err
	}
	if parentID != "" {
		parent, err := unpacker.get(ctx, parentID, make(map[string]struct{}))
		if err != nil {
			return Chain{}, err
		}
		if err := copyTree(parent.RootFS, rootfs); err != nil {
			return Chain{}, fmt.Errorf("copy parent rootfs: %w", err)
		}
	}
	reader := input
	if gzipped {
		gzipReader, err := gzip.NewReader(input)
		if err != nil {
			return Chain{}, fmt.Errorf("%w: open gzip stream: %v", ErrInvalidLayer, err)
		}
		defer gzipReader.Close()
		reader = gzipReader
	}
	decodedTar := filepath.Join(staging, "layer.tar")
	diffID, err := decodeLayer(reader, decodedTar)
	if err != nil {
		return Chain{}, err
	}
	if diffID != expectedDiffID {
		return Chain{}, fmt.Errorf("%w: layer diff ID %s differs from expected %s", ErrInvalidLayer, diffID, expectedDiffID)
	}
	if err := applyLayer(rootfs, decodedTar); err != nil {
		return Chain{}, err
	}
	if err := os.Remove(decodedTar); err != nil {
		return Chain{}, err
	}
	rootHash, err := rootfsHash(rootfs)
	if err != nil {
		return Chain{}, err
	}
	metadata := chainMetadata{SchemaVersion: metadataSchemaVersion, ID: chainID, ParentID: parentID,
		DiffID: diffID, DescriptorID: string(descriptor.Digest), DescriptorSize: descriptor.Size,
		MediaType: descriptor.MediaType, RootFSHash: rootHash}
	if err := writeMetadata(staging, metadata); err != nil {
		return Chain{}, err
	}
	if err := syncTree(staging); err != nil {
		return Chain{}, err
	}
	hexID, err := chainHex(chainID)
	if err != nil {
		return Chain{}, err
	}
	destination := filepath.Join(unpacker.chainsRoot, hexID)
	if err := publishNoReplace(staging, destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, getErr := unpacker.get(ctx, chainID, make(map[string]struct{}))
			if getErr != nil {
				return Chain{}, getErr
			}
			if !sameFilesystemIdentity(existing, parentID, expectedDiffID) {
				return Chain{}, ErrConflict
			}
			if err := unpacker.confirmPublishedDurability(); err != nil {
				return Chain{}, err
			}
			return existing, nil
		}
		return Chain{}, err
	}
	if err := unpacker.confirmPublishedDurability(); err != nil {
		return Chain{}, err
	}
	return unpacker.get(ctx, chainID, make(map[string]struct{}))
}

// confirmPublishedDurability synchronizes both sides of the chain rename so an
// exact retry cannot turn a prior uncertain publication into an unconfirmed success.
func (unpacker *FileUnpacker) confirmPublishedDurability() error {
	if err := unpacker.syncDirectoryFn(unpacker.chainsRoot); err != nil {
		return fmt.Errorf("%w: synchronize published chain: %v", ErrDurability, err)
	}
	if err := unpacker.syncDirectoryFn(unpacker.stagingRoot); err != nil {
		return fmt.Errorf("%w: synchronize staging rename: %v", ErrDurability, err)
	}
	return nil
}

// sameFilesystemIdentity confirms that a published rootfs represents the same
// ordered parent and uncompressed layer, independent of its compressed source.
func sameFilesystemIdentity(chain Chain, parentID, diffID string) bool {
	return chain.ParentID == parentID && chain.DiffID == diffID
}

// sameDescriptorSource identifies an exact compressed-blob replay whose prior
// DiffID proof can be reused without decoding the content representation again.
func sameDescriptorSource(chain Chain, descriptor content.Descriptor) bool {
	return chain.DescriptorID == string(descriptor.Digest) && chain.DescriptorSize == descriptor.Size && chain.MediaType == descriptor.MediaType
}

// lock returns an unlock function for one chain identity and prunes unused lock entries.
func (unpacker *FileUnpacker) lock(chainID string) func() {
	unpacker.mu.Lock()
	entry := unpacker.locks[chainID]
	if entry == nil {
		entry = &chainLock{}
		unpacker.locks[chainID] = entry
	}
	entry.refs++
	unpacker.mu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		unpacker.mu.Lock()
		entry.refs--
		if entry.refs == 0 && unpacker.locks[chainID] == entry {
			delete(unpacker.locks, chainID)
		}
		unpacker.mu.Unlock()
	}
}

// validateUnpackRoot checks that callers supplied an existing absolute non-root directory owned exclusively by this daemon user.
func validateUnpackRoot(root string) (string, error) {
	if root == "" || !filepath.IsAbs(root) {
		return "", errors.New("unpack root must be an absolute path")
	}
	clean := filepath.Clean(root)
	if clean == string(filepath.Separator) {
		return "", errors.New("unpack root must not be filesystem root")
	}
	if err := validateOwnedDirectory(clean); err != nil {
		return "", fmt.Errorf("unpack root: %w", err)
	}
	return clean, nil
}

// validateOwnedDirectory requires the exact owner-only mode used for every
// unpacker-managed control/root directory and rejects links or foreign owners.
func validateOwnedDirectory(name string) error {
	info, err := os.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 || info.Mode()&os.ModeSetuid != 0 || info.Mode()&os.ModeSetgid != 0 || info.Mode()&os.ModeSticky != 0 {
		return errors.New("must be an owner-only real directory with exact mode 0700")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return errors.New("must be owned by the effective daemon user")
	}
	return nil
}

// publishNoReplace atomically makes a fully synced staging directory visible without replacing another writer's chain.
func publishNoReplace(staging, destination string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return os.ErrExist
		}
		return err
	}
	return nil
}

// syncDirectory flushes a directory entry update before its caller returns a published success.
func syncDirectory(name string) error {
	directory, err := os.Open(name)
	if err != nil {
		return err
	}
	err = directory.Sync()
	closeErr := directory.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// contextError turns nil or canceled caller contexts into failures before a new filesystem side effect.
func contextError(ctx context.Context) error {
	if ctx == nil {
		return errors.New("unpack context is nil")
	}
	return ctx.Err()
}
