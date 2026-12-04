package unpack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const recoveryInventoryLimit = 1 << 20

// RecoveryDiscovery retains one complete original unpack inventory without
// holding lifecycle locks across calls. Startup callers keep writers quiescent;
// Verify rejects intervening drift, and Recover consumes only captured staging.
// Close releases this discovery's descriptors, never the FileUnpacker itself.
type RecoveryDiscovery interface {
	Verify(context.Context) error
	VerifyFinal(context.Context) error
	Recover(context.Context) (RecoverReport, error)
	Close() error
}

// recoveryDiscovery shares descriptor ownership even when its small handle is
// copied; the mutex and original inventory live in the pointed-to state.
type recoveryDiscovery struct{ state *recoveryDiscoveryState }

// recoveryDiscoveryState serializes use of three retained original directory
// descriptors and removes only successfully unlinked members from its inventory.
type recoveryDiscoveryState struct {
	mu        sync.Mutex
	unpacker  *FileUnpacker
	rootPath  string
	roots     [3]*os.File
	nodes     map[string]recoveryNode
	staging   []string
	attempted bool
	closed    bool
}

// recoveryNode excludes access times and mutable directory enumeration counters;
// exact directory membership is represented by all descendant map entries.
type recoveryNode struct {
	stat    unix.Stat_t
	mountID uint64
	digest  [sha256.Size]byte
	raw     []byte
	link    string
}

// Discover captures all original unpack roots, published trees and staging
// entries before validating every published parent chain. It never creates,
// synchronizes or deletes files, and releases its read lock before returning.
func (unpacker *FileUnpacker) Discover(ctx context.Context) (RecoveryDiscovery, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	unpacker.lifecycle.RLock()
	defer unpacker.lifecycle.RUnlock()
	state := &recoveryDiscoveryState{unpacker: unpacker, rootPath: filepath.Dir(unpacker.chainsRoot)}
	if err := state.openRoots(); err != nil {
		return nil, errors.Join(err, state.close())
	}
	var err error
	state.nodes, err = state.capture(ctx, recoveryInventoryLimit)
	if err == nil {
		err = state.validatePublished(ctx)
	}
	if err == nil {
		err = state.verifyOriginal(ctx)
	}
	if err != nil {
		return nil, errors.Join(err, state.close())
	}
	for name := range state.nodes {
		if filepath.Dir(name) == ".staging" {
			state.staging = append(state.staging, name)
		}
	}
	sort.Strings(state.staging)
	return &recoveryDiscovery{state: state}, nil
}

// openRoots retains the original private root and both fixed children with
// no-follow opens, and refuses a FileUnpacker whose configured layout diverged.
func (state *recoveryDiscoveryState) openRoots() error {
	if state.rootPath == "." || !filepath.IsAbs(state.rootPath) || state.unpacker.chainsRoot != filepath.Join(state.rootPath, "chains") || state.unpacker.stagingRoot != filepath.Join(state.rootPath, ".staging") {
		return fmt.Errorf("%w: unpack root layout differs", ErrCorrupt)
	}
	fd, err := unix.Open(state.rootPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.Join(ErrCorrupt, err)
	}
	state.roots[0] = os.NewFile(uintptr(fd), state.rootPath)
	for index, name := range []string{"chains", ".staging"} {
		file, err := openRecoveryDirectory(state.roots[0], name)
		if err != nil {
			return errors.Join(ErrCorrupt, err)
		}
		state.roots[index+1] = file
	}
	return state.verifyRoots(state.nodes)
}

// verifyRoots compares named and held original root descriptors after all child
// reads and closes. It never adopts a newly opened replacement as a new baseline.
func (state *recoveryDiscoveryState) verifyRoots(original map[string]recoveryNode) error {
	if state.unpacker.chainsRoot != filepath.Join(state.rootPath, "chains") || state.unpacker.stagingRoot != filepath.Join(state.rootPath, ".staging") {
		return fmt.Errorf("%w: unpacker root configuration changed", ErrCorrupt)
	}
	for index, relative := range []string{".", "chains", ".staging"} {
		file := state.roots[index]
		if file == nil {
			return fmt.Errorf("%w: discovery descriptor is closed", ErrCorrupt)
		}
		held, err := recoveryIdentity(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
		if err != nil || !privateRecoveryDirectory(held) {
			return errors.Join(ErrCorrupt, err)
		}
		named, err := recoveryIdentity(unix.AT_FDCWD, filepath.Join(state.rootPath, relative), unix.AT_SYMLINK_NOFOLLOW)
		if err != nil || named.stat != held.stat || named.mountID != held.mountID {
			return errors.Join(ErrCorrupt, err)
		}
		if original != nil {
			want, exists := original[relative]
			if !exists || want.stat != held.stat || want.mountID != held.mountID {
				return fmt.Errorf("%w: original unpack root changed", ErrCorrupt)
			}
		}
	}
	return nil
}

// recoveryIdentity reads stable native identity while excluding atime and the
// directory size/link/timestamp changes caused by known child removals.
func recoveryIdentity(fd int, name string, flags int) (recoveryNode, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(fd, name, &stat, flags); err != nil {
		return recoveryNode{}, err
	}
	var extended unix.Statx_t
	if err := unix.Statx(fd, name, flags, unix.STATX_INO|unix.STATX_MNT_ID, &extended); err != nil {
		return recoveryNode{}, err
	}
	if stat.Ino == 0 || stat.Nlink == 0 || extended.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_INO|unix.STATX_MNT_ID || extended.Ino != stat.Ino || extended.Mnt_id == 0 {
		return recoveryNode{}, ErrCorrupt
	}
	stat.Atim = unix.Timespec{}
	if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
		stat.Size, stat.Blocks, stat.Nlink = 0, 0, 0
		stat.Mtim, stat.Ctim = unix.Timespec{}, unix.Timespec{}
	}
	return recoveryNode{stat: stat, mountID: extended.Mnt_id}, nil
}

// privateRecoveryDirectory preserves the existing exact daemon-owned 0700
// control-directory admission policy, without applying it to image payloads.
func privateRecoveryDirectory(node recoveryNode) bool {
	return node.stat.Mode == unix.S_IFDIR|0o700 && node.stat.Uid == uint32(os.Geteuid())
}

// sameRecoveryMount rejects both device changes and bind-mount boundaries;
// first observation of a mounted child never grants staging deletion authority.
func sameRecoveryMount(parent, child recoveryNode) bool {
	return parent.stat.Dev == child.stat.Dev && parent.mountID == child.mountID
}

// openRecoveryDirectory opens one real child relative to a caller-owned parent;
// every successful return transfers a new read-only descriptor to its caller.
func openRecoveryDirectory(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(parent.Name(), name)), nil
}

// capture reads every name and native inode under the held root with a global
// entry bound. Regular bytes are hashed without allocating their full contents;
// original published metadata is additionally retained verbatim for comparison.
func (state *recoveryDiscoveryState) capture(ctx context.Context, limit int) (map[string]recoveryNode, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if limit < 3 {
		return nil, fmt.Errorf("%w: unpack inventory bound exceeded", ErrCorrupt)
	}
	if err := state.verifyRoots(state.nodes); err != nil {
		return nil, err
	}
	nodes := make(map[string]recoveryNode)
	root, err := openRecoveryDirectory(state.roots[0], ".")
	if err != nil {
		return nil, err
	}
	rootNode, err := recoveryIdentity(int(root.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		nodes["."] = rootNode
		err = captureRecoveryDirectory(ctx, root, ".", nodes, limit)
	}
	err = errors.Join(err, root.Close())
	if err == nil {
		err = state.verifyRoots(state.nodes)
	}
	if err != nil {
		return nil, errors.Join(ErrCorrupt, err)
	}
	return nodes, nil
}

// captureRecoveryDirectory bounds each read by the remaining whole-inventory
// budget, follows only held real directories, and rechecks each node after reads.
func captureRecoveryDirectory(ctx context.Context, directory *os.File, relative string, nodes map[string]recoveryNode, limit int) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	entries, err := directory.ReadDir(limit - len(nodes) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries) > limit-len(nodes) {
		return fmt.Errorf("%w: unpack inventory exceeds %d entries", ErrCorrupt, limit)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if len(nodes) == limit {
			return fmt.Errorf("%w: unpack inventory exceeds %d entries", ErrCorrupt, limit)
		}
		name := filepath.Join(relative, entry.Name())
		node, err := captureRecoveryNode(ctx, directory, entry.Name(), name)
		if err != nil {
			return err
		}
		if !sameRecoveryMount(nodes[relative], node) {
			return fmt.Errorf("%w: inventory crosses an undeclared mount", ErrCorrupt)
		}
		nodes[name] = node
		if node.stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			child, err := openRecoveryDirectory(directory, entry.Name())
			if err != nil {
				return err
			}
			held, heldErr := recoveryIdentity(int(child.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
			if heldErr == nil && (held.stat != node.stat || held.mountID != node.mountID) {
				heldErr = ErrCorrupt
			}
			if heldErr == nil {
				heldErr = captureRecoveryDirectory(ctx, child, name, nodes, limit)
			}
			if err := errors.Join(heldErr, child.Close()); err != nil {
				return err
			}
		}
		after, err := recoveryIdentity(int(directory.Fd()), entry.Name(), unix.AT_SYMLINK_NOFOLLOW)
		if err != nil || after.stat != node.stat || after.mountID != node.mountID {
			return errors.Join(ErrCorrupt, err)
		}
	}
	return contextError(ctx)
}

// captureRecoveryNode keeps exact regular bytes and symlink text tied to the
// original native inode; unsupported entries fail before any recovery mutation.
func captureRecoveryNode(ctx context.Context, parent *os.File, name, relative string) (recoveryNode, error) {
	node, err := recoveryIdentity(int(parent.Fd()), name, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return recoveryNode{}, err
	}
	switch node.stat.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
	case unix.S_IFLNK:
		buffer := make([]byte, 4097)
		count, err := unix.Readlinkat(int(parent.Fd()), name, buffer)
		if err != nil || count == len(buffer) {
			return recoveryNode{}, errors.Join(ErrCorrupt, err)
		}
		node.link = string(buffer[:count])
	case unix.S_IFREG:
		fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return recoveryNode{}, err
		}
		file := os.NewFile(uintptr(fd), relative)
		held, readErr := recoveryIdentity(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
		if readErr == nil && (held.stat != node.stat || held.mountID != node.mountID) {
			readErr = ErrCorrupt
		}
		if readErr == nil {
			node.digest, node.raw, readErr = recoveryFileBytes(ctx, file, node.stat.Size, strings.HasPrefix(relative, "chains/") && filepath.Base(relative) == "metadata.json" && strings.Count(relative, string(filepath.Separator)) == 2)
		}
		if err := errors.Join(readErr, file.Close()); err != nil {
			return recoveryNode{}, err
		}
	default:
		return recoveryNode{}, fmt.Errorf("%w: unsupported inventory entry %q", ErrCorrupt, relative)
	}
	after, err := recoveryIdentity(int(parent.Fd()), name, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || after.stat != node.stat || after.mountID != node.mountID {
		return recoveryNode{}, errors.Join(ErrCorrupt, err)
	}
	return node, contextError(ctx)
}

// recoveryFileBytes hashes exactly the original bounded file extent with
// cancellation checks; only private metadata receives an in-memory byte copy.
func recoveryFileBytes(ctx context.Context, file *os.File, size int64, metadata bool) ([sha256.Size]byte, []byte, error) {
	var result [sha256.Size]byte
	if size < 0 || (metadata && size > 64<<10) {
		return result, nil, ErrCorrupt
	}
	digest := sha256.New()
	var raw bytes.Buffer
	var output io.Writer = digest
	if metadata {
		output = io.MultiWriter(digest, &raw)
	}
	reader := io.NewSectionReader(file, 0, size)
	buffer := make([]byte, 64<<10)
	var total int64
	for {
		if err := contextError(ctx); err != nil {
			return result, nil, err
		}
		count, err := reader.Read(buffer)
		if count != 0 {
			_, _ = output.Write(buffer[:count])
			total += int64(count)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return result, nil, err
		}
	}
	if total != size {
		return result, nil, ErrCorrupt
	}
	copy(result[:], digest.Sum(nil))
	return result, raw.Bytes(), nil
}

// validatePublished rejects unknown control names and staging roots before
// invoking the existing complete metadata, rootfs and recursive-parent checks.
func (state *recoveryDiscoveryState) validatePublished(ctx context.Context) error {
	var chains []string
	for name, node := range state.nodes {
		if name == "." {
			continue
		}
		switch filepath.Dir(name) {
		case ".":
			if name != "chains" && name != ".staging" {
				return fmt.Errorf("%w: unexpected unpack root entry %q", ErrCorrupt, name)
			}
		case "chains":
			if !privateRecoveryDirectory(node) || !validSHA256Digest("sha256:"+filepath.Base(name)) {
				return fmt.Errorf("%w: unexpected chain entry %q", ErrCorrupt, name)
			}
			chains = append(chains, "sha256:"+filepath.Base(name))
		case ".staging":
			if !privateRecoveryDirectory(node) || !strings.HasPrefix(filepath.Base(name), "chain-") {
				return fmt.Errorf("%w: unexpected staging entry %q", ErrCorrupt, name)
			}
		}
	}
	sort.Strings(chains)
	for _, chainID := range chains {
		if _, err := state.unpacker.get(ctx, chainID, make(map[string]struct{})); err != nil {
			return errors.Join(ErrCorrupt, err)
		}
	}
	return contextError(ctx)
}

// verifyOriginal compares against the first inventory minus this handle's own
// confirmed removals; a later valid tree can never refresh its original witness.
func (state *recoveryDiscoveryState) verifyOriginal(ctx context.Context) error {
	current, err := state.capture(ctx, recoveryInventoryLimit)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, state.nodes) {
		return fmt.Errorf("%w: original unpack inventory changed", ErrCorrupt)
	}
	return state.verifyRoots(state.nodes)
}

// Verify rechecks the captured complete inventory while allowing independent
// readonly Get calls; a closed or failed handle cannot establish a new witness.
func (discovery *recoveryDiscovery) Verify(ctx context.Context) error {
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return fmt.Errorf("%w: unpack discovery is closed", ErrCorrupt)
	}
	state.unpacker.lifecycle.RLock()
	defer state.unpacker.lifecycle.RUnlock()
	return state.verifyOriginal(ctx)
}

// VerifyFinal checks the exact remaining original inventory after Close, so a
// later component's Close callback cannot replace an already-closed unpack
// witness unnoticed. It opens only temporary native readers, never changes the
// saved baseline, invokes no semantic/sync hooks, and never restores Recover.
func (discovery *recoveryDiscovery) VerifyFinal(ctx context.Context) (resultErr error) {
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if err := contextError(ctx); err != nil {
		return err
	}
	if !state.closed {
		return fmt.Errorf("%w: final unpack verification requires Close", ErrCorrupt)
	}
	state.unpacker.lifecycle.RLock()
	defer state.unpacker.lifecycle.RUnlock()
	temporary := &recoveryDiscoveryState{unpacker: state.unpacker, rootPath: state.rootPath, nodes: state.nodes}
	defer func() {
		resultErr = errors.Join(resultErr, temporary.close(), state.verifyNamedRoots(), contextError(ctx))
	}()
	if err := temporary.openRoots(); err != nil {
		return err
	}
	return temporary.verifyOriginal(ctx)
}

// verifyNamedRoots finishes final verification after all temporary native
// readers are closed; each configured name must still denote its first inode,
// mount and private control identity, without reopening a recovery handle.
func (state *recoveryDiscoveryState) verifyNamedRoots() error {
	if state.unpacker.chainsRoot != filepath.Join(state.rootPath, "chains") || state.unpacker.stagingRoot != filepath.Join(state.rootPath, ".staging") {
		return fmt.Errorf("%w: unpacker root configuration changed", ErrCorrupt)
	}
	for _, relative := range []string{".", "chains", ".staging"} {
		want, exists := state.nodes[relative]
		if !exists {
			return ErrCorrupt
		}
		named, err := recoveryIdentity(unix.AT_FDCWD, filepath.Join(state.rootPath, relative), unix.AT_SYMLINK_NOFOLLOW)
		if err != nil || !privateRecoveryDirectory(named) || named.stat != want.stat || named.mountID != want.mountID {
			return errors.Join(ErrCorrupt, err)
		}
	}
	return nil
}

// Recover performs complete pre-effect validation, then removes only original
// staging members with an exact remaining-inventory check before every unlink.
// It is callable once. Errors preserve the actual count of fully removed staging
// roots and keep the remaining original witness available until explicit Close.
func (discovery *recoveryDiscovery) Recover(ctx context.Context) (report RecoverReport, resultErr error) {
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.attempted {
		return report, fmt.Errorf("%w: unpack discovery is closed", ErrCorrupt)
	}
	state.attempted = true
	state.unpacker.lifecycle.Lock()
	defer state.unpacker.lifecycle.Unlock()
	if err := state.verifyOriginal(ctx); err != nil {
		return report, err
	}
	for _, staging := range state.staging {
		if _, exists := state.nodes[staging]; !exists {
			continue
		}
		var entries []string
		for name := range state.nodes {
			if name == staging || strings.HasPrefix(name, staging+string(filepath.Separator)) {
				entries = append(entries, name)
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(entries)))
		for _, name := range entries {
			if err := state.verifyOriginal(ctx); err != nil {
				return report, err
			}
			err := state.removeOriginal(ctx, name)
			if name == staging {
				if _, exists := state.nodes[staging]; !exists {
					report.RemovedStaging++
				}
			}
			if err != nil {
				return report, err
			}
		}
		syncErr := state.unpacker.syncDirectoryFn(state.unpacker.stagingRoot)
		if err := errors.Join(syncErr, state.verifyOriginal(ctx)); err != nil {
			return report, err
		}
	}
	return report, state.verifyOriginal(ctx)
}

// removeOriginal anchors every ancestor and selected entry to its original
// inode, uses descriptor-relative unlink, and records only completed mutations.
func (state *recoveryDiscoveryState) removeOriginal(ctx context.Context, name string) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	parent, err := state.openOriginalDirectory(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	node, err := captureRecoveryNode(ctx, parent, filepath.Base(name), name)
	if err != nil || !reflect.DeepEqual(node, state.nodes[name]) {
		return errors.Join(ErrCorrupt, err)
	}
	if err := state.verifyRoots(state.nodes); err != nil {
		return err
	}
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(name), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	original := os.NewFile(uintptr(fd), name)
	defer func() { resultErr = errors.Join(resultErr, original.Close()) }()
	held, err := recoveryIdentity(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || held.stat != node.stat || held.mountID != node.mountID {
		return errors.Join(ErrCorrupt, err)
	}
	flags := 0
	if node.stat.Mode&unix.S_IFMT == unix.S_IFDIR {
		flags = unix.AT_REMOVEDIR
	}
	if err := unix.Unlinkat(int(parent.Fd()), filepath.Base(name), flags); err != nil {
		return err
	}
	delete(state.nodes, name)
	if node.stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		if err := state.recordOriginalUnlink(original, node); err != nil {
			return err
		}
	}
	return nil
}

// recordOriginalUnlink preserves hard-linked staging trees by accounting only
// the known unlink's link-count and ctime changes on the still-held original
// inode. Every other stat field and all originally captured bytes stay fixed.
func (state *recoveryDiscoveryState) recordOriginalUnlink(original *os.File, before recoveryNode) error {
	var after unix.Stat_t
	if err := unix.Fstat(int(original.Fd()), &after); err != nil {
		return err
	}
	after.Atim = unix.Timespec{}
	want := before.stat
	want.Nlink--
	want.Ctim = after.Ctim
	if after != want {
		return fmt.Errorf("%w: original unlinked inode changed", ErrCorrupt)
	}
	for name, node := range state.nodes {
		if node.stat.Dev == after.Dev && node.stat.Ino == after.Ino {
			node.stat.Nlink, node.stat.Ctim = after.Nlink, after.Ctim
			state.nodes[name] = node
		}
	}
	return nil
}

// openOriginalDirectory reopens a path only to compare it with every retained
// original ancestor identity; no newly opened directory becomes cleanup authority.
func (state *recoveryDiscoveryState) openOriginalDirectory(relative string) (*os.File, error) {
	current, err := openRecoveryDirectory(state.roots[0], ".")
	if err != nil {
		return nil, err
	}
	prefix := "."
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "." {
			continue
		}
		prefix = filepath.Join(prefix, part)
		child, openErr := openRecoveryDirectory(current, part)
		err := errors.Join(openErr, current.Close())
		if err != nil {
			if child != nil {
				err = errors.Join(err, child.Close())
			}
			return nil, err
		}
		current = child
		held, err := recoveryIdentity(int(current.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
		want, exists := state.nodes[prefix]
		if err != nil || !exists || held.stat != want.stat || held.mountID != want.mountID || !sameRecoveryMount(state.nodes["."], held) {
			return nil, errors.Join(ErrCorrupt, err, current.Close())
		}
	}
	return current, nil
}

// Close idempotently consumes only this discovery's retained descriptors;
// readonly and mutating FileUnpacker methods continue to use their own paths.
func (discovery *recoveryDiscovery) Close() error {
	discovery.state.mu.Lock()
	defer discovery.state.mu.Unlock()
	return discovery.state.close()
}

// close releases the shared state's original root descriptors exactly once;
// callers hold its mutex or have not yet published the handle.
func (state *recoveryDiscoveryState) close() error {
	if state.closed {
		return nil
	}
	state.closed = true
	var result error
	for index, file := range state.roots {
		state.roots[index] = nil
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	return result
}
