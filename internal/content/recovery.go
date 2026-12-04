//go:build linux

package content

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"sync"

	"golang.org/x/sys/unix"
)

// RecoveryDiscovery retains the original complete inventory across the image
// service's other read-only checks. The caller keeps startup quiescent; no store
// lock survives a method call. Unknown staging is reported but never cleaned.
type RecoveryDiscovery interface {
	Report() RecoveryReport
	Verify(context.Context) error
	Recover(context.Context) (RecoveryReport, error)
	Close() error
	VerifyFinal(context.Context) error
}

// recoveryDiscovery shares its lifetime through one pointer, including aliases;
// it owns only reopened descriptors and never closes its borrowed FileStore.
type recoveryDiscovery struct {
	mu        sync.Mutex
	store     *FileStore
	roots     [4]recoveryRoot
	entries   []recoveryEntry
	files     fileOperations
	report    RecoveryReport
	closed    bool
	failed    error
	attempted bool
	complete  bool
}

// recoveryRoot keeps immutable root identity while allowing only the expected
// directory-entry changes produced by this recovery's original staging unlinks.
type recoveryRoot struct {
	file     *os.File
	relative string
	stat     unix.Stat_t
	mountID  uint64
}

// recoveryEntry retains the first inode and byte digest, never replacing either
// with later observations. Unknown entries use O_PATH and grant no unlink right.
type recoveryEntry struct {
	file    *os.File
	parent  int
	name    string
	stat    unix.Stat_t
	mountID uint64
	digest  [sha256.Size]byte
	known   bool
	removed bool
}

// Discover opens existing inventory without mkdir, chmod, Sync or unlink and
// hashes every published blob, even without an Image or descriptor reference.
// A returned handle with Preserved entries remains useful only for diagnostics:
// its Verify and Recover fail closed. No FileStore lock is retained on return.
func (store *FileStore) Discover(ctx context.Context) (result RecoveryDiscovery, resultErr error) {
	if err := validateContext(ctx); err != nil {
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
	discovery := &recoveryDiscovery{store: store, files: store.files}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, discovery.Close())
		}
	}()
	for index, relative := range []string{"", "blobs", "blobs/sha256", "staging"} {
		var file *os.File
		var err error
		if index == 0 {
			file, err = reopenDirectory(store.rootDir)
		} else {
			file, err = openDirectoryBeneath(int(store.rootDir.Fd()), relative)
		}
		if err != nil {
			return nil, err
		}
		discovery.roots[index] = recoveryRoot{file: file, relative: relative}
		root := &discovery.roots[index]
		if _, err := validatePrivateDirectory(file); err != nil {
			return nil, errors.Join(ErrUnsafeRoot, err)
		}
		if err := unix.Fstat(int(file.Fd()), &root.stat); err != nil {
			return nil, err
		}
		root.mountID, err = recoveryMountID(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, root.stat.Ino)
		if err != nil {
			return nil, err
		}
		if root.mountID != discovery.roots[0].mountID || root.stat.Dev != discovery.roots[0].stat.Dev {
			return nil, fmt.Errorf("%w: fixed content directory crosses the original root mount", ErrUnsafeRoot)
		}
	}
	for parent := 2; parent < 4; parent++ {
		names, err := discovery.names(parent)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			entry, err := discovery.captureEntry(ctx, parent, name)
			discovery.entries = append(discovery.entries, entry)
			if err != nil {
				return nil, err
			}
			if !entry.known {
				discovery.report.Preserved++
			}
		}
	}
	if err := discovery.verifyOriginals(ctx); err != nil {
		return nil, err
	}
	discovery.complete = true
	return discovery, nil
}

// Report returns independent counts, including actual partial cleanup progress,
// without probing the filesystem or granting permission to resume a failed run.
func (discovery *recoveryDiscovery) Report() RecoveryReport {
	discovery.mu.Lock()
	defer discovery.mu.Unlock()
	return discovery.report
}

// Verify compares the complete original graph and bytes after later component
// discovery. It never takes a new baseline or promotes unknown staging to owned.
func (discovery *recoveryDiscovery) Verify(ctx context.Context) error {
	discovery.mu.Lock()
	defer discovery.mu.Unlock()
	if err := discovery.available(ctx); err != nil {
		return err
	}
	if err := discovery.store.beginRead(); err != nil {
		return err
	}
	defer discovery.store.gate.RUnlock()
	discovery.store.mutations.RLock()
	defer discovery.store.mutations.RUnlock()
	if err := discovery.verifyOriginals(ctx); err != nil {
		return err
	}
	if discovery.report.Preserved != 0 {
		return fmt.Errorf("%w: %d unknown staging entries preserved", ErrUnknownInventory, discovery.report.Preserved)
	}
	return nil
}

// Recover removes only original eligible staging after every component has
// passed the caller's global gate. Each unlink, Sync and Close is surrounded by
// the remaining original graph; failure preserves its actual removal count.
func (discovery *recoveryDiscovery) Recover(ctx context.Context) (report RecoveryReport, resultErr error) {
	discovery.mu.Lock()
	defer discovery.mu.Unlock()
	defer func() {
		if resultErr != nil {
			discovery.failed = resultErr
		}
	}()
	if err := discovery.available(ctx); err != nil {
		return discovery.report, err
	}
	if discovery.attempted {
		return discovery.report, errors.Join(ErrUnknownInventory, errors.New("content recovery was already attempted"), discovery.failed)
	}
	discovery.attempted = true
	if err := discovery.store.beginRead(); err != nil {
		return discovery.report, err
	}
	defer discovery.store.gate.RUnlock()
	// Discovery retains no lock between calls. During actual cleanup this
	// exclusive mutation lock preserves the store's original exclusion of Put
	// and Delete; callers perform independent read-only checks outside Recover.
	discovery.store.mutations.Lock()
	defer discovery.store.mutations.Unlock()
	if err := discovery.verifyOriginals(ctx); err != nil {
		return discovery.report, err
	}
	if discovery.report.Preserved != 0 {
		return discovery.report, fmt.Errorf("%w: %d unknown staging entries preserved", ErrUnknownInventory, discovery.report.Preserved)
	}
	for index := range discovery.entries {
		entry := &discovery.entries[index]
		if entry.parent != 3 || entry.removed {
			continue
		}
		if err := discovery.verifyOriginals(ctx); err != nil {
			return discovery.report, err
		}
		err := discovery.files.recoveryUnlink(discovery.roots[3].file, entry.name)
		var held unix.Stat_t
		statErr := unix.Fstat(int(entry.file.Fd()), &held)
		if statErr == nil && held.Nlink == 0 {
			entry.removed = true
			discovery.report.Removed++
		}
		if err != nil || statErr != nil || held.Nlink != 0 {
			return discovery.report, errors.Join(ErrDurability, ErrUnknownInventory, err, statErr)
		}
		if err := discovery.verifyOriginals(ctx); err != nil {
			return discovery.report, errors.Join(ErrDurability, err)
		}
		if err := discovery.files.syncDirectory(discovery.roots[3].file); err != nil {
			return discovery.report, errors.Join(ErrDurability, err)
		}
		if err := discovery.verifyOriginals(ctx); err != nil {
			return discovery.report, err
		}
		file := entry.file
		entry.file = nil
		if err := closeRecoveryFile(file, discovery.files.recoveryClose); err != nil {
			return discovery.report, err
		}
		if err := discovery.verifyOriginals(ctx); err != nil {
			return discovery.report, err
		}
	}
	return discovery.report, nil
}

// Close consumes this discovery once, drains its descriptors, then rechecks the
// original graph after the last Close callback using the still-owned FileStore
// roots. The borrowed store must outlive this handle and is never closed here.
func (discovery *recoveryDiscovery) Close() error {
	if discovery == nil {
		return nil
	}
	discovery.mu.Lock()
	defer discovery.mu.Unlock()
	if discovery.closed {
		return nil
	}
	discovery.closed = true
	var result error
	borrowed := discovery.complete
	if borrowed {
		if err := discovery.store.beginRead(); err != nil {
			result = err
			borrowed = false
		} else {
			defer discovery.store.gate.RUnlock()
		}
	}
	for index := range discovery.entries {
		file := discovery.entries[index].file
		discovery.entries[index].file = nil
		result = errors.Join(result, closeRecoveryFile(file, discovery.files.recoveryClose))
	}
	for index := len(discovery.roots) - 1; index >= 0; index-- {
		file := discovery.roots[index].file
		discovery.roots[index].file = nil
		result = errors.Join(result, closeRecoveryFile(file, discovery.files.recoveryClose))
	}
	if borrowed {
		result = errors.Join(result, discovery.verifyAfterClose(context.Background()))
	}
	return result
}

// VerifyFinal lets image startup recheck this closed handle after another
// component's final callback. It uses only native reads against the unchanged
// original records; it cannot revive cleanup or accept a replacement baseline.
// The borrowed FileStore must remain open until all final checks have finished.
func (discovery *recoveryDiscovery) VerifyFinal(ctx context.Context) error {
	discovery.mu.Lock()
	defer discovery.mu.Unlock()
	if err := validateContext(ctx); err != nil {
		return err
	}
	if !discovery.closed || !discovery.complete {
		return fmt.Errorf("%w: final verification requires a closed complete discovery", ErrUnknownInventory)
	}
	if err := discovery.store.beginRead(); err != nil {
		return err
	}
	defer discovery.store.gate.RUnlock()
	discovery.store.mutations.RLock()
	defer discovery.store.mutations.RUnlock()
	if err := discovery.verifyAfterClose(ctx); err != nil {
		return err
	}
	if discovery.report.Preserved != 0 {
		return fmt.Errorf("%w: %d unknown staging entries preserved", ErrUnknownInventory, discovery.report.Preserved)
	}
	return nil
}

// verifyAfterClose compares newly opened readers strictly with the retained
// original stat/hash records, never capturing replacement authority. Its own
// closes are native, so no further injected callback follows the terminal check.
func (discovery *recoveryDiscovery) verifyAfterClose(ctx context.Context) (resultErr error) {
	verification := &recoveryDiscovery{store: discovery.store, roots: discovery.roots, files: discovery.files}
	verification.files.recoveryClose = (*os.File).Close
	verification.entries = append([]recoveryEntry(nil), discovery.entries...)
	defer func() {
		for _, entry := range verification.entries {
			resultErr = errors.Join(resultErr, closeRecoveryFile(entry.file, (*os.File).Close))
		}
		for _, root := range verification.roots {
			resultErr = errors.Join(resultErr, closeRecoveryFile(root.file, (*os.File).Close))
		}
	}()
	for index := range verification.roots {
		root := &verification.roots[index]
		var err error
		if index == 0 {
			root.file, err = reopenDirectory(discovery.store.rootDir)
		} else {
			root.file, err = openDirectoryBeneath(int(discovery.store.rootDir.Fd()), root.relative)
		}
		if err != nil {
			return errors.Join(ErrUnknownInventory, err)
		}
	}
	for index := range verification.entries {
		entry := &verification.entries[index]
		if entry.removed {
			continue
		}
		flags := unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW
		if entry.known {
			flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
		}
		fd, err := unix.Openat(int(verification.roots[entry.parent].file.Fd()), entry.name, flags, 0)
		if err != nil {
			return errors.Join(ErrUnknownInventory, err)
		}
		entry.file = os.NewFile(uintptr(fd), entry.name)
	}
	return verification.verifyOriginals(ctx)
}

// available rejects canceled or closed discovery before any further access;
// Verify remains available after a partial recovery without renewing authority.
func (discovery *recoveryDiscovery) available(ctx context.Context) error {
	if err := validateContext(ctx); err != nil {
		return err
	}
	if discovery.closed {
		return ErrClosed
	}
	return nil
}

// captureEntry retains the first no-follow inode and exact byte digest. Unknown
// staging shapes are pinned with O_PATH, avoiding FIFO/device reads or symlinks.
func (discovery *recoveryDiscovery) captureEntry(ctx context.Context, parent int, name string) (entry recoveryEntry, resultErr error) {
	entry.parent, entry.name = parent, name
	directory := discovery.roots[parent].file
	if err := unix.Fstatat(int(directory.Fd()), name, &entry.stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return entry, err
	}
	entry.known = entry.stat.Mode == unix.S_IFREG|uint32(privateBlobMode) && entry.stat.Uid == uint32(os.Geteuid()) && entry.stat.Nlink == 1 && entry.stat.Size >= 0
	if parent == 2 {
		if len(name) != 64 || !isLowerHex(name) || !entry.known {
			return entry, fmt.Errorf("%w: unknown published entry %q", ErrInvalidBlob, name)
		}
	} else {
		entry.known = entry.known && validStagingName(name)
	}
	flags := unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW
	if entry.known {
		flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	}
	fd, err := unix.Openat(int(directory.Fd()), name, flags, 0)
	if err != nil {
		return entry, err
	}
	entry.file = os.NewFile(uintptr(fd), name)
	entry.mountID, err = recoveryMountID(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, entry.stat.Ino)
	if err != nil {
		return entry, err
	}
	if entry.mountID != discovery.roots[parent].mountID || entry.stat.Dev != discovery.roots[parent].stat.Dev {
		return entry, fmt.Errorf("%w: content entry crosses its original parent mount", ErrUnknownInventory)
	}
	if err := discovery.verifyEntryIdentity(entry); err != nil {
		return entry, err
	}
	if entry.known {
		entry.digest, err = hashRecoveryFile(ctx, entry.file, entry.stat.Size)
		if err != nil {
			return entry, err
		}
		if parent == 2 && hex.EncodeToString(entry.digest[:]) != name {
			return entry, fmt.Errorf("%w: published blob %s differs from its digest", ErrContentMismatch, name)
		}
	}
	return entry, discovery.verifyEntryIdentity(entry)
}

// verifyOriginals checks exact names, all byte digests, and native original
// identities after every temporary enumeration descriptor has been closed.
func (discovery *recoveryDiscovery) verifyOriginals(ctx context.Context) error {
	if err := validateContext(ctx); err != nil {
		return err
	}
	if err := discovery.verifyRoots(); err != nil {
		return err
	}
	expected := [4][]string{{"blobs", "staging"}, {"sha256"}, {}, {}}
	for _, entry := range discovery.entries {
		if !entry.removed {
			expected[entry.parent] = append(expected[entry.parent], entry.name)
		}
	}
	for index := range discovery.roots {
		names, err := discovery.names(index)
		if err != nil || !reflect.DeepEqual(names, expected[index]) {
			return errors.Join(fmt.Errorf("%w: directory %q changed original entries", ErrUnknownInventory, discovery.roots[index].relative), err)
		}
	}
	for _, entry := range discovery.entries {
		if err := discovery.verifyEntryIdentity(entry); err != nil {
			return err
		}
		if entry.known && !entry.removed {
			digest, err := hashRecoveryFile(ctx, entry.file, entry.stat.Size)
			if err != nil || digest != entry.digest {
				return errors.Join(ErrUnknownInventory, err)
			}
		}
	}
	if err := discovery.verifyRoots(); err != nil {
		return err
	}
	// All injectable enumeration Close calls have completed. Native enumeration
	// now fences insertions into an earlier directory during a later callback.
	for index := range discovery.roots {
		names, err := recoveryDirectoryNames(discovery.roots[index].file, (*os.File).Close)
		if err != nil || !reflect.DeepEqual(names, expected[index]) {
			return errors.Join(ErrUnknownInventory, err)
		}
	}
	for _, entry := range discovery.entries {
		if err := discovery.verifyEntryIdentity(entry); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// verifyRoots compares the configured no-symlink layout with every original
// held and named root, including the intermediate blobs directory and mounts.
func (discovery *recoveryDiscovery) verifyRoots() error {
	if err := discovery.store.validateLayout(); err != nil {
		return err
	}
	for _, root := range discovery.roots {
		var held, named unix.Stat_t
		if root.file == nil {
			return ErrClosed
		}
		if err := unix.Fstat(int(root.file.Fd()), &held); err != nil || !sameRecoveryRoot(root.stat, held) {
			return errors.Join(ErrUnknownInventory, err)
		}
		fd, name := int(discovery.roots[0].file.Fd()), root.relative
		if name == "" {
			fd, name = unix.AT_FDCWD, discovery.store.root
		}
		if err := unix.Fstatat(fd, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil || !sameRecoveryRoot(root.stat, named) {
			return errors.Join(ErrUnknownInventory, err)
		}
		mountID, err := recoveryMountID(fd, name, unix.AT_SYMLINK_NOFOLLOW, root.stat.Ino)
		if err != nil || mountID != root.mountID {
			return errors.Join(ErrUnknownInventory, err)
		}
	}
	return nil
}

// verifyEntryIdentity compares the original inode, metadata and mount on both
// the retained descriptor and name; only this handle's completed unlinks vanish.
func (discovery *recoveryDiscovery) verifyEntryIdentity(entry recoveryEntry) error {
	directory := discovery.roots[entry.parent].file
	var held, named unix.Stat_t
	err := unix.Fstatat(int(directory.Fd()), entry.name, &named, unix.AT_SYMLINK_NOFOLLOW)
	if entry.removed {
		if !errors.Is(err, unix.ENOENT) {
			return errors.Join(ErrUnknownInventory, err)
		}
		return nil
	}
	if err != nil || !sameRecoveryFile(entry.stat, named) || entry.file == nil {
		return errors.Join(ErrUnknownInventory, err)
	}
	if err := unix.Fstat(int(entry.file.Fd()), &held); err != nil || !sameRecoveryFile(entry.stat, held) {
		return errors.Join(ErrUnknownInventory, err)
	}
	mountID, err := recoveryMountID(int(directory.Fd()), entry.name, unix.AT_SYMLINK_NOFOLLOW, entry.stat.Ino)
	if err != nil || mountID != entry.mountID {
		return errors.Join(ErrUnknownInventory, err)
	}
	return nil
}

// names enumerates one retained root with an independent directory offset and
// closes that temporary descriptor before returning any inventory observation.
func (discovery *recoveryDiscovery) names(index int) ([]string, error) {
	return recoveryDirectoryNames(discovery.roots[index].file, discovery.files.recoveryClose)
}

// recoveryDirectoryNames permits injected initial closes and callback-free
// terminal inventory fences while sharing one sorted, independent-offset read.
func recoveryDirectoryNames(root *os.File, closeFile func(*os.File) error) ([]string, error) {
	directory, err := reopenDirectory(root)
	if err != nil {
		return nil, err
	}
	entries, readErr := directory.ReadDir(-1)
	closeErr := closeRecoveryFile(directory, closeFile)
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

// sameRecoveryRoot excludes expected child-entry timestamp/link-count changes
// while retaining the original directory's mode, group, owner and inode.
func sameRecoveryRoot(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && b.Nlink != 0
}

// sameRecoveryFile keeps every mutation-sensitive regular or O_PATH identity
// except access time, which the recovery's own read may legitimately change.
func sameRecoveryFile(a, b unix.Stat_t) bool {
	return sameRecoveryRoot(a, b) && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim && a.Rdev == b.Rdev
}

// recoveryMountID requires native inode and mount facts instead of treating a
// path alias or same-number inode on another mount as the captured original.
func recoveryMountID(fd int, name string, flags int, inode uint64) (uint64, error) {
	var value unix.Statx_t
	if err := unix.Statx(fd, name, flags, unix.STATX_INO|unix.STATX_MNT_ID, &value); err != nil {
		return 0, err
	}
	if value.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_INO|unix.STATX_MNT_ID || value.Ino != inode || value.Mnt_id == 0 {
		return 0, ErrUnknownInventory
	}
	return value.Mnt_id, nil
}

// hashRecoveryFile streams a fixed original size using positional reads, so
// concurrent read-only users cannot change its offset or require blob buffering.
func hashRecoveryFile(ctx context.Context, file *os.File, size int64) ([sha256.Size]byte, error) {
	hasher := sha256.New()
	reader := io.NewSectionReader(file, 0, size)
	buffer := make([]byte, copyBufferBytes)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return [sha256.Size]byte{}, err
		}
		count, err := reader.Read(buffer)
		if count != 0 {
			_, _ = hasher.Write(buffer[:count])
			total += int64(count)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return [sha256.Size]byte{}, err
		}
	}
	if total != size {
		return [sha256.Size]byte{}, ErrUnknownInventory
	}
	var result [sha256.Size]byte
	copy(result[:], hasher.Sum(nil))
	return result, ctx.Err()
}

// closeRecoveryFile preserves injected errors and drains only the still-owned
// os.File, preventing failed Close from leaking or retrying a reused raw FD.
func closeRecoveryFile(file *os.File, closeFile func(*os.File) error) error {
	if file == nil {
		return nil
	}
	err := closeFile(file)
	if file.Fd() != ^uintptr(0) {
		err = errors.Join(err, ErrUnknownInventory, file.Close())
	}
	return err
}

// unlinkRecoveryStaging is the sole recovery unlink primitive; the caller has
// just verified this exact retained parent and original single-link file.
func unlinkRecoveryStaging(directory *os.File, name string) error {
	return unix.Unlinkat(int(directory.Fd()), name, 0)
}
