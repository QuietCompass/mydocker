//go:build linux

package shim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const wallTimeAnchorPending = "deadline.pending"

// FileWallTimeAnchorStore owns one CLOEXEC directory descriptor. The caller
// must supply an independently owner-verified pre-pivot init directory; this
// store checks its retained identity and root:root0700 mode, not a path or PID.
// It never deletes, repairs, overwrites, or resets an existing clock origin.
type FileWallTimeAnchorStore struct {
	directory int
	identity  unix.Stat_t
	binding   WallTimeAnchorBinding
	ops       wallTimeAnchorOps
	gate      chan struct{}
	closed    bool
	tainted   error
}

// NewFileWallTimeAnchorStore retains a separate open description for the
// borrowed directory. The original FD remains owned by the caller, including
// on errors; all later access uses the retained FD and fixed single components.
func NewFileWallTimeAnchorStore(directory *os.File, binding WallTimeAnchorBinding) (*FileWallTimeAnchorStore, error) {
	return newFileWallTimeAnchorStore(directory, binding, linuxWallTimeAnchorOps{})
}

// newFileWallTimeAnchorStore injects file primitives for ordinary fault tests;
// production never substitutes UID checks, namespace observations or clock data.
func newFileWallTimeAnchorStore(directory *os.File, binding WallTimeAnchorBinding, ops wallTimeAnchorOps) (*FileWallTimeAnchorStore, error) {
	if directory == nil || ops == nil {
		return nil, errors.New("wall-time anchor requires a retained directory and filesystem")
	}
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	borrowed := int(directory.Fd())
	before, err := ops.Stat(borrowed)
	if err != nil {
		return nil, err
	}
	if err := validateWallTimeAnchorDirectory(before); err != nil {
		return nil, err
	}
	// openat(.) rather than dup creates a distinct flock description, so two
	// stores made from the same borrowed FD still exclude each other.
	fd, err := ops.Open(borrowed, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("retain wall-time anchor directory: %w", err)
	}
	after, afterErr := ops.Stat(borrowed)
	retained, retainedErr := ops.Stat(fd)
	if err := errors.Join(afterErr, retainedErr); err != nil || !sameWallTimeAnchorObject(before, after) || !sameWallTimeAnchorObject(before, retained) {
		return nil, errors.Join(ErrUnsafeArtifact, err, ops.Close(fd))
	}
	if err := errors.Join(validateWallTimeAnchorDirectory(after), validateWallTimeAnchorDirectory(retained)); err != nil {
		return nil, errors.Join(err, ops.Close(fd))
	}
	return &FileWallTimeAnchorStore{directory: fd, identity: retained, binding: binding.Clone(), ops: ops, gate: make(chan struct{}, 1)}, nil
}

// Load reads only complete matching evidence, including a fresh file/parent
// synchronization. A pending name is always unknown, even if its bytes parse.
// It never infers elapsed time or repairs a previous interrupted publication.
func (store *FileWallTimeAnchorStore) Load(ctx context.Context) (record WallTimeAnchorRecord, found bool, resultErr error) {
	if err := store.enter(ctx); err != nil {
		return record, false, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, store.leave(), ctx.Err())
		if resultErr != nil {
			record, found = WallTimeAnchorRecord{}, false
		}
	}()
	return store.load(ctx)
}

// Commit publishes a consumed gate once. A same-authority retry returns the
// original start and deadline, ignoring the new t0 argument; callers must never
// interpret this retry as permission to reopen the gate or extend the budget.
// Failures preserve pending/published evidence and do not return usable data.
func (store *FileWallTimeAnchorStore) Commit(ctx context.Context, startBoottimeNS int64) (WallTimeAnchorRecord, error) {
	record, _, err := store.CommitFresh(ctx, startBoottimeNS)
	return record, err
}

// CommitFresh distinguishes first durable publication from replay under the
// same directory lock. Existing valid evidence returns its original record and
// created=false, even if both calls supply the same t0. The controller may use
// created=true only alongside its original PID1/gate authority; this does not
// prove timer arming or authorize another process. Any error clears both outputs.
func (store *FileWallTimeAnchorStore) CommitFresh(ctx context.Context, startBoottimeNS int64) (WallTimeAnchorRecord, bool, error) {
	created := false
	record, err := store.commit(ctx, startBoottimeNS, &created)
	if err != nil {
		return WallTimeAnchorRecord{}, false, err
	}
	return record, created, nil
}

// commit performs the locked publication and sets created only after complete
// fresh readback. CommitFresh also waits for its deferred close/unlock/context
// checks before exposing that bit, so lost acknowledgements never permit fork.
func (store *FileWallTimeAnchorStore) commit(ctx context.Context, startBoottimeNS int64, created *bool) (record WallTimeAnchorRecord, resultErr error) {
	if err := store.enter(ctx); err != nil {
		return record, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, store.leave(), ctx.Err())
		if resultErr != nil {
			record = WallTimeAnchorRecord{}
		}
	}()
	existing, found, err := store.load(ctx)
	if err != nil || found {
		return existing, err
	}
	record, err = NewWallTimeAnchorRecord(store.binding, startBoottimeNS)
	if err != nil {
		return WallTimeAnchorRecord{}, err
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return WallTimeAnchorRecord{}, err
	}
	payload = append(payload, '\n')
	if len(payload) > MaxWallTimeAnchorBytes {
		return WallTimeAnchorRecord{}, ErrWallTimeAnchorCorrupt
	}
	if err := ctx.Err(); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	fd, err := store.ops.Open(store.directory, wallTimeAnchorPending, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return WallTimeAnchorRecord{}, fmt.Errorf("exclusively create wall-time pending record: %w", err)
	}
	defer func() {
		if fd >= 0 {
			resultErr = errors.Join(resultErr, store.ops.Close(fd))
		}
		if resultErr != nil {
			store.tainted = errors.Join(store.tainted, resultErr)
		}
	}()
	// A newly created, exclusively held file may be normalized against umask;
	// existing artifacts never receive chmod or any byte mutation.
	if err := store.ops.Chmod(fd, 0600); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	identity, err := store.ops.Stat(fd)
	if err != nil {
		return WallTimeAnchorRecord{}, err
	}
	if err := store.verifyFile(wallTimeAnchorPending, fd, identity); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	if err := store.syncDirectory(ctx); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	for len(payload) > 0 {
		if err := ctx.Err(); err != nil {
			return WallTimeAnchorRecord{}, err
		}
		n, err := store.ops.Write(fd, payload)
		if errors.Is(err, unix.EINTR) && n <= 0 {
			continue
		}
		if n < 0 && err != nil {
			return WallTimeAnchorRecord{}, err
		}
		if n < 0 || n > len(payload) {
			return WallTimeAnchorRecord{}, io.ErrShortWrite
		}
		payload = payload[n:]
		if errors.Is(err, unix.EINTR) && n == 0 {
			continue
		}
		if err != nil {
			return WallTimeAnchorRecord{}, err
		}
		if n == 0 {
			return WallTimeAnchorRecord{}, io.ErrShortWrite
		}
	}
	if err := ctx.Err(); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	if err := store.ops.Sync(fd); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	if err := store.verifyFile(wallTimeAnchorPending, fd, identity); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	if err := ctx.Err(); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	if err := store.ops.RenameNoReplace(store.directory, wallTimeAnchorPending, WallTimeAnchorFilename); err != nil {
		return WallTimeAnchorRecord{}, fmt.Errorf("publish wall-time anchor without replacement: %w", err)
	}
	if err := store.verifyFile(WallTimeAnchorFilename, fd, identity); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	if err := store.syncDirectory(ctx); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	closeErr := store.ops.Close(fd)
	fd = -1 // Linux close errors must not cause a reused descriptor to be closed again.
	if closeErr != nil {
		return WallTimeAnchorRecord{}, closeErr
	}
	// Reopen and verify the exact published object and complete canonical bytes
	// under the same directory lock before acknowledging durable publication.
	readback, found, err := store.load(ctx)
	if err != nil || !found || readback != record {
		return WallTimeAnchorRecord{}, errors.Join(ErrWallTimeAnchorConflict, err)
	}
	if err := ctx.Err(); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	*created = true
	return record, nil
}

// Close waits for the bounded local operation, closes only the owned directory
// FD once, and preserves prior uncertain-close errors on every repeated call.
func (store *FileWallTimeAnchorStore) Close() error {
	store.gate <- struct{}{}
	defer func() { <-store.gate }()
	if !store.closed {
		store.closed = true
		store.tainted = errors.Join(store.tainted, store.ops.Close(store.directory))
	}
	return store.tainted
}

// enter combines context-aware local serialization with a nonblocking kernel
// lock; neither lock waits for another process or holds a lifecycle transaction.
func (store *FileWallTimeAnchorStore) enter(ctx context.Context) error {
	if ctx == nil {
		return errors.New("wall-time anchor requires context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case store.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if store.closed || store.tainted != nil {
		<-store.gate
		return errors.Join(errors.New("wall-time anchor store closed or uncertain"), store.tainted)
	}
	if err := store.ops.Lock(store.directory, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		<-store.gate
		return fmt.Errorf("lock wall-time anchor directory: %w", err)
	}
	if err := errors.Join(ctx.Err(), store.verifyDirectory()); err != nil {
		return errors.Join(err, store.leave())
	}
	return nil
}

// leave reports unlock failure and retains it as process-local uncertainty.
func (store *FileWallTimeAnchorStore) leave() error {
	err := store.ops.Lock(store.directory, unix.LOCK_UN)
	if err != nil {
		store.tainted = errors.Join(store.tainted, err)
	}
	<-store.gate
	return err
}

// load reads and synchronizes under the existing lock and preserves every
// nonempty/partial pending record, without treating absence as consumed-gate proof.
func (store *FileWallTimeAnchorStore) load(ctx context.Context) (record WallTimeAnchorRecord, found bool, resultErr error) {
	if err := ctx.Err(); err != nil {
		return record, false, err
	}
	if _, err := store.ops.StatAt(store.directory, wallTimeAnchorPending); err == nil {
		return record, false, fmt.Errorf("%w: retained pending publication", ErrWallTimeAnchorCorrupt)
	} else if !errors.Is(err, unix.ENOENT) {
		return record, false, err
	}
	if err := ctx.Err(); err != nil {
		return record, false, err
	}
	fd, err := store.ops.Open(store.directory, WallTimeAnchorFilename, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return record, false, errors.Join(ctx.Err(), store.verifyDirectory())
	}
	if err != nil {
		return record, false, err
	}
	defer func() {
		closeErr := store.ops.Close(fd)
		if closeErr != nil {
			store.tainted = errors.Join(store.tainted, closeErr)
		}
		resultErr = errors.Join(resultErr, closeErr)
		if resultErr != nil {
			record, found = WallTimeAnchorRecord{}, false
		}
	}()
	identity, err := store.ops.Stat(fd)
	if err != nil {
		return record, false, err
	}
	if err := store.verifyFile(WallTimeAnchorFilename, fd, identity); err != nil {
		return record, false, err
	}
	payload := make([]byte, MaxWallTimeAnchorBytes+1)
	used := 0
	for {
		if err := ctx.Err(); err != nil {
			return record, false, err
		}
		n, err := store.ops.Read(fd, payload[used:])
		if errors.Is(err, unix.EINTR) && n <= 0 {
			continue
		}
		if n < 0 && err != nil {
			return record, false, err
		}
		if n < 0 || n > len(payload)-used {
			return record, false, ErrWallTimeAnchorCorrupt
		}
		used += n
		if used > MaxWallTimeAnchorBytes {
			return record, false, ErrWallTimeAnchorCorrupt
		}
		if errors.Is(err, unix.EINTR) && n == 0 {
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return record, false, err
		}
		if n == 0 || errors.Is(err, io.EOF) {
			break
		}
	}
	if int64(used) != identity.Size {
		return record, false, ErrWallTimeAnchorCorrupt
	}
	record, err = DecodeWallTimeAnchor(payload[:used])
	if err != nil {
		return WallTimeAnchorRecord{}, false, err
	}
	if err := record.ValidateFor(store.binding); err != nil {
		return WallTimeAnchorRecord{}, false, err
	}
	if err := ctx.Err(); err != nil {
		return WallTimeAnchorRecord{}, false, err
	}
	if err := store.ops.Sync(fd); err != nil {
		return WallTimeAnchorRecord{}, false, err
	}
	if err := store.syncDirectory(ctx); err != nil {
		return WallTimeAnchorRecord{}, false, err
	}
	after, err := store.ops.Stat(fd)
	if err != nil || after.Size != identity.Size || after.Mtim != identity.Mtim || after.Ctim != identity.Ctim {
		return WallTimeAnchorRecord{}, false, errors.Join(ErrUnsafeArtifact, err)
	}
	if err := store.verifyFile(WallTimeAnchorFilename, fd, identity); err != nil {
		return WallTimeAnchorRecord{}, false, err
	}
	return record, true, ctx.Err()
}

// verifyDirectory rejects removal, mode changes or identity drift of the held
// parent; renaming a retained directory does not redirect descriptor-relative IO.
func (store *FileWallTimeAnchorStore) verifyDirectory() error {
	current, err := store.ops.Stat(store.directory)
	if err != nil {
		return err
	}
	if !sameWallTimeAnchorObject(current, store.identity) {
		return ErrUnsafeArtifact
	}
	return validateWallTimeAnchorDirectory(current)
}

// syncDirectory rechecks the retained private authority before and after fsync.
func (store *FileWallTimeAnchorStore) syncDirectory(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := store.verifyDirectory(); err != nil {
		return err
	}
	if err := store.ops.Sync(store.directory); err != nil {
		return err
	}
	return errors.Join(ctx.Err(), store.verifyDirectory())
}

// verifyFile requires one root:root0600 regular link and exact held/named object
// identity. Neither symlinks, FIFOs, hardlinks nor foreign replacements are used.
func (store *FileWallTimeAnchorStore) verifyFile(name string, fd int, expected unix.Stat_t) error {
	held, heldErr := store.ops.Stat(fd)
	named, namedErr := store.ops.StatAt(store.directory, name)
	if err := errors.Join(heldErr, namedErr); err != nil {
		return err
	}
	for _, current := range []unix.Stat_t{held, named} {
		if !sameWallTimeAnchorObject(current, expected) || current.Mode != unix.S_IFREG|0600 || current.Uid != 0 || current.Gid != 0 || current.Nlink != 1 || current.Size < 0 || current.Size > MaxWallTimeAnchorBytes {
			return ErrUnsafeArtifact
		}
	}
	return store.verifyDirectory()
}

// validateWallTimeAnchorDirectory requires the existing root-owned private
// owner directory; removed descriptors and permissive/special modes fail closed.
func validateWallTimeAnchorDirectory(stat unix.Stat_t) error {
	if stat.Dev == 0 || stat.Ino == 0 || stat.Mode != unix.S_IFDIR|0700 || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink == 0 {
		return ErrUnsafeArtifact
	}
	return nil
}

// sameWallTimeAnchorObject compares stable live descriptor identity without
// confusing legitimate content/metadata timestamps with object replacement.
func sameWallTimeAnchorObject(left, right unix.Stat_t) bool {
	return left.Dev == right.Dev && left.Ino == right.Ino && left.Mode&unix.S_IFMT == right.Mode&unix.S_IFMT
}

// wallTimeAnchorOps isolates ordinary filesystem syscalls; no namespace, clock,
// mount or process operation is part of the anchor publication boundary.
type wallTimeAnchorOps interface {
	Stat(int) (unix.Stat_t, error)
	StatAt(int, string) (unix.Stat_t, error)
	Open(int, string, int, uint32) (int, error)
	Read(int, []byte) (int, error)
	Write(int, []byte) (int, error)
	Chmod(int, uint32) error
	Sync(int) error
	Close(int) error
	Lock(int, int) error
	RenameNoReplace(int, string, string) error
}

// linuxWallTimeAnchorOps implements only descriptor-relative Linux file IO.
type linuxWallTimeAnchorOps struct{}

// Stat inspects the actual held file description without any path lookup.
func (linuxWallTimeAnchorOps) Stat(fd int) (unix.Stat_t, error) {
	var stat unix.Stat_t
	err := unix.Fstat(fd, &stat)
	return stat, err
}

// StatAt rejects symlink substitution when comparing a fixed name with its FD.
func (linuxWallTimeAnchorOps) StatAt(fd int, name string) (unix.Stat_t, error) {
	var stat unix.Stat_t
	err := unix.Fstatat(fd, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	return stat, err
}

// Open resolves only the caller-provided fixed component beneath a retained FD.
func (linuxWallTimeAnchorOps) Open(fd int, name string, flags int, mode uint32) (int, error) {
	return unix.Openat(fd, name, flags, mode)
}

// Read returns raw bounded bytes; the store handles interrupted and partial IO.
func (linuxWallTimeAnchorOps) Read(fd int, data []byte) (int, error) { return unix.Read(fd, data) }

// Write leaves partial bytes intact so uncertain starts cannot be repaired.
func (linuxWallTimeAnchorOps) Write(fd int, data []byte) (int, error) { return unix.Write(fd, data) }

// Chmod normalizes only the fresh exclusive pending file against inherited umask.
func (linuxWallTimeAnchorOps) Chmod(fd int, mode uint32) error { return unix.Fchmod(fd, mode) }

// Sync reports durability failure without weakening or rewriting evidence.
func (linuxWallTimeAnchorOps) Sync(fd int) error { return unix.Fsync(fd) }

// Close releases an owned FD once; Linux error returns must never trigger retry.
func (linuxWallTimeAnchorOps) Close(fd int) error { return unix.Close(fd) }

// Lock implements nonblocking cooperative exclusion on an independent open description.
func (linuxWallTimeAnchorOps) Lock(fd int, how int) error { return unix.Flock(fd, how) }

// RenameNoReplace publishes inside the retained directory without clobbering any name.
func (linuxWallTimeAnchorOps) RenameNoReplace(fd int, oldName, newName string) error {
	return unix.Renameat2(fd, oldName, fd, newName, unix.RENAME_NOREPLACE)
}
