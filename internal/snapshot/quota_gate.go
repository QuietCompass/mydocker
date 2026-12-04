package snapshot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// quotaCreatorGate owns the single creator's flock on the existing private root
// inode. The lifecycle mutex must precede this mutex when a snapshotter exists;
// the borrowed quota manager and data directory FDs are never owned here.
type quotaCreatorGate struct {
	mu       sync.Mutex
	root     string
	file     *os.File
	identity quotaGateIdentity
	closed   bool
	closeErr error
	failure  error
}

// quotaGateIdentity retains only immutable root identity and access attributes;
// directory content changes are expected while the creator holds this gate.
type quotaGateIdentity struct {
	device, inode  uint64
	mode, uid, gid uint32
}

// openQuotaCreatorGate locks an already existing no-follow private root without
// creating a lockfile or changing its contents. Competing opens of the same
// inode fail before fixed-directory initialization or any other mutation.
func openQuotaCreatorGate(root string) (gate *quotaCreatorGate, resultErr error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == string(filepath.Separator) {
		return nil, errors.New("quota creator root must be a clean absolute non-root directory")
	}
	file, err := openRootAccessDirectory(root)
	if err != nil {
		return nil, err
	}
	gate = &quotaCreatorGate{root: root, file: file}
	owned := gate
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, owned.close())
			gate = nil
		}
	}()
	identity, err := quotaGateFileIdentity(file)
	if err != nil {
		return nil, err
	}
	gate.identity = identity
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return gate, fmt.Errorf("%w: another creator holds the quota snapshot root: %w", ErrConflict, err)
	}
	if err := gate.verify(); err != nil {
		return gate, err
	}
	return gate, nil
}

// quotaGateFileIdentity validates the current daemon's exact private directory
// through its readable descriptor, rejecting missing or type-confused inodes.
func quotaGateFileIdentity(file *os.File) (quotaGateIdentity, error) {
	if file == nil {
		return quotaGateIdentity{}, os.ErrClosed
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return quotaGateIdentity{}, err
	}
	if stat.Dev == 0 || stat.Ino == 0 || stat.Mode != unix.S_IFDIR|0o700 || stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) {
		return quotaGateIdentity{}, fmt.Errorf("%w: quota creator root must remain an exact daemon-owned 0700 directory", ErrCorrupt)
	}
	return quotaGateIdentity{device: uint64(stat.Dev), inode: stat.Ino, mode: stat.Mode, uid: stat.Uid, gid: stat.Gid}, nil
}

// verify permanently fences an instance whose original root identity is lost.
// It performs only no-follow opens and stat calls, serialized against Close.
func (gate *quotaCreatorGate) verify() error {
	if gate == nil {
		return fmt.Errorf("%w: quota creator gate is unavailable", ErrConflict)
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	return gate.verifyLocked()
}

// verifyLocked checks the held inode and a fresh no-follow walk, then compares
// the current named entry again. Failed checks poison this instance; restoring a
// path later cannot silently restore its authority. The gate mutex is held.
func (gate *quotaCreatorGate) verifyLocked() (resultErr error) {
	if gate.closed || gate.file == nil {
		return errors.Join(ErrConflict, os.ErrClosed, gate.closeErr)
	}
	if gate.failure != nil {
		return gate.failure
	}
	defer func() {
		if resultErr != nil {
			gate.failure = resultErr
		}
	}()
	held, err := quotaGateFileIdentity(gate.file)
	if err != nil || held != gate.identity {
		return errors.Join(ErrCorrupt, errors.New("original quota creator root descriptor changed"), err)
	}
	named, err := openRootAccessDirectory(gate.root)
	if err != nil {
		return errors.Join(ErrCorrupt, err)
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	observed, err := quotaGateFileIdentity(named)
	if err != nil || observed != gate.identity {
		return errors.Join(ErrCorrupt, errors.New("original quota creator root path changed"), err)
	}
	var current unix.Stat_t
	if err := unix.Lstat(gate.root, &current); err != nil {
		return errors.Join(ErrCorrupt, err)
	}
	if uint64(current.Dev) != held.device || current.Ino != held.inode || current.Mode != held.mode || current.Uid != held.uid || current.Gid != held.gid {
		return fmt.Errorf("%w: quota creator root was replaced during verification", ErrCorrupt)
	}
	return nil
}

// initializeLayout creates only the three fixed managed children through the
// retained original root FD after the exclusive flock has succeeded. Existing
// names are validated without repair, and the original root is synchronized.
func (gate *quotaCreatorGate) initializeLayout() error {
	if gate == nil {
		return fmt.Errorf("%w: quota creator gate is unavailable", ErrConflict)
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if err := gate.verifyLocked(); err != nil {
		return err
	}
	for _, name := range []string{"snapshots", ".staging", ".intents"} {
		if err := gate.verifyLocked(); err != nil {
			return err
		}
		if err := unix.Mkdirat(int(gate.file.Fd()), name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
		if err := gate.verifyLayoutChild(name); err != nil {
			return err
		}
	}
	if err := gate.verifyLocked(); err != nil {
		return err
	}
	if err := gate.file.Sync(); err != nil {
		return errors.Join(ErrDurability, err)
	}
	return gate.verifyLocked()
}

// verifyLayoutChild rejects a symlink, replacement or permissions drift in one
// fixed directory while retaining the original root and child descriptors.
func (gate *quotaCreatorGate) verifyLayoutChild(name string) (resultErr error) {
	child, err := openQuotaChild(gate.file, name)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, child.Close()) }()
	held, err := quotaGateFileIdentity(child)
	if err != nil {
		return err
	}
	var named unix.Stat_t
	if err := unix.Fstatat(int(gate.file.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if held.device != gate.identity.device || uint64(named.Dev) != held.device || named.Ino != held.inode || named.Mode != held.mode || named.Uid != held.uid || named.Gid != held.gid {
		return fmt.Errorf("%w: quota creator managed child differs from its held inode", ErrCorrupt)
	}
	return gate.verifyLocked()
}

// close consumes the one owned root FD exactly once. It never unlocks or closes
// a later descriptor with the same integer, and retains any Close failure so
// callers cannot later mistake an uncertain release for a successful release.
func (gate *quotaCreatorGate) close() error {
	if gate == nil {
		return nil
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if gate.closed {
		return gate.closeErr
	}
	gate.closed = true
	file := gate.file
	gate.file = nil
	if file != nil {
		gate.closeErr = file.Close()
	}
	return gate.closeErr
}

// verifyQuotaGate requires the original live creator gate. Callers hold the
// snapshot lifecycle lock and repeat this check at quota mutation boundaries.
func (snapshotter *FileSnapshotter) verifyQuotaGate() error {
	if snapshotter == nil {
		return fmt.Errorf("%w: quota snapshotter is unavailable", ErrConflict)
	}
	return snapshotter.quotaGate.verify()
}

// Close waits for the current lifecycle operation, then permanently consumes a
// quota creator's root gate. It is idempotent and never closes the borrowed
// manager. Legacy unbounded snapshotters own no gate and remain unaffected.
func (snapshotter *FileSnapshotter) Close() error {
	if snapshotter == nil {
		return nil
	}
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	return snapshotter.quotaGate.close()
}
