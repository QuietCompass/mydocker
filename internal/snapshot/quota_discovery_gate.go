package snapshot

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// lockSnapshotDiscoveryRoot obtains a shared lock on the already-held original
// root before any data graph is opened. The root descriptor owns the lock until
// Discovery.Close, including partial-open failures; no lockfile or Sync is used.
// This excludes cooperating quota creators, not arbitrary privileged callers.
func lockSnapshotDiscoveryRoot(root snapshotDiscoveryRoot) error {
	return lockSnapshotDiscoveryRootMode(root, false)
}

// lockSnapshotDiscoveryRootMode chooses SH for independent read-only discovery
// or EX for quota startup before any child is opened. The retained root owns the
// lock throughout the operation; this helper never converts an existing lock.
func lockSnapshotDiscoveryRootMode(root snapshotDiscoveryRoot, exclusive bool) error {
	if err := verifySnapshotDiscoveryGateRoot(root); err != nil {
		return err
	}
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
		if _, err := quotaGateFileIdentity(root.file); err != nil {
			return err
		}
	}
	if err := unix.Flock(int(root.file.Fd()), mode|unix.LOCK_NB); err != nil {
		return fmt.Errorf("%w: snapshot discovery root lock is unavailable: %w", ErrConflict, err)
	}
	return verifySnapshotDiscoveryGateRoot(root)
}

// verifySnapshotDiscoveryGateRoot compares the held and named original inode
// without adopting a replacement that happens to contain valid snapshot files.
// The constructor owns this descriptor exclusively until its handle is returned.
func verifySnapshotDiscoveryGateRoot(root snapshotDiscoveryRoot) error {
	if root.file == nil {
		return os.ErrClosed
	}
	var held, named unix.Stat_t
	if err := unix.Fstat(int(root.file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Lstat(root.file.Name(), &named); err != nil {
		return errors.Join(ErrCorrupt, err)
	}
	for _, stat := range []unix.Stat_t{held, named} {
		if uint64(stat.Dev) != root.device || stat.Ino != root.inode || stat.Mode != root.mode || stat.Uid != root.uid || stat.Gid != root.gid || stat.Mode != unix.S_IFDIR|0o700 || stat.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("%w: original snapshot discovery lock root changed", ErrCorrupt)
		}
	}
	return nil
}
