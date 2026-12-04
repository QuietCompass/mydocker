package snapshot

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// snapshotOperationGate owns a transient shared lock for one generic constructor
// or public call. Generic instances retain no lock between calls; every data FD
// opened within the call must close before this root descriptor is released.
type snapshotOperationGate struct {
	root     snapshotDiscoveryRoot
	closed   bool
	closeErr error
}

// openSnapshotOperationGate acquires a real shared root flock without mkdir,
// Sync or lockfiles, excluding a quota creator before generic code can open data.
func openSnapshotOperationGate(root string) (gate *snapshotOperationGate, resultErr error) {
	file, err := openRootAccessDirectory(root)
	if err != nil {
		return nil, err
	}
	owned := &snapshotOperationGate{root: snapshotDiscoveryRoot{file: file}}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, owned.close())
			gate = nil
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return nil, err
	}
	owned.root = snapshotDiscoveryRoot{file: file, device: uint64(stat.Dev), inode: stat.Ino, mode: stat.Mode, uid: stat.Uid, gid: stat.Gid}
	if err := lockSnapshotDiscoveryRoot(owned.root); err != nil {
		return nil, err
	}
	return owned, nil
}

// close verifies the original shared root before releasing exactly this call's
// FD, preserving a Close failure and never consuming a later reused descriptor.
func (gate *snapshotOperationGate) close() error {
	if gate == nil {
		return nil
	}
	if gate.closed {
		return gate.closeErr
	}
	gate.closed = true
	gate.closeErr = errors.Join(verifySnapshotDiscoveryGateRoot(gate.root), gate.root.file.Close())
	gate.root.file = nil
	return gate.closeErr
}

// beginSnapshotOperation excludes quota mutation throughout a generic public
// call. An active quota object already owns the exclusive gate; its lifecycle
// lock and existing action checks retain authority without taking a shared lock.
func (snapshotter *FileSnapshotter) beginSnapshotOperation() (*snapshotOperationGate, error) {
	if snapshotter.quotaGate != nil {
		return nil, snapshotter.verifyQuotaGate()
	}
	return openSnapshotOperationGate(filepath.Dir(snapshotter.intentRoot))
}

// finishSnapshotOperation closes the shared root after all nested data FDs and
// lifecycle locks have released, joining release uncertainty into the result.
func finishSnapshotOperation(gate *snapshotOperationGate, resultErr *error) {
	if gate != nil {
		*resultErr = errors.Join(*resultErr, gate.close())
	}
}
