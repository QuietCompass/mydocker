package snapshot

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// verifyCreatorGate checks only an active quota creator's original authority;
// legacy snapshotters and read-only discovery deliberately own no mutation gate.
func (snapshotter *FileSnapshotter) verifyCreatorGate() error {
	if snapshotter.quotaGate == nil {
		return nil
	}
	return snapshotter.verifyQuotaGate()
}

// creatorEffect brackets one filesystem or allocator effect with the original
// creator gate. A callback that loses the root cannot authorize a later effect
// or successful return; legacy instances preserve their original call behavior.
func (snapshotter *FileSnapshotter) creatorEffect(action func() error) error {
	if snapshotter.quotaGate == nil {
		return action()
	}
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return err
	}
	return errors.Join(action(), snapshotter.verifyQuotaGate())
}

// syncCreatorDirectory checks creator authority around each synchronization,
// including an injected boundary that changes the root after a successful Sync.
func (snapshotter *FileSnapshotter) syncCreatorDirectory(path string) error {
	return snapshotter.creatorEffect(func() error { return snapshotter.syncDirectoryFn(path) })
}

// syncCreatorFile synchronizes only the caller's held original descriptor while
// rejecting creator authority lost between adjacent durability operations.
func (snapshotter *FileSnapshotter) syncCreatorFile(file *os.File) error {
	return snapshotter.creatorEffect(file.Sync)
}

// syncCreatorRecord retains the existing record-byte and inode readback checks
// while adding creator checks before and after the record's single Sync effect.
func (snapshotter *FileSnapshotter) syncCreatorRecord(path string) error {
	return snapshotter.creatorEffect(func() error { return syncStableRecord(path) })
}

// makeCreatorDirectory creates one private directory only while this instance
// still owns its original root; failures preserve any already-created inode.
func (snapshotter *FileSnapshotter) makeCreatorDirectory(path string) error {
	return snapshotter.creatorEffect(func() error { return os.Mkdir(path, 0o700) })
}

// makeCreatorDirectoryAt creates one fixed child under the retained parent FD
// and rejects root loss before any subsequent birth sampling or persistence.
func (snapshotter *FileSnapshotter) makeCreatorDirectoryAt(parent *os.File, name string) error {
	return snapshotter.creatorEffect(func() error { return unix.Mkdirat(int(parent.Fd()), name, 0o700) })
}

// removeCreatorTree preserves the legacy no-follow deletion contract while a
// quota-owning instance rechecks its gate around every individual unlink/rmdir.
func (snapshotter *FileSnapshotter) removeCreatorTree(path string) error {
	if snapshotter.quotaGate == nil {
		return removeTreeNoFollow(path)
	}
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshotter.verifyQuotaGate()
	}
	if err != nil {
		return err
	}
	if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := snapshotter.removeCreatorTree(filepath.Join(path, entry.Name())); err != nil {
				return err
			}
		}
	}
	return snapshotter.creatorEffect(func() error { return os.Remove(path) })
}

// writeCreatorJSON retains canonical immutable-record bytes but checks active
// creator authority separately around file creation, payload write and Sync.
// Partial files stay for explicit recovery, and every owned FD is always closed.
func (snapshotter *FileSnapshotter) writeCreatorJSON(path string, value any) (resultErr error) {
	if snapshotter.quotaGate == nil {
		return writeExclusiveJSON(path, value)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if len(encoded) > metadataLimit {
		return errors.New("snapshot metadata exceeds size limit")
	}
	var file *os.File
	defer func() {
		if file != nil {
			resultErr = errors.Join(resultErr, file.Close(), snapshotter.verifyCreatorGate())
		}
	}()
	if err := snapshotter.creatorEffect(func() error {
		var err error
		file, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		return err
	}); err != nil {
		return err
	}
	if err := snapshotter.creatorEffect(func() error {
		n, err := file.Write(encoded)
		if n != len(encoded) && err == nil {
			return io.ErrShortWrite
		}
		return err
	}); err != nil {
		return err
	}
	return snapshotter.syncCreatorFile(file)
}
