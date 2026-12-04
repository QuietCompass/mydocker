package state

import (
	"context"
	"errors"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// syncStartupStateAnchor makes the original stable lock and its directory
// entry durable before startup publishes or rewrites state. Discovery never
// calls it. The caller owns the state/lock handles; only this helper's parent
// descriptor is closed, with original-state or fresh-absence checks at each step.
func syncStartupStateAnchor(ctx context.Context, store *FileStore, verify func() error) (resultErr error) {
	if ctx == nil || store == nil || store.lockHandle == nil || verify == nil {
		return ErrInvalidRecord
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := verify(); err != nil {
		return err
	}
	parent, err := store.files.openDirectory(filepath.Dir(store.lockPath))
	if err != nil {
		return err
	}
	if parent == nil {
		return ErrInvalidRecord
	}
	defer func() {
		resultErr = errors.Join(resultErr, closeStartupStateFile(parent, store.files))
	}()
	original, err := readDiscoveredStateDirectory(int(parent.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return err
	}
	check := func() error {
		return verifyStartupCommitAnchors(ctx, parent, store.lockPath, original, verify)
	}
	if err := check(); err != nil {
		return err
	}
	if err := store.files.syncFile(store.lockHandle); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if err := store.files.syncDirectory(parent); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	closeErr := closeStartupStateFile(parent, store.files)
	parent = nil
	if closeErr != nil {
		return closeErr
	}
	if err := verify(); err != nil {
		return err
	}
	named, err := readDiscoveredStateDirectory(unix.AT_FDCWD, filepath.Dir(store.lockPath), unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || named != original {
		return errors.Join(ErrInvalidRecord, err)
	}
	return ctx.Err()
}
