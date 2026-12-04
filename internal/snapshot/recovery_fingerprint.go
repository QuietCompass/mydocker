package snapshot

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
)

// RecoveryFingerprint returns a deterministic SHA-256 of the fully validated
// recovery inventory, including original control bytes and immediate inode
// identities while excluding mutable published upper/work payloads. Startup
// callers retain their first fingerprint and keep lifecycle operations quiescent
// across later comparisons; this read-only observation grants no cleanup or
// durability authority. Errors, including gate release failure, return no digest.
func (snapshotter *FileSnapshotter) RecoveryFingerprint(ctx context.Context) (string, error) {
	return snapshotter.recoveryFingerprint(ctx, false)
}

// EmptyRecoveryFingerprint proves that the three fixed managed directories are
// the only entries and that even otherwise valid staging and controls are absent.
// The original creator remains held during both read-only discovery passes.
func (snapshotter *FileSnapshotter) EmptyRecoveryFingerprint(ctx context.Context) (string, error) {
	return snapshotter.recoveryFingerprint(ctx, true)
}

// recoveryFingerprint brackets both complete inventories with creator checks and
// enforces the requested cardinality while the same lifecycle lock is held.
func (snapshotter *FileSnapshotter) recoveryFingerprint(ctx context.Context, empty bool) (result string, resultErr error) {
	if err := contextError(ctx); err != nil {
		return "", err
	}
	if snapshotter == nil {
		return "", errors.New("snapshotter is unavailable")
	}
	operationGate, err := snapshotter.beginSnapshotOperation()
	if err != nil {
		return "", err
	}
	defer func() {
		finishSnapshotOperation(operationGate, &resultErr)
		if resultErr != nil {
			result = ""
		}
	}()
	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return "", err
	}
	var root DirectoryIdentity
	if empty {
		path := filepath.Dir(snapshotter.intentRoot)
		var err error
		root, err = directoryIdentity(path, ".")
		if err != nil {
			return "", err
		}
		if err := verifyEmptySnapshotLayout(path, root); err != nil {
			return "", err
		}
	}
	original, _, err := snapshotter.discoverRecovery(ctx)
	if err != nil {
		return "", err
	}
	current, _, err := snapshotter.discoverRecovery(ctx)
	if err != nil {
		return "", err
	}
	if !reflect.DeepEqual(current, original) {
		return "", fmt.Errorf("%w: snapshot inventory changed during fingerprint discovery", ErrUnsafeStaging)
	}
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return "", err
	}
	if err := errors.Join(snapshotter.verifyRecoveryOriginals(ctx, original), snapshotter.verifyCreatorGate()); err != nil {
		return "", err
	}
	if empty {
		if len(original.Staging)+len(original.Published)+len(original.Controls)+len(original.LegacyStaging) != 0 {
			return "", fmt.Errorf("%w: original snapshot inventory is not empty", ErrUnsafeStaging)
		}
		if err := verifyEmptySnapshotLayout(filepath.Dir(snapshotter.intentRoot), root); err != nil {
			return "", err
		}
		return checksumJSON(struct {
			Root      DirectoryIdentity
			Inventory recoveryInventory
		}{root, original})
	}
	return checksumJSON(struct {
		SchemaVersion uint32
		Inventory     recoveryInventory
	}{SchemaVersion: 1, Inventory: original})
}

// verifyEmptySnapshotLayout rejects siblings outside the managed recovery graph
// and confirms the same original parent through the directory enumeration.
func verifyEmptySnapshotLayout(path string, root DirectoryIdentity) error {
	names, err := recoveryDirectoryNames(path, 3, &root)
	if err != nil {
		return err
	}
	if !slices.Equal(names, []string{".intents", ".staging", "snapshots"}) {
		return fmt.Errorf("%w: unexpected snapshot root membership", ErrCorrupt)
	}
	return nil
}
