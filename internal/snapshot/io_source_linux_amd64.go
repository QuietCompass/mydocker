//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"mydocker/internal/iobinding"
	"mydocker/internal/unpack"
)

// ioChainSource is the actual immutable storage-owner borrow required for
// public I/O admission; a path-only ChainStore cannot grant this authority.
type ioChainSource interface {
	WithIORoot(context.Context, string, func(unpack.Chain, *os.File) error) error
}

// WithIOSources lends exactly lower/upper/work under the key, lifecycle and
// immutable-chain owner locks. It does not create quota state or depend on the
// private quota protocol. The action must consume descriptors synchronously.
func (snapshotter *FileSnapshotter) WithIOSources(ctx context.Context, key string, action func(MountSpec, [3]*os.File) error) (resultErr error) {
	if snapshotter == nil || contextError(ctx) != nil || validSnapshotKey(key) != nil || action == nil {
		return errors.New("I/O snapshot sources require the original key and callback")
	}
	chains, ok := snapshotter.chains.(ioChainSource)
	if !ok {
		return errors.New("immutable chain owner does not support retained I/O sources")
	}
	unlock := snapshotter.lock(key)
	defer unlock()
	gate, err := snapshotter.beginSnapshotOperation()
	if err != nil {
		return err
	}
	defer func() { finishSnapshotOperation(gate, &resultErr) }()
	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return err
	}
	original, err := snapshotter.get(ctx, key)
	if err != nil {
		return err
	}
	if original.Quota != nil || original.RootAccess == nil {
		return errors.New("public I/O requires an ordinary owned snapshot; private quota state is unsupported")
	}
	ownerPath := filepath.Dir(snapshotter.snapshotsRoot)
	root, err := iobinding.OpenPrivateRoot(ownerPath)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	var files [3]*os.File
	var relative [3]string
	for index, path := range []string{original.UpperDir, original.WorkDir} {
		i := index + 1
		relative[i], err = filepath.Rel(ownerPath, path)
		if err != nil {
			return err
		}
		files[i], err = iobinding.OpenDirectoryBeneath(root, relative[i])
		if err != nil {
			return err
		}
		file := files[i]
		defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
		identity := original.UpperIdentity
		mode := uint32(0o755)
		if i == 2 {
			identity, mode = original.WorkIdentity, 0o700
		}
		if err := verifyRootAccessDirectory(file, identity, mode); err != nil {
			return err
		}
	}
	resultErr = chains.WithIORoot(ctx, original.ParentChainID, func(chain unpack.Chain, lower *os.File) error {
		files[0] = lower
		spec := MountSpec{Filesystem: FilesystemOverlay, SnapshotKey: original.Key, ParentChainID: original.ParentChainID, AttemptID: original.AttemptID, LowerDirs: []string{chain.RootFS}, UpperDir: original.UpperDir, WorkDir: original.WorkDir, Options: []MountOption{}, RootAccess: original.RootAccess.Clone()}
		return action(spec, files)
	})
	current, verifyErr := snapshotter.get(ctx, key)
	if verifyErr == nil && !reflect.DeepEqual(original, current) {
		verifyErr = errors.New("I/O snapshot publication changed during use")
	}
	return errors.Join(resultErr, verifyErr, iobinding.VerifyNamedDirectory(root, relative[1], files[1]), iobinding.VerifyNamedDirectory(root, relative[2], files[2]), iobinding.VerifyPrivateRoot(ownerPath, root), ctx.Err())
}
