//go:build linux && amd64

package unpack

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"mydocker/internal/iobinding"
)

// WithIORoot lends an immutable published chain directory while its actual
// owner lifecycle lock remains held. The callback must not retain, close or
// transfer the descriptor. Both original object and complete chain contents
// are reverified before returning, including after a callback failure.
func (unpacker *FileUnpacker) WithIORoot(ctx context.Context, chainID string, action func(Chain, *os.File) error) (resultErr error) {
	if unpacker == nil || contextError(ctx) != nil || action == nil {
		return errors.New("I/O lower source requires its owner, context and callback")
	}
	unpacker.lifecycle.RLock()
	defer unpacker.lifecycle.RUnlock()
	chain, err := unpacker.get(ctx, chainID, make(map[string]struct{}))
	if err != nil {
		return err
	}
	ownerPath := filepath.Dir(unpacker.chainsRoot)
	root, err := iobinding.OpenPrivateRoot(ownerPath)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	relative, err := filepath.Rel(ownerPath, chain.RootFS)
	if err != nil {
		return err
	}
	file, err := iobinding.OpenDirectoryBeneath(root, relative)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	if err := iobinding.VerifyNamedDirectory(root, relative, file); err != nil {
		return err
	}
	resultErr = action(chain, file)
	current, verifyErr := unpacker.get(ctx, chainID, make(map[string]struct{}))
	if verifyErr == nil && !reflect.DeepEqual(chain, current) {
		verifyErr = errors.New("I/O immutable lower publication changed during use")
	}
	return errors.Join(resultErr, verifyErr, iobinding.VerifyNamedDirectory(root, relative, file), iobinding.VerifyPrivateRoot(ownerPath, root), ctx.Err())
}
