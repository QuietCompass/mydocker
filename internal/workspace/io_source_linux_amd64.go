//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"os"

	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
)

// WithIOSource lends the original published data directory under the source
// store's real lifecycle lock. The attachment owner must separately prove its
// exclusive lease and retain that lease guard while using this callback.
func (store *FileStore) WithIOSource(ctx context.Context, request Request, expected ownership.WorkspaceSourceAuthority, action func(*os.File) error) (resultErr error) {
	if store == nil || action == nil {
		return errors.New("Workspace I/O requires its actual source owner and callback")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	file, err := store.openSourceLocked(ctx, request, expected)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	relative := parentName(request) + "/data"
	if err := iobinding.VerifyNamedDirectory(store.root, relative, file); err != nil {
		return err
	}
	resultErr = action(file)
	reopened, verifyErr := store.openSourceLocked(ctx, request, expected)
	if verifyErr == nil {
		verifyErr = reopened.Close()
	}
	return errors.Join(resultErr, verifyErr, iobinding.VerifyNamedDirectory(store.root, relative, file), store.verifyRoot(ctx))
}
