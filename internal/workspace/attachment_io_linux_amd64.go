//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"os"

	"mydocker/internal/provider"
)

// WithIOWorkspaceSource holds the actual attachment owner lock, verifies the
// original namespace mount on both sides, and borrows its source while the
// source store also holds its lifecycle lock. Both observations keep the original
// admission durability checks around the callback.
func (store *AttachmentStore) WithIOWorkspaceSource(ctx context.Context, request provider.WorkspaceMountObservationRequest, action func(*os.File) error) error {
	if store == nil || action == nil {
		return errors.New("I/O Workspace requires its live owner and callback")
	}
	request = request.Clone()
	return store.operate(ctx, func(host attachmentHost) error {
		before, err := store.mountObservation(ctx, request, host, store.readPhase)
		if err != nil {
			return err
		}
		if before.Presence != provider.PresencePresent || before.Receipt == nil {
			return errors.New("I/O Workspace original attachment is absent")
		}
		sourceRequest, err := attachmentSourceRequest(request.Pin.Plan.Binding)
		if err != nil {
			return err
		}
		effectErr := store.config.Sources.WithIOSource(ctx, sourceRequest, request.Pin.Plan.Binding.Source, action)
		after, verifyErr := store.mountObservation(ctx, request, host, store.readPhase)
		if verifyErr == nil && (after.Presence != provider.PresencePresent || after.Receipt == nil || !provider.SameWorkspaceKernelReceipt(*before.Receipt, *after.Receipt)) {
			verifyErr = ErrConflict
		}
		return errors.Join(effectErr, verifyErr)
	})
}
