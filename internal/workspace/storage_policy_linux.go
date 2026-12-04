//go:build linux

package workspace

import (
	"context"
	"errors"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/state"
)

// rejectUnwiredWorkspaceStorage keeps new quota intent out of the legacy source
// backend before Begin. Only real actor producer wiring may replace this gate;
// an exact terminal operation still reaches normal fingerprint/replay validation.
func (service *Service) rejectUnwiredWorkspaceStorage(ctx context.Context, request lifecycle.WorkspaceCreateRequest) error {
	return service.store.View(ctx, func(reader state.Reader) error {
		prior, err := reader.GetOperation(request.OperationID)
		if err == nil && prior.Operation.State.Terminal() {
			return nil
		}
		if err != nil && !errors.Is(err, state.ErrNotFound) {
			return err
		}
		sandbox, err := reader.GetSandbox(request.Spec.SandboxID)
		if err != nil {
			return err
		}
		if sandbox.Sandbox.Spec.Resources.Limits.WorkspaceStorage != nil && service.quota == nil {
			return domain.NewError(domain.CodeFailedPrecondition, "workspace.storage", "the actual quota Workspace actor is not installed")
		}
		return nil
	})
}

// requireLegacyWorkspaceStorage prevents source observation or mutation from
// treating a new quota request as the historical directory-only authority.
func requireLegacyWorkspaceStorage(request Request) error {
	if request.Storage != nil {
		return errors.Join(ErrConflict, errors.New("legacy Workspace store cannot handle quota intent"))
	}
	return nil
}
