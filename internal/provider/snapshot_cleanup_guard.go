package provider

import (
	"context"
	"errors"
	"mydocker/internal/ownership"
)

// SnapshotRollbackState contains original store values from a live engine
// guard. Three receipts mean Snapshot acquisition is uncertain; four include
// Snapshot but still precede the durable host-overlay receipt. Five is unsafe:
// init acquisition may already have effects without an init receipt.
type SnapshotRollbackState struct {
	Request  SnapshotRequest       `json:"request"`
	Fence    SnapshotRollbackFence `json:"fence"`
	Snapshot *ownership.Receipt    `json:"snapshot,omitempty"`
}

// Validate checks the only currently supported no-init rollback prefix. It
// does not replace the live guard, whose engine target lock excludes creation.
func (state SnapshotRollbackState) Validate() error {
	if err := state.Fence.ValidateFor(state.Request); err != nil {
		return err
	}
	if state.Snapshot != nil {
		value := state.Snapshot
		if value.Validate() != nil || value.Kind != ownership.KindSnapshot || value.Provider != ownership.ProviderFilesystem || value.Owner != state.Request.Owner || value.Adopted {
			return errors.New("quota rollback Snapshot differs from original acquisition")
		}
	}
	return nil
}

// SnapshotCleanupGuard lends an already-held authoritative engine target lock.
// Verify must reread the original operation, rollback cause, create binding and
// complete acquisition journal together. It must never acquire that target lock
// recursively. The engine invalidates it before returning from the held scope.
type SnapshotCleanupGuard interface {
	Verify(context.Context) (SnapshotRollbackState, error)
}

// FencedSnapshotCleaner optionally consumes a live engine guard for quota
// cleanup. Legacy callers/constructors keep their original call and wire shapes.
type FencedSnapshotCleaner interface {
	CancelSnapshotWithGuard(context.Context, SnapshotCancelRequest, SnapshotCleanupGuard) (CleanupObservation, error)
	RemoveSnapshotWithGuard(context.Context, OwnedReceiptRequest, SnapshotCleanupGuard) (CleanupObservation, error)
}

// SnapshotRuntimeAdmission is checked before the first init effect. Internal
// quota mounts remain non-executable until their namespace retention and fixed
// project-mutation guard are connected to the complete runtime path.
type SnapshotRuntimeAdmission interface {
	AdmitSnapshotRuntime(context.Context, OwnedReceiptRequest) error
}
