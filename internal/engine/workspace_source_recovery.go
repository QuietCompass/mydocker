package engine

import (
	"context"
	"errors"

	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// WorkspaceSourceRecovery captures actual sources against Engine's exact
// same-View metadata graph. Its returned verifier retains the original evidence
// for the end of discovery, without mutating sources, leases or state.
type WorkspaceSourceRecovery interface {
	CaptureRecoverySnapshot(context.Context, []state.WorkspaceRecord, []state.OperationRecord, []state.WorkspaceAttachmentRecord) (func(context.Context) error, error)
}

// discoverWorkspaceSources requires actual source coordination for retained
// state and captures even an empty configured source graph. The verifier must
// reject later substitutions rather than accept a newly valid baseline.
func (engine *Engine) discoverWorkspaceSources(ctx context.Context, snapshot recoverySnapshot) (func(context.Context) error, error) {
	required := len(snapshot.workspaces) != 0 || len(snapshot.workspaceAttachments) != 0
	for _, record := range snapshot.operations {
		if record.Operation.State.Active() && (record.HostProfile == state.HostProfileWorkspaceC1 || record.Operation.Target.Kind == operation.TargetWorkspace) {
			required = true
		}
	}
	if engine.providers.WorkspaceSources == nil {
		if required {
			return nil, errors.New("retained Workspace state requires a configured source recovery verifier")
		}
		return nil, nil
	}
	verify, err := engine.providers.WorkspaceSources.CaptureRecoverySnapshot(ctx, snapshot.workspaces, snapshot.operations, snapshot.workspaceAttachments)
	if err != nil {
		return nil, err
	}
	if verify == nil {
		return nil, errors.New("configured Workspace recovery did not retain its original source evidence")
	}
	return verify, nil
}
