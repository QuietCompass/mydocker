package engine

import (
	"context"
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"

	"mydocker/internal/state"
)

// FilesystemRecoverySnapshot joins real Snapshot originals to the same-View
// Container/create graph and retains a read-only verifier across later host
// observations. The production filesystem provider implements this contract;
// providers without retained inventories keep the existing discovery gate.
type FilesystemRecoverySnapshot interface {
	CaptureRecoverySnapshot(context.Context, []state.ContainerAttemptRecord, []state.OperationRecord) (func(context.Context) error, error)
}

// captureFilesystemRecovery selects the production retained-original path
// without manufacturing a verifier for older provider implementations. A
// configured implementation cannot omit its verifier even for an empty store.
func (engine *Engine) captureFilesystemRecovery(ctx context.Context, snapshot recoverySnapshot) (func(context.Context) error, error) {
	legacy, actorPairs, actorOperations, err := splitExecutorRecovery(snapshot)
	if err != nil {
		return nil, err
	}
	var actorVerify func(context.Context) error
	if engine.providers.Executor != nil {
		if owner, ok := engine.providers.Executor.(interface {
			CaptureRecoveryWithWorkspaces(context.Context, []state.ContainerAttemptRecord, []state.OperationRecord, []state.WorkspaceAttachmentRecord) (func(context.Context) error, error)
		}); ok {
			actorVerify, err = owner.CaptureRecoveryWithWorkspaces(ctx, actorPairs, actorOperations, snapshot.workspaceAttachments)
		} else {
			actorVerify, err = engine.providers.Executor.CaptureRecoverySnapshot(ctx, actorPairs, actorOperations)
		}
		if err != nil {
			return nil, fmt.Errorf("capture original Executor actor recovery graph: %w", err)
		}
		if actorVerify == nil {
			return nil, errors.New("Executor recovery omitted its retained-original verifier")
		}
	} else if len(actorPairs) != 0 || len(actorOperations) != 0 {
		return nil, executorDispatcherUnavailable()
	}
	legacyVerify, err := engine.captureLegacyFilesystemRecovery(ctx, legacy)
	if err != nil {
		return nil, err
	}
	if actorVerify == nil {
		return legacyVerify, nil
	}
	return func(ctx context.Context) error {
		if legacyVerify != nil {
			if err := legacyVerify(ctx); err != nil {
				return err
			}
		}
		return actorVerify(ctx)
	}, nil
}

// captureLegacyFilesystemRecovery preserves the old owner's full inventory gate
// but cannot feed it actor-owned Snapshot/Bundle records or birth-first receipts.
func (engine *Engine) captureLegacyFilesystemRecovery(ctx context.Context, snapshot recoverySnapshot) (func(context.Context) error, error) {
	if filesystem, ok := engine.providers.Filesystem.(FilesystemRecoverySnapshot); ok {
		verify, err := filesystem.CaptureRecoverySnapshot(ctx, snapshot.containers, snapshot.operations)
		if err != nil {
			return nil, fmt.Errorf("capture filesystem recovery graph: %w", err)
		}
		if verify == nil {
			return nil, errors.New("configured filesystem recovery did not retain its original evidence")
		}
		return verify, nil
	}
	return nil, engine.discoverFilesystem(ctx, snapshot)
}

// splitExecutorRecovery separates immutable same-View records by persisted
// binding, including completed create history after deletion. An absent binding
// with actor selectors/receipts is contradictory, never a legacy fallback.
func splitExecutorRecovery(snapshot recoverySnapshot) (recoverySnapshot, []state.ContainerAttemptRecord, []state.OperationRecord, error) {
	legacy := snapshot
	legacy.containers, legacy.operations = nil, nil
	var pairs []state.ContainerAttemptRecord
	var operations []state.OperationRecord
	owners := make(map[domain.ContainerID]bool)
	for _, pair := range snapshot.containers {
		selected := pair.ContainerAttempt.Container.Spec.Process.Executor != nil
		if selected != (pair.ExecutorBinding != nil) {
			return recoverySnapshot{}, nil, nil, errors.New("retained Attempt lost its Executor selector or binding")
		}
		if pair.ExecutorBinding != nil {
			if err := pair.ExecutorBinding.ValidateFor(pair.ContainerAttempt.Container.Spec.ImageDigest, pair.ContainerAttempt.Container.Spec.Process); err != nil {
				return recoverySnapshot{}, nil, nil, err
			}
			owners[pair.ContainerAttempt.Container.ID] = true
			pairs = append(pairs, pair.Clone())
		} else {
			legacy.containers = append(legacy.containers, pair.Clone())
		}
	}
	// A successful delete removes its pair. Its original admitted create still
	// identifies the owner of the retained lifecycle and cleanup operations.
	for _, record := range snapshot.operations {
		if record.ExecutorBinding != nil && record.Operation.Type == operation.TypeCreate && record.Operation.Target.Kind == operation.TargetContainer {
			owners[domain.ContainerID(record.Operation.Target.ID)] = true
		}
	}
	for _, record := range snapshot.operations {
		bound := record.ExecutorBinding != nil
		if record.Operation.Target.Kind == operation.TargetContainer && owners[domain.ContainerID(record.Operation.Target.ID)] {
			bound = true
		}
		for _, receipt := range record.Receipts {
			if executorReceiptHasActorVocabulary(receipt) && !bound {
				return recoverySnapshot{}, nil, nil, errors.New("actor recovery receipt lost its original admission")
			}
		}
		if bound {
			operations = append(operations, record.Clone())
		} else {
			legacy.operations = append(legacy.operations, record.Clone())
		}
	}
	return legacy, pairs, operations, nil
}
