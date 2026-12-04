package engine

import (
	"context"
	"errors"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// reconnectRunningAttempt consumes a completed read-only discovery, then checks
// the original aggregate and supervisor again under the Container lock. It never
// releases a start gate or reconstructs a child. Only a positive Running fact
// can clear legacy DaemonRestart; a terminal fact uses the existing stop path.
func (engine *Engine) reconnectRunningAttempt(ctx context.Context, discovery RunningDiscovery) ([]operation.OperationID, error) {
	target := operation.Target{Kind: operation.TargetContainer, ID: string(discovery.ContainerID)}
	unlock := engine.targetLocks.lock(target)
	defer unlock()
	expected := discovery.snapshot.Clone()
	eligible, err := engine.reconnectSnapshotCurrent(ctx, expected)
	if err != nil || !eligible {
		return nil, err
	}
	pair := expected.ContainerAttempt
	if pair.Attempt.ProcessIdentity == nil {
		return nil, errors.New("running Attempt lacks its original strong process identity")
	}
	if err := engine.Verify(ctx, target, *pair.Attempt.ProcessIdentity); err != nil {
		return nil, err
	}
	observationStartedAt := engine.beginMeasurement()
	observation, err := engine.observeRetainedAttemptLocked(ctx, discovery.ContainerID)
	measurement := engine.finishMeasurement(observationStartedAt)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !observation.Running && !observation.Terminal {
		return nil, errors.New("retained Running Attempt is not observed running or terminal")
	}
	eligible, err = engine.reconnectSnapshotCurrent(ctx, expected)
	if err != nil || !eligible {
		return nil, err
	}
	if observation.Terminal {
		request := engine.terminalRecordRequest("", discovery.ContainerID, observation)
		fingerprint, err := request.RequestFingerprint()
		if err != nil {
			return nil, err
		}
		id, err := engine.recoveryOperationID(ctx, "terminal", operation.TypeStop, target, fingerprint)
		if err != nil {
			return nil, err
		}
		if _, err := engine.recordObservedTerminalLocked(ctx, id, discovery.ContainerID, observation, measurement, observationStartedAt); err != nil {
			return nil, err
		}
		return []operation.OperationID{id}, nil
	}
	if err := engine.verifyContainerIO(ctx, pair.Container.ID); err != nil {
		return nil, err
	}
	if !hasLegacyRestartCondition(pair.Attempt.Conditions) {
		return nil, nil
	}
	request := lifecycle.ReconnectAttemptRequest{Expected: expected, Verification: lifecycle.Verification{Kind: lifecycle.VerificationAttemptRunning, Verified: true, Evidence: observation.Evidence, ObservedAt: engine.diagnosticNow(), ProcessIdentity: pair.Attempt.ProcessIdentity}}
	condition, err := request.ConditionRequest()
	if err != nil {
		return nil, err
	}
	fingerprint, err := condition.RequestFingerprint()
	if err != nil {
		return nil, err
	}
	request.OperationID, err = engine.recoveryOperationID(ctx, "supervisor-reconnect", operation.TypeState, target, fingerprint)
	if err != nil {
		return nil, err
	}
	if _, err := engine.lifecycle.ReconnectAttempt(ctx, request); err != nil {
		return nil, err
	}
	return []operation.OperationID{request.OperationID}, nil
}

// reconnectSnapshotCurrent fences late discovery against any aggregate change,
// active operation, Sandbox teardown or unrelated unknown/cleanup condition.
// No provider call or mutation occurs while this Store view is held.
func (engine *Engine) reconnectSnapshotCurrent(ctx context.Context, expected state.ContainerAttemptRecord) (bool, error) {
	eligible := false
	err := engine.store.View(ctx, func(reader state.Reader) error {
		pair := expected.ContainerAttempt
		current, err := reader.GetContainerAttempt(pair.Container.ID)
		if err != nil {
			return err
		}
		oldDigest, err := ownership.EvidenceDigest(expected)
		if err != nil {
			return err
		}
		newDigest, err := ownership.EvidenceDigest(current)
		if err != nil {
			return err
		}
		if current.Revision != expected.Revision || oldDigest != newDigest {
			return state.ErrRevisionConflict
		}
		if pair.Attempt.Phase != domain.AttemptRunning || reconnectConditionsBlocked(pair.Attempt.Conditions) {
			return nil
		}
		sandbox, err := reader.GetSandbox(pair.Container.SandboxID)
		if err != nil {
			return err
		}
		if sandbox.Sandbox.Status.Phase != domain.SandboxReady || terminalWatchBlockedByCondition(sandbox.Sandbox.Status.Conditions) {
			return nil
		}
		for _, target := range []operation.Target{{Kind: operation.TargetContainer, ID: string(pair.Container.ID)}, {Kind: operation.TargetSandbox, ID: string(pair.Container.SandboxID)}} {
			if _, err := reader.ActiveOperation(target); !errors.Is(err, state.ErrNotFound) {
				if err != nil {
					return err
				}
				return nil
			}
		}
		eligible = true
		return ctx.Err()
	})
	return eligible, err
}

// reconnectConditionsBlocked permits only the precise legacy restart marker;
// absent ownership, temporary outages and cleanup remain fail-closed.
func reconnectConditionsBlocked(conditions []domain.Condition) bool {
	for _, condition := range conditions {
		if condition.Type == domain.ConditionCleanupPending || (condition.Type == domain.ConditionProcessIdentityUnknown && condition.Reason != "DaemonRestart") {
			return true
		}
	}
	return false
}

// hasLegacyRestartCondition identifies the one old diagnostic condition whose
// removal is authorized by a fresh exact Running observation.
func hasLegacyRestartCondition(conditions []domain.Condition) bool {
	for _, condition := range conditions {
		if condition.Type == domain.ConditionProcessIdentityUnknown && condition.Reason == "DaemonRestart" {
			return true
		}
	}
	return false
}
