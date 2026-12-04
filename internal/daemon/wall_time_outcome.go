package daemon

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/shim"
)

// validateOutputWallTimeOutcome checks independent terminal timer facts against immutable intent and any final state projection.
func validateOutputWallTimeOutcome(authority lifecycle.ContainerOutputAuthority, terminal domain.Outcome) error {
	if err := domain.ValidateWallTimeOutcome(authority.Pair.Container.Spec.Limits.WallTimeLimitMilliseconds, terminal); err != nil {
		return err
	}
	captured := authority.Pair.Attempt.Outcome
	if captured.Presence != domain.OutcomePending && !reflect.DeepEqual(captured.WallTime, terminal.WallTime) {
		return errors.New("terminal wall-time result contradicts authoritative final outcome")
	}
	return nil
}

// validateOutputWallTimeConfig binds the optional immutable input to state before any timed artifact can be read.
func validateOutputWallTimeConfig(authority lifecycle.ContainerOutputAuthority, config shim.RuntimeConfig) error {
	if !reflect.DeepEqual(authority.Pair.Container.Spec.Limits.WallTimeLimitMilliseconds, config.WallTimeLimitMilliseconds) {
		return errors.New("runtime wall-time intent differs from authoritative Attempt")
	}
	return nil
}

// verifyOutputWallTimeTerminal checks original config, full supervision binding and the retained deadline journal; nil legacy outcomes never trigger a deadline lookup.
func verifyOutputWallTimeTerminal(ctx context.Context, config shim.RuntimeConfig, terminal shim.TerminalRecord) error {
	if err := shim.ValidateRuntimeWallTimeTerminal(config, terminal); err != nil {
		return err
	}
	if terminal.WallTime == nil {
		return ctx.Err()
	}
	return shim.VerifyRuntimeWallTimeAnchor(ctx, config, terminal.WallTime.Binding, terminal.WallTime.Anchor)
}
