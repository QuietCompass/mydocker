//go:build linux

package slim

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/shim"
)

// wallTimeObservationOps exposes independent live-clock and retained-anchor
// readback so ordinary tests cannot accidentally open a host namespace.
type wallTimeObservationOps struct {
	clock  func(context.Context, int) (shim.WallTimeClockIdentity, error)
	anchor func(context.Context, shim.RuntimeConfig, shim.WallTimeAnchorBinding, *shim.WallTimeAnchorRecord) error
}

// systemWallTimeObservationOps supplies the actual Linux readers only to production callers.
func systemWallTimeObservationOps() wallTimeObservationOps {
	return wallTimeObservationOps{clock: shim.ReadRuntimeWallTimeClock, anchor: shim.VerifyRuntimeWallTimeAnchor}
}

// verifyLiveWallTimeObservation binds complete config, actual time namespace,
// immutable anchor and original strong process before and after all read I/O.
// Untimed observations retain their old path without extra artifact reads.
func verifyLiveWallTimeObservation(ctx context.Context, config shim.RuntimeConfig, observation shim.Observation, process launcherProcessHandle, reload func() (shim.RuntimeConfig, error), ops wallTimeObservationOps) error {
	if err := shim.ValidateRuntimeWallTimeObservation(config, observation); err != nil {
		return err
	}
	if config.EffectiveWallTime == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := process.Verify(ctx); err != nil {
		return err
	}
	evidence, err := process.Evidence()
	if err != nil {
		return err
	}
	expected := observation.WallTime.Binding.Clock
	if evidence.BootID != expected.BootID {
		return errors.New("wall-time boot differs from original strong process")
	}
	before, err := ops.clock(ctx, evidence.PID)
	if err != nil {
		return err
	}
	if before != expected {
		return errors.New("wall-time namespace differs from live init")
	}
	if err := ops.anchor(ctx, config, observation.WallTime.Binding, observation.WallTime.Anchor); err != nil {
		return err
	}
	current, err := reload()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(config, current) {
		return errors.New("wall-time runtime config changed during readback")
	}
	after, err := ops.clock(ctx, evidence.PID)
	if err != nil {
		return err
	}
	if after != before {
		return errors.New("wall-time namespace changed during readback")
	}
	return errors.Join(process.Verify(ctx), ctx.Err())
}

// VerifyAttemptWallTimeObservation closes the provider's second control-read
// interval against the original config, anchor and independently restored PID1.
// A missing policy or legacy observation cannot downgrade a configured timer.
func (launcher *LinuxShimLauncher) VerifyAttemptWallTimeObservation(ctx context.Context, reference ResourceReference, observation shim.Observation) (resultErr error) {
	config, err := launcher.loadActionRuntimeConfig(reference)
	if err != nil {
		return err
	}
	if err := shim.ValidateRuntimeWallTimeObservation(config, observation); err != nil {
		return err
	}
	if config.EffectiveWallTime == nil {
		return nil
	}
	process, present, err := launcher.restoreActionProcess(ctx, reference)
	if err != nil {
		return err
	}
	if !present {
		return errors.New("timed init is no longer strongly present")
	}
	defer func() { resultErr = errors.Join(resultErr, process.Close(), ctx.Err()) }()
	return verifyLiveWallTimeObservation(ctx, config, observation, process, func() (shim.RuntimeConfig, error) { return launcher.loadActionRuntimeConfig(reference) }, systemWallTimeObservationOps())
}
