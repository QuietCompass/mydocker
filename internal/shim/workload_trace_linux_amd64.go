//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// workloadExecTracer owns the initial trusted-helper stop and final workload
// exec-stop on one locked OS thread. Tests supply only a deterministic fake.
type workloadExecTracer interface {
	Wait(time.Time) (unix.WaitStatus, error)
	VerifyInitial() error
	SetOptions() error
	Continue(int) error
	VerifyFinal() error
	Detach() error
}

// workloadExecObservation separates positive final-exec evidence from an
// already-consumed terminal wait status; neither error-pipe EOF nor exit alone
// can turn an ambiguous launch into a successful workload exec.
type workloadExecObservation struct {
	executed bool
	reaped   bool
}

// traceRestrictedExec consumes the trusted helper's initial trap, releases its
// private gate, and returns success only after final exec policy readback and
// detach. The caller retains sole wait/abort authority on every failure path.
func traceRestrictedExec(tracer workloadExecTracer, release func() error, deadline time.Time) (workloadExecObservation, error) {
	observation := workloadExecObservation{}
	if tracer == nil || release == nil || deadline.IsZero() {
		return observation, errors.New("restricted exec tracing requires a tracer, release gate and deadline")
	}
	status, err := tracer.Wait(deadline)
	if err != nil {
		return observation, fmt.Errorf("wait for trusted bootstrap exec: %w", err)
	}
	if status.Exited() || status.Signaled() {
		observation.reaped = true
		return observation, errors.New("trusted bootstrap exited before its initial exec-stop")
	}
	if !status.Stopped() || status.StopSignal() != unix.SIGTRAP || status.TrapCause() != 0 {
		return observation, errors.New("trusted bootstrap did not enter the expected initial exec-stop")
	}
	if err := tracer.VerifyInitial(); err != nil {
		return observation, err
	}
	if err := tracer.SetOptions(); err != nil {
		return observation, err
	}
	if err := tracer.Continue(0); err != nil {
		return observation, err
	}
	if err := release(); err != nil {
		return observation, fmt.Errorf("authorize restricted bootstrap: %w", err)
	}
	for {
		status, err = tracer.Wait(deadline)
		if err != nil {
			return observation, fmt.Errorf("wait for final workload exec: %w", err)
		}
		if status.Exited() || status.Signaled() {
			observation.reaped = true
			return observation, errors.New("bootstrap terminated without verified final workload exec")
		}
		if !status.Stopped() {
			return observation, errors.New("bootstrap wait did not report a ptrace stop or terminal status")
		}
		if status.StopSignal() == unix.SIGTRAP && status.TrapCause() == unix.PTRACE_EVENT_EXEC {
			observation.executed = true
			if err := tracer.VerifyFinal(); err != nil {
				return observation, fmt.Errorf("verify final exec security: %w", err)
			}
			if err := tracer.Detach(); err != nil {
				return observation, fmt.Errorf("detach verified workload: %w", err)
			}
			return observation, nil
		}
		if status.StopSignal() == unix.SIGTRAP && status.TrapCause() != 0 {
			return observation, errors.New("bootstrap produced an unexpected ptrace event")
		}
		// Runtime preemption and ordinary signal-delivery stops retain their
		// original signal. Suppressing them could conceal a real termination.
		if err := tracer.Continue(int(status.StopSignal())); err != nil {
			return observation, err
		}
	}
}
