//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// osCrashProcess owns a direct child through its clone-time pidfd and one Wait.
// The caller serializes methods; the waiter only writes fields before closing done.
type osCrashProcess struct {
	cmd       *exec.Cmd
	pidfd     int
	done      chan struct{}
	waitErr   error
	requested unix.Signal
	closed    bool
}

// startOSCrashProcess starts an inert test child or production acceptance daemon.
// Normal signals use its clone-time pidfd; unsupported launch cleanup targets only
// the exclusive direct child before Wait can reap it, and never passes acceptance.
func startOSCrashProcess(cmd *exec.Cmd) (*osCrashProcess, error) {
	if cmd == nil || cmd.SysProcAttr != nil {
		return nil, errors.New("fresh command without SysProcAttr required")
	}
	p := &osCrashProcess{cmd: cmd, pidfd: -1, done: make(chan struct{})}
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &p.pidfd}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var identityErr error
	if p.pidfd < 0 {
		// Before any Wait can reap this direct child, its os.Process handle
		// remains exclusive: a PID cannot be recycled while the child is unreaped.
		// This is emergency cleanup for unsupported CLONE_PIDFD, never acceptance.
		identityErr = errors.Join(errors.New("clone did not return a pidfd"), cmd.Process.Kill())
		p.requested = unix.SIGKILL
	}
	go func() { p.waitErr = cmd.Wait(); close(p.done) }()
	return p, identityErr
}

// terminate sends one immutable termination request to the clone-time pidfd.
// A timed-out Wait may be retried only with the same signal; it never falls back
// to numeric PIDs or changes an issued SIGKILL to SIGTERM during failure cleanup.
func (p *osCrashProcess) terminate(ctx context.Context, signal unix.Signal) error {
	if p == nil || ctx == nil || (signal != unix.SIGKILL && signal != unix.SIGTERM) {
		return errors.New("invalid child termination request")
	}
	if p.requested != 0 && p.requested != signal {
		return errors.New("child termination request cannot change")
	}
	select {
	case <-p.done:
		return p.await(ctx)
	default:
	}
	if p.closed {
		return errors.New("child pidfd closed before Wait")
	}
	if p.pidfd < 0 {
		return p.await(ctx)
	}
	if p.requested == 0 {
		if err := unix.PidfdSendSignal(p.pidfd, signal, nil, 0); err != nil {
			if !errors.Is(err, unix.ESRCH) {
				return err
			}
		}
		p.requested = signal
	}
	return p.await(ctx)
}

// await returns the sole retained Wait result and closes its pidfd exactly once.
// A deadline does not discard the live process, its request, or its future result.
func (p *osCrashProcess) await(ctx context.Context) error {
	if p == nil || ctx == nil {
		return errors.New("invalid child Wait")
	}
	select {
	case <-p.done:
		if !p.closed {
			var closeErr error
			if p.pidfd >= 0 {
				closeErr = unix.Close(p.pidfd)
			}
			p.closed = true
			p.waitErr = errors.Join(p.waitErr, closeErr)
		}
		return p.waitErr
	case <-ctx.Done():
		return fmt.Errorf("child Wait not yet confirmed: %w", ctx.Err())
	}
}

// osCrashWaitEvidence preserves actual WaitStatus, never the requested signal as
// an observed result; missing ProcessState cannot be reported as successful exit.
type osCrashWaitEvidence struct {
	PID             int    `json:"pid"`
	RequestedSignal int    `json:"requested_signal"`
	WaitConfirmed   bool   `json:"wait_confirmed"`
	Signaled        bool   `json:"signaled"`
	Signal          int    `json:"signal"`
	ExitCode        int    `json:"exit_code"`
	Error           string `json:"error,omitempty"`
}

// evidence is valid only after the sole Wait completes; incomplete observations
// remain explicit and cannot satisfy native acceptance or cleanup checks.
func (p *osCrashProcess) evidence() osCrashWaitEvidence {
	result := osCrashWaitEvidence{ExitCode: -1}
	if p == nil {
		return result
	}
	result.PID, result.RequestedSignal = p.cmd.Process.Pid, int(p.requested)
	select {
	case <-p.done:
	default:
		return result
	}
	if p.waitErr != nil {
		result.Error = p.waitErr.Error()
	}
	if p.cmd.ProcessState == nil {
		return result
	}
	status, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok {
		return result
	}
	result.WaitConfirmed, result.Signaled, result.Signal, result.ExitCode = true, status.Signaled(), int(status.Signal()), status.ExitStatus()
	return result
}

// verifyOSCrashWait distinguishes a real SIGKILL from a graceful zero exit and
// rejects canceled waits, missing statuses, and unrelated launch/close errors.
func verifyOSCrashWait(p *osCrashProcess, err error, crash bool) error {
	evidence := p.evidence()
	if !evidence.WaitConfirmed {
		return errors.New("daemon Wait was not confirmed")
	}
	if crash {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || !evidence.Signaled || evidence.Signal != int(unix.SIGKILL) || evidence.RequestedSignal != int(unix.SIGKILL) {
			return fmt.Errorf("daemon did not exit from requested SIGKILL: %+v: %w", evidence, err)
		}
		// A plain ExitError is expected. Joined close or other errors remain failures.
		if err.Error() != exit.Error() {
			return fmt.Errorf("daemon Wait includes additional failure: %w", err)
		}
		return nil
	}
	if err != nil || evidence.Signaled || evidence.ExitCode != 0 {
		return fmt.Errorf("daemon did not exit cleanly: %+v: %w", evidence, err)
	}
	return nil
}

// requireOSCrashBinary binds a production daemon executable to a regular file;
// privileged callers additionally require root ownership and safe ancestors.
func requireOSCrashBinary(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("daemon binary is not an executable regular file")
	}
	return nil
}
