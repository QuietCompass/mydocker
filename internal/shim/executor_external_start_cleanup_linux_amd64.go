//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"time"

	"mydocker/internal/isolation"
)

// externalExecutorStartClosure belongs to the original session only after an
// aborted launch has demonstrated real namespace ECHILD and closed all files.
type externalExecutorStartClosure struct {
	session *ExecutorSession
	anchor  *CommandAnchorBirth
}

// closeFailedExternalStart runs exclusively before the controller and workload
// waiter start. A tracer still collecting a failed birth retains its originals.
// Once E was adopted, only its original pidfd can abort and consume that wait.
func (session *ExecutorSession) closeFailedExternalStart() error {
	if session.startClosure != nil || len(session.commands) != 0 {
		return errors.New("external failed start no longer has exclusive ownership")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := session.closeFailedExternalBirth(ctx); err != nil {
		return err
	}
	if err := session.program.close(); err != nil {
		return err
	}
	session.evidence.ProgramClosed = true
	if session.terminal != nil {
		if err := session.terminal.files.closeAll(); err != nil {
			return err
		}
		session.evidence.TerminalOriginalsClosed = true
	}
	session.evidence.Closed = true
	session.startClosure = &externalExecutorStartClosure{session: session, anchor: session.anchor}
	return nil
}

// closeFailedExternalBirth confirms either that no child forked, that the
// original tracer finished its own reap and closes, or that PID1 has consumed
// the adopted E. Every branch separately requires namespace ECHILD.
func (session *ExecutorSession) closeFailedExternalBirth(ctx context.Context) error {
	birth := session.anchor
	if birth == nil {
		return finishExternalExecution(session.wallTime, externalNoChildren)
	}
	observed := birth.Evidence()
	if !observed.Adopted {
		if !observed.Closed || (observed.Forked && !observed.Reaped) {
			return errors.New("external startup tracer has not confirmed the original reap and closes")
		}
		return finishExternalExecution(session.wallTime, externalNoChildren)
	}
	if err := birth.abortExternalStartup(ctx); err != nil {
		return err
	}
	exit, err := waitExternalExecutorExit(ctx, birth.ObserveExit)
	if err != nil {
		return err
	}
	session.evidence.Exit = exit
	return birth.reapThenClose(ctx, func(identity isolation.CommandAnchorIdentity, actual isolation.CommandAnchorExit) error {
		if observed.Identity == nil || identity != *observed.Identity || actual != exit || len(session.commands) != 0 {
			return errors.New("external failed start lost the original quiescent admission")
		}
		return nil
	}, func() error {
		if err := finishExternalExecution(session.wallTime, externalNoChildren); err != nil {
			return err
		}
		// E has been consumed and no controller goroutine was ever installed.
		if _, err := drainExternalDeadPipe(ctx, birth.ready); err != nil {
			return err
		}
		session.evidence.ControlEOFObserved = true
		if _, err := drainExternalDeadPipe(ctx, birth.diagnostic); err != nil {
			return err
		}
		session.evidence.DiagnosticEOFObserved = true
		return nil
	})
}
