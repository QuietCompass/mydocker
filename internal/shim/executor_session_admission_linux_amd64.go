//go:build linux && amd64

package shim

import (
	"errors"

	"golang.org/x/sys/unix"
)

// executorSessionAdmissionOps exposes concrete effects for fault-order tests;
// production always supplies the real original controller below.
type executorSessionAdmissionOps interface {
	attach() error
	control(string) error
	continueChild() error
	waitStop() (unix.WaitStatus, error)
	verifyFinal() error
	checkLive() error
	detach() error
}

// admitExecutorSessionOriginal is the shared actual A/C admission sequence.
// Any incomplete action taints its evidence and forbids the later parent wait.
func admitExecutorSessionOriginal(ops executorSessionAdmissionOps, evidence *ExecutorProcessEvidence) (result error) {
	defer func() {
		if result != nil {
			evidence.Unknown = true
		}
	}()
	if err := ops.attach(); err != nil {
		return err
	}
	if err := ops.control("copy-ack"); err != nil {
		return err
	}
	evidence.CopyAcknowledged = true
	if err := ops.control("bootstrap"); err != nil {
		return err
	}
	evidence.BootstrapReleased = true
	if err := ops.continueChild(); err != nil {
		return err
	}
	status, err := ops.waitStop()
	if err != nil {
		return err
	}
	if !status.Stopped() || status.StopSignal() != unix.SIGTRAP || status.TrapCause() != unix.PTRACE_EVENT_EXEC {
		return errors.New("session final exec event differs")
	}
	evidence.FinalExecObserved = true
	if err := ops.verifyFinal(); err != nil {
		return err
	}
	evidence.FinalVerified = true
	if err := ops.checkLive(); err != nil {
		return err
	}
	if err := ops.detach(); err != nil {
		return err
	}
	evidence.Detached = true
	if err := ops.control("wait-handoff"); err != nil {
		return err
	}
	evidence.WaitHandedToParent = true
	return nil
}

// executorSessionAdmission binds the shared sequence to one real original.
type executorSessionAdmission struct {
	original      *executorSessionOriginal
	mode          string
	parentControl func(string) error
}

// attach establishes the actual root tracer on the retained original pidfd PID.
func (ops executorSessionAdmission) attach() error { return ops.original.attach() }

// control sends one exact message to the original real parent.
func (ops executorSessionAdmission) control(action string) error { return ops.parentControl(action) }

// continueChild resumes only the known original stopped by this tracer.
func (ops executorSessionAdmission) continueChild() error {
	return wallTimeBoundary(ops.original.session.wallTime, func() error { return unix.PtraceCont(ops.original.pid, 0) })
}

// waitStop consumes only events on the locked original tracer thread.
func (ops executorSessionAdmission) waitStop() (unix.WaitStatus, error) {
	return ops.original.waitStop()
}

// verifyFinal checks the actual role-specific policy, executable and stream set.
func (ops executorSessionAdmission) verifyFinal() error { return ops.original.verifyFinal(ops.mode) }

// checkLive repeats original ancestry immediately before detach and handoff.
func (ops executorSessionAdmission) checkLive() error { return ops.original.verifyParent() }

// detach releases trace ownership only after all final-exec checks succeeded.
func (ops executorSessionAdmission) detach() error { return unix.PtraceDetach(ops.original.pid) }

// executeExecutorSessionAction combines the exact reply gate and sticky failure
// recording. A well-formed but mismatched ACK never escapes as an untainted error.
func executeExecutorSessionAction(exchange func() (executorSessionFrame, error), expected executorSessionFrame, taint func(error)) (result error) {
	defer func() {
		if result != nil {
			taint(result)
		}
	}()
	reply, err := exchange()
	if err != nil {
		return err
	}
	return executorSessionExact(reply, expected)
}
