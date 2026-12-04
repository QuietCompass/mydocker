//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"io"

	"golang.org/x/sys/unix"
)

// fixedCommandAdmissionOps permits pure ordering/failure tests around the real
// original-pidfd attach and final-exec gate, with no test alternate authorization.
type fixedCommandAdmissionOps interface {
	acceptOffer() error
	attach() error
	send(string) error
	continueCommand() error
	waitStop() (unix.WaitStatus, error)
	verifyFinal() error
	checkLive() error
	detachCommand() error
}

// admitFixedCommand separates copy ACK, trusted-bootstrap release and final
// command admission. Any failure stops immediately, leaves unknown, and cannot
// hand E a consuming wait while root still owns ptrace. Concrete rollback is
// performed only by the real original owner outside this sequence.
func admitFixedCommand(ops fixedCommandAdmissionOps, evidence *FixedCommandEvidence) (err error) {
	defer func() {
		if err != nil {
			evidence.Unknown = true
		}
	}()
	if err = ops.acceptOffer(); err != nil {
		return err
	}
	if err = ops.attach(); err != nil {
		return err
	}
	if err = ops.send("copy-ack"); err != nil {
		return err
	}
	evidence.CopyAcknowledged = true
	if err = ops.send("bootstrap"); err != nil {
		return err
	}
	evidence.BootstrapReleased = true
	if err = ops.continueCommand(); err != nil {
		return err
	}
	status, err := ops.waitStop()
	if err != nil {
		return err
	}
	if !status.Stopped() || status.StopSignal() != unix.SIGTRAP || status.TrapCause() != unix.PTRACE_EVENT_EXEC {
		return errors.New("fixed C missed its final exec event")
	}
	evidence.FinalExecObserved = true
	if err = ops.verifyFinal(); err != nil {
		return err
	}
	evidence.FinalVerified = true
	if err = ops.checkLive(); err != nil {
		return err
	}
	if err = ops.detachCommand(); err != nil {
		return err
	}
	evidence.Detached = true
	if err = ops.send("wait-handoff"); err != nil {
		return err
	}
	evidence.WaitHandedToE = true
	return nil
}

// releaseFixedCommandBootstrap lets E release its private bootstrap pipe only
// after two exact root messages. EOF, wrong session, duplicate ACK and any
// partial write/close remain unknown and never advance to final wait ownership.
func releaseFixedCommandBootstrap(input io.Reader, begin fixedCommandFrame, owner *fixedCommandOwnership, release func() error) (err error) {
	defer func() {
		if err != nil {
			owner.unknown = true
		}
	}()
	for _, step := range []struct{ action, from, to string }{{"copy-ack", "offered", "copied"}, {"bootstrap", "copied", "bootstrap"}} {
		got, err := readFixedCommandFrame(input)
		if err != nil {
			return err
		}
		if err := fixedCommandControl(got, step.action, begin.Nonce, begin.Digest); err != nil {
			return err
		}
		if err := owner.advance(step.from, step.to); err != nil {
			return err
		}
	}
	return release()
}

// continueCommand resumes only the copied original C on its locked tracer.
func (session *FixedCommandBirth) continueCommand() error { return unix.PtraceCont(session.pid, 0) }

// detachCommand is called only after complete final validation and a late live
// E/context check; no ordinary waiter can have started before this returns.
func (session *FixedCommandBirth) detachCommand() error { return unix.PtraceDetach(session.pid) }

// fixedCommandOfferOps makes the actual getfd-to-binding boundary injectable;
// tests can return a real-shaped wrong-live identity without signaling a host.
type fixedCommandOfferOps interface {
	checkLive() error
	duplicateOfferedDescriptor(int) (int, error)
	verifyOfferedChild() error
}

// acceptFixedCommandOffer is used by the real root acceptOffer. Copying an
// owned descriptor records an effect but never grants signaling authority; only
// complete original verification sets pidfdBound. Failures retain that original
// descriptor as unknown and never retry getfd against a potentially reused slot.
func acceptFixedCommandOffer(session *FixedCommandBirth, ops fixedCommandOfferOps) error {
	offer := session.offer
	if !offer.ForkAttempted || offer.PID <= 1 || offer.FD < 3 || len(offer.Stdio) != 3 || offer.Payload != nil || offer.Exit != nil || offer.Output != "" || offer.Diagnostic != nil {
		return errors.New("invalid fixed C offer")
	}
	if session.pidfd >= 0 || session.pidfdBound {
		return errors.New("fixed C descriptor offer already attempted")
	}
	if err := ops.checkLive(); err != nil {
		return err
	}
	fd, err := ops.duplicateOfferedDescriptor(offer.FD)
	if err != nil {
		return err
	}
	if fd < 0 {
		return errors.New("getfd returned no original")
	}
	session.pidfd = fd
	session.pid = offer.PID
	session.evidence.PID = offer.PID
	session.evidence.OriginalCopied = true
	if err := ops.verifyOfferedChild(); err != nil {
		return err
	}
	session.pidfdBound = true
	return nil
}

// startFixedExecutorChild records the real initial exec attempt separately
// from an established original pidfd. The standard library can already have
// reaped/closed resources on Start error, so no returned slot authorizes abort
// or another consuming wait unless the whole initial birth actually succeeded.
func startFixedExecutorChild(owner *fixedCommandOwnership, pidfd *int, start func() error, pid func() int) (int, error) {
	if owner.stage != "" || owner.unknown {
		return 0, errors.New("fixed C birth cannot be retried")
	}
	owner.stage = "fork-attempted"
	if err := start(); err != nil {
		owner.unknown = true
		return 0, fmt.Errorf("fixed C fork attempted; initial exec outcome unknown: %w", err)
	}
	actualPID := pid()
	if *pidfd < 0 || actualPID <= 1 {
		owner.unknown = true
		return 0, errors.New("fixed C birth lacks original clone pidfd or PID")
	}
	owner.birthEstablished = true
	owner.stage = "born"
	return actualPID, nil
}
