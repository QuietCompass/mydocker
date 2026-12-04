//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
)

// ExecutorExternalTerminationEvidence separates root-owned kernel closure from
// lost application protocol/output. Decoding it cannot create release authority.
type ExecutorExternalTerminationEvidence struct {
	Attempted                 bool                        `json:"attempted"`
	ExecutorTerminal          isolation.CommandAnchorExit `json:"executor_terminal"`
	AdmissionClosedByTerminal bool                        `json:"admission_closed_by_terminal"`
	ControlPrefix             []byte                      `json:"control_prefix"`
	ControlEOF                bool                        `json:"control_eof"`
	DiagnosticEOF             bool                        `json:"diagnostic_eof"`
	OutputGap                 bool                        `json:"output_gap"`
	NoChildren                bool                        `json:"no_children"`
	KernelClosed              bool                        `json:"kernel_closed"`
	Failure                   string                      `json:"failure,omitempty"`
	ProtocolFailure           string                      `json:"protocol_failure,omitempty"`
}

// executorExternalTermination belongs to the actual child's sole Wait after
// E's retained terminal. Partial attempts are nonretryable; a caller bool or
// serialized record never grants artifact or runner cleanup.
type executorExternalTermination struct {
	session  *ExecutorSession
	evidence ExecutorExternalTerminationEvidence
	err      error
}

// externalKernelClosed accepts only the same completed live owner and checks
// retained final facts. Unknown and output gaps remain separately recorded.
func (session *ExecutorSession) externalKernelClosed() bool {
	if session.startClosure != nil {
		start := session.startClosure
		if start.session != session || start.anchor != session.anchor || len(session.commands) != 0 || !session.evidence.Closed || !session.evidence.ProgramClosed || session.terminal != nil && !session.evidence.TerminalOriginalsClosed {
			return false
		}
		if start.anchor == nil {
			return true
		}
		birth := start.anchor.Evidence()
		return birth.Closed && (!birth.Forked || birth.Reaped)
	}
	owner := session.termination
	if owner == nil || owner.session != session || owner.err != nil || !owner.evidence.KernelClosed || !owner.evidence.NoChildren || !session.evidence.Closed || session.anchor == nil {
		return false
	}
	birth := session.anchor.Evidence()
	if !birth.Reaped || !birth.Closed || !session.evidence.ProgramClosed {
		return false
	}
	for _, c := range session.commands {
		if c == nil || c.child == nil || c.guard == nil || !c.evidence.CommandClosed || !c.evidence.GuardClosed || !c.child.evidence.OriginalClosed || !c.guard.evidence.OriginalClosed || c.tree == nil || !c.tree.evidence.Closed || c.tree.evidence.Unknown || c.passiveOutput == nil || !c.passiveOutput.evidence.Closed || c.passiveOutput.evidence.Unknown {
			return false
		}
	}
	return session.terminal == nil || session.evidence.TerminalOriginalsClosed
}

// closedDeadlineExit reads only the already consumed live E owner after
// recovery. It requires an actual prior timer signal, the original clock and
// ECHILD plus every original closure, independent of the application EOF.
func (session *ExecutorSession) closedDeadlineExit() (isolation.CommandAnchorExit, bool) {
	session.mu.Lock()
	defer session.mu.Unlock()
	var empty isolation.CommandAnchorExit
	if session.startClosure != nil || session.termination == nil || !session.externalKernelClosed() || !session.wallTime.observedExpirySignal() {
		return empty, false
	}
	e := session.termination.evidence
	wall, err := session.wallTime.Evidence()
	if err != nil || wall.Failure != "" || !wall.Expired || !wall.ChildrenReaped || wall.Anchor == nil || wall.EndBoottimeNS == nil || *wall.EndBoottimeNS < wall.Anchor.DeadlineBoottimeNS ||
		!e.Attempted || !e.AdmissionClosedByTerminal || !e.ControlEOF || !e.DiagnosticEOF || !e.OutputGap || len(e.ControlPrefix) != 0 || e.Failure != "" || e.ProtocolFailure != io.EOF.Error() ||
		e.ExecutorTerminal != session.evidence.Exit || e.ExecutorTerminal.PID <= 0 {
		return empty, false
	}
	birth := session.anchor.Evidence()
	exit := e.ExecutorTerminal
	if birth.Identity == nil || birth.Identity.PID != exit.PID || exit.Code < 1 || exit.Code > 3 ||
		(exit.Code == 1 && (exit.Status < 0 || exit.Status > 255)) || (exit.Code != 1 && (exit.Status < 1 || exit.Status > 64)) {
		return empty, false
	}
	return exit, true
}

// recoverExternalTermination runs only after the controller has been joined.
// It validates the complete preexisting cohort before acting, never acquiring
// missing originals after E death or overriding an uncertain tree/FD effect.
func (child *externalExecutorChild) recoverExternalTermination(cause error) (result error) {
	session := child.session
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.termination != nil {
		return errors.Join(errors.New("external termination already attempted"), session.termination.err)
	}
	owner := &executorExternalTermination{session: session, evidence: ExecutorExternalTerminationEvidence{Attempted: true, OutputGap: true, ProtocolFailure: boundedExternalError(cause)}}
	session.termination = owner
	defer func() {
		owner.err = result
		if result != nil {
			owner.evidence.Failure = result.Error()
		}
		record := owner.evidence
		session.evidence.Termination = &record
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	observe := session.anchor.ObserveExit
	if child.controller != nil && child.controller.oomEOF {
		observe = session.anchor.observeFinishingExit
	}
	exit, err := waitExternalExecutorExit(ctx, observe)
	if err != nil {
		return err
	}
	owner.evidence.ExecutorTerminal = exit
	if err := session.anchor.verifyOriginals(); err != nil {
		return err
	}
	ids := make([]int, 0, len(session.commands))
	for id, c := range session.commands {
		if err := validateExternalTerminationCohort(c); err != nil {
			return err
		}
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	owner.evidence.AdmissionClosedByTerminal = true
	session.evidence.AdmissionFrozen = true
	for _, id := range ids {
		c := session.commands[uint32(id)]
		if c.evidence.GuardClosed {
			continue
		}
		if err := c.terminateAdoptedExternalTree(ctx); err != nil {
			return err
		}
	}
	session.evidence.Exit = exit
	if err := session.anchor.reapThenClose(ctx, func(_ isolation.CommandAnchorIdentity, actual isolation.CommandAnchorExit) error {
		if actual != exit {
			return errors.New("external E final wait changed")
		}
		for _, c := range session.commands {
			if !c.child.evidence.OriginalClosed || !c.guard.evidence.OriginalClosed {
				return errors.New("external terminal cohort still owns a process")
			}
		}
		return nil
	}, func() error {
		if err := finishExternalExecution(session.wallTime, externalNoChildren); err != nil {
			return err
		}
		owner.evidence.NoChildren = true
		for _, id := range ids {
			command := session.commands[uint32(id)]
			if !command.evidence.GuardClosed {
				if err := command.closeAdoptedExternalOutput(ctx); err != nil {
					return err
				}
			}
		}
		return child.joinExternalStreams(ctx, owner)
	}); err != nil {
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
	if child.controller != nil && child.controller.oomEOF {
		if sample, err := session.anchor.sampleExternalOOM(); err == nil {
			child.oomAfter = &sample
		}
	}
	owner.evidence.KernelClosed = true
	return nil
}

// finishExternalExecution stops the original budget at verified namespace
// ECHILD. An unknown child leaves the timer and all original owners active.
func finishExternalExecution(supervision *WallTimeSession, requireEmpty func() error) error {
	if err := requireEmpty(); err != nil {
		return err
	}
	supervision.FinishExecution()
	return nil
}

// joinExternalStreams joins the actual E pipes after its kernel wait. A normal
// clean protocol rejects trailing bytes, while loss retains a bounded prefix.
func (child *externalExecutorChild) joinExternalStreams(ctx context.Context, loss *executorExternalTermination) error {
	session := child.session
	raw, err := drainExternalDeadPipe(ctx, session.anchor.ready)
	if loss != nil {
		loss.evidence.ControlPrefix = raw
	}
	if err != nil {
		return err
	}
	if loss == nil && len(raw) != 0 {
		return errors.New("external E left trailing protocol bytes")
	}
	session.evidence.ControlEOFObserved = true
	if loss != nil {
		loss.evidence.ControlEOF = true
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("external E diagnostics require a shutdown deadline")
	}
	if err := session.anchor.diagnostic.SetReadDeadline(deadline); err != nil {
		return err
	}
	select {
	case err := <-child.diagnosticDone:
		if err != nil {
			return err
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	session.evidence.DiagnosticEOFObserved = true
	if loss != nil {
		loss.evidence.DiagnosticEOF = true
	}
	return nil
}

// observeFinishingExit checks the original E after its finish acknowledgement.
// The birth lock protects the descriptor for one nonblocking probe and its
// strict observation. The caller waits for another probe outside the lock so
// an authorized signal or retirement can still reach the original owner.
func (birth *CommandAnchorBirth) observeFinishingExit(ctx context.Context) (isolation.CommandAnchorExit, bool, error) {
	birth.mu.Lock()
	defer birth.mu.Unlock()
	if birth.anchor == nil || birth.pidfd < 0 || birth.retirementAttempted {
		return isolation.CommandAnchorExit{}, false, errors.New("external finish lost its original anchor or wait ownership")
	}
	return observeReadableExecutorExit(ctx, birth.pidfd, birth.anchor.ObserveExit)
}

// observeReadableExecutorExit orders the first strict identity and WNOWAIT
// observation after the kernel's original pidfd exit notification. Readiness
// alone supplies neither a terminal result nor a consuming wait.
func observeReadableExecutorExit(ctx context.Context, pidfd int, observe func(context.Context) (isolation.CommandAnchorExit, bool, error)) (isolation.CommandAnchorExit, bool, error) {
	if err := ctx.Err(); err != nil {
		return isolation.CommandAnchorExit{}, false, err
	}
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	if errors.Is(err, unix.EINTR) || (err == nil && n == 0) {
		return isolation.CommandAnchorExit{}, false, ctx.Err()
	}
	if err != nil {
		return isolation.CommandAnchorExit{}, false, err
	}
	if fds[0].Revents != unix.POLLIN {
		return isolation.CommandAnchorExit{}, false, fmt.Errorf("external finish original pidfd has unexpected poll events %#x", fds[0].Revents)
	}
	exit, terminal, err := observe(ctx)
	if err != nil {
		return isolation.CommandAnchorExit{}, false, err
	}
	if !terminal {
		return isolation.CommandAnchorExit{}, false, errors.New("external finish original pidfd readable without matching terminal wait")
	}
	return exit, true, nil
}

// waitExternalExecutorExit observes the same retained E until terminal or the
// shutdown deadline. Its control pipe can reach EOF before the kernel exposes
// exit to a non-consuming wait, and a still-live E never authorizes cleanup.
func waitExternalExecutorExit(ctx context.Context, observe func(context.Context) (isolation.CommandAnchorExit, bool, error)) (isolation.CommandAnchorExit, error) {
	for {
		if err := ctx.Err(); err != nil {
			return isolation.CommandAnchorExit{}, err
		}
		exit, terminal, err := observe(ctx)
		if err != nil || terminal {
			return exit, err
		}
		select {
		case <-ctx.Done():
			return isolation.CommandAnchorExit{}, ctx.Err()
		case <-time.After(descendantCleanupPollInterval):
		}
	}
}

// validateExternalTerminationCohort rejects partial birth, trace ownership and
// ambiguous consumes before any recovery signal, late copy or destructive wait.
func validateExternalTerminationCohort(c *ExecutorSessionCommand) error {
	if c == nil || !c.key.External || c.guard == nil || c.child == nil || c.tree == nil || c.tree.evidence.Unknown || c.tree.group == nil || c.tree.group.evidence.Unknown || c.tree.inventory == nil || c.tree.inventory.unknown || c.passiveOutput == nil || !c.passiveOutput.evidence.Bound || c.passiveOutput.evidence.Unknown {
		return errors.New("external termination cohort incomplete or unknown")
	}
	if c.evidence.GuardClosed {
		if !c.evidence.CommandClosed || !c.tree.evidence.Closed || !c.guard.evidence.OriginalClosed || !c.child.evidence.OriginalClosed || !c.passiveOutput.evidence.Closed {
			return errors.New("external closed cohort incomplete")
		}
		return nil
	}
	if c.evidence.CommandClosed || c.evidence.ControlCopies != 3 || c.evidence.ControlCopiesClosed != 0 || !c.diagnosticBound || !c.evidence.GuardReady || c.passiveOutput.evidence.CloseAttempted {
		return errors.New("external termination crossed an ambiguous close")
	}
	for _, o := range []*executorSessionOriginal{c.guard, c.child} {
		e := o.evidence
		if o.pidfd < 3 || e.Unknown || !e.Bound || !e.FinalVerified || !e.Detached || !e.WaitHandedToParent || e.OriginalCloseAttempted || e.ParentReportedReap || e.RootWaitAttempted {
			return errors.New("external termination lacks complete admission")
		}
	}
	return nil
}

// drainExternalDeadPipe keeps a bounded prefix but reads through true EOF.
// Deadlines and read errors remain failures; Close never substitutes for EOF.
func drainExternalDeadPipe(ctx context.Context, file interface {
	Read([]byte) (int, error)
	SetReadDeadline(time.Time) error
}) ([]byte, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, errors.New("dead pipe drain lacks deadline")
	}
	if err := file.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	var prefix []byte
	for {
		if err := ctx.Err(); err != nil {
			return prefix, err
		}
		var buffer [4096]byte
		n, err := file.Read(buffer[:])
		if n < 0 || n > len(buffer) {
			return prefix, errors.New("dead pipe count invalid")
		}
		keep := executorSessionOutputLimit - len(prefix)
		if keep > n {
			keep = n
		}
		prefix = append(prefix, buffer[:keep]...)
		if err == io.EOF {
			return prefix, nil
		}
		if err != nil {
			return prefix, err
		}
		if n == 0 {
			return prefix, io.ErrNoProgress
		}
	}
}
