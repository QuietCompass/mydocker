//go:build linux && amd64

package shim

import (
	"errors"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
)

// externalDeadlineLiveFixture finishes a timed test session with explicit
// kernel-signal acknowledgement and matching original-wait facts. No process,
// namespace or signal syscall is used by these ordinary tests.
func externalDeadlineLiveFixture(t *testing.T, code, status int32, delivered bool) *ExecutorSession {
	t.Helper()
	f := newWallTimeExecutionFixture(t)
	sent := make(chan struct{}, 1)
	f.c.kill = func() (bool, error) {
		select {
		case sent <- struct{}{}:
		default:
		}
		return delivered, nil
	}
	wall := f.begin(t)
	f.clock.set(f.armed[0], nil)
	if !errors.Is(wall.Check(), errWallTimeExpired) {
		t.Fatal("missing live clock expiry")
	}
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("monitor never invoked original signal")
	}
	if err := finishExternalExecution(wall, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	facts, err := wall.Evidence()
	if err != nil || !facts.ChildrenReaped || !facts.Expired {
		t.Fatal("incomplete final supervision", facts, err)
	}
	exit := isolation.CommandAnchorExit{PID: 17, UID: 26000, Code: code, Status: status}
	original := &CommandAnchorBirth{evidence: CommandAnchorBirthEvidence{Reaped: true, Closed: true, Identity: &isolation.CommandAnchorIdentity{PID: 17}}}
	s := &ExecutorSession{wallTime: wall, anchor: original, evidence: ExecutorSessionEvidence{Closed: true, ProgramClosed: true, Exit: exit}}
	s.termination = &executorExternalTermination{session: s, evidence: ExecutorExternalTerminationEvidence{Attempted: true, ExecutorTerminal: exit, AdmissionClosedByTerminal: true, NoChildren: true, ControlEOF: true, DiagnosticEOF: true, KernelClosed: true, OutputGap: true, ProtocolFailure: "EOF"}}
	return s
}

// TestExternalExecutorDeadlineConsumesActualStatus accepts only the original
// consumed wait, including a natural exit racing a separately observed timer
// intervention, and never derives a signal from the budget state.
func TestExternalExecutorDeadlineConsumesActualStatus(t *testing.T) {
	for _, test := range []struct {
		name         string
		code, status int32
	}{{"signal", 2, 9}, {"racing-natural", 1, 37}} {
		t.Run(test.name, func(t *testing.T) {
			session := externalDeadlineLiveFixture(t, test.code, test.status, true)
			exit, ok := session.closedDeadlineExit()
			if !ok {
				t.Fatal("original matched consuming wait missing")
			}
			var c ChildExitEvidence
			setExternalChildExit(&c, exit)
			if test.code == 1 && (c.ExitCode == nil || *c.ExitCode != 37 || c.Signal != "") || test.code == 2 && (c.ExitCode != nil || c.Signal != "SIGKILL") {
				t.Fatal(c)
			}
		})
	}
}

// TestExternalExecutorDeadlineRequiresCompleteOrigins rejects failed or absent
// signal dispatch, a swapped anchor, partial output, foreign termination owner,
// incomplete reaping and an uncorroborated or invalid wait status.
func TestExternalExecutorDeadlineRequiresCompleteOrigins(t *testing.T) {
	empty := externalDeadlineLiveFixture(t, 2, 9, false)
	if _, ok := empty.closedDeadlineExit(); ok {
		t.Fatal("ESRCH or final elapsed time supplied a kill")
	}
	for _, test := range []struct {
		name   string
		damage func(*ExecutorSession)
	}{
		{"protocol-error", func(s *ExecutorSession) { s.termination.evidence.ProtocolFailure = "invalid message" }},
		{"no-clock", func(s *ExecutorSession) { s.wallTime = nil }},
		{"supervision-failed", func(s *ExecutorSession) { s.wallTime.failure = "signal" }},
		{"other-owner", func(s *ExecutorSession) { s.termination.session = &ExecutorSession{} }},
		{"not-reaped", func(s *ExecutorSession) { s.anchor.evidence.Reaped = false }},
		{"wrong-pid", func(s *ExecutorSession) { s.anchor.evidence.Identity.PID++ }},
		{"no-echild", func(s *ExecutorSession) { s.termination.evidence.NoChildren = false }},
		{"unknown-kernel-closure", func(s *ExecutorSession) { s.termination.evidence.KernelClosed = false }},
		{"diagnostics-not-drained", func(s *ExecutorSession) { s.termination.evidence.DiagnosticEOF = false }},
		{"partial-frame", func(s *ExecutorSession) { s.termination.evidence.ControlPrefix = []byte{1} }},
		{"wrong-consuming-wait", func(s *ExecutorSession) { s.evidence.Exit.Status = 15 }},
		{"invalid-wait-code", func(s *ExecutorSession) { s.evidence.Exit.Code = 5; s.termination.evidence.ExecutorTerminal.Code = 5 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := externalDeadlineLiveFixture(t, 2, 9, true)
			test.damage(s)
			if _, ok := s.closedDeadlineExit(); ok {
				t.Fatal("incomplete original proof accepted")
			}
		})
	}
}

// TestExternalExecutorFinalClockAloneCannotConfirmIntervention joins the
// timer with ECHILD at the boundary without an intervening PID1 kill call.
func TestExternalExecutorFinalClockAloneCannotConfirmIntervention(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	wall := f.begin(t)
	f.clock.set(f.armed[0], nil)
	e := f.finish(t, wall, domain.WallTimeReached)
	if !e.Expired || wall.observedExpirySignal() {
		t.Fatal("final clock sample supplied a monitor signal")
	}
}
