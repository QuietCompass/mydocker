//go:build linux && amd64

package shim

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
)

// externalTerminationTestCommand models complete admitted facts without
// creating any actual child, namespace or live cleanup capability.
func externalTerminationTestCommand() *ExecutorSessionCommand {
	e := ExecutorProcessEvidence{Bound: true, FinalVerified: true, Detached: true, WaitHandedToParent: true}
	return &ExecutorSessionCommand{key: executorSessionKey{External: true}, guard: &executorSessionOriginal{pidfd: 31, evidence: e}, child: &executorSessionOriginal{pidfd: 32, evidence: e}, diagnosticBound: true, evidence: ExecutorCommandEvidence{GuardReady: true, ControlCopies: 3}, tree: &executorCommandTree{group: &executorTreeGroup{}, inventory: &executorTreeInventory{}}, passiveOutput: &executorPassiveOutput{evidence: ExecutorPassiveOutputEvidence{Bound: true}}}
}

// TestExternalExecutorTerminationCohortRejectsAmbiguousOriginals proves partial
// phases cannot enter root's signal/copy/wait recovery sequence.
func TestExternalExecutorTerminationCohortRejectsAmbiguousOriginals(t *testing.T) {
	if err := validateExternalTerminationCohort(externalTerminationTestCommand()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*ExecutorSessionCommand){
		"missing-offer":         func(c *ExecutorSessionCommand) { c.passiveOutput = nil },
		"unbound-output":        func(c *ExecutorSessionCommand) { c.passiveOutput.evidence.Bound = false },
		"unknown-output":        func(c *ExecutorSessionCommand) { c.passiveOutput.evidence.Unknown = true },
		"control-copy":          func(c *ExecutorSessionCommand) { c.evidence.ControlCopies = 2 },
		"control-close":         func(c *ExecutorSessionCommand) { c.evidence.ControlCopiesClosed = 1 },
		"guard-not-ready":       func(c *ExecutorSessionCommand) { c.evidence.GuardReady = false },
		"missing-pidfd":         func(c *ExecutorSessionCommand) { c.child.pidfd = -1 },
		"trace-owner":           func(c *ExecutorSessionCommand) { c.child.evidence.Detached = false },
		"wait-not-handed":       func(c *ExecutorSessionCommand) { c.child.evidence.WaitHandedToParent = false },
		"final-unverified":      func(c *ExecutorSessionCommand) { c.child.evidence.FinalVerified = false },
		"original-unknown":      func(c *ExecutorSessionCommand) { c.guard.evidence.Unknown = true },
		"root-reap-attempted":   func(c *ExecutorSessionCommand) { c.guard.evidence.RootWaitAttempted = true },
		"close-attempted":       func(c *ExecutorSessionCommand) { c.child.evidence.OriginalCloseAttempted = true },
		"parent-reaped":         func(c *ExecutorSessionCommand) { c.child.evidence.ParentReportedReap = true },
		"tree-unknown":          func(c *ExecutorSessionCommand) { c.tree.evidence.Unknown = true },
		"inventory-unknown":     func(c *ExecutorSessionCommand) { c.tree.inventory.unknown = true },
		"group-unknown":         func(c *ExecutorSessionCommand) { c.tree.group.evidence.Unknown = true },
		"partial-command-close": func(c *ExecutorSessionCommand) { c.evidence.CommandClosed = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := externalTerminationTestCommand()
			mutate(c)
			if validateExternalTerminationCohort(c) == nil {
				t.Fatal("ambiguous cohort accepted")
			}
		})
	}
}

// TestExternalExecutorEvidenceIncludesEveryBoundCommand prevents external 256
// command diagnostics inheriting the legacy two-command limit or mutable slices.
func TestExternalExecutorEvidenceIncludesEveryBoundCommand(t *testing.T) {
	s := &ExecutorSession{external: &externalExecutorController{}, commands: map[uint32]*ExecutorSessionCommand{}}
	for _, id := range []uint32{1, 3, 256} {
		s.commands[id] = &ExecutorSessionCommand{evidence: ExecutorCommandEvidence{Command: id, Output: executorSessionOutput{Stdout: []byte("original")}}}
	}
	got := s.Evidence()
	var ids []uint32
	for _, c := range got.Commands {
		ids = append(ids, c.Command)
	}
	if !reflect.DeepEqual(ids, []uint32{1, 3, 256}) {
		t.Fatalf("missing/unordered commands %v", ids)
	}
	got.Commands[1].Output.Stdout[0] = 'X'
	if string(s.commands[3].evidence.Output.Stdout) != "original" {
		t.Fatal("diagnostic mutated owner")
	}
	s.external = nil
	if len(s.Evidence().Commands) != 1 {
		t.Fatal("legacy command limit broadened")
	}
}

// externalDeadPipeTest counts reads separately from bounded-deadline setup.
type externalDeadPipeTest struct {
	reader      io.Reader
	deadlineErr error
	calls       int
}

// Read exposes the actual read attempt before delegating to scripted bytes.
func (p *externalDeadPipeTest) Read(buffer []byte) (int, error) {
	p.calls++
	return p.reader.Read(buffer)
}

// SetReadDeadline injects a failure before any data can be consumed.
func (p *externalDeadPipeTest) SetReadDeadline(time.Time) error { return p.deadlineErr }

// externalDeadPipeFailure reports bytes and failure in the same observation.
type externalDeadPipeFailure struct{}

// Read ensures prefix retention never hides a same-call read error.
func (externalDeadPipeFailure) Read(buffer []byte) (int, error) {
	return copy(buffer, "actual"), errors.New("pipe failure")
}

// TestExternalExecutorDeadPipeBoundAndFailure retains only a bounded prefix
// while requiring true EOF and preserving deadline/read failures distinctly.
func TestExternalExecutorDeadPipeBoundAndFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	p := &externalDeadPipeTest{reader: bytes.NewReader(bytes.Repeat([]byte("x"), executorSessionOutputLimit*3))}
	raw, err := drainExternalDeadPipe(ctx, p)
	if err != nil || len(raw) != executorSessionOutputLimit || p.calls < 3 {
		t.Fatalf("bound/EOF differs %d %v", len(raw), err)
	}
	p = &externalDeadPipeTest{reader: externalDeadPipeFailure{}}
	raw, err = drainExternalDeadPipe(ctx, p)
	if err == nil || string(raw) != "actual" {
		t.Fatal("lost prefix or ignored failure")
	}
	p = &externalDeadPipeTest{reader: bytes.NewReader(nil), deadlineErr: errors.New("deadline")}
	if _, err := drainExternalDeadPipe(ctx, p); err == nil || p.calls != 0 {
		t.Fatal("read after unbounded setup")
	}
}

// TestExternalExecutorKernelClosureCannotBeDecoded rejects both serialized
// closure flags and a foreign same-shaped live owner as artifact authority.
func TestExternalExecutorKernelClosureCannotBeDecoded(t *testing.T) {
	s := &ExecutorSession{evidence: ExecutorSessionEvidence{Closed: true, Termination: &ExecutorExternalTerminationEvidence{KernelClosed: true, NoChildren: true}}}
	if s.externalKernelClosed() {
		t.Fatal("serialized evidence granted release")
	}
	s.termination = &executorExternalTermination{session: &ExecutorSession{}, evidence: ExecutorExternalTerminationEvidence{KernelClosed: true, NoChildren: true}}
	if s.externalKernelClosed() {
		t.Fatal("foreign owner granted release")
	}
}

// TestExternalExecutorExitAfterControlEOF waits through an initial live poll and
// refuses a canceled observation before another wait can affect exit evidence.
func TestExternalExecutorExitAfterControlEOF(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	terminal := isolation.CommandAnchorExit{PID: 2, UID: 65532, Code: 1, Status: 0}
	polls := 0
	actual, err := waitExternalExecutorExit(ctx, func(context.Context) (isolation.CommandAnchorExit, bool, error) {
		polls++
		return terminal, polls == 2, nil
	})
	if err != nil || actual != terminal || polls != 2 {
		t.Fatal(actual, polls, err)
	}
	cancel()
	_, err = waitExternalExecutorExit(ctx, func(context.Context) (isolation.CommandAnchorExit, bool, error) {
		t.Fatal("examined child after shutdown deadline")
		return terminal, true, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// TestExternalExecutorFinishingExitOrdersOriginalReadiness models an ACK before
// exit. The pipe injects poll readiness, while the separate observer represents
// strict identity and a non-consuming wait on the original child.
func TestExternalExecutorFinishingExitOrdersOriginalReadiness(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	fd := int(reader.Fd())
	ctx := context.Background()
	terminal := isolation.CommandAnchorExit{PID: 2, UID: 65532, Code: 1, Status: 0}
	waitable := false
	calls := 0
	observe := func(context.Context) (isolation.CommandAnchorExit, bool, error) {
		calls++
		if !waitable {
			return isolation.CommandAnchorExit{}, false, errors.Join(isolation.ErrUnsafeIdentity, unix.ENOENT)
		}
		return terminal, true, nil
	}
	exit, ready, err := observeReadableExecutorExit(ctx, fd, observe)
	if err != nil || ready || exit != (isolation.CommandAnchorExit{}) || calls != 0 {
		t.Fatalf("observation during exit transition: exit=%+v ready=%t calls=%d err=%v", exit, ready, calls, err)
	}
	if _, err := writer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	waitable = true
	for i := 1; i <= 2; i++ {
		exit, ready, err = observeReadableExecutorExit(ctx, fd, observe)
		if err != nil || !ready || exit != terminal || calls != i {
			t.Fatalf("non-consuming observation %d: exit=%+v ready=%t calls=%d err=%v", i, exit, ready, calls, err)
		}
	}
	waitable = false
	exit, ready, err = observeReadableExecutorExit(ctx, fd, observe)
	if !errors.Is(err, isolation.ErrUnsafeIdentity) || !errors.Is(err, unix.ENOENT) || ready || exit != (isolation.CommandAnchorExit{}) {
		t.Fatalf("lost strict identity error after readiness: exit=%+v ready=%t err=%v", exit, ready, err)
	}
}

// TestExternalExecutorFinishingExitRejectsMissingWaitAndAbnormalPoll proves
// neither readability alone nor a hangup can supply a kernel exit result.
func TestExternalExecutorFinishingExitRejectsMissingWaitAndAbnormalPoll(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	fd := int(reader.Fd())
	if _, err := writer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	observe := func(context.Context) (isolation.CommandAnchorExit, bool, error) {
		calls++
		return isolation.CommandAnchorExit{}, false, nil
	}
	exit, ready, err := observeReadableExecutorExit(context.Background(), fd, observe)
	if err == nil || ready || exit != (isolation.CommandAnchorExit{}) || calls != 1 {
		t.Fatalf("readable without matching wait: exit=%+v ready=%t calls=%d err=%v", exit, ready, calls, err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	exit, ready, err = observeReadableExecutorExit(context.Background(), fd, observe)
	if err == nil || ready || exit != (isolation.CommandAnchorExit{}) || calls != 1 {
		t.Fatalf("POLLIN with POLLHUP: exit=%+v ready=%t calls=%d err=%v", exit, ready, calls, err)
	}
}

// TestExternalExecutorFinishingExitPendingReleasesBirthLock uses an unreadable
// descriptor to verify that a pending finish yields the owner lock needed by
// signals, respects cancellation and refuses a subsequent retirement attempt.
func TestExternalExecutorFinishingExitPendingReleasesBirthLock(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	birth := &CommandAnchorBirth{anchor: &isolation.CommandAnchor{}, pidfd: int(reader.Fd())}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	_, err = waitExternalExecutorExit(ctx, func(ctx context.Context) (isolation.CommandAnchorExit, bool, error) {
		calls++
		exit, ready, err := birth.observeFinishingExit(ctx)
		if err != nil || ready || exit != (isolation.CommandAnchorExit{}) {
			t.Fatalf("pending finish: exit=%+v ready=%t err=%v", exit, ready, err)
		}
		if !birth.mu.TryLock() {
			t.Fatal("pending finish held the original owner's lock")
		}
		birth.retirementAttempted = true
		birth.mu.Unlock()
		cancel()
		return exit, ready, err
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("canceled finish observed again: calls=%d err=%v", calls, err)
	}
	if _, _, err := birth.observeFinishingExit(context.Background()); err == nil {
		t.Fatal("continued polling after another retirement attempt")
	}
}

// TestExternalExecutorWallTimeJoinsNamespaceBeforeOutput requires positive
// namespace emptiness before the timer stops. Later diagnostic work cannot
// extend the immutable execution interval or turn natural exit into expiry.
func TestExternalExecutorWallTimeJoinsNamespaceBeforeOutput(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	fault := errors.New("another child remains")
	if err := finishExternalExecution(s, func() error { return fault }); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	if _, err := s.Evidence(); err == nil {
		t.Fatal("supervisor finished while an unconsumed child remained")
	}
	beforeOutput := int64(42_000)
	f.clock.set(beforeOutput, nil)
	if err := finishExternalExecution(s, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.clock.set(f.armed[0]+1, nil)
	e, err := s.Evidence()
	if err != nil || e.EndBoottimeNS == nil || *e.EndBoottimeNS != beforeOutput || e.Expired || !e.ChildrenReaped {
		t.Fatal(e, err)
	}
}

// TestExternalExecutorWallTimeRevokesLateAdmission proves an expired attempt
// can never pass live E or new command admission even before an anchor exists.
func TestExternalExecutorWallTimeRevokesLateAdmission(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	f.clock.set(f.armed[0], nil)
	session := &ExecutorSession{ctx: context.Background(), wallTime: s}
	if err := session.checkLive(); !errors.Is(err, errWallTimeExpired) {
		t.Fatal("late checks reached the Executor instead of its budget", err)
	}
	f.finish(t, s, "reached")
}

// TestExternalExecutorTimedRunnerRejectsOtherOrExpiredAuthority reaches neither
// the artifact owner nor a fork when the original Attempt clock cannot admit E.
func TestExternalExecutorTimedRunnerRejectsOtherOrExpiredAuthority(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	b := f.c.binding
	config := RuntimeConfig{
		Owner: b.Owner, SandboxID: b.SandboxID, ContainerID: b.ContainerID,
		AttemptID: b.AttemptID, WrapperEvidence: b.WrapperEvidenceSHA256,
		EffectiveWallTime: &b.Policy,
	}
	runner := &externalExecutorRunner{config: config}
	if child, err := runner.Start(config.Process, io.Discard, io.Discard); err == nil || child != nil {
		t.Fatal("used the untimed Start for a timed Executor")
	}
	runner.config.WrapperEvidence = "other"
	if child, err := runner.StartWithWallTime(config.Process, io.Discard, io.Discard, s); err == nil || child != nil {
		t.Fatal("different wrapper took the original clock")
	}
	runner.config = config
	f.clock.set(f.armed[0], nil)
	if child, err := runner.StartWithWallTime(config.Process, io.Discard, io.Discard, s); !errors.Is(err, errWallTimeExpired) || child != nil || runner.started {
		t.Fatal("late start reached E", child, err)
	}
	f.finish(t, s, "reached")
}

// TestExternalExecutorFailedStartPreservesAnUncollectedTracer rejects a birth
// whose original wait or final handle close was not confirmed. Neither PID 1's
// whole-namespace wait nor a serialized closed flag can replace that evidence.
func TestExternalExecutorFailedStartPreservesAnUncollectedTracer(t *testing.T) {
	for _, facts := range []CommandAnchorBirthEvidence{
		{ForkAttempted: true, Forked: true, Closed: true},
		{ForkAttempted: true, Forked: true, Reaped: true},
		{ForkAttempted: true},
	} {
		s := &ExecutorSession{anchor: &CommandAnchorBirth{evidence: facts}}
		if err := s.closeFailedExternalStart(); err == nil || s.startClosure != nil || s.evidence.Closed {
			t.Fatal("published cleanup of an uncollected trace", facts, err)
		}
	}
	s := &ExecutorSession{evidence: ExecutorSessionEvidence{Closed: true, ProgramClosed: true}}
	s.startClosure = &externalExecutorStartClosure{session: &ExecutorSession{}}
	if s.externalKernelClosed() {
		t.Fatal("another failed start granted release")
	}
}

// TestExternalExecutorIncompleteWaitRetainsWrapperChild checks that a final
// protocol acknowledgement never supplies a missing original E wait to PID 1.
func TestExternalExecutorIncompleteWaitRetainsWrapperChild(t *testing.T) {
	session := &ExecutorSession{anchor: &CommandAnchorBirth{}}
	child := &externalExecutorChild{session: session, controller: &externalExecutorController{finishing: true}, done: make(chan error, 1), started: time.Now()}
	child.done <- nil
	exit, err := child.Wait()
	if !errors.Is(err, errDescendantCleanupUnconfirmed) || exit.WaitError == "" || exit.ExitCode != nil || !session.evidence.Unknown {
		t.Fatal("a lost original wait let the wrapper publish a terminal", exit, err)
	}
}

// TestExternalExecutorFailedEarlyCloseStaysUnknown prevents a later successful
// file sweep from clearing a failed close recorded during the original birth.
func TestExternalExecutorFailedEarlyCloseStaysUnknown(t *testing.T) {
	failure := errors.New("failed initial close")
	birth := &CommandAnchorBirth{phaseCloseErr: failure}
	if !errors.Is(birth.closeFiles(), failure) || birth.Evidence().Closed {
		t.Fatal("a subsequent empty sweep confirmed every descriptor close")
	}
}
