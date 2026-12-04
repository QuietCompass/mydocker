//go:build linux && amd64

package shim

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
)

// workloadTraceStep describes one expected pure tracer call and its reply;
// no fake method can access a real PID, file descriptor, or ptrace syscall.
type workloadTraceStep struct {
	call   string
	status unix.WaitStatus
	err    error
}

// scriptedWorkloadTracer rejects missing, reordered, and extra calls while
// supplying deterministic stop/error replies to the production state machine.
type scriptedWorkloadTracer struct {
	t        *testing.T
	steps    []workloadTraceStep
	next     int
	deadline time.Time
}

// take consumes exactly one scripted call, making unexpected gate release or
// policy verification fail the test at the boundary where it would occur.
func (tracer *scriptedWorkloadTracer) take(call string) workloadTraceStep {
	tracer.t.Helper()
	if tracer.next >= len(tracer.steps) {
		tracer.t.Fatalf("unexpected tracer call %q after script completion", call)
	}
	step := tracer.steps[tracer.next]
	tracer.next++
	if step.call != call {
		tracer.t.Fatalf("tracer call %d = %q, want %q", tracer.next, call, step.call)
	}
	return step
}

// Wait returns a synthetic wait status and verifies every wait uses the same
// original deadline rather than extending the budget after a signal stop.
func (tracer *scriptedWorkloadTracer) Wait(deadline time.Time) (unix.WaitStatus, error) {
	tracer.t.Helper()
	if deadline != tracer.deadline {
		tracer.t.Fatalf("wait deadline changed: %v, want %v", deadline, tracer.deadline)
	}
	step := tracer.take("wait")
	return step.status, step.err
}

// VerifyInitial represents the mandatory strong child/owner gate before any
// helper authorization without reading host process identity.
func (tracer *scriptedWorkloadTracer) VerifyInitial() error {
	return tracer.take("verify_initial").err
}

// SetOptions records the trace-options phase after initial identity proof.
func (tracer *scriptedWorkloadTracer) SetOptions() error {
	return tracer.take("set_options").err
}

// Continue checks the precise signal delivered back to the stopped helper,
// including zero only for the initial trusted exec-stop.
func (tracer *scriptedWorkloadTracer) Continue(signal int) error {
	return tracer.take(fmt.Sprintf("continue:%d", signal)).err
}

// VerifyFinal records actual-policy verification only after a positive final
// exec event; calling it for EOF, exit, or ordinary SIGTRAP fails the script.
func (tracer *scriptedWorkloadTracer) VerifyFinal() error {
	return tracer.take("verify_final").err
}

// Detach records the final handoff only after successful policy readback.
func (tracer *scriptedWorkloadTracer) Detach() error {
	return tracer.take("detach").err
}

// release models one parent authorization write/close and can fail even after
// the tracee has been continued, without manufacturing an exec observation.
func (tracer *scriptedWorkloadTracer) release() error {
	return tracer.take("release").err
}

// assertDone proves the state machine reached every expected call and did not
// silently return before a required check or detach.
func (tracer *scriptedWorkloadTracer) assertDone() {
	tracer.t.Helper()
	if tracer.next != len(tracer.steps) {
		tracer.t.Fatalf("tracer consumed %d calls, want %d", tracer.next, len(tracer.steps))
	}
}

// workloadTraceStop encodes Linux wait status bits without producing a real
// signal or syscall; event zero is an ordinary signal-delivery stop.
func workloadTraceStop(signal unix.Signal, event int) unix.WaitStatus {
	return unix.WaitStatus(0x7f | uint32(signal)<<8 | uint32(event)<<16)
}

// successfulWorkloadTraceScript fixes the complete authorized sequence from
// the initial helper trap through positive final exec readback and detach.
func successfulWorkloadTraceScript() []workloadTraceStep {
	return []workloadTraceStep{
		{call: "wait", status: workloadTraceStop(unix.SIGTRAP, 0)},
		{call: "verify_initial"},
		{call: "set_options"},
		{call: "continue:0"},
		{call: "release"},
		{call: "wait", status: workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_EXEC)},
		{call: "verify_final"},
		{call: "detach"},
	}
}

// runWorkloadTraceScript runs only fake boundaries and checks exact execution
// and reaping facts on return, keeping terminal wait ownership separate from exec.
func runWorkloadTraceScript(t *testing.T, steps []workloadTraceStep, want workloadExecObservation, wantError bool) error {
	t.Helper()
	tracer := &scriptedWorkloadTracer{t: t, steps: steps, deadline: time.Unix(1700000000, 123)}
	observed, err := traceRestrictedExec(tracer, tracer.release, tracer.deadline)
	tracer.assertDone()
	if observed != want || (err != nil) != wantError {
		t.Fatalf("trace result = %+v, %v; want %+v, error=%t", observed, err, want, wantError)
	}
	return err
}

// TestRestrictedTraceRequiresExactSuccessfulHandshake pins the order of
// identity proof, trace options, continue, private release, final exec and detach.
func TestRestrictedTraceRequiresExactSuccessfulHandshake(t *testing.T) {
	runWorkloadTraceScript(t, successfulWorkloadTraceScript(), workloadExecObservation{executed: true}, false)
}

// TestRestrictedTraceStageFailuresPreserveEvidence injects every interface
// stage and the release write; errors before final wait evidence stay unknown,
// while policy-readback or detach errors retain positive exec and no terminal reap.
func TestRestrictedTraceStageFailuresPreserveEvidence(t *testing.T) {
	for index, step := range successfulWorkloadTraceScript() {
		t.Run(fmt.Sprintf("%d_%s", index, step.call), func(t *testing.T) {
			injected := errors.New("injected trace stage")
			steps := successfulWorkloadTraceScript()[:index+1]
			steps[index].err = injected
			observed := workloadExecObservation{executed: index >= 6}
			err := runWorkloadTraceScript(t, steps, observed, true)
			if !errors.Is(err, injected) {
				t.Fatalf("stage failure lost its original cause: %v", err)
			}
		})
	}
}

// TestRestrictedTraceTerminalIsNeverExec proves clean exit, non-zero exit,
// signal death and core-dump status remain non-exec evidence at either wait;
// consuming the terminal result alone transfers the direct-child reap fact.
func TestRestrictedTraceTerminalIsNeverExec(t *testing.T) {
	terminal := map[string]unix.WaitStatus{
		"exit_zero":    0,
		"exit_23":      unix.WaitStatus(23 << 8),
		"sigkill":      unix.WaitStatus(unix.SIGKILL),
		"sigsegv_core": unix.WaitStatus(uint32(unix.SIGSEGV) | 0x80),
	}
	for name, status := range terminal {
		for _, initial := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/initial=%t", name, initial), func(t *testing.T) {
				var steps []workloadTraceStep
				if !initial {
					steps = successfulWorkloadTraceScript()[:5]
				}
				steps = append(steps, workloadTraceStep{call: "wait", status: status})
				runWorkloadTraceScript(t, steps, workloadExecObservation{reaped: true}, true)
			})
		}
	}
}

// TestRestrictedTraceWaitErrorsCannotLendStatusFacts verifies a wait error
// dominates its accompanying bits, even if those bits resemble exec or exit.
func TestRestrictedTraceWaitErrorsCannotLendStatusFacts(t *testing.T) {
	for name, status := range map[string]unix.WaitStatus{
		"exec":   workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_EXEC),
		"exit":   unix.WaitStatus(23 << 8),
		"signal": unix.WaitStatus(unix.SIGKILL),
	} {
		for _, initial := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/initial=%t", name, initial), func(t *testing.T) {
				var steps []workloadTraceStep
				if !initial {
					steps = successfulWorkloadTraceScript()[:5]
				}
				steps = append(steps, workloadTraceStep{call: "wait", status: status, err: unix.ECHILD})
				err := runWorkloadTraceScript(t, steps, workloadExecObservation{}, true)
				if !errors.Is(err, unix.ECHILD) {
					t.Fatalf("wait failure cause lost: %v", err)
				}
			})
		}
	}
}

// TestRestrictedTraceRejectsUnexpectedInitialStops ensures even an EXEC-coded
// trap cannot substitute for the first trusted helper stop and authorize its gate.
func TestRestrictedTraceRejectsUnexpectedInitialStops(t *testing.T) {
	for name, status := range map[string]unix.WaitStatus{
		"ordinary_sigstop": workloadTraceStop(unix.SIGSTOP, 0),
		"ordinary_sigurg":  workloadTraceStop(unix.SIGURG, 0),
		"continued":        unix.WaitStatus(0xffff),
		"exec_event":       workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_EXEC),
		"fork_event":       workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_FORK),
	} {
		t.Run(name, func(t *testing.T) {
			runWorkloadTraceScript(t, []workloadTraceStep{{call: "wait", status: status}}, workloadExecObservation{}, true)
		})
	}
}

// TestRestrictedTraceRejectsUnexpectedLaterEvents prevents fork/clone/exit or
// unknown ptrace events and continued notifications from becoming final exec.
func TestRestrictedTraceRejectsUnexpectedLaterEvents(t *testing.T) {
	for name, status := range map[string]unix.WaitStatus{
		"continued": unix.WaitStatus(0xffff),
		"fork":      workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_FORK),
		"vfork":     workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_VFORK),
		"clone":     workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_CLONE),
		"exit":      workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_EXIT),
		"stop":      workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_STOP),
		"unknown":   workloadTraceStop(unix.SIGTRAP, 255),
	} {
		t.Run(name, func(t *testing.T) {
			steps := append(successfulWorkloadTraceScript()[:5], workloadTraceStep{call: "wait", status: status})
			runWorkloadTraceScript(t, steps, workloadExecObservation{}, true)
		})
	}
}

// TestRestrictedTraceForwardsOrdinarySignals preserves Go preemption and
// application signals exactly, including plain SIGTRAP, before a real exec event.
func TestRestrictedTraceForwardsOrdinarySignals(t *testing.T) {
	steps := successfulWorkloadTraceScript()[:5]
	for _, signal := range []unix.Signal{unix.SIGURG, unix.SIGUSR1, unix.SIGCHLD, unix.SIGWINCH, unix.SIGTERM, unix.SIGTRAP} {
		steps = append(steps,
			workloadTraceStep{call: "wait", status: workloadTraceStop(signal, 0)},
			workloadTraceStep{call: fmt.Sprintf("continue:%d", signal)},
		)
	}
	steps = append(steps, successfulWorkloadTraceScript()[5:]...)
	runWorkloadTraceScript(t, steps, workloadExecObservation{executed: true}, false)
}

// TestRestrictedTraceOrdinaryTrapAndForwardFailureStayUnknown proves a plain
// trap never establishes exec and a failed signal-forward syscall cannot reap it.
func TestRestrictedTraceOrdinaryTrapAndForwardFailureStayUnknown(t *testing.T) {
	for _, failForward := range []bool{false, true} {
		t.Run(fmt.Sprintf("forward_failure=%t", failForward), func(t *testing.T) {
			steps := append(successfulWorkloadTraceScript()[:5], workloadTraceStep{call: "wait", status: workloadTraceStop(unix.SIGTRAP, 0)})
			forward := workloadTraceStep{call: fmt.Sprintf("continue:%d", unix.SIGTRAP)}
			want := workloadExecObservation{reaped: true}
			if failForward {
				forward.err = unix.ESRCH
				want.reaped = false
			}
			steps = append(steps, forward)
			if !failForward {
				steps = append(steps, workloadTraceStep{call: "wait", status: unix.WaitStatus(unix.SIGTRAP)})
			}
			err := runWorkloadTraceScript(t, steps, want, true)
			if failForward && !errors.Is(err, unix.ESRCH) {
				t.Fatalf("forward failure cause lost: %v", err)
			}
		})
	}
}

// TestRestrictedTraceRejectsMissingDependencies ensures malformed setup
// cannot make any tracer call or release a helper gate.
func TestRestrictedTraceRejectsMissingDependencies(t *testing.T) {
	for _, missing := range []string{"tracer", "release", "deadline"} {
		t.Run(missing, func(t *testing.T) {
			fake := &scriptedWorkloadTracer{t: t, deadline: time.Unix(1700000000, 0)}
			var tracer workloadExecTracer = fake
			release, deadline := fake.release, fake.deadline
			switch missing {
			case "tracer":
				tracer = nil
			case "release":
				release = nil
			case "deadline":
				deadline = time.Time{}
			}
			observed, err := traceRestrictedExec(tracer, release, deadline)
			fake.assertDone()
			if err == nil || observed != (workloadExecObservation{}) {
				t.Fatalf("missing %s gained launch evidence: %+v, %v", missing, observed, err)
			}
		})
	}
}

// TestRestrictedStartFailureClassifiesExecAndQuiescenceIndependently pins all
// four post-fork outcomes and retains both primary and cleanup diagnostics.
func TestRestrictedStartFailureClassifiesExecAndQuiescenceIndependently(t *testing.T) {
	primary, cleanup := errors.New("launch failed"), errors.New("cleanup diagnostic")
	for _, executed := range []bool{false, true} {
		for _, quiescent := range []bool{false, true} {
			t.Run(fmt.Sprintf("exec=%t/quiescent=%t", executed, quiescent), func(t *testing.T) {
				err := classifyRestrictedStartFailure(executed, quiescent, errors.Join(primary, cleanup))
				var pre *PreExecChildStartError
				var confirmed *ExecutedChildStartError
				var unknown *UncertainChildStartError
				if errors.As(err, &pre) || errors.As(err, &confirmed) != executed || errors.As(err, &unknown) == executed {
					t.Fatalf("incorrect post-fork failure class: %T %v", err, err)
				}
				if !errors.Is(err, primary) || !errors.Is(err, cleanup) {
					t.Fatalf("failure classification lost causes: %v", err)
				}
				if executed && confirmed.ProcessTreeQuiescent() != quiescent || !executed && unknown.ProcessTreeQuiescent() != quiescent {
					t.Fatal("exec status changed independent quiescence fact")
				}
				if fallback := classifyRestrictedStartFailure(executed, quiescent, nil); fallback == nil || fallback.Error() == "" {
					t.Fatal("nil cause became a successful or empty failure")
				}
			})
		}
	}
}

// TestParseWorkloadCgroupRequiresCanonicalUnifiedMembership checks framing,
// hierarchy, lexical path integrity and exact size bounds without reading procfs.
func TestParseWorkloadCgroupRequiresCanonicalUnifiedMembership(t *testing.T) {
	maximumPath := strings.Repeat("/a", 2046)
	for name, test := range map[string]struct {
		payload string
		want    string
	}{
		"canonical":          {payload: "0::/operator/sandbox/attempt\n", want: "/operator/sandbox/attempt"},
		"max_bytes":          {payload: "0::" + maximumPath + "\n", want: maximumPath},
		"empty":              {},
		"root":               {payload: "0::/\n"},
		"missing_path":       {payload: "0::\n"},
		"relative":           {payload: "0::owned\n"},
		"missing_newline":    {payload: "0::/owned"},
		"blank_line":         {payload: "0::/owned\n\n"},
		"duplicate":          {payload: "0::/owned\n0::/other\n"},
		"mixed_hierarchy":    {payload: "1:cpu:/legacy\n0::/owned\n"},
		"legacy_only":        {payload: "1:cpu:/owned\n"},
		"wrong_hierarchy":    {payload: "1::/owned\n"},
		"hierarchy_alias":    {payload: "00::/owned\n"},
		"controller":         {payload: "0:cpu:/owned\n"},
		"leading_space":      {payload: " 0::/owned\n"},
		"dot":                {payload: "0::/owned/./attempt\n"},
		"parent":             {payload: "0::/owned/../attempt\n"},
		"double_separator":   {payload: "0::/owned//attempt\n"},
		"trailing_separator": {payload: "0::/owned/\n"},
		"NUL":                {payload: "0::/owned\x00/attempt\n"},
		"CRLF":               {payload: "0::/owned\r\n"},
		"backslash":          {payload: "0::/owned\\attempt\n"},
		"over_bytes":         {payload: "0::" + maximumPath + "x\n"},
	} {
		t.Run(name, func(t *testing.T) {
			path, err := parseWorkloadCgroup([]byte(test.payload))
			valid := test.want != ""
			if (err == nil) != valid || path != test.want {
				t.Fatalf("cgroup parse = %q, %v; want %q, valid=%t", path, err, test.want, valid)
			}
		})
	}
}

// TestWorkloadCgroupScopeRejectsSandboxAttemptSubstitution binds both hashed
// path components, rejects descendants and lookalike suffixes, and permits the
// operator's arbitrary canonical parent prefix without treating it as owner proof.
func TestWorkloadCgroupScopeRejectsSandboxAttemptSubstitution(t *testing.T) {
	config := RuntimeConfig{SandboxID: domain.SandboxID("sandbox-trace"), AttemptID: domain.AttemptID("attempt-trace")}
	sandbox := fmt.Sprintf("sandbox-%x", sha256.Sum256([]byte(config.SandboxID)))
	attempt := fmt.Sprintf("attempt-%x", sha256.Sum256([]byte(config.AttemptID)))
	otherSandbox := fmt.Sprintf("sandbox-%x", sha256.Sum256([]byte("sandbox-other")))
	otherAttempt := fmt.Sprintf("attempt-%x", sha256.Sum256([]byte("attempt-other")))
	suffix := "/" + sandbox + "/" + attempt
	for name, test := range map[string]struct {
		path  string
		valid bool
	}{
		"owned":            {path: "/mydocker" + suffix, valid: true},
		"delegated_parent": {path: "/operator/delegated" + suffix, valid: true},
		"other_sandbox":    {path: "/mydocker/" + otherSandbox + "/" + attempt},
		"other_attempt":    {path: "/mydocker/" + sandbox + "/" + otherAttempt},
		"both_foreign":     {path: "/mydocker/" + otherSandbox + "/" + otherAttempt},
		"keeper":           {path: "/mydocker/" + sandbox + "/keeper"},
		"sandbox_parent":   {path: "/mydocker/" + sandbox},
		"descendant":       {path: "/mydocker" + suffix + "/child"},
		"attempt_prefix":   {path: "/mydocker" + suffix + "-other"},
		"sandbox_prefix":   {path: "/mydocker/prefix-" + sandbox + "/" + attempt},
		"unhashed_ids":     {path: "/mydocker/sandbox-trace/attempt-trace"},
		"swapped":          {path: "/mydocker/" + attempt + "/" + sandbox},
	} {
		t.Run(name, func(t *testing.T) {
			path, err := parseWorkloadCgroup([]byte("0::" + test.path + "\n"))
			if err != nil {
				t.Fatalf("scope fixture must first be canonical: %v", err)
			}
			if err := validateWorkloadCgroupScope(path, config); (err == nil) != test.valid {
				t.Fatalf("scope validation = %v, want valid %t", err, test.valid)
			}
		})
	}
}
