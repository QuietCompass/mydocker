//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"mydocker/pkg/executorabi"
)

// TestRuntimeReferenceScopeUsesOriginalHello replaces immutable image fixture
// IDs before executor creation, and rejects malformed root data without mutation.
func TestRuntimeReferenceScopeUsesOriginalHello(t *testing.T) {
	c := config{SandboxID: "fixture-sandbox", AttemptID: "fixture-attempt"}
	if err := applyRuntimeScope(&c, executorabi.Scope{SandboxID: "actual-sandbox", AttemptID: "actual-attempt"}); err != nil {
		t.Fatal(err)
	}
	if c.SandboxID != "actual-sandbox" || c.AttemptID != "actual-attempt" {
		t.Fatal("fixture identity remained")
	}
	before := c
	if err := applyRuntimeScope(&c, executorabi.Scope{SandboxID: "actual-sandbox", AttemptID: "../other"}); err == nil {
		t.Fatal("malformed scope accepted")
	}
	if !reflect.DeepEqual(c, before) {
		t.Fatal("failed scope changed config")
	}
}

type runtimeParentFixture struct {
	mu            sync.Mutex
	calls         []string
	intent        *executorabi.Command
	outputs       []executorabi.Output
	written       []uint32
	cancelled     bool
	rows, columns uint16
	failure       string
	readiness     *executorabi.ApplicationReady
}

// Exchange models actual observation replies without creating a child, PTY,
// namespace or security policy. Each test checks application decisions only.
func (parent *runtimeParentFixture) Exchange(id uint64, action string, intent *executorabi.Command, data []byte, rows, columns uint16) (executorabi.Frame, error) {
	parent.mu.Lock()
	defer parent.mu.Unlock()
	parent.calls = append(parent.calls, action)
	if parent.failure == action {
		return executorabi.Frame{}, errors.New("actual original reply lost")
	}
	reply := executorabi.Frame{Action: "ack"}
	switch action {
	case "application-ready":
		ready, err := executorabi.UnmarshalApplicationReady(data)
		if err != nil {
			return reply, err
		}
		parent.readiness = &ready
	case "start":
		copy := intent.Clone()
		parent.intent = &copy
	case "poll":
		if len(parent.outputs) == 0 {
			return reply, errors.New("unexpected extra output poll")
		}
		value := parent.outputs[0]
		parent.outputs = parent.outputs[1:]
		reply.Action, reply.Output = "output", &value
	case "input":
		n := uint32(len(data))
		if len(parent.written) > 0 {
			n = parent.written[0]
			parent.written = parent.written[1:]
		}
		reply.Action, reply.Input = "input-result", &executorabi.InputResult{Written: n}
	case "resize":
		reply.Action, reply.Rows, reply.Columns = "resize-result", parent.rows, parent.columns
	case "cancel":
		reply.Action, reply.Cancel = "cancel-result", &executorabi.CancelResult{Delivered: parent.cancelled}
	}
	return reply, nil
}

// TestRuntimeReferenceReadyEchoesActualLimits checks that startup forwards the
// parsed application's limits and original bytes digest, not a root-provided
// budget echo or the private token/config contents.
func TestRuntimeReferenceReadyEchoesActualLimits(t *testing.T) {
	parent := &runtimeParentFixture{}
	e := runtimeOnlyExecutor(t, parent)
	e.runtimeConfigSHA256 = strings.Repeat("a", 64)
	if err := e.runtimeReady(map[string]string{"address": "127.0.0.1:1234"}); err != nil {
		t.Fatal(err)
	}
	got := parent.readiness
	if got == nil || got.Spool.ConfigSHA256 != e.runtimeConfigSHA256 || got.Spool.EncodedBytes != e.config.SpoolLimitBytes || got.Spool.MaxCommands != e.config.MaxCommands || got.Spool.MaxActive != e.config.MaxActive || got.Spool.MaxMutations != e.config.MaxMutations {
		t.Fatal("actual limits were not echoed", got)
	}
	if strings.Contains(string(got.Metadata), e.config.Token) {
		t.Fatal("secret config leaked into readiness")
	}
	e.runtimeConfigSHA256 = ""
	before := len(parent.calls)
	if e.runtimeReady(map[string]string{"address": "127.0.0.1:1234"}) == nil || len(parent.calls) != before {
		t.Fatal("missing actual config hash reached parent")
	}
}

// runtimeOnlyExecutor creates the existing application spool plus a private
// fake transport; tests never call ConnectParent or inherit process authority.
func runtimeOnlyExecutor(t *testing.T, parent *runtimeParentFixture) *executor {
	t.Helper()
	e, err := newExecutor(fixtureConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	e.parent = parent
	return e
}

// waitRuntimeFixture bounds a test deadlock without asserting a latency target.
func waitRuntimeFixture(t *testing.T, c *command) {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime fixture did not finish")
	}
}

// TestRuntimeReferenceUsesStructuredIntentAndObservedClosure exercises the
// existing HTTP command/spool path while the runtime owns all process waits.
func TestRuntimeReferenceUsesStructuredIntentAndObservedClosure(t *testing.T) {
	parent := &runtimeParentFixture{outputs: []executorabi.Output{{Sequence: 1, Stdout: []byte("actual-output"), StdoutEOF: true, StderrEOF: true, Terminal: &executorabi.Terminal{PID: 123, UID: 1002, Code: 1, Status: 23}, Closed: true}}}
	e := runtimeOnlyExecutor(t, parent)
	request := commandRequest(e, "external", "start", 1)
	request.Start = &startSpec{Argv: []string{"/usr/bin/printf", "%s", "$(not a shell)"}, WorkingDirectory: "/workspace", EnvironmentSet: []environmentEntry{{"ONLY", "literal value"}}, IOMode: "pipe", OutputLimitBytes: 4096}
	result := fixtureCall(t, e, request, "ok")
	if result.Command == nil {
		t.Fatal("missing actual command")
	}
	c := e.commands["external"]
	waitRuntimeFixture(t, c)
	e.mu.Lock()
	observed := snapshotCopy(c)
	e.mu.Unlock()
	if observed.State != "exited" || observed.ExitCode == nil || *observed.ExitCode != 23 || !observed.Stdout.EOF || !observed.Stderr.EOF || !observed.OutputComplete || c.process != nil || c.pidfd != -1 {
		t.Fatal("runtime ownership or output facts lost", observed)
	}
	if !reflect.DeepEqual(parent.intent.Argv, request.Start.Argv) || !reflect.DeepEqual(parent.intent.Environment, []executorabi.Environment{{Name: "ONLY", Value: "literal value"}}) {
		t.Fatal("structured command changed", parent.intent)
	}
	if err := e.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	parent.mu.Lock()
	defer parent.mu.Unlock()
	if !reflect.DeepEqual(parent.calls, []string{"start", "poll", "output-ack", "freeze", "finish"}) {
		t.Fatal("unexpected runtime actions", parent.calls)
	}
}

// TestRuntimeReferenceDoesNotInventTerminalOrEOF rejects malformed closure and
// lost ACKs instead of changing an incomplete command into a cleanable result.
func TestRuntimeReferenceDoesNotInventTerminalOrEOF(t *testing.T) {
	for _, scenario := range []string{"missing-terminal", "missing-EOF", "ACK-lost", "terminal-regression", "data-after-EOF"} {
		t.Run(scenario, func(t *testing.T) {
			out := executorabi.Output{Sequence: 1, Stdout: []byte("prefix"), StdoutEOF: true, StderrEOF: true, Terminal: &executorabi.Terminal{PID: 123, UID: 1002, Code: 1, Status: 0}, Closed: true}
			parent := &runtimeParentFixture{outputs: []executorabi.Output{out}}
			switch scenario {
			case "missing-terminal":
				parent.outputs[0].Terminal = nil
			case "missing-EOF":
				parent.outputs[0].StdoutEOF = false
			case "ACK-lost":
				parent.failure = "output-ack"
			case "data-after-EOF":
				parent.outputs[0].Closed = false
				next := out
				next.Sequence = 2
				parent.outputs = append(parent.outputs, next)
			case "terminal-regression":
				parent.outputs[0].Closed = false
				parent.outputs[0].StdoutEOF = false
				parent.outputs[0].StderrEOF = false
				parent.outputs = append(parent.outputs, executorabi.Output{Sequence: 2, StdoutEOF: true, StderrEOF: true, Closed: true})
			}
			e := runtimeOnlyExecutor(t, parent)
			request := commandRequest(e, "external", "start", 1)
			request.Start = &startSpec{Argv: []string{"/bin/true"}, WorkingDirectory: "/workspace", IOMode: "pipe", OutputLimitBytes: 4096}
			fixtureCall(t, e, request, "ok")
			c := e.commands["external"]
			waitRuntimeFixture(t, c)
			e.mu.Lock()
			if c.snapshot.State != "unknown" || cleanable(c) || c.snapshot.OutputComplete {
				t.Fatal("unknown closure accepted", c.snapshot)
			}
			e.mu.Unlock()
			if err := e.close(context.Background()); err == nil {
				t.Fatal("unknown runtime closed successfully")
			}
		})
	}
}

// TestRuntimeReferencePartialInputCountsOnlyActualWrites retains the queued
// suffix through separate bounded RPCs and never equates ACK with consumption.
func TestRuntimeReferencePartialInputCountsOnlyActualWrites(t *testing.T) {
	parent := &runtimeParentFixture{written: []uint32{1, 1, 1}}
	e := runtimeOnlyExecutor(t, parent)
	c := &command{runtimeID: 1, input: make(chan inputItem, 2), inputStop: make(chan struct{}), inputDone: make(chan struct{}), snapshot: commandSnapshot{InputQueuedBytes: 3}}
	c.input <- inputItem{data: []byte("abc")}
	c.input <- inputItem{close: true}
	e.runtimeInputLoop(c)
	if c.snapshot.InputWrittenBytes != 3 || c.snapshot.InputError != "" {
		t.Fatal("actual input accounting differs", c.snapshot)
	}
	if !reflect.DeepEqual(parent.calls, []string{"input", "input", "input", "close-stdin"}) {
		t.Fatal(parent.calls)
	}
}

// TestRuntimeReferenceResizeAndNaturalCancelKeepActualObservations does not
// replace resize readback or a natural-exit race with the requested result.
func TestRuntimeReferenceResizeAndNaturalCancelKeepActualObservations(t *testing.T) {
	parent := &runtimeParentFixture{rows: 40, columns: 100, cancelled: false}
	e := runtimeOnlyExecutor(t, parent)
	c := &command{runtimeID: 1, snapshot: commandSnapshot{State: "running", IOMode: "pty", Rows: 24, Columns: 80}}
	resize := request{Rows: 41, Columns: 100}
	if result := e.resizeRuntimeLocked(resize, c); result.Code != "resize_failed" || c.snapshot.Rows != 24 {
		t.Fatal("planned resize replaced actual readback")
	}
	cancel := e.cancelRuntimeLocked(request{}, c)
	if cancel.Code != "ok" || c.snapshot.CancelDelivered || c.snapshot.ExitCode != nil || c.snapshot.Signal != 0 {
		t.Fatal("cancel fabricated delivery or terminal", c.snapshot)
	}
}
