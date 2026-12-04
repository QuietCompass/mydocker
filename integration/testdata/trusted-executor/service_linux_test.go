//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestFixtureChild is an explicitly selected ordinary-process helper; normal test discovery does nothing.
func TestFixtureChild(t *testing.T) {
	mode := os.Getenv("FIXTURE_CHILD_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "echo":
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			os.Exit(101)
		}
		_, _ = os.Stderr.Write([]byte{0, 255, 'e'})
		os.Exit(23)
	case "environment":
		cwd, _ := os.Getwd()
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"cwd": cwd, "keep": os.Getenv("KEEP"), "remove": os.Getenv("REMOVE"), "replace": os.Getenv("REPLACE"), "host": os.Getenv("FIXTURE_HOST_SECRET")})
		os.Exit(0)
	case "escalation_background":
		os.Exit(runInteractiveBackground())
	case "flood", "gated_flood":
		os.Exit(fixtureStreamBurst(mode == "gated_flood", os.Stdin, os.Stdout, os.Stderr))
	case "marker":
		file, err := os.OpenFile(os.Getenv("MARKER"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			os.Exit(104)
		}
		_, _ = file.WriteString("once\n")
		_ = file.Close()
		os.Exit(0)
	case "empty":
		os.Exit(0)
	case "ignore_stdin":
		time.Sleep(time.Minute)
		os.Exit(105)
	case "pty":
		runPTYFixtureChild()
	case "pty_hold_parent":
		runPTYHoldParent()
	case "pty_hold_slave":
		runPTYHoldSlave()
	case "gated_stdin":
		for {
			if _, err := os.Stat(os.Getenv("FIXTURE_STDIN_GATE")); err == nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			os.Exit(107)
		}
		os.Exit(0)
	default:
		os.Exit(106)
	}
}

// fixtureConfig gives every test a fresh private root with explicit small memory and disk bounds.
func fixtureConfig(t *testing.T) config {
	t.Helper()
	return config{SchemaVersion: protocolVersion, SandboxID: "sandbox", AttemptID: "attempt", Token: strings.Repeat("x", 32), SpoolRoot: filepath.Join(t.TempDir(), "spool"), SpoolLimitBytes: 1 << 20, MaxCommands: 16, MaxActive: 1, MaxMutations: 128, DrainTimeoutMS: 2000}
}

// fixtureExecutor registers bounded direct-child cleanup for success and failure paths.
func fixtureExecutor(t *testing.T, c config) *executor {
	t.Helper()
	e, err := newExecutor(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := e.close(ctx); err != nil {
			t.Errorf("fixture close: %v", err)
		}
	})
	return e
}

// helperStart constructs a shell-free child invocation with an explicit environment and cwd.
func helperStart(t *testing.T, e *executor, id, mode string, sequence uint64) request {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return request{SchemaVersion: protocolVersion, Owner: e.owner, Action: "start", Sequence: sequence, CommandID: id, Start: &startSpec{IOMode: "pipe", Argv: []string{executable, "-test.run=^TestFixtureChild$"}, WorkingDirectory: t.TempDir(), EnvironmentSet: []environmentEntry{{"FIXTURE_CHILD_MODE", mode}}, OutputLimitBytes: e.config.SpoolLimitBytes}}
}

// fixtureCall decodes an immutable control response and asserts its exact expected classification.
func fixtureCall(t *testing.T, e *executor, r request, code string) response {
	t.Helper()
	data := e.handle(context.Background(), r)
	var result response
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Code != code {
		t.Fatalf("%s: want %s, got %s", r.Action, code, data)
	}
	if result.Owner != e.owner || result.Sequence != r.Sequence {
		t.Fatalf("response binding: %s", data)
	}
	return result
}

// commandRequest preserves owner binding for non-start operations without exposing process IDs.
func commandRequest(e *executor, id, action string, sequence uint64) request {
	return request{SchemaVersion: protocolVersion, Owner: e.owner, Action: action, Sequence: sequence, CommandID: id}
}

// awaitCommand waits on actual completion with a generous bound, never a millisecond performance assertion.
func awaitCommand(t *testing.T, e *executor, id string) commandSnapshot {
	t.Helper()
	r := commandRequest(e, id, "wait", 0)
	r.WaitMS = 10000
	result := fixtureCall(t, e, r, "ok")
	if !result.Satisfied || result.Command == nil {
		t.Fatalf("command did not terminate: %+v", result)
	}
	return *result.Command
}

// retainedBytes follows bounded pages and verifies command-local cursor and stream order.
func retainedBytes(t *testing.T, e *executor, id string) (stdout, stderr []byte) {
	t.Helper()
	var cursor uint64
	sequences := map[string]uint64{}
	for {
		r := commandRequest(e, id, "attach", 0)
		r.After = cursor
		r.Limit = 1
		result := fixtureCall(t, e, r, "ok")
		for _, f := range result.Frames {
			if f.Cursor != cursor+1 || f.Sequence != sequences[f.Stream]+1 || f.SHA256 != frameDigest(f) {
				t.Fatalf("invalid frame: %+v", f)
			}
			cursor = f.Cursor
			sequences[f.Stream] = f.Sequence
			if f.Stream == "stdout" {
				stdout = append(stdout, f.Data...)
			} else {
				stderr = append(stderr, f.Data...)
			}
		}
		if cursor != result.NextCursor {
			t.Fatal("page cursor drift")
		}
		if !result.HasMore {
			return stdout, stderr
		}
	}
}

// TestPipeBytesEOFAndSequentialCommands proves binary input/output, real exit 23, explicit EOF, cleanup and a later command.
func TestPipeBytesEOFAndSequentialCommands(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	start := helperStart(t, e, "first", "echo", 1)
	fixtureCall(t, e, start, "ok")
	fixtureCall(t, e, helperStart(t, e, "busy", "empty", 2), "busy")
	payload := []byte{0, 1, 255, '\r', '\n', 27, '[', 'm'}
	write := commandRequest(e, "first", "write_stdin", 3)
	write.Data = payload
	fixtureCall(t, e, write, "ok")
	fixtureCall(t, e, commandRequest(e, "first", "close_stdin", 4), "ok")
	result := awaitCommand(t, e, "first")
	if result.State != "exited" || result.ExitCode == nil || *result.ExitCode != 23 || !result.OutputComplete || !result.Stdout.EOF || !result.Stderr.EOF || result.InputWrittenBytes != uint64(len(payload)) || result.InputLostBytes != 0 {
		t.Fatalf("wrong terminal: %+v", result)
	}
	out, errout := retainedBytes(t, e, "first")
	if !bytes.Equal(out, payload) || !bytes.Equal(errout, []byte{0, 255, 'e'}) {
		t.Fatalf("raw output changed: %x / %x", out, errout)
	}
	fixtureCall(t, e, commandRequest(e, "first", "clean", 5), "ok")
	if _, err := os.Stat(filepath.Join(e.config.SpoolRoot, "first")); !os.IsNotExist(err) {
		t.Fatalf("clean did not remove command directory: %v", err)
	}
	fixtureCall(t, e, helperStart(t, e, "first", "empty", 6), "command_conflict")
	fixtureCall(t, e, helperStart(t, e, "second", "empty", 7), "ok")
	second := awaitCommand(t, e, "second")
	if second.FinalCursor != 0 || second.RawSHA256 != fingerprintEmptySHA256() || !second.OutputComplete {
		t.Fatalf("empty output is not explicit: %+v", second)
	}
	list := request{SchemaVersion: protocolVersion, Owner: e.owner, Action: "list"}
	if got := fixtureCall(t, e, list, "ok"); len(got.Commands) != 2 {
		t.Fatalf("rejected busy start consumed identity: %+v", got)
	}
}

// fingerprintEmptySHA256 is the expected checksum of an empty encoded spool, independently fixed here.
func fingerprintEmptySHA256() string {
	return "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}

// TestResponseLossReplayAndIncarnation rejects duplicate execution, altered replay and old-incarnation handles.
func TestResponseLossReplayAndIncarnation(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	r := helperStart(t, e, "once", "marker", 1)
	marker := filepath.Join(t.TempDir(), "marker")
	r.Start.EnvironmentSet = append(r.Start.EnvironmentSet, environmentEntry{"MARKER", marker})
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	first := e.handle(canceled, r) // Simulate response loss after mutation admission.
	if replay := e.handle(context.Background(), r); !bytes.Equal(replay, first) {
		t.Fatal("response replay changed bytes")
	}
	awaitCommand(t, e, "once")
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "once\n" {
		t.Fatalf("command repeated: %q %v", data, err)
	}
	changed := r
	changed.CommandID = "different"
	fixtureCall(t, e, changed, "conflict")
	wrong := commandRequest(e, "once", "wait", 0)
	wrong.Owner.Incarnation = "old"
	fixtureCall(t, e, wrong, "incarnation_mismatch")
	gap := commandRequest(e, "once", "clean", 3)
	fixtureCall(t, e, gap, "sequence_gap")
	fixtureCall(t, e, commandRequest(e, "once", "clean", 2), "ok")
	if replay := e.handle(context.Background(), r); !bytes.Equal(replay, first) {
		t.Fatal("Clean discarded Start replay")
	}
	attach := commandRequest(e, "once", "attach", 0)
	attach.Limit = 1
	fixtureCall(t, e, attach, "gone")
	if _, err := newExecutor(e.config); err == nil {
		t.Fatal("old spool root reopened")
	}
	other := fixtureExecutor(t, fixtureConfig(t))
	if other.owner.Incarnation == e.owner.Incarnation {
		t.Fatal("incarnation reused")
	}
	fixtureCall(t, other, commandRequest(e, "once", "wait", 0), "incarnation_mismatch")
}

// TestEnvironmentIsExplicit proves env unset/replacement, cwd and absence of inherited host secrets.
func TestEnvironmentIsExplicit(t *testing.T) {
	t.Setenv("FIXTURE_HOST_SECRET", "must-not-inherit")
	c := fixtureConfig(t)
	c.BaseEnvironment = []environmentEntry{{"KEEP", "baseline"}, {"REMOVE", "gone"}, {"REPLACE", "old"}}
	e := fixtureExecutor(t, c)
	r := helperStart(t, e, "env", "environment", 1)
	r.Start.EnvironmentSet = append(r.Start.EnvironmentSet, environmentEntry{"REPLACE", "new value"})
	r.Start.EnvironmentUnset = []string{"REMOVE"}
	fixtureCall(t, e, r, "ok")
	awaitCommand(t, e, "env")
	data, _ := retainedBytes(t, e, "env")
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["cwd"] != r.Start.WorkingDirectory || got["keep"] != "baseline" || got["replace"] != "new value" || got["remove"] != "" || got["host"] != "" {
		t.Fatalf("environment changed: %v", got)
	}
}

// TestQuotaDrainsFloodWithoutConsumer proves encoded disk bounds and exact dropped-byte facts after natural exit.
func TestQuotaDrainsFloodWithoutConsumer(t *testing.T) {
	c := fixtureConfig(t)
	c.SpoolLimitBytes = 2048
	e := fixtureExecutor(t, c)
	r := helperStart(t, e, "flood", "flood", 1)
	fixtureCall(t, e, r, "ok")
	result := awaitCommand(t, e, "flood")
	if result.State != "exited" || result.ExitCode == nil || *result.ExitCode != 0 || !result.Truncated || result.OutputComplete || !result.Stdout.EOF || !result.Stderr.EOF || result.OutputError != "" {
		t.Fatalf("flood result: %+v", result)
	}
	if result.Stdout.ObservedBytes != 1<<20 || result.Stderr.ObservedBytes != 1<<20 || result.Stdout.DroppedBytes+result.Stdout.RetainedBytes != 1<<20 || result.Stderr.DroppedBytes+result.Stderr.RetainedBytes != 1<<20 {
		t.Fatalf("dropped count mismatch: %+v", result)
	}
	info, err := os.Stat(filepath.Join(c.SpoolRoot, "flood", "output.jsonl"))
	if err != nil || info.Size() != result.SpoolBytes || info.Size() > c.SpoolLimitBytes {
		t.Fatalf("spool bound: %v %+v", err, result)
	}
	out, errout := retainedBytes(t, e, "flood")
	if uint64(len(out)) != result.Stdout.RetainedBytes || uint64(len(errout)) != result.Stderr.RetainedBytes {
		t.Fatal("retained byte counts mismatch")
	}
	after := commandRequest(e, "flood", "attach", 0)
	after.After = result.FinalCursor + 1
	after.Limit = 1
	gap := fixtureCall(t, e, after, "resume_gap")
	if gap.Command == nil || !gap.Command.Truncated {
		t.Fatal("resume gap hid truncation")
	}
	fixtureCall(t, e, commandRequest(e, "flood", "clean", 2), "ok")
	if e.spool != 0 {
		t.Fatal("Clean failed to reclaim spool budget")
	}
}

// TestInputBackpressureAndShutdownReap bounds queued bytes and reaps only the retained direct child on fixture shutdown.
func TestInputBackpressureAndShutdownReap(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	fixtureCall(t, e, helperStart(t, e, "blocked", "ignore_stdin", 1), "ok")
	backpressure := false
	for seq := uint64(2); seq < 80; seq++ {
		r := commandRequest(e, "blocked", "write_stdin", seq)
		r.Data = bytes.Repeat([]byte{'x'}, maxInputBytes)
		var result response
		if err := json.Unmarshal(e.handle(context.Background(), r), &result); err != nil {
			t.Fatal(err)
		}
		if result.Code == "input_backpressure" {
			backpressure = true
			break
		}
		if result.Code != "ok" {
			t.Fatalf("unexpected write result: %+v", result)
		}
	}
	if !backpressure {
		t.Fatal("stdin queue never applied backpressure")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.close(ctx); err != nil {
		t.Fatal(err)
	}
	result := awaitCommand(t, e, "blocked")
	if result.State != "exited" || result.Signal != 9 || result.InputWrittenBytes+result.InputLostBytes != result.InputQueuedBytes {
		t.Fatalf("shutdown evidence: %+v", result)
	}
}

// TestReplayBudgetReservesInputEOFAndCleanup keeps accepted history bounded without blocking the final EOF and Clean.
func TestReplayBudgetReservesInputEOFAndCleanup(t *testing.T) {
	c := fixtureConfig(t)
	c.MaxMutations = 5
	e := fixtureExecutor(t, c)
	fixtureCall(t, e, helperStart(t, e, "echo", "echo", 1), "ok")
	write := commandRequest(e, "echo", "write_stdin", 2)
	write.Data = []byte("a")
	fixtureCall(t, e, write, "ok")
	extra := write
	extra.Sequence = 3
	fixtureCall(t, e, extra, "capacity")
	fixtureCall(t, e, commandRequest(e, "echo", "close_stdin", 3), "ok")
	awaitCommand(t, e, "echo")
	fixtureCall(t, e, commandRequest(e, "echo", "clean", 4), "ok")
	if len(e.replay) != 4 {
		t.Fatal("unadmitted request consumed history")
	}
	fixtureCall(t, e, helperStart(t, e, "next", "empty", 5), "capacity")
}

// TestFailedStartReplayAndForeignDirectoryPreservation keeps IDs consumed and does not delete a preexisting directory.
func TestFailedStartReplayAndForeignDirectoryPreservation(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	r := helperStart(t, e, "failed", "empty", 1)
	r.Start.Argv[0] = "/this-executable-does-not-exist"
	first := e.handle(context.Background(), r)
	fixtureCall(t, e, r, "start_failed")
	if !bytes.Equal(first, e.handle(context.Background(), r)) {
		t.Fatal("failed Start did not replay")
	}
	fixtureCall(t, e, commandRequest(e, "failed", "clean", 2), "ok")
	foreign := filepath.Join(e.config.SpoolRoot, "foreign")
	if err := os.Mkdir(foreign, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreign, "output.jsonl"), []byte("not owned"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureCall(t, e, helperStart(t, e, "foreign", "empty", 3), "start_failed")
	fixtureCall(t, e, commandRequest(e, "foreign", "clean", 4), "ok")
	data, err := os.ReadFile(filepath.Join(foreign, "output.jsonl"))
	if err != nil || string(data) != "not owned" {
		t.Fatalf("foreign artifact changed: %q %v", data, err)
	}
}

// TestCorruptSpoolAndCanceledObservationNeverBecomeSuccess preserves child lifetime and rejects changed retained bytes.
func TestCorruptSpoolAndCanceledObservationNeverBecomeSuccess(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	fixtureCall(t, e, helperStart(t, e, "echo", "echo", 1), "ok")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wait := commandRequest(e, "echo", "wait", 0)
	wait.WaitMS = 10000
	var result response
	if err := json.Unmarshal(e.handle(ctx, wait), &result); err != nil || result.Code != "observation_canceled" {
		t.Fatalf("wait cancel: %+v %v", result, err)
	}
	fixtureCall(t, e, commandRequest(e, "echo", "close_stdin", 2), "ok")
	terminal := awaitCommand(t, e, "echo")
	if terminal.ExitCode == nil || *terminal.ExitCode != 23 {
		t.Fatal("transport cancel stopped child")
	}
	if _, err := e.commands["echo"].file.WriteAt([]byte("!"), 0); err != nil {
		t.Fatal(err)
	}
	attach := commandRequest(e, "echo", "attach", 0)
	attach.Limit = 1
	fixtureCall(t, e, attach, "corrupt")
}

// TestAggregateSpoolLimitSurvivesSequentialCommands caps retained disk bytes across commands before explicit Clean.
func TestAggregateSpoolLimitSurvivesSequentialCommands(t *testing.T) {
	c := fixtureConfig(t)
	c.SpoolLimitBytes = 2048
	e := fixtureExecutor(t, c)
	fixtureCall(t, e, helperStart(t, e, "one", "flood", 1), "ok")
	one := awaitCommand(t, e, "one")
	fixtureCall(t, e, helperStart(t, e, "two", "flood", 2), "ok")
	two := awaitCommand(t, e, "two")
	if !one.Truncated || !two.Truncated || one.SpoolBytes+two.SpoolBytes > c.SpoolLimitBytes || e.spool != one.SpoolBytes+two.SpoolBytes {
		t.Fatalf("aggregate budget exceeded: %+v %+v", one, two)
	}
	fixtureCall(t, e, commandRequest(e, "one", "clean", 3), "ok")
	if e.spool != two.SpoolBytes {
		t.Fatal("clean reclaimed another command's bytes")
	}
}

// TestStorageFailureIsNotQuotaCompletion injects a closed spool descriptor while the child waits for EOF.
func TestStorageFailureIsNotQuotaCompletion(t *testing.T) {
	e, err := newExecutor(fixtureConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = e.close(ctx) // The intentionally closed spool must retain its close error.
	})
	fixtureCall(t, e, helperStart(t, e, "storage", "echo", 1), "ok")
	e.mu.Lock()
	err = e.commands["storage"].file.Close()
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	fixtureCall(t, e, commandRequest(e, "storage", "close_stdin", 2), "ok")
	result := awaitCommand(t, e, "storage")
	if result.State != "exited" || result.ExitCode == nil || *result.ExitCode != 23 || result.OutputComplete || result.Truncated || result.OutputError == "" || result.RawSHA256 != "" || result.Stderr.ObservedBytes != 3 || result.Stderr.DroppedBytes != 3 {
		t.Fatalf("storage error masqueraded as complete/quota output: %+v", result)
	}
}

// TestCleanRejectsReplacedSpool preserves a replacement inode instead of deleting an identically named foreign file.
func TestCleanRejectsReplacedSpool(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	fixtureCall(t, e, helperStart(t, e, "replace", "empty", 1), "ok")
	awaitCommand(t, e, "replace")
	path := filepath.Join(e.config.SpoolRoot, "replace", "output.jsonl")
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureCall(t, e, commandRequest(e, "replace", "clean", 2), "cleanup_pending")
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "replacement" {
		t.Fatalf("replacement damaged: %q %v", data, err)
	}
}

// TestDrainTimeoutRetainsUnknownSlot uses a test-owned pipe writer, not a background child, to prove conservative drain failure.
func TestDrainTimeoutRetainsUnknownSlot(t *testing.T) {
	configuration := fixtureConfig(t)
	configuration.DrainTimeoutMS = 50
	e, err := newExecutor(configuration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = e.close(ctx) // Unknown output quiescence must remain a reported shutdown error.
	})
	pipes := make([][2]*os.File, 3)
	for i := range pipes {
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		pipes[i] = [2]*os.File{reader, writer}
		t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
	}
	file, err := os.Create(filepath.Join(configuration.SpoolRoot, "test-output"))
	if err != nil {
		t.Fatal(err)
	}
	r := helperStart(t, e, "held", "empty", 1)
	c := &command{snapshot: commandSnapshot{CommandID: "held", State: "running", IOMode: "pipe"}, pidfd: -1, stdin: pipes[0][1], input: make(chan inputItem, maxInputQueue), inputStop: make(chan struct{}), inputDone: make(chan struct{}), done: make(chan struct{}), file: file, digest: sha256.New(), outputLimit: configuration.SpoolLimitBytes}
	cmd := exec.Command(r.Start.Argv[0], r.Start.Argv[1:]...)
	cmd.Env = commandEnvironment(nil, *r.Start)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = pipes[0][0], pipes[1][1], pipes[2][1]
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &c.pidfd}
	c.process = cmd
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = pipes[0][0].Close()
	_ = pipes[2][1].Close()
	e.commands["held"], e.active = c, "held"
	drains := make(chan struct{}, 2)
	go e.inputLoop(c)
	go e.outputLoop(c, "stdout", pipes[1][0], drains)
	go e.outputLoop(c, "stderr", pipes[2][0], drains)
	c.waitObserved = make(chan struct{})
	go e.waitChild(c, []commandOutput{{"stdout", pipes[1][0]}, {"stderr", pipes[2][0]}}, drains)
	result := awaitCommand(t, e, "held")
	if result.State != "unknown" || result.OutputComplete || result.OutputError == "" || result.ExitCode == nil || *result.ExitCode != 0 {
		t.Fatalf("drain failure erased exit or invented completion: %+v", result)
	}
	fixtureCall(t, e, commandRequest(e, "held", "clean", 1), "not_quiescent")
	fixtureCall(t, e, helperStart(t, e, "next", "empty", 2), "busy")
}
