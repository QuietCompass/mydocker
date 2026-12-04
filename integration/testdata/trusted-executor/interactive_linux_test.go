//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// retainedPTYBytes checks that merged terminal bytes have one stream and one contiguous acknowledged cursor sequence.
func retainedPTYBytes(t *testing.T, e *executor, id string) []byte {
	t.Helper()
	var data []byte
	var cursor uint64
	for {
		r := commandRequest(e, id, "attach", 0)
		r.After, r.Limit = cursor, 1
		result := fixtureCall(t, e, r, "ok")
		for _, f := range result.Frames {
			if f.Stream != "pty" || f.Cursor != cursor+1 || f.Sequence != f.Cursor || f.SHA256 != frameDigest(f) {
				t.Fatalf("invalid terminal frame: %+v", f)
			}
			data = append(data, f.Data...)
			cursor = f.Cursor
		}
		if result.NextCursor != cursor {
			t.Fatal("terminal cursor drift")
		}
		if !result.HasMore {
			return data
		}
	}
}

// awaitPTYReady uses byte evidence rather than timing assumptions before submitting raw terminal input.
func awaitPTYReady(t *testing.T, e *executor, id string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if bytes.HasPrefix(retainedPTYBytes(t, e, id), []byte("READY\n")) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("trusted child did not report raw terminal readiness")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestPTYBytesResizeAndCloseStdinRefusal proves real terminal bytes and geometry while refusing a fictitious pipe-style EOF.
func TestPTYBytesResizeAndCloseStdinRefusal(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	start := helperStart(t, e, "terminal", "pty", 1)
	start.Start.IOMode, start.Start.Rows, start.Start.Columns = "pty", 24, 80
	fixtureCall(t, e, start, "ok")
	awaitPTYReady(t, e, "terminal")
	resize := commandRequest(e, "terminal", "resize_pty", 2)
	resize.Rows, resize.Columns = 41, 93
	first := e.handle(context.Background(), resize)
	fixtureCall(t, e, resize, "ok")
	fixtureCall(t, e, commandRequest(e, "terminal", "close_stdin", 3), "unsupported_mode")
	write := commandRequest(e, "terminal", "write_stdin", 4)
	write.Data = []byte{0, 255, '\n', 'x'}
	fixtureCall(t, e, write, "ok")
	result := awaitCommand(t, e, "terminal")
	if result.State != "exited" || result.ExitCode == nil || *result.ExitCode != 23 || !result.PTY.EOF || !result.OutputComplete || result.Stdout.ObservedBytes != 0 || result.Stderr.ObservedBytes != 0 {
		t.Fatalf("terminal result does not preserve its mode: %+v", result)
	}
	want := append([]byte("READY\nSIZE=41,93\n"), write.Data...)
	want = append(want, 0, 255, 'E')
	if actual := retainedPTYBytes(t, e, "terminal"); !bytes.Equal(actual, want) {
		t.Fatalf("terminal bytes differ: got %q want %q", actual, want)
	}
	if !bytes.Equal(first, e.handle(context.Background(), resize)) {
		t.Fatal("resize replay changed after the terminal closed")
	}
	resize.Sequence = 5
	fixtureCall(t, e, resize, "not_running")
	fixtureCall(t, e, commandRequest(e, "terminal", "clean", 6), "ok")
}

// TestPTYDirectSignalAndDrain sends a signal through the direct-child pidfd and requires a real Wait plus terminal drain.
func TestPTYDirectSignalAndDrain(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	start := helperStart(t, e, "terminal", "ignore_stdin", 1)
	start.Start.IOMode, start.Start.Rows, start.Start.Columns = "pty", 24, 80
	fixtureCall(t, e, start, "ok")
	signal := commandRequest(e, "terminal", "signal", 2)
	signal.Signal = int(unix.SIGTERM)
	first := e.handle(context.Background(), signal)
	fixtureCall(t, e, signal, "ok")
	result := awaitCommand(t, e, "terminal")
	if result.State != "exited" || result.Signal != int(unix.SIGTERM) || !result.PTY.EOF || !result.OutputComplete || result.CancelSequence != 0 {
		t.Fatalf("direct signal was mislabeled or not drained: %+v", result)
	}
	if !bytes.Equal(first, e.handle(context.Background(), signal)) {
		t.Fatal("signal replay changed after actual exit")
	}
}

// TestBackgroundChildrenAllowOneForegroundWithinLimit isolates control identities while retaining a bounded independent background set.
func TestBackgroundChildrenAllowOneForegroundWithinLimit(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.MaxActive = 3
	e := fixtureExecutor(t, cfg)
	background := helperStart(t, e, "background-one", "echo", 1)
	background.Start.Background = true
	fixtureCall(t, e, background, "ok")
	fixtureCall(t, e, helperStart(t, e, "foreground", "echo", 2), "ok")
	fixtureCall(t, e, helperStart(t, e, "second-foreground", "empty", 3), "busy")
	background = helperStart(t, e, "background-two", "echo", 4)
	background.Start.Background = true
	fixtureCall(t, e, background, "ok")
	overflow := helperStart(t, e, "overflow", "empty", 5)
	overflow.Start.Background = true
	fixtureCall(t, e, overflow, "busy")
	cancel := commandRequest(e, "background-one", "cancel", 6)
	fixtureCall(t, e, cancel, "ok")
	stopped := awaitCommand(t, e, "background-one")
	if stopped.Signal != 9 || stopped.CancelSequence != 6 || !stopped.CancelDelivered || !stopped.Background {
		t.Fatalf("direct-child cancel facts missing: %+v", stopped)
	}
	write := commandRequest(e, "foreground", "write_stdin", 7)
	write.Data = []byte("foreground")
	fixtureCall(t, e, write, "ok")
	fixtureCall(t, e, commandRequest(e, "foreground", "close_stdin", 8), "ok")
	awaitCommand(t, e, "foreground")
	remaining := fixtureCall(t, e, commandRequest(e, "background-two", "wait", 0), "ok")
	if remaining.Satisfied || remaining.Command.State != "running" {
		t.Fatalf("foreground completion affected the other background child: %+v", remaining)
	}
	signal := commandRequest(e, "background-two", "signal", 9)
	signal.Signal = 15
	fixtureCall(t, e, signal, "ok")
	if result := awaitCommand(t, e, "background-two"); result.Signal != 15 || result.CancelSequence != 0 {
		t.Fatalf("background signal result: %+v", result)
	}
	for i, id := range []string{"background-one", "foreground", "background-two"} {
		fixtureCall(t, e, commandRequest(e, id, "clean", uint64(10+i)), "ok")
	}
}

// TestCancelUsesReservedIntentAndKeepsActualOutcome proves the final cancellation slot survives rejected input and exact replay never rewrites Wait.
func TestCancelUsesReservedIntentAndKeepsActualOutcome(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.MaxMutations = 4
	e := fixtureExecutor(t, cfg)
	fixtureCall(t, e, helperStart(t, e, "blocked", "ignore_stdin", 1), "ok")
	write := commandRequest(e, "blocked", "write_stdin", 2)
	write.Data = []byte("not admitted")
	fixtureCall(t, e, write, "capacity")
	cancel := commandRequest(e, "blocked", "cancel", 2)
	first := e.handle(context.Background(), cancel)
	fixtureCall(t, e, cancel, "ok")
	result := awaitCommand(t, e, "blocked")
	if result.State != "exited" || result.Signal != 9 || !result.CancelDelivered || result.CancelSequence != 2 {
		t.Fatalf("cancel did not preserve direct-child facts: %+v", result)
	}
	fixtureCall(t, e, commandRequest(e, "blocked", "clean", 3), "ok")
	fixtureCall(t, e, commandRequest(e, "blocked", "cancel", 4), "cancel_replay_required")
	if !bytes.Equal(first, e.handle(context.Background(), cancel)) || len(e.replay) != 3 {
		t.Fatal("cancel replay consumed history or rewrote its response")
	}
}

// TestCancelFailureContinuesOneIntent proves a failed delivery can reuse its reserved slot while preserving the initial response exactly.
func TestCancelFailureContinuesOneIntent(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.MaxMutations = 4
	e := fixtureExecutor(t, cfg)
	fixtureCall(t, e, helperStart(t, e, "blocked", "ignore_stdin", 1), "ok")
	calls := 0
	e.sendSignal = func(fd int, signal unix.Signal) error {
		calls++
		if calls == 1 {
			return unix.EINTR
		}
		return sendPIDFDSignal(fd, signal)
	}
	r := commandRequest(e, "blocked", "cancel", 2)
	first := e.handle(context.Background(), r)
	var initial response
	if err := json.Unmarshal(first, &initial); err != nil || initial.Code != "cancel_pending" || initial.Command.CancelDelivered || initial.Command.CancelError == "" {
		t.Fatalf("delivery failure was not retained: %s %v", first, err)
	}
	fixtureCall(t, e, commandRequest(e, "blocked", "cancel", 3), "cancel_replay_required")
	if !bytes.Equal(first, e.handle(context.Background(), r)) {
		t.Fatal("continuation changed the pending acknowledgement")
	}
	actual := awaitCommand(t, e, "blocked")
	if actual.Signal != 9 || !actual.CancelDelivered || actual.CancelError != "" || actual.CancelSequence != 2 || calls != 2 {
		t.Fatalf("cancel continuation did not preserve delivery facts: %+v calls=%d", actual, calls)
	}
	fixtureCall(t, e, commandRequest(e, "blocked", "clean", 3), "ok")
	if len(e.replay) != 3 {
		t.Fatal("failed cancel continuation grew replay history")
	}
}

// TestShutdownReapsEveryDirectBackgroundChild requires shutdown to cover the whole admitted registry, not only the foreground slot.
func TestShutdownReapsEveryDirectBackgroundChild(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.MaxActive = 3
	e := fixtureExecutor(t, cfg)
	for i := 0; i < 3; i++ {
		r := helperStart(t, e, fmt.Sprintf("child-%d", i), "ignore_stdin", uint64(i+1))
		r.Start.Background = true
		fixtureCall(t, e, r, "ok")
	}
	ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	if err := e.close(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("child-%d", i)
		result := awaitCommand(t, e, id)
		if result.State != "exited" || result.Signal != 9 || e.commands[id].pidfd != -1 {
			t.Fatalf("background child was not reaped: %+v", result)
		}
	}
}

// TestDirectCancelRaceNeverInventsExitCause keeps a racing natural exit separate from delivery intent and exact replay.
func TestDirectCancelRaceNeverInventsExitCause(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	sequence := uint64(1)
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("race-%d", i)
		fixtureCall(t, e, helperStart(t, e, id, "empty", sequence), "ok")
		sequence++
		r := commandRequest(e, id, "cancel", sequence)
		first := e.handle(context.Background(), r)
		var response response
		if err := json.Unmarshal(first, &response); err != nil || response.Code != "ok" && response.Code != "cancel_pending" && response.Code != "not_running" {
			t.Fatalf("cancel race response: %s %v", first, err)
		}
		sequence++
		actual := awaitCommand(t, e, id)
		if actual.State != "exited" || actual.Signal != 9 && (actual.ExitCode == nil || *actual.ExitCode != 0) {
			t.Fatalf("cancel race invented an outcome: %+v", actual)
		}
		if !bytes.Equal(first, e.handle(context.Background(), r)) {
			t.Fatal("racing cancel replay changed")
		}
	}
}

// TestInteractiveShutdownRequiresOriginalOutcomes exercises the fixed E's
// exit gate after close, including an early background EOF and a lost terminal.
func TestInteractiveShutdownRequiresOriginalOutcomes(t *testing.T) {
	code := 23
	for _, test := range []struct {
		name   string
		change func(*executor)
		valid  bool
	}{
		{"original", func(*executor) {}, true},
		{"unfinished", func(e *executor) { e.closed = false }, false},
		{"missing child", func(e *executor) { delete(e.commands, "back") }, false},
		{"background EOF", func(e *executor) {
			n := 37
			e.commands["back"].snapshot.ExitCode = &n
			e.commands["back"].snapshot.Signal = 0
		}, false},
		{"foreground unconfirmed", func(e *executor) { e.commands["front"].snapshot.PTY.EOF = false }, false},
		{"explicit cancel", func(e *executor) { e.commands["back"].snapshot.CancelSequence = 7 }, false},
		{"size", func(e *executor) { e.commands["front"].snapshot.Columns = 80 }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := &executor{closed: true, commands: map[string]*command{
				"back":  {snapshot: commandSnapshot{State: "exited", Signal: int(unix.SIGKILL), Background: true, IOMode: "pipe", Stdout: streamCounts{EOF: true}, Stderr: streamCounts{EOF: true}, OutputComplete: true, InputWrittenBytes: 1}},
				"front": {snapshot: commandSnapshot{State: "exited", ExitCode: &code, IOMode: "pty", PTY: streamCounts{EOF: true}, OutputComplete: true, Rows: 41, Columns: 93, InputWrittenBytes: 4}},
			}}
			test.change(e)
			if err := e.checkInteractiveShutdown(); test.valid != (err == nil) {
				t.Fatal(err)
			}
		})
	}
}
