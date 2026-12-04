//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestReservedEOFSlotSurvivesFullDataQueue proves EOF fits after sixteen queued data entries and one blocked write.
func TestReservedEOFSlotSurvivesFullDataQueue(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.MaxMutations = 32
	e := fixtureExecutor(t, cfg)
	r := helperStart(t, e, "queue", "gated_stdin", 1)
	gate := filepath.Join(t.TempDir(), "release")
	r.Start.EnvironmentSet = append(r.Start.EnvironmentSet, environmentEntry{"FIXTURE_STDIN_GATE", gate})
	fixtureCall(t, e, r, "ok")
	if _, err := unix.FcntlInt(e.commands["queue"].stdin.Fd(), unix.F_SETPIPE_SZ, 4096); err != nil {
		t.Fatal(err)
	}
	seq := uint64(2)
	deadline := time.Now().Add(10 * time.Second)
	for i := 0; i < maxInputQueue+1; i++ {
		for {
			e.mu.Lock()
			available := len(e.commands["queue"].input) < maxInputQueue
			e.mu.Unlock()
			if available {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("input worker did not take its first data entry")
			}
			time.Sleep(time.Millisecond)
		}
		write := commandRequest(e, "queue", "write_stdin", seq)
		write.Data = bytes.Repeat([]byte{'x'}, maxInputBytes)
		fixtureCall(t, e, write, "ok")
		seq++
	}
	write := commandRequest(e, "queue", "write_stdin", seq)
	write.Data = []byte("over the data bound")
	fixtureCall(t, e, write, "input_backpressure")
	seq++
	for len(e.replay) < cfg.MaxMutations-3 {
		fixtureCall(t, e, commandRequest(e, "missing", "clean", seq), "not_found")
		seq++
	}
	closeRequest := commandRequest(e, "queue", "close_stdin", seq)
	first := e.handle(context.Background(), closeRequest)
	fixtureCall(t, e, closeRequest, "ok")
	e.mu.Lock()
	c := e.commands["queue"]
	queueLength, queued := len(c.input), c.snapshot.InputQueuedBytes
	e.mu.Unlock()
	if queueLength != maxInputQueue+1 || queued != uint64((maxInputQueue+1)*maxInputBytes) {
		t.Fatalf("EOF did not use its dedicated slot: queue=%d queued_bytes=%d", queueLength, queued)
	}
	if !bytes.Equal(first, e.handle(context.Background(), closeRequest)) {
		t.Fatal("EOF replay changed its original acknowledgement")
	}
	if err := os.WriteFile(gate, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := awaitCommand(t, e, "queue")
	if result.State != "exited" || result.InputWrittenBytes != queued || result.InputLostBytes != 0 {
		t.Fatalf("FIFO data and EOF did not finish: %+v", result)
	}
	fixtureCall(t, e, commandRequest(e, "queue", "clean", seq+1), "ok")
}

// TestCleanupIntentRetryIsBoundedAndReplayStable preserves one final cleanup intent across arbitrarily many recoverable failures.
func TestCleanupIntentRetryIsBoundedAndReplayStable(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.MaxMutations = 4
	e := fixtureExecutor(t, cfg)
	fixtureCall(t, e, helperStart(t, e, "clean", "empty", 1), "ok")
	awaitCommand(t, e, "clean")
	fixtureCall(t, e, commandRequest(e, "missing", "clean", 2), "not_found")
	fixtureCall(t, e, commandRequest(e, "missing", "clean", 3), "not_found")
	foreign := filepath.Join(cfg.SpoolRoot, "clean", "foreign")
	if err := os.WriteFile(foreign, []byte("operator"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := commandRequest(e, "clean", "clean", 4)
	first := e.handle(context.Background(), r)
	result := fixtureCall(t, e, r, "cleanup_pending")
	if result.Command.CleanupSequence != 4 || result.Command.CleanupError == "" {
		t.Fatalf("cleanup intent was not observable: %+v", result)
	}
	for i := 0; i < 100; i++ {
		if !bytes.Equal(first, e.handle(context.Background(), r)) {
			t.Fatal("cleanup retry changed its original response")
		}
	}
	if e.commands["clean"].createdFile || !e.commands["clean"].createdDir {
		t.Fatal("partial cleanup progress was not retained")
	}
	fixtureCall(t, e, commandRequest(e, "clean", "clean", 5), "cleanup_replay_required")
	conflict := r
	conflict.CommandID = "other"
	fixtureCall(t, e, conflict, "conflict")
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, e.handle(context.Background(), r)) {
		t.Fatal("successful continuation rewrote the first pending response")
	}
	observed := fixtureCall(t, e, commandRequest(e, "clean", "wait", 0), "ok")
	if observed.Command.State != "cleaned" || observed.Command.CleanupError != "" || observed.Command.CleanupSequence != 4 {
		t.Fatalf("cleaned state was not independently observable: %+v", observed)
	}
	if len(e.replay) != cfg.MaxMutations || e.next != 5 || e.spool != 0 {
		t.Fatal("cleanup retry consumed additional history or failed to reclaim spool")
	}
	if _, err := os.Stat(filepath.Dir(foreign)); !os.IsNotExist(err) {
		t.Fatalf("cleanup continuation left its directory: %v", err)
	}
}

// TestClosedCleanupReplayHasNoEffects keeps original responses readable after shutdown without continuing deletion.
func TestClosedCleanupReplayHasNoEffects(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	fixtureCall(t, e, helperStart(t, e, "closed", "empty", 1), "ok")
	awaitCommand(t, e, "closed")
	foreign := filepath.Join(e.config.SpoolRoot, "closed", "foreign")
	if err := os.WriteFile(foreign, []byte("operator"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := commandRequest(e, "closed", "clean", 2)
	first := e.handle(context.Background(), r)
	fixtureCall(t, e, r, "cleanup_pending")
	if err := e.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, e.handle(context.Background(), r)) {
		t.Fatal("closed replay changed its original response")
	}
	if _, err := os.Stat(filepath.Dir(foreign)); err != nil {
		t.Fatalf("closed replay performed cleanup: %v", err)
	}
}

// TestStrictJSONRejectsCaseAliases rejects case-folded duplicates and standalone aliases at every structured nesting level.
func TestStrictJSONRejectsCaseAliases(t *testing.T) {
	for _, raw := range []string{
		`{"sequence":99,"Sequence":1}`, `{"Sequence":1}`, `{"ſequence":1}`,
		`{"owner":{"sandbox_id":"one","Sandbox_ID":"two"}}`,
		`{"start":{"argv":["/bin/true"],"Argv":["/bin/false"]}}`,
		`{"start":{"env_set":[{"name":"key","Name":"other","value":"x"}]}}`,
	} {
		var r request
		if err := decodeStrict([]byte(raw), &r); err == nil {
			t.Fatalf("noncanonical field accepted: %s", raw)
		}
	}
}
