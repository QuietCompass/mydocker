//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/slim"
	"mydocker/internal/strictjson"
)

const publicCommandDeadlineMaxMS = 60000

// TestNativePublicExecutorCommandDeadline exercises two fixed pipe commands
// in one disposable OCI Attempt, independently of the Attempt wall-time role.
func TestNativePublicExecutorCommandDeadline(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "command-deadline" {
		t.Skip("dedicated public command deadline guest disabled")
	}
	runNativePublicExecutor(t, nil, "command-deadline")
}

// verifyPublicCommandDeadline pins the same live public E, original owner and
// Sandbox before and after the expiring command and a naturally exiting child.
func verifyPublicCommandDeadline(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, client *slim.StorageActorClient, receipts []ownership.Receipt, token, boot string) {
	t.Helper()
	raw, err := publicIORead(executorEvidence+"/application-ready.json", 16<<10)
	var ready publicExecutorReady
	if err != nil || verifyPublicExecutorReady(raw) != nil || strictjson.Decode(raw, &ready) != nil {
		t.Fatal("original command deadline application discovery unavailable", err)
	}
	before := snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, boot, "command-deadline-before", 1, func(ns *isolation.NamespaceHandle) {
		exercisePublicCommandDeadline(t, ctx, ns, ready, token)
	})
	after := snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, boot, "command-deadline-after", 1, nil)
	if before.Application.MaxCommandDeadlineMS != publicCommandDeadlineMaxMS || !samePublicExecutorIncarnation(before, after) {
		t.Fatal("the live Attempt or its reference application changed after command deadline")
	}
}

// exercisePublicCommandDeadline preserves exact original responses for the
// timer, Start replay and an independent natural Wait on the same application.
func exercisePublicCommandDeadline(t *testing.T, ctx context.Context, ns *isolation.NamespaceHandle, ready publicExecutorReady, token string) {
	t.Helper()
	evidence := map[string]json.RawMessage{}
	defer func() { writeRootfulM5WorkspaceJSON(t, executorEvidence+"/command-deadline-commands.json", evidence) }()
	call := func(key, command, action string, seq uint64, fields map[string]any, code string) publicStreamReply {
		t.Helper()
		r, raw := callPublicExecutorCommand(t, ctx, ns, ready, token, command, action, seq, fields, code)
		evidence[key] = bytes.Clone(raw)
		return r
	}
	start := func(id string, seq uint64, ms int) {
		t.Helper()
		spec := map[string]any{"argv": []string{"/bin/trusted-executor", "-fixture-interactive-background"}, "working_directory": "/", "env_set": []any{}, "env_unset": []string{}, "output_limit_bytes": publicStreamLimit, "io_mode": "pipe", "background": false, "deadline_ms": ms}
		fields := map[string]any{"start": spec}
		r := call(id+"-start", id, "start", seq, fields, "ok")
		call(id+"-start-replay", id, "start", seq, fields, "ok")
		if r.Command.ID != id || r.Command.State != "running" || r.Command.DeadlineState != "armed" || r.Command.DeadlineMS != ms || !bytes.Equal(evidence[id+"-start"], evidence[id+"-start-replay"]) {
			t.Fatal("command deadline admission or exact replay differs", id)
		}
	}
	wait := func(id string) publicStreamSnapshot {
		t.Helper()
		for {
			r := call(id+"-wait", id, "wait", 0, map[string]any{"wait_ms": 500}, "ok")
			if r.Satisfied {
				if r.Command.ID != id || r.Command.State != "exited" || r.Command.IOMode != "pipe" || !r.Command.Complete || r.Command.Truncated || !r.Command.Stdout.EOF || !r.Command.Stderr.EOF || r.Command.OutputError != "" || r.Command.CancelSequence != 0 || r.Command.CancelDelivered || r.Command.DeadlineError != "" {
					t.Fatal("incomplete command deadline terminal observation", r.Command)
				}
				return r.Command
			}
			if ctx.Err() != nil || r.Command.State != "running" {
				t.Fatal("deadline command could not be observed", id, ctx.Err())
			}
		}
	}
	start("timed", 1, 5000)
	expired := wait("timed")
	if expired.DeadlineMS != 5000 || expired.DeadlineState != "expired_delivered" || expired.Exit != nil || expired.Signal != 9 {
		t.Fatal("deadline cancellation acknowledgement and original signal differ", expired)
	}
	start("natural", 2, publicCommandDeadlineMaxMS)
	call("natural-write", "natural", "write_stdin", 3, map[string]any{"data": []byte{42}}, "ok")
	call("natural-close", "natural", "close_stdin", 4, nil, "ok")
	natural := wait("natural")
	if natural.DeadlineMS != publicCommandDeadlineMaxMS || natural.DeadlineState != "terminal_observed" || natural.Exit == nil || *natural.Exit != 37 || natural.Signal != 0 || natural.InputWritten != 1 {
		t.Fatal("natural child outcome or timer retirement differs", natural)
	}
	for _, id := range []string{"timed", "natural"} {
		r := call(id+"-output", id, "attach", 0, map[string]any{"limit": 32}, "ok")
		payload, err := publicInteractiveBytes(r, ready.Owner, id, "stdout")
		want := "BACKGROUND\n"
		if id == "natural" {
			want += "INPUT=42\n"
		}
		if err != nil || string(payload) != want {
			t.Fatal("original child output differs", id, err)
		}
	}
	call("timed-clean", "timed", "clean", 5, nil, "ok")
	call("natural-clean", "natural", "clean", 6, nil, "ok")
}
