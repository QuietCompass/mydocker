//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	"mydocker/internal/strictjson"
)

// TestNativePublicExecutorInteractive runs two fixed children of a single
// external application and checks its subsequent shutdown, Wait and retirement.
func TestNativePublicExecutorInteractive(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "interactive" {
		t.Skip("dedicated public interactive guest disabled")
	}
	runNativePublicExecutor(t, nil, "interactive")
}

// verifyPublicInteractive binds both commands to the Running Attempt, original
// application owner and the same retained Sandbox network namespace.
func verifyPublicInteractive(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, client *slim.StorageActorClient, receipts []ownership.Receipt, token, boot string) {
	t.Helper()
	raw, err := publicIORead(executorEvidence+"/application-ready.json", 16<<10)
	var ready publicExecutorReady
	if err != nil || verifyPublicExecutorReady(raw) != nil || strictjson.Decode(raw, &ready) != nil {
		t.Fatal("original interactive application discovery unavailable", err)
	}
	snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, boot, "interactive", 2, func(ns *isolation.NamespaceHandle) {
		exercisePublicInteractive(t, ctx, ns, ready, token)
	})
}

// publicInteractiveBytes authenticates every retained frame for a single small
// stream, requiring contiguous cursors, exact byte digests and a complete page.
func publicInteractiveBytes(reply publicStreamReply, owner publicExecutorOwner, command, stream string) ([]byte, error) {
	if reply.More || reply.Cursor != uint64(len(reply.Frames)) {
		return nil, errors.New("incomplete fixed interactive output page")
	}
	var data []byte
	for i, f := range reply.Frames {
		if f.Owner != owner || f.Command != command || f.Stream != stream || f.Sequence != uint64(i+1) || f.Cursor != f.Sequence || len(f.Data) == 0 {
			return nil, errors.New("interactive frame identity or sequence differs")
		}
		digest := f.Digest
		f.Digest = ""
		raw, err := json.Marshal(f)
		if err != nil || digest != publicIOHash(raw) {
			return nil, errors.New("interactive frame byte digest differs")
		}
		data = append(data, f.Data...)
	}
	return data, nil
}

// exercisePublicInteractive uses independent HTTP connections and preserves
// the original mutation replies, terminal snapshot and complete small pages.
// The blocked background pipe remains alive for the subsequent public Stop.
func exercisePublicInteractive(t *testing.T, ctx context.Context, ns *isolation.NamespaceHandle, ready publicExecutorReady, token string) {
	t.Helper()
	evidence := map[string]json.RawMessage{}
	defer func() { writeRootfulM5WorkspaceJSON(t, executorEvidence+"/interactive-commands.json", evidence) }()
	call := func(label, command, action string, sequence uint64, fields map[string]any, code string) publicStreamReply {
		t.Helper()
		reply, raw := callPublicExecutorCommand(t, ctx, ns, ready, token, command, action, sequence, fields, code)
		if label != "" {
			evidence[label] = bytes.Clone(raw)
		}
		return reply
	}
	start := func(id, mode, flag string, bg bool, seq uint64) {
		t.Helper()
		spec := map[string]any{"argv": []string{"/bin/trusted-executor", flag}, "working_directory": "/", "env_set": []any{}, "env_unset": []string{}, "output_limit_bytes": publicStreamLimit, "io_mode": mode, "background": bg}
		if mode == "pty" {
			spec["rows"] = 24
			spec["columns"] = 80
		}
		r := call(id+"-start", id, "start", seq, map[string]any{"start": spec}, "ok")
		if r.Command.ID != id || r.Command.State != "running" || r.Command.IOMode != mode || r.Command.Background != bg || mode == "pty" && (r.Command.Rows != 24 || r.Command.Columns != 80) {
			t.Fatal("interactive start lost mode, state or identity", id)
		}
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	awaitBytes := func(label, id, stream string, want []byte) {
		t.Helper()
		for {
			p, raw := callPublicExecutorCommand(t, ctx, ns, ready, token, id, "attach", 0, map[string]any{"limit": 32}, "ok")
			got, err := publicInteractiveBytes(p, ready.Owner, id, stream)
			if err != nil || !bytes.HasPrefix(want, got) {
				t.Fatalf("%s output differs: %v %x", id, err, got)
			}
			if bytes.Equal(got, want) {
				evidence[label] = bytes.Clone(raw)
				return
			}
			if p.Command.State != "running" {
				t.Fatalf("%s stopped with incomplete output: %s", id, p.Command.State)
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-tick.C:
			}
		}
	}
	start("back", "pipe", "-fixture-interactive-background", true, 1)
	awaitBytes("back-ready", "back", "stdout", []byte("BACKGROUND\n"))
	start("front", "pty", "-fixture-interactive-pty", false, 2)
	awaitBytes("front-ready", "front", "pty", []byte("READY\n"))
	call("back-write", "back", "write_stdin", 3, map[string]any{"data": []byte{42}}, "ok")
	awaitBytes("back-input", "back", "stdout", []byte("BACKGROUND\nINPUT=42\n"))
	resize := map[string]any{"rows": 41, "columns": 93}
	r := call("resize", "front", "resize_pty", 4, resize, "ok")
	call("resize-replayed", "front", "resize_pty", 4, resize, "ok")
	if r.Command.Rows != 41 || r.Command.Columns != 93 || !bytes.Equal(evidence["resize"], evidence["resize-replayed"]) {
		t.Fatal("original resize reply or actual geometry differs")
	}
	call("pty-close-stdin", "front", "close_stdin", 5, nil, "unsupported_mode")
	input := []byte{0, 255, '\n', 'x'}
	call("front-write", "front", "write_stdin", 6, map[string]any{"data": input}, "ok")
	expected := append([]byte("READY\nSIZE=41,93\n"), input...)
	expected = append(expected, 0, 255, 'E')
	awaitBytes("front-output", "front", "pty", expected)
	for {
		r = call("front-wait", "front", "wait", 0, map[string]any{"wait_ms": 1000}, "ok")
		if r.Satisfied {
			break
		}
		if err := ctx.Err(); err != nil {
			t.Fatal(err)
		}
		if r.Command.State != "running" {
			t.Fatal("foreground ended without observed Wait")
		}
	}
	c := r.Command
	if c.ID != "front" || c.State != "exited" || c.Exit == nil || *c.Exit != 23 || c.Signal != 0 || !c.Complete || c.Truncated || c.OutputError != "" || !c.PTY.EOF || c.PTY.Observed != uint64(len(expected)) || c.PTY.Retained != c.PTY.Observed || c.PTY.Dropped != 0 || c.Stdout.Observed != 0 || c.Stderr.Observed != 0 || c.InputWritten != 4 || c.InputLost != 0 || c.Background || c.IOMode != "pty" {
		t.Fatal("foreground terminal or merged stream differs", c)
	}
	back := call("back-before-stop", "back", "wait", 0, nil, "ok")
	if back.Satisfied || back.Command.ID != "back" || back.Command.State != "running" || back.Command.IOMode != "pipe" || !back.Command.Background || back.Command.CancelDelivered || back.Command.InputWritten != 1 {
		t.Fatal("background ended before session shutdown")
	}
}

// verifyPublicInteractiveShutdown binds the public Wait to the original
// init's terminal and the fixed E's verified exit after its close checks.
func verifyPublicInteractiveShutdown(t *testing.T, ctx context.Context, client *slim.StorageActorClient, receipts []ownership.Receipt, outcome v1.Outcome) {
	t.Helper()
	if outcome.ExitCode == nil || *outcome.ExitCode != 0 || outcome.Signal != "" || outcome.WallTime != nil {
		t.Fatal("fixed application shutdown failed", outcome)
	}
	for _, r := range receipts {
		if r.Kind != ownership.KindInitProcess {
			continue
		}
		obs, err := client.ObserveAttempt(ctx, provider.OwnedReceiptRequest{Owner: r.Owner, Receipt: r})
		if err != nil || obs.Validate() != nil || obs.Owner != r.Owner || obs.AttemptID != "smoke-attempt" || obs.State != shim.StateTerminal || obs.Terminal == nil || obs.Terminal.Owner != r.Owner || obs.Terminal.ChildExit == nil || obs.Terminal.ChildExit.ExitCode == nil || *obs.Terminal.ChildExit.ExitCode != 0 || obs.Terminal.ChildExit.Signal != "" {
			t.Fatal("original interactive E terminal missing", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/interactive-shutdown.json", obs)
		return
	}
	t.Fatal("interactive Attempt init receipt absent")
}

// TestPublicInteractiveOutputBindsOriginalFrames rejects a crossed command,
// changed bytes, a gap or a partial page even if the displayed bytes look right.
func TestPublicInteractiveOutputBindsOriginalFrames(t *testing.T) {
	owner := publicExecutorOwner{Sandbox: "smoke-sandbox", Attempt: "smoke-attempt", Incarnation: "test-incarnation"}
	f := publicStreamFrame{Owner: owner, Command: "front", Cursor: 1, Sequence: 1, Stream: "pty", Data: []byte{0, 255, 'x'}}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	f.Digest = publicIOHash(raw)
	for _, test := range []struct {
		name   string
		mutate func(*publicStreamReply)
		valid  bool
	}{
		{"original", func(*publicStreamReply) {}, true},
		{"wrong command", func(r *publicStreamReply) { r.Frames[0].Command = "back" }, false},
		{"wrong owner", func(r *publicStreamReply) { r.Frames[0].Owner.Incarnation = "old" }, false},
		{"digest", func(r *publicStreamReply) { r.Frames[0].Data = []byte("other") }, false},
		{"cursor gap", func(r *publicStreamReply) { r.Frames[0].Cursor++ }, false},
		{"other stream", func(r *publicStreamReply) { r.Frames[0].Stream = "stdout" }, false},
		{"partial", func(r *publicStreamReply) { r.More = true }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := publicStreamReply{Frames: []publicStreamFrame{f}, Cursor: 1}
			test.mutate(&r)
			got, err := publicInteractiveBytes(r, owner, "front", "pty")
			if test.valid != (err == nil) || test.valid && !bytes.Equal(got, f.Data) {
				t.Fatal(got, err)
			}
		})
	}
}
