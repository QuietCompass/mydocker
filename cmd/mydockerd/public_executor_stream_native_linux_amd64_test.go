//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/slim"
	"mydocker/internal/strictjson"
)

const publicStreamCommand = "paused-reader"

type publicStreamCount struct {
	Observed uint64 `json:"observed_bytes"`
	Retained uint64 `json:"retained_bytes"`
	Dropped  uint64 `json:"dropped_bytes"`
	EOF      bool   `json:"eof"`
}
type publicStreamSnapshot struct {
	DeadlineMS      int               `json:"deadline_ms"`
	DeadlineState   string            `json:"deadline_state"`
	DeadlineError   string            `json:"deadline_error"`
	PTY             publicStreamCount `json:"pty"`
	IOMode          string            `json:"io_mode"`
	Background      bool              `json:"background"`
	Rows            uint16            `json:"rows"`
	Columns         uint16            `json:"columns"`
	InputLost       uint64            `json:"input_lost_bytes"`
	ID              string            `json:"command_id"`
	State           string            `json:"state"`
	Exit            *int              `json:"exit_code"`
	Signal          int               `json:"signal"`
	Stdout          publicStreamCount `json:"stdout"`
	Stderr          publicStreamCount `json:"stderr"`
	Spool           int64             `json:"spool_bytes"`
	Final           uint64            `json:"final_cursor"`
	Complete        bool              `json:"output_complete"`
	Truncated       bool              `json:"truncated"`
	OutputError     string            `json:"output_error"`
	Digest          string            `json:"raw_sha256"`
	CancelDelivered bool              `json:"cancel_delivered"`
	CancelSequence  uint64            `json:"cancel_sequence"`
	InputWritten    uint64            `json:"input_written_bytes"`
}

type publicStreamFrame struct {
	Owner    publicExecutorOwner `json:"owner"`
	Command  string              `json:"command_id"`
	Cursor   uint64              `json:"cursor"`
	Stream   string              `json:"stream"`
	Sequence uint64              `json:"sequence"`
	Data     []byte              `json:"data"`
	Digest   string              `json:"sha256"`
}

type publicStreamReply struct {
	Version   int                    `json:"schema_version"`
	Owner     publicExecutorOwner    `json:"owner"`
	Sequence  uint64                 `json:"sequence"`
	Code      string                 `json:"code"`
	Command   publicStreamSnapshot   `json:"command"`
	Commands  []publicStreamSnapshot `json:"commands"`
	Frames    []publicStreamFrame    `json:"frames"`
	Cursor    uint64                 `json:"next_cursor"`
	More      bool                   `json:"has_more"`
	Satisfied bool                   `json:"satisfied"`
}

// TestNativePublicExecutorStream runs the bounded producer only inside the explicit dedicated public OCI guest.
func TestNativePublicExecutorStream(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "stream" {
		t.Skip("dedicated public stream guest disabled")
	}
	runNativePublicExecutor(t, nil, "stream")
}

// publicStreamPage binds every recovered byte to the actual source frame and original per-stream sequence.
func publicStreamPage(f publicStreamFrame, owner publicExecutorOwner, command string, cursor, sequence, offset uint64) error {
	if f.Owner != owner || f.Command != command || f.Cursor != cursor || f.Sequence != sequence || len(f.Data) == 0 || (f.Stream != "stdout" && f.Stream != "stderr") {
		return errors.New("unexpected retained frame identity")
	}
	digest := f.Digest
	f.Digest = ""
	data, err := json.Marshal(f)
	if err != nil || publicIOHash(data) != digest {
		return errors.New("retained frame checksum differs")
	}
	if cursor == 1 {
		if f.Stream != "stdout" || sequence != 1 || offset != 0 || string(f.Data) != "ready\n" {
			return errors.New("unexpected first output")
		}
		return nil
	}
	if f.Stream == "stdout" {
		if offset < 6 {
			return errors.New("missing stdout readiness prefix")
		}
		offset -= 6
	}
	pattern := []byte{0, 255, 'a', '\n'}
	for i, b := range f.Data {
		if b != pattern[(offset+uint64(i))%4] {
			return errors.New("retained payload differs")
		}
	}
	return nil
}

// checkPublicStreamTerminal requires the fixed output, real command cancellation and per-stream byte conservation.
func checkPublicStreamTerminal(s publicStreamSnapshot, command string, cancelSequence uint64) error {
	if s.ID != command || s.State != "exited" {
		return errors.New("command identity or exited state differs")
	}
	if s.Signal != 9 || s.Exit != nil {
		return fmt.Errorf("command terminal requires SIGKILL: signal=%d exit_code_present=%t", s.Signal, s.Exit != nil)
	}
	if !s.CancelDelivered || s.CancelSequence != cancelSequence {
		return fmt.Errorf("command cancel delivered=%t sequence=%d, expected sequence=%d", s.CancelDelivered, s.CancelSequence, cancelSequence)
	}
	if !s.Truncated || s.Complete || s.OutputError != "" {
		return fmt.Errorf("command output truncated=%t complete=%t error_present=%t", s.Truncated, s.Complete, s.OutputError != "")
	}
	if s.Final < 2 || s.Final > publicStreamLimit || s.Spool <= 0 || s.Spool > publicStreamLimit || len(s.Digest) != 64 {
		return fmt.Errorf("command retained cursor=%d spool_bytes=%d digest_length=%d", s.Final, s.Spool, len(s.Digest))
	}
	if s.InputWritten != 1 {
		return fmt.Errorf("command input written=%d, expected 1", s.InputWritten)
	}
	if s.Stdout.Observed != 1<<20+6 || s.Stderr.Observed != 1<<20 || s.Stdout.Dropped+s.Stderr.Dropped == 0 {
		return errors.New("literal produced or truncated byte totals differ")
	}
	for _, c := range []publicStreamCount{s.Stdout, s.Stderr} {
		if !c.EOF || c.Retained > c.Observed || c.Dropped != c.Observed-c.Retained {
			return errors.New("output accounting or EOF differs")
		}
	}
	return nil
}

// verifyPublicCommandStream joins the application endpoint to the Running kernel-owned receipts before sending the fixed command.
func verifyPublicCommandStream(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, client *slim.StorageActorClient, receipts []ownership.Receipt, token, boot string) {
	t.Helper()
	data, err := publicIORead(executorEvidence+"/application-ready.json", 16<<10)
	var ready publicExecutorReady
	if err != nil || verifyPublicExecutorReady(data) != nil || strictjson.Decode(data, &ready) != nil {
		t.Fatal("original application discovery unavailable", err)
	}
	var root string
	for _, r := range receipts {
		if r.Kind == ownership.KindInitProcess && r.Validate() == nil && r.Owner.Target.Kind == "container" && r.Owner.Target.ID == "smoke-container" {
			root = filepath.Join(h.config.runtimeRoot, "owners", r.Owner.Token, "application-spool", publicExecutorSpoolChild)
		}
	}
	if root == "" {
		t.Fatal("original Attempt spool owner missing")
	}
	snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, boot, "stream", 1, func(ns *isolation.NamespaceHandle) {
		observePublicStream(t, ctx, ns, ready, token, root, publicStreamCommand, "stream", 0, nil)
	})
}

// retainPublicCommandFailure preserves the single response already read by the guest
// client. Only complete, bounded bodies without its bearer credential are eligible.
func retainPublicCommandFailure(t *testing.T, dir, token string, raw []byte) bool {
	t.Helper()
	if len(raw) == 0 || len(raw) > publicApplicationResponseLimit || token == "" || bytes.Contains(raw, []byte(token)) {
		return false
	}
	writeRootfulM5WorkspaceBytes(t, filepath.Join(dir, "command-failure-response.body"), raw)
	return true
}

// callPublicExecutorCommand checks the original owner and sequence on a fresh
// connection. A mismatched reply is retained for diagnosis before the test stops.
func callPublicExecutorCommand(t *testing.T, ctx context.Context, ns *isolation.NamespaceHandle, ready publicExecutorReady, token, command, action string, sequence uint64, fields map[string]any, code string) (publicStreamReply, []byte) {
	t.Helper()
	return exchangePublicExecutorCommand(t, ctx, ns, ready, token, command, action, sequence, fields, code, false)
}

// exchangePublicExecutorCommand authenticates an original response and checks request coordinates.
// Only the paused-reader fixture requests room for one encoded output frame in addition to its envelope.
func exchangePublicExecutorCommand(t *testing.T, ctx context.Context, ns *isolation.NamespaceHandle, ready publicExecutorReady, token, command, action string, sequence uint64, fields map[string]any, code string, singleStreamFrame bool) (publicStreamReply, []byte) {
	t.Helper()
	r := map[string]any{"schema_version": 2, "owner": ready.Owner, "command_id": command, "action": action, "sequence": sequence}
	for k, v := range fields {
		r[k] = v
	}
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := requestExecutorApplication(ctx, ns, ready, token, body, singleStreamFrame)
	var reply publicStreamReply
	decodeErr := json.Unmarshal(raw, &reply)
	if err != nil || decodeErr != nil || reply.Code != code || reply.Version != 2 || reply.Sequence != sequence || reply.Owner != ready.Owner {
		kept := retainPublicCommandFailure(t, executorEvidence, token, raw)
		t.Fatalf("application %s command=%q sequence=%d expected=%q response_bytes=%d body_retained=%t transport=%v decode=%v", action, command, sequence, code, len(raw), kept, err, decodeErr)
	}
	return reply, raw
}

// TestPublicCommandFailureRetainsOriginalBody verifies that material beyond the former
// log prefix survives byte-for-byte and that missing, oversized or credential-bearing bodies stay out of evidence.
func TestPublicCommandFailureRetainsOriginalBody(t *testing.T) {
	const token = "fixture-private-bearer"
	raw := []byte(`{"padding":"` + string(bytes.Repeat([]byte{'p'}, 600)) + `","code":"cancel_pending","command":{"cancel_error":"original diagnostic"}}` + "\n")
	dir := t.TempDir()
	if !retainPublicCommandFailure(t, dir, token, raw) {
		t.Fatal("complete non-secret response was discarded")
	}
	original, err := os.ReadFile(filepath.Join(dir, "command-failure-response.body"))
	if err != nil || !bytes.Equal(original, raw) || !json.Valid(original) {
		t.Fatal("original response bytes changed", err)
	}
	for _, unavailable := range [][]byte{nil, bytes.Repeat([]byte{'x'}, publicApplicationResponseLimit+1), []byte("response echoed " + token)} {
		dir := t.TempDir()
		if retainPublicCommandFailure(t, dir, token, unavailable) {
			t.Fatal("ineligible response archived")
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 0 {
			t.Fatal("ineligible material left an evidence file", err)
		}
	}
}

// observePublicStream pauses after one frame, closes each connection, and checks the real spool and exact replay on independent connections.
func observePublicStream(t *testing.T, ctx context.Context, ns *isolation.NamespaceHandle, ready publicExecutorReady, token, root, command, label string, sequenceBase uint64, paused func(publicStreamSnapshot)) publicStreamSnapshot {
	t.Helper()
	evidence := map[string]any{"owner": ready.Owner}
	observations := publicStreamResponses{Owner: ready.Owner, Command: command, Samples: map[string]publicStreamSample{}}
	defer func() {
		writeRootfulM5WorkspaceJSON(t, filepath.Join(executorEvidence, label+"-responses.json"), observations)
	}()
	call := func(action string, sequence uint64, fields map[string]any, code string) (publicStreamReply, []byte) {
		if sequence != 0 {
			sequence += sequenceBase
		}
		singleStreamFrame := action == "attach" && code == "ok" && fields["limit"] == 1
		reply, raw := exchangePublicExecutorCommand(t, ctx, ns, ready, token, command, action, sequence, fields, code, singleStreamFrame)
		// A gone acknowledgement omits the command snapshot. Its request and response are already in the proof.
		if reply.Code != "gone" && !(singleStreamFrame && len(raw) > publicApplicationResponseLimit) {
			if err := observations.retain(token, action, sequence, raw); err != nil {
				t.Fatal(err)
			}
		}
		return reply, raw
	}

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	pause := func() {
		t.Helper()
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
	_, start := call("start", 1, map[string]any{"start": map[string]any{"argv": []string{"/bin/trusted-executor", "-fixture-stream-burst"}, "working_directory": "/", "env_set": []any{}, "env_unset": []string{}, "output_limit_bytes": publicStreamLimit, "io_mode": "pipe", "background": true}}, "ok")
	evidence["start"] = json.RawMessage(start)
	var frames []publicStreamFrame
	seq := map[string]uint64{}
	retained := map[string]uint64{}
	add := func(f publicStreamFrame) {
		t.Helper()
		if err := publicStreamPage(f, ready.Owner, command, uint64(len(frames))+1, seq[f.Stream]+1, retained[f.Stream]); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, f)
		seq[f.Stream]++
		retained[f.Stream] += uint64(len(f.Data))
	}
	for len(frames) == 0 {
		page, _ := call("attach", 0, map[string]any{"limit": 1}, "ok")
		if len(page.Frames) > 1 || page.Cursor != uint64(len(page.Frames)) || page.More {
			t.Fatal("unexpected pre-release page")
		}
		if len(page.Frames) == 1 {
			add(page.Frames[0])
		} else {
			pause()
		}
	}
	_, release := call("write_stdin", 2, map[string]any{"data": []byte{1}}, "ok")
	evidence["release"] = json.RawMessage(release)
	for {
		p, raw := call("wait", 0, nil, "ok")
		if p.Command.State != "running" || p.Satisfied {
			t.Fatal("producer stopped before cancellation")
		}
		if p.Command.Truncated && p.Command.Stdout.Observed == 1<<20+6 && p.Command.Stderr.Observed == 1<<20 {
			evidence["paused"] = json.RawMessage(raw)
			if paused != nil {
				paused(p.Command)
			}
			break
		}
		pause()
	}
	_, cancel := call("cancel", 3, nil, "ok")
	_, repeat := call("cancel", 3, nil, "ok")
	if !bytes.Equal(cancel, repeat) {
		t.Fatal("cancel replay changed")
	}
	evidence["cancel"] = json.RawMessage(cancel)
	evidence["cancel_replayed"] = json.RawMessage(repeat)
	var terminal publicStreamSnapshot
	for {
		p, raw := call("wait", 0, map[string]any{"wait_ms": 1000}, "ok")
		if p.Satisfied {
			terminal = p.Command
			evidence["terminal"] = json.RawMessage(raw)
			break
		}
		if p.Command.State != "running" {
			t.Fatal("no original terminal state")
		}
		pause()
	}
	if err := checkPublicStreamTerminal(terminal, command, sequenceBase+3); err != nil {
		t.Fatal(err)
	}
	for uint64(len(frames)) < terminal.Final {
		p, _ := call("attach", 0, map[string]any{"after": len(frames), "limit": 1}, "ok")
		if len(p.Frames) != 1 || p.Cursor != uint64(len(frames))+1 || p.More != (p.Cursor < terminal.Final) {
			t.Fatal("resume cursor changed")
		}
		add(p.Frames[0])
	}
	gap, gapRaw := call("attach", 0, map[string]any{"after": terminal.Final + 1, "limit": 1}, "resume_gap")
	if !gap.Command.Truncated || retained["stdout"] != terminal.Stdout.Retained || retained["stderr"] != terminal.Stderr.Retained {
		t.Fatal("retained prefix or gap classification differs")
	}
	evidence["gap"] = json.RawMessage(gapRaw)
	evidence["frames"] = frames
	fd, err := unix.Openat2(unix.AT_FDCWD, root, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(fd), "original-stream-command-directory")
	defer func() {
		if err := parent.Close(); err != nil {
			t.Error(err)
		}
	}()
	fd, err = unix.Openat2(int(parent.Fd()), command+"/output.jsonl", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "original-stream-output")
	st, statErr := f.Stat()
	raw, readErr := io.ReadAll(io.LimitReader(f, publicStreamLimit+1))
	if err := errors.Join(statErr, readErr, f.Close()); err != nil || !st.Mode().IsRegular() || st.Size() != terminal.Spool || int64(len(raw)) != terminal.Spool || publicIOHash(raw) != terminal.Digest {
		t.Fatal("actual on-disk stream bytes differ", err)
	}
	var pageBytes bytes.Buffer
	for _, f := range frames {
		if err := json.NewEncoder(&pageBytes).Encode(f); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(raw, pageBytes.Bytes()) {
		t.Fatal("resumed pages differ from original encoded spool")
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+label+"-output.jsonl", raw)
	cleaned, cleanRaw := call("clean", 4, nil, "ok")
	if cleaned.Command.State != "cleaned" {
		t.Fatal("command did not clean")
	}
	evidence["clean"] = json.RawMessage(cleanRaw)
	var identity unix.Stat_t
	if err := unix.Fstatat(int(parent.Fd()), command, &identity, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		t.Fatal("command directory remains on original spool", err)
	}
	_, gone := call("attach", 0, map[string]any{"limit": 1}, "gone")
	evidence["gone"] = json.RawMessage(gone)
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-proof.json", evidence)
	return cleaned.Command
}

// TestPublicStreamEvidence rejects a changed first frame, mismatched byte conservation, or a fabricated clean exit.
func TestPublicStreamEvidence(t *testing.T) {
	owner := publicExecutorOwner{"sandbox", "attempt", "incarnation"}
	frame := publicStreamFrame{Owner: owner, Command: publicStreamCommand, Cursor: 1, Stream: "stdout", Sequence: 1, Data: []byte("ready\n")}
	raw, _ := json.Marshal(frame)
	frame.Digest = publicIOHash(raw)
	if err := publicStreamPage(frame, owner, publicStreamCommand, 1, 1, 0); err != nil {
		t.Fatal(err)
	}
	changed := frame
	changed.Data = []byte("later")
	if publicStreamPage(changed, owner, publicStreamCommand, 1, 1, 0) == nil || publicStreamPage(frame, owner, publicStreamCommand, 2, 1, 0) == nil {
		t.Fatal("changed frame accepted")
	}
	s := publicStreamSnapshot{ID: publicStreamCommand, State: "exited", Signal: 9, CancelDelivered: true, CancelSequence: 3, Truncated: true, Final: 2, Spool: 2000, InputWritten: 1, Digest: publicIOHash(raw),
		Stdout: publicStreamCount{1<<20 + 6, 6, 1 << 20, true}, Stderr: publicStreamCount{1 << 20, 1, 1<<20 - 1, true}}
	if err := checkPublicStreamTerminal(s, publicStreamCommand, 3); err != nil {
		t.Fatal(err)
	}
	for _, modified := range []func(*publicStreamSnapshot){func(a *publicStreamSnapshot) { a.Stderr.Dropped-- }, func(a *publicStreamSnapshot) { a.Stdout.EOF = false }, func(a *publicStreamSnapshot) { a.CancelDelivered = false }, func(a *publicStreamSnapshot) { code := 0; a.Exit = &code }} {
		copy := s
		modified(&copy)
		if reflect.DeepEqual(copy, s) || checkPublicStreamTerminal(copy, publicStreamCommand, 3) == nil {
			t.Fatal("invalid terminal evidence accepted")
		}
	}
}
