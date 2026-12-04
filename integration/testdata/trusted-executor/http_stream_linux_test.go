//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// streamHTTPControl sends an authenticated, owner-scoped operation through the selected real TCP transport.
func streamHTTPControl(t *testing.T, ctx context.Context, client *http.Client, url, token string, r request, code string) response {
	t.Helper()
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/v1/control", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	reply, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(reply.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || reply.StatusCode != http.StatusOK {
		t.Fatalf("control status/size: %s %d %v", reply.Status, len(raw), err)
	}
	var result response
	if err := json.Unmarshal(raw, &result); err != nil || result.Code != code || result.Owner != r.Owner || result.Sequence != r.Sequence {
		t.Fatalf("control %s response: %v %s", r.Action, err, raw)
	}
	return result
}

// TestHTTPPausedConsumerReattachesAfterBoundedFlood pauses after one confirmed frame, cancels the high-output child and resumes on another connection.
func TestHTTPPausedConsumerReattachesAfterBoundedFlood(t *testing.T) {
	c := fixtureConfig(t)
	c.SpoolLimitBytes = 16 << 10
	e := fixtureExecutor(t, c)
	server := httptest.NewServer(http.HandlerFunc(e.serveHTTP))
	defer server.Close()
	before := &http.Client{Transport: &http.Transport{}}
	after := &http.Client{Transport: &http.Transport{}}
	defer before.CloseIdleConnections()
	defer after.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	call := func(client *http.Client, r request, code string) response {
		return streamHTTPControl(t, ctx, client, server.URL, c.Token, r, code)
	}
	const id = "paused-http-reader"
	call(before, helperStart(t, e, id, "gated_flood", 1), "ok")
	read := commandRequest(e, id, "attach", 0)
	read.Limit = 1
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		page := call(before, read, "ok")
		if len(page.Frames) > 0 {
			f := page.Frames[0]
			if len(page.Frames) != 1 || f.Owner != e.owner || f.CommandID != id || f.Cursor != 1 || f.Sequence != 1 || f.Stream != "stdout" || string(f.Data) != "ready\n" || f.SHA256 != frameDigest(f) || page.NextCursor != 1 {
				t.Fatalf("unexpected initial frame: %+v", page)
			}
			read.After = page.NextCursor
			break
		}
		select {
		case <-poll.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	before.CloseIdleConnections()
	release := commandRequest(e, id, "write_stdin", 2)
	release.Data = []byte{1}
	call(after, release, "ok")
	wait := commandRequest(e, id, "wait", 0)
	for {
		probe := call(after, wait, "ok")
		if probe.Command != nil && !probe.Satisfied && probe.Command.Truncated &&
			probe.Command.Stdout.ObservedBytes == (1<<20)+6 && probe.Command.Stderr.ObservedBytes == 1<<20 {
			break
		}
		select {
		case <-poll.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	cancelCommand := commandRequest(e, id, "cancel", 3)
	delivered := call(after, cancelCommand, "ok")
	replayed := call(after, cancelCommand, "ok")
	if !reflect.DeepEqual(delivered, replayed) {
		t.Fatal("replayed cancellation response changed")
	}
	wait.WaitMS = 10000
	done := call(after, wait, "ok")
	s := done.Command
	if !done.Satisfied || s == nil || s.State != "exited" || s.ExitCode != nil || s.Signal != 9 || !s.CancelDelivered || s.CancelSequence != 3 || !s.Truncated || s.OutputComplete || s.OutputError != "" || !s.Stdout.EOF || !s.Stderr.EOF {
		t.Fatalf("quota/exit result: %+v", done)
	}
	info, err := os.Stat(filepath.Join(c.SpoolRoot, id, "output.jsonl"))
	if err != nil || info.Size() != s.SpoolBytes || info.Size() > c.SpoolLimitBytes {
		t.Fatalf("bounded on-disk spool: %v %+v", err, s)
	}
	if s.Stdout.ObservedBytes != (1<<20)+6 || s.Stderr.ObservedBytes != 1<<20 ||
		s.Stdout.DroppedBytes+s.Stdout.RetainedBytes != s.Stdout.ObservedBytes || s.Stderr.DroppedBytes+s.Stderr.RetainedBytes != s.Stderr.ObservedBytes {
		t.Fatalf("byte conservation: %+v", s)
	}
	seq := map[string]uint64{"stdout": 1}
	retained := map[string]uint64{"stdout": 6}
	pattern := []byte{0, 255, 'a', '\n'}
	for {
		page := call(after, read, "ok")
		for _, f := range page.Frames {
			if f.Owner != e.owner || f.CommandID != id || (f.Stream != "stdout" && f.Stream != "stderr") || f.Cursor != read.After+1 || f.Sequence != seq[f.Stream]+1 || f.SHA256 != frameDigest(f) {
				t.Fatalf("changed resume frame: %+v", f)
			}
			offset := retained[f.Stream]
			if f.Stream == "stdout" {
				offset -= 6
			}
			for i, b := range f.Data {
				if b != pattern[(offset+uint64(i))%4] {
					t.Fatalf("retained %s byte differs at offset %d", f.Stream, offset+uint64(i))
				}
			}
			read.After = f.Cursor
			seq[f.Stream] = f.Sequence
			retained[f.Stream] += uint64(len(f.Data))
		}
		if len(page.Frames) > 1 || (page.HasMore && len(page.Frames) == 0) || page.NextCursor != read.After {
			t.Fatal("resume cursor/page drift")
		}
		if !page.HasMore {
			break
		}
	}
	if read.After != s.FinalCursor || retained["stdout"] != s.Stdout.RetainedBytes || retained["stderr"] != s.Stderr.RetainedBytes {
		t.Fatal("retained cursor or byte count differs")
	}
	read.After++
	if gap := call(after, read, "resume_gap"); gap.Command == nil || !gap.Command.Truncated {
		t.Fatal("missing retained-range gap")
	}
	call(after, commandRequest(e, id, "clean", 4), "ok")
	if _, err := os.Stat(filepath.Join(c.SpoolRoot, id)); !os.IsNotExist(err) {
		t.Fatalf("command spool remained after clean: %v", err)
	}
}
