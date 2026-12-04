//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"
)

// publicStreamSample preserves the client's original response bytes, including whitespace, alongside its request coordinates.
type publicStreamSample struct {
	Action   string `json:"action"`
	Sequence uint64 `json:"sequence"`
	Bytes    int    `json:"bytes"`
	SHA256   string `json:"sha256"`
	Body     []byte `json:"body_base64"`
}

// publicStreamResponses retains four bounded slots per fixed command, independent of the number of polls.
type publicStreamResponses struct {
	Owner   publicExecutorOwner           `json:"owner"`
	Command string                        `json:"command_id"`
	Samples map[string]publicStreamSample `json:"samples"`
}

// retain records the already-read authenticated response for this command. It never sends a request,
// stores headers, or advances a cursor; a rejected response cannot replace a previously checked sample.
func (r *publicStreamResponses) retain(token, action string, sequence uint64, raw []byte) error {
	if token == "" || len(raw) == 0 || len(raw) > publicApplicationResponseLimit || bytes.Contains(raw, []byte(token)) {
		return errors.New("command evidence body is ineligible")
	}
	var reply publicStreamReply
	if json.Unmarshal(raw, &reply) != nil || reply.Version != 2 || reply.Owner != r.Owner || reply.Command.ID != r.Command || reply.Sequence != sequence {
		return errors.New("command evidence does not match original owner, command and sequence")
	}
	sample := publicStreamSample{Action: action, Sequence: sequence, Bytes: len(raw), SHA256: publicIOHash(raw), Body: bytes.Clone(raw)}
	switch action {
	case "cancel":
		if _, ok := r.Samples["cancel"]; ok {
			r.Samples["cancel_replayed"] = sample
		} else {
			r.Samples["cancel"] = sample
		}
	case "wait":
		r.Samples["last_wait"] = sample
	}
	r.Samples["last_response"] = sample
	return nil
}

// TestPublicStreamResponseEvidence checks byte-exact cancel and replay, the most recent wait/response,
// and rejects foreign, oversized and credential-bearing inputs without discarding the prior observation.
func TestPublicStreamResponseEvidence(t *testing.T) {
	const token = "private-bearer"
	owner := publicExecutorOwner{"sandbox", "attempt", "incarnation"}
	e := publicStreamResponses{Owner: owner, Command: "paused-reader", Samples: map[string]publicStreamSample{}}
	reply := publicStreamReply{Version: 2, Owner: owner, Code: "ok", Command: publicStreamSnapshot{ID: e.Command, State: "running"}, Sequence: 3}
	encode := func() []byte {
		raw, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	cancel := encode()
	if err := e.retain(token, "cancel", 3, cancel); err != nil {
		t.Fatal(err)
	}
	if err := e.retain(token, "cancel", 3, cancel); err != nil {
		t.Fatal(err)
	}
	reply.Sequence = 0
	if err := e.retain(token, "wait", 0, encode()); err != nil {
		t.Fatal(err)
	}
	reply.Command.State = "exited"
	reply.Command.Signal = 15
	reply.Satisfied = true
	terminal := encode()
	if err := e.retain(token, "wait", 0, terminal); err != nil {
		t.Fatal(err)
	}
	raw := bytes.Clone(terminal)
	for _, input := range [][]byte{nil, append(bytes.Clone(raw), []byte(token)...), bytes.Repeat([]byte{'x'}, publicApplicationResponseLimit+1), bytes.ReplaceAll(raw, []byte("sandbox"), []byte("other")), bytes.ReplaceAll(raw, []byte(e.Command), []byte("foreign")), cancel} {
		if e.retain(token, "wait", 0, input) == nil {
			t.Fatal("invalid response accepted")
		}
	}
	if len(e.Samples) != 4 {
		t.Fatal("unexpected observation inventory")
	}
	for key, want := range map[string][]byte{"cancel": cancel, "cancel_replayed": cancel, "last_wait": terminal, "last_response": terminal} {
		s := e.Samples[key]
		if s.Bytes != len(want) || s.SHA256 != publicIOHash(want) || !bytes.Equal(s.Body, want) {
			t.Fatal("raw sample changed", key)
		}
	}
}

// readPublicApplicationResponse bounds ordinary control, discovery and errors at 16 KiB. An explicitly
// requested single successful stream page may additionally carry one original encoded spool frame.
func readPublicApplicationResponse(reader io.Reader, singleStreamFrame bool) ([]byte, error) {
	limit := publicApplicationResponseLimit
	if singleStreamFrame {
		limit += publicStreamLimit
	}
	raw, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, errors.Join(err, errors.New("unreadable or oversized application reply"))
	}
	if len(raw) <= publicApplicationResponseLimit {
		return raw, nil
	}
	var page struct {
		Code   string            `json:"code"`
		Frames []json.RawMessage `json:"frames"`
	}
	if json.Unmarshal(raw, &page) != nil || page.Code != "ok" || len(page.Frames) != 1 {
		return nil, errors.New("oversized response is not one successful stream page")
	}
	// The encoded spool charges its trailing newline; the HTTP response surrounds the frame with its own JSON.
	frame := len(page.Frames[0])
	if frame+1 > publicStreamLimit || len(raw)-frame > publicApplicationResponseLimit {
		return nil, errors.New("stream frame or response metadata exceeds its separate budget")
	}
	return raw, nil
}

// TestPublicStreamSingleFrameResponseBounds recreates the R5 encoded second-frame length with dummy bytes,
// tests each bound independently, and requires an explicit successful single-page request for the larger reply.
func TestPublicStreamSingleFrameResponseBounds(t *testing.T) {
	makePage := func(code string, frameSize, metadataSize, frames int) []byte {
		frame := json.RawMessage(append(append([]byte{'"'}, bytes.Repeat([]byte{'x'}, frameSize-2)...), '"'))
		items := make([]json.RawMessage, frames)
		for i := range items {
			items[i] = frame
		}
		page := map[string]any{"code": code, "metadata": string(bytes.Repeat([]byte{'m'}, metadataSize)), "frames": items}
		raw, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	original := makePage("ok", 16083, 800, 1)
	read := func(raw []byte, extra, want bool) {
		t.Helper()
		got, err := readPublicApplicationResponse(bytes.NewReader(raw), extra)
		if (err == nil) != want || (want && !bytes.Equal(raw, got)) || (!want && got != nil) {
			t.Fatalf("read %d bytes extra=%t err=%v", len(raw), extra, err)
		}
	}
	read(original, true, true)
	read(original, false, false)
	read(makePage("resume_gap", 16083, 800, 1), true, false)
	read(makePage("ok", 8200, 128, 2), true, false)
	read(makePage("ok", publicStreamLimit, 500, 1), true, false)
	read(makePage("ok", 2, publicApplicationResponseLimit, 1), true, false)
	read(bytes.Repeat([]byte{'x'}, publicApplicationResponseLimit+publicStreamLimit+1), true, false)
	read(bytes.Repeat([]byte{'x'}, publicApplicationResponseLimit), false, true)
}
