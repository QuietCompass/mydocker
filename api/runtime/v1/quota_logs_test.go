package v1

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// quotaStatusFixture represents a valid empty retained prefix, without fabricating a terminal proof.
func quotaStatusFixture() QuotaLogCompletionResponse {
	return QuotaLogCompletionResponse{SchemaVersion: 1, ContainerID: "container-a", AttemptID: "attempt-a", Status: QuotaLogStatus{State: QuotaLogUnsealed, PolicyProfile: "encoded-spool-v1", OutputSpoolLimitBytes: 131072, EncodedSpoolBytes: 1024}}
}

// TestQuotaLogFourStates checks zero-output finalization, durable lower bounds and contradictory exactness.
func TestQuotaLogFourStates(t *testing.T) {
	for _, state := range []QuotaLogState{QuotaLogUnsealed, QuotaLogTruncatedUnsealed, QuotaLogFinalComplete, QuotaLogFinalTruncated} {
		r := quotaStatusFixture()
		r.Status.State = state
		switch state {
		case QuotaLogTruncatedUnsealed, QuotaLogFinalTruncated:
			r.Status.Dropped = &QuotaLogDroppedCounts{StderrBytesLowerBound: 3}
		case QuotaLogFinalComplete:
			r.Status.Dropped = &QuotaLogDroppedCounts{CountsExact: true}
		}
		if err := r.Validate(); err != nil {
			t.Fatal(state, err)
		}
		payload, _ := json.Marshal(r)
		var decoded QuotaLogCompletionResponse
		if err := json.Unmarshal(payload, &decoded); err != nil {
			t.Fatal(err)
		}
	}
	for _, mutate := range []func(*QuotaLogCompletionResponse){
		func(r *QuotaLogCompletionResponse) { r.Status.Dropped = &QuotaLogDroppedCounts{} },
		func(r *QuotaLogCompletionResponse) { r.Status.State = QuotaLogFinalComplete },
		func(r *QuotaLogCompletionResponse) {
			r.Status.State = QuotaLogTruncatedUnsealed
			r.Status.Dropped = &QuotaLogDroppedCounts{CountsExact: true, StdoutBytesLowerBound: 1}
		},
		func(r *QuotaLogCompletionResponse) {
			r.Status.Retained.StdoutSequence = math.MaxUint64
			r.Status.Retained.StderrSequence = 1
		},
		func(r *QuotaLogCompletionResponse) { r.Status.EncodedSpoolBytes = 131073 },
		func(r *QuotaLogCompletionResponse) { r.Status.OutputSpoolLimitBytes = 1 },
		func(r *QuotaLogCompletionResponse) { r.Status.PolicyProfile = "payload-only" },
	} {
		r := quotaStatusFixture()
		mutate(&r)
		if r.Validate() == nil {
			t.Fatal("accepted contradictory status", r)
		}
	}
}

// TestQuotaLogStrictJSON rejects missing, null, case-aliased, duplicate and ill-typed observations at every nested level.
func TestQuotaLogStrictJSON(t *testing.T) {
	good, _ := json.Marshal(quotaStatusFixture())
	var object map[string]json.RawMessage
	if err := json.Unmarshal(good, &object); err != nil {
		t.Fatal(err)
	}
	for _, level := range []string{"response", "status", "retained"} {
		var fields map[string]json.RawMessage
		payload := good
		if level != "response" {
			payload = object["status"]
		}
		if level == "retained" {
			var status map[string]json.RawMessage
			_ = json.Unmarshal(payload, &status)
			payload = status["retained"]
		}
		_ = json.Unmarshal(payload, &fields)
		for key := range fields {
			for _, mutation := range []string{"missing", "null", "duplicate", "case"} {
				var top map[string]any
				_ = json.Unmarshal(good, &top)
				node := top
				if level != "response" {
					node = top["status"].(map[string]any)
				}
				if level == "retained" {
					node = node["retained"].(map[string]any)
				}
				switch mutation {
				case "missing":
					delete(node, key)
				case "null":
					node[key] = nil
				case "case":
					node[strings.ToUpper(key)] = node[key]
					delete(node, key)
				}
				bad, _ := json.Marshal(top)
				if mutation == "duplicate" {
					bad = []byte(strings.Replace(string(bad), `"`+key+`":`, `"`+key+`":null,"`+key+`":`, 1))
				}
				var out QuotaLogCompletionResponse
				if json.Unmarshal(bad, &out) == nil {
					t.Fatalf("accepted %s/%s/%s", level, key, mutation)
				}
			}
		}
	}
	for _, bad := range []string{string(good) + "{}", strings.Replace(string(good), `"stdout_bytes":0`, `"stdout_bytes":18446744073709551616`, 1), strings.Replace(string(good), `"stdout_bytes":0`, `"stdout_bytes":false`, 1), strings.Replace(string(good), `"state":"unsealed"`, `"state":"unsealed","dropped":null`, 1), strings.Replace(string(good), `"state":"unsealed"`, `"state":"unsealed","unknown":0`, 1)} {
		var out QuotaLogCompletionResponse
		if json.Unmarshal([]byte(bad), &out) == nil {
			t.Fatal("accepted malformed quota JSON", bad)
		}
	}
}

// TestQuotaLogPagingBindsRetainedSnapshot checks cursor continuation, bounded frames and empty current pages without implying EOF.
func TestQuotaLogPagingBindsRetainedSnapshot(t *testing.T) {
	r := quotaStatusFixture()
	cursor, _ := NewLogCursor(r.ContainerID, r.AttemptID, 1)
	frame := LogFrame{ContainerID: r.ContainerID, AttemptID: r.AttemptID, Stream: "stdout", Cursor: 1, Sequence: 1, Payload: []byte{0, 255}}
	// Derive the actual payload checksum rather than maintaining a hand-coded digest.
	frame.PayloadSHA256 = quotaPayloadDigest(frame.Payload)
	r.Status.Retained = QuotaLogRetained{Cursor: cursor, StdoutSequence: 1, StdoutBytes: 2, EncodedDataBytes: uint64(158 + len(r.ContainerID) + len(r.AttemptID))}
	r.Status.EncodedSpoolBytes += r.Status.Retained.EncodedDataBytes
	page := QuotaLogsResponse{SchemaVersion: 1, ContainerID: r.ContainerID, AttemptID: r.AttemptID, Status: r.Status, Frames: []LogFrame{frame}, NextCursor: cursor}
	request := QuotaLogsRequest{ContainerID: r.ContainerID, AttemptID: r.AttemptID, Limit: 1}
	if err := page.ValidateFor(request); err != nil {
		t.Fatal(err)
	}
	page.Frames = []LogFrame{}
	request.After = cursor
	if err := page.ValidateFor(request); err != nil {
		t.Fatal(err)
	}
	request.After = ""
	if page.ValidateFor(request) == nil {
		t.Fatal("empty page skipped retained data")
	}
	page.Frames = nil
	if page.Validate() == nil {
		t.Fatal("accepted null frames")
	}
}

// quotaPayloadDigest binds binary fixture data with the same public SHA-256 contract as ordinary frames.
func quotaPayloadDigest(p []byte) string { sum := sha256.Sum256(p); return hex.EncodeToString(sum[:]) }

// quotaDTOPageFixture supplies exact single-stream bytes for conservation and sequence tests without relying on daemon projection.
func quotaDTOPageFixture(t *testing.T, totalSequence, totalBytes, frameCursor, frameSequence uint64, payload []byte) (QuotaLogsResponse, QuotaLogsRequest) {
	t.Helper()
	r := quotaStatusFixture()
	retained, _ := NewLogCursor(r.ContainerID, r.AttemptID, totalSequence)
	next, _ := NewLogCursor(r.ContainerID, r.AttemptID, frameCursor)
	r.Status.Retained = QuotaLogRetained{Cursor: retained, StdoutSequence: totalSequence, StdoutBytes: totalBytes, EncodedDataBytes: totalBytes + totalSequence*uint64(156+len(r.ContainerID)+len(r.AttemptID))}
	r.Status.EncodedSpoolBytes = 1024 + r.Status.Retained.EncodedDataBytes
	page := QuotaLogsResponse{SchemaVersion: 1, ContainerID: r.ContainerID, AttemptID: r.AttemptID, Status: r.Status, Frames: []LogFrame{{ContainerID: r.ContainerID, AttemptID: r.AttemptID, Stream: "stdout", Cursor: frameCursor, Sequence: frameSequence, Payload: payload, PayloadSHA256: quotaPayloadDigest(payload)}}, NextCursor: next, HasMore: frameCursor < totalSequence}
	var after LogCursor
	if frameCursor > 1 {
		after, _ = NewLogCursor(r.ContainerID, r.AttemptID, frameCursor-1)
	}
	return page, QuotaLogsRequest{ContainerID: r.ContainerID, AttemptID: r.AttemptID, After: after, Limit: 1}
}

// TestQuotaPageRejectsImpossibleRetainedInventory covers peer reproductions and remaining unreturned-frame byte bounds.
func TestQuotaPageRejectsImpossibleRetainedInventory(t *testing.T) {
	for _, scenario := range []string{"actual-bytes-exceed-retained", "sequence-exceeds-global-cursor", "whole-stream-bytes-differ", "missing-frame-has-zero-bytes", "missing-frame-too-large"} {
		t.Run(scenario, func(t *testing.T) {
			total, bytes, cursor, sequence := uint64(1), uint64(1), uint64(1), uint64(1)
			payload := []byte{'x', 'y'}
			switch scenario {
			case "sequence-exceeds-global-cursor":
				total = 2
				bytes = 2
				sequence = 2
				payload = []byte{'x'}
			case "whole-stream-bytes-differ":
				bytes = 3
			case "missing-frame-has-zero-bytes":
				total = 2
				bytes = 2
			case "missing-frame-too-large":
				total = 2
				bytes = 32770
				payload = []byte{'x'}
			}
			page, request := quotaDTOPageFixture(t, total, bytes, cursor, sequence, payload)
			if err := page.Status.ValidateFor(page.ContainerID, page.AttemptID); err != nil {
				t.Fatal("fixture status should independently validate", err)
			}
			if err := page.ValidateFor(request); err == nil {
				t.Fatalf("impossible page accepted: %+v", page)
			}
		})
	}
}

// TestQuotaPageAllMixedStreamWindowsRemainValid accepts every contiguous prefix, middle and suffix without retaining client-side previous-page state.
func TestQuotaPageAllMixedStreamWindowsRemainValid(t *testing.T) {
	r := quotaStatusFixture()
	var frames []LogFrame
	var sequences, streamBytes [2]uint64
	for index, stream := range []string{"stdout", "stderr", "stderr", "stdout", "stdout", "stderr"} {
		position := 0
		if stream == "stderr" {
			position = 1
		}
		sequences[position]++
		payload := bytes.Repeat([]byte{byte(index), 255}, index+1)
		streamBytes[position] += uint64(len(payload))
		frames = append(frames, LogFrame{ContainerID: r.ContainerID, AttemptID: r.AttemptID, Stream: stream, Cursor: uint64(index + 1), Sequence: sequences[position], Payload: payload, PayloadSHA256: quotaPayloadDigest(payload)})
	}
	totalCursor, _ := NewLogCursor(r.ContainerID, r.AttemptID, uint64(len(frames)))
	r.Status.Retained = QuotaLogRetained{Cursor: totalCursor, StdoutSequence: sequences[0], StderrSequence: sequences[1], StdoutBytes: streamBytes[0], StderrBytes: streamBytes[1], EncodedDataBytes: streamBytes[0] + streamBytes[1] + uint64(len(frames)*(156+len(r.ContainerID)+len(r.AttemptID)))}
	r.Status.EncodedSpoolBytes += r.Status.Retained.EncodedDataBytes
	for begin := 0; begin < len(frames); begin++ {
		for end := begin + 1; end <= len(frames); end++ {
			next, _ := NewLogCursor(r.ContainerID, r.AttemptID, uint64(end))
			var after LogCursor
			if begin > 0 {
				after, _ = NewLogCursor(r.ContainerID, r.AttemptID, uint64(begin))
			}
			page := QuotaLogsResponse{SchemaVersion: 1, ContainerID: r.ContainerID, AttemptID: r.AttemptID, Status: r.Status, Frames: frames[begin:end], NextCursor: next, HasMore: end < len(frames)}
			request := QuotaLogsRequest{ContainerID: r.ContainerID, AttemptID: r.AttemptID, After: after, Limit: end - begin}
			if err := page.ValidateFor(request); err != nil {
				t.Fatalf("valid window %d:%d: %v", begin, end, err)
			}
		}
	}
	// A middle page's unseen stream count is inferred, so a checksum-valid jump on its first appearance is invalid.
	page := QuotaLogsResponse{SchemaVersion: 1, ContainerID: r.ContainerID, AttemptID: r.AttemptID, Status: r.Status, Frames: append([]LogFrame(nil), frames[2:4]...), NextCursor: "", HasMore: true}
	page.NextCursor, _ = NewLogCursor(r.ContainerID, r.AttemptID, 4)
	page.Frames[1].Sequence++
	if page.Validate() == nil {
		t.Fatal("accepted contradictory inferred other-stream sequence")
	}
}
