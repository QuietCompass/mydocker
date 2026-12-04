package v1

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

// completionResponseFixture constructs a valid two-stream final boundary bound to one exact Attempt.
func completionResponseFixture(t *testing.T) LogCompletionResponse {
	t.Helper()
	cursor, err := NewLogCursor("container", "attempt", 3)
	if err != nil {
		t.Fatal(err)
	}
	return LogCompletionResponse{SchemaVersion: LogCompletionSchemaVersion, ContainerID: "container", AttemptID: "attempt", State: LogCompletionComplete, Completion: &LogCompletionSummary{FinalCursor: cursor, StdoutSequence: 2, StderrSequence: 1, StdoutBytes: 5, StderrBytes: 3}}
}

// TestLogCompletionRoundTripPreservesExplicitZeroProof distinguishes a sealed empty stream from absent completion evidence.
func TestLogCompletionRoundTripPreservesExplicitZeroProof(t *testing.T) {
	for _, response := range []LogCompletionResponse{
		{SchemaVersion: 1, ContainerID: "container", AttemptID: "attempt", State: LogCompletionUnsealed},
		{SchemaVersion: 1, ContainerID: "container", AttemptID: "attempt", State: LogCompletionComplete, Completion: &LogCompletionSummary{}},
		completionResponseFixture(t),
	} {
		payload, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		var decoded LogCompletionResponse
		if err := json.Unmarshal(payload, &decoded); err != nil || !reflect.DeepEqual(decoded, response) {
			t.Fatalf("round trip %s: %#v %v", payload, decoded, err)
		}
		if response.State == LogCompletionUnsealed && strings.Contains(string(payload), "\"completion\"") {
			t.Fatalf("unsealed response contains proof vocabulary: %s", payload)
		}
		if response.Completion != nil && response.Completion.FinalCursor == "" {
			const zero = `"completion":{"final_cursor":"","stdout_sequence":0,"stderr_sequence":0,"stdout_bytes":0,"stderr_bytes":0}`
			if !strings.Contains(string(payload), zero) {
				t.Fatalf("zero proof lost required observations: %s", payload)
			}
		}
	}
}

// TestLogCompletionRejectsMissingAndNullVocabulary requires actual wire observations instead of Go zero defaults, and leaves prior proof untouched on decode failure.
func TestLogCompletionRejectsMissingAndNullVocabulary(t *testing.T) {
	const valid = `{"schema_version":1,"container_id":"container","attempt_id":"attempt","state":"complete","completion":{"final_cursor":"","stdout_sequence":0,"stderr_sequence":0,"stdout_bytes":0,"stderr_bytes":0}}`
	for _, nested := range []bool{false, true} {
		fields := []string{"schema_version", "container_id", "attempt_id", "state", "completion"}
		if nested {
			fields = []string{"final_cursor", "stdout_sequence", "stderr_sequence", "stdout_bytes", "stderr_bytes"}
		}
		for _, field := range fields {
			for _, null := range []bool{false, true} {
				var document map[string]any
				if err := json.Unmarshal([]byte(valid), &document); err != nil {
					t.Fatal(err)
				}
				target := document
				if nested {
					target = document["completion"].(map[string]any)
				}
				if null {
					target[field] = nil
				} else {
					delete(target, field)
				}
				payload, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				expected := completionResponseFixture(t)
				decoded := completionResponseFixture(t)
				if err := json.Unmarshal(payload, &decoded); err == nil || !reflect.DeepEqual(decoded, expected) {
					t.Fatalf("field %s null=%v: accepted or mutated destination: %s %#v %v", field, null, payload, decoded, err)
				}
			}
		}
	}
}

// TestLogCompletionRejectsAmbiguousRawProof fails closed on duplicate, unknown, aliased and non-integral completion fields even with a plain JSON decoder.
func TestLogCompletionRejectsAmbiguousRawProof(t *testing.T) {
	const valid = `{"schema_version":1,"container_id":"container","attempt_id":"attempt","state":"complete","completion":{"final_cursor":"","stdout_sequence":0,"stderr_sequence":0,"stdout_bytes":0,"stderr_bytes":0}}`
	for _, payload := range []string{
		`null`, `{}`, `[]`, valid + `{}`,
		strings.Replace(valid, `"state":"complete"`, `"state":"complete","state":"complete"`, 1),
		strings.Replace(valid, `"state":`, `"State":`, 1),
		strings.Replace(valid, `"schema_version":1`, `"schema_version":2`, 1),
		strings.Replace(valid, `"state":"complete"`, `"state":"pending"`, 1),
		strings.Replace(valid, `"state":"complete"`, `"state":"unsealed"`, 1),
		strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":0,"stdout_bytes":0`, 1),
		strings.Replace(valid, `"stdout_bytes":0`, `"Stdout_bytes":0`, 1),
		strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":0,"path":"/private/log"`, 1),
		strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":-1`, 1),
		strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":0.5`, 1),
		strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":true`, 1),
		strings.Replace(valid, `"stdout_bytes":0`, `"stdout_bytes":18446744073709551616`, 1),
		`{"schema_version":1,"container_id":"container","attempt_id":"attempt","state":"unsealed","completion":null}`,
	} {
		var decoded LogCompletionResponse
		if err := json.Unmarshal([]byte(payload), &decoded); err == nil {
			t.Fatalf("accepted ambiguous proof: %s", payload)
		}
	}
}

// TestLogCompletionCountersAndIdentityAreChecked prevents overflow, cross-Attempt cursor reuse and impossible stream statistics from becoming completion proof.
func TestLogCompletionCountersAndIdentityAreChecked(t *testing.T) {
	for name, mutate := range map[string]func(*LogCompletionResponse){
		"container identity":              func(r *LogCompletionResponse) { r.ContainerID = "other" },
		"attempt identity":                func(r *LogCompletionResponse) { r.AttemptID = "other" },
		"missing summary":                 func(r *LogCompletionResponse) { r.Completion = nil },
		"unsealed summary":                func(r *LogCompletionResponse) { r.State = LogCompletionUnsealed },
		"sequence mismatch":               func(r *LogCompletionResponse) { r.Completion.StdoutSequence++ },
		"sequence overflow":               func(r *LogCompletionResponse) { r.Completion.StdoutSequence = math.MaxUint64 },
		"bytes overflow":                  func(r *LogCompletionResponse) { r.Completion.StdoutBytes = math.MaxUint64 },
		"empty cursor with output":        func(r *LogCompletionResponse) { r.Completion.FinalCursor = "" },
		"malformed cursor":                func(r *LogCompletionResponse) { r.Completion.FinalCursor = "1" },
		"zero bytes with frames":          func(r *LogCompletionResponse) { r.Completion.StderrBytes = 0 },
		"fewer bytes than frames":         func(r *LogCompletionResponse) { r.Completion.StdoutBytes = 1 },
		"more bytes than frames can hold": func(r *LogCompletionResponse) { r.Completion.StdoutBytes = 2*maximumLogPayloadBytes + 1 },
		"bytes without frames": func(r *LogCompletionResponse) {
			r.Completion.StdoutSequence, r.Completion.StderrSequence = 3, 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			response := completionResponseFixture(t)
			mutate(&response)
			if err := response.Validate(); err == nil {
				t.Fatalf("accepted contradictory proof: %#v %#v", response, response.Completion)
			}
		})
	}
	bounded := completionResponseFixture(t)
	bounded.Completion.StdoutBytes = 2 * maximumLogPayloadBytes
	if err := bounded.Validate(); err != nil {
		t.Fatalf("rejected exact payload limit: %v", err)
	}
	for _, request := range []GetLogCompletionRequest{{}, {ContainerID: "container"}, {ContainerID: "container/other", AttemptID: "attempt"}, {ContainerID: "container", AttemptID: "attempt other"}} {
		if err := request.Validate(); err == nil {
			t.Fatalf("accepted invalid selectors: %#v", request)
		}
	}
}
