package v1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"mydocker/internal/strictjson"
)

const (
	// LogCompletionSchemaVersion identifies the independent completion observation contract.
	LogCompletionSchemaVersion uint32 = 1
	// CapabilityLogsCompletion identifies durable, exact-Attempt output completion observation.
	CapabilityLogsCompletion = "logs.completion"
)

// LogCompletionState distinguishes an independently verified final output boundary from the absence of such proof.
type LogCompletionState string

const (
	// LogCompletionUnsealed makes no promise that complete evidence will eventually become available.
	LogCompletionUnsealed LogCompletionState = "unsealed"
	// LogCompletionComplete requires verified durable output and an exact matching terminal/config authority.
	LogCompletionComplete LogCompletionState = "complete"
)

// GetLogCompletionRequest selects one immutable Container/Attempt without accepting paths, owners, or paging positions.
type GetLogCompletionRequest struct {
	ContainerID string `json:"-"`
	AttemptID   string `json:"-"`
}

// Validate rejects incomplete selectors before any transport or artifact lookup.
func (request GetLogCompletionRequest) Validate() error {
	if err := ValidateResourceID("container_id", request.ContainerID); err != nil {
		return err
	}
	return ValidateResourceID("attempt_id", request.AttemptID)
}

// LogCompletionSummary describes the final raw stdout/stderr frame boundary without exposing host storage or private ownership evidence.
// Zero-output completion has an explicit empty FinalCursor and four explicit zero counters.
type LogCompletionSummary struct {
	FinalCursor    LogCursor `json:"final_cursor"`
	StdoutSequence uint64    `json:"stdout_sequence"`
	StderrSequence uint64    `json:"stderr_sequence"`
	StdoutBytes    uint64    `json:"stdout_bytes"`
	StderrBytes    uint64    `json:"stderr_bytes"`
}

// UnmarshalJSON requires every summary field, including zero values, before ordinary validation can interpret a completion proof.
func (summary *LogCompletionSummary) UnmarshalJSON(payload []byte) error {
	type wireSummary LogCompletionSummary
	var decoded wireSummary
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	if err := requireLogCompletionFields(payload, "final_cursor", "stdout_sequence", "stderr_sequence", "stdout_bytes", "stderr_bytes"); err != nil {
		return err
	}
	*summary = LogCompletionSummary(decoded)
	return nil
}

// ValidateFor checks exact cursor identity and overflow-safe frame/byte relationships; it does not infer proof from lifecycle state.
func (summary LogCompletionSummary) ValidateFor(containerID, attemptID string) error {
	cursor, err := ParseLogCursor(summary.FinalCursor, containerID, attemptID)
	if err != nil {
		return fmt.Errorf("invalid completion final cursor: %w", err)
	}
	if summary.StdoutSequence > math.MaxUint64-summary.StderrSequence || summary.StdoutSequence+summary.StderrSequence != cursor {
		return errors.New("completion stream sequences do not sum to the final cursor")
	}
	if summary.StdoutBytes > math.MaxUint64-summary.StderrBytes {
		return errors.New("completion payload byte count overflows")
	}
	for _, stream := range []struct{ sequence, bytes uint64 }{{summary.StdoutSequence, summary.StdoutBytes}, {summary.StderrSequence, summary.StderrBytes}} {
		if (stream.sequence == 0) != (stream.bytes == 0) || stream.bytes < stream.sequence || (stream.sequence <= math.MaxUint64/maximumLogPayloadBytes && stream.bytes > stream.sequence*maximumLogPayloadBytes) {
			return errors.New("completion stream byte count contradicts its frame sequence")
		}
	}
	return nil
}

// LogCompletionResponse reports only completion of raw output, independently of Wait satisfaction or a successful exit.
// A production observation may synchronize existing log and parent-directory descriptors to confirm durability;
// it never appends bytes, creates artifacts, registers an owner, or issues a lifecycle operation.
type LogCompletionResponse struct {
	SchemaVersion uint32                `json:"schema_version"`
	ContainerID   string                `json:"container_id"`
	AttemptID     string                `json:"attempt_id"`
	State         LogCompletionState    `json:"state"`
	Completion    *LogCompletionSummary `json:"completion,omitempty"`
}

// UnmarshalJSON rejects missing/null proof vocabulary and validates a complete replacement before changing the destination.
func (response *LogCompletionResponse) UnmarshalJSON(payload []byte) error {
	type wireResponse LogCompletionResponse
	var decoded wireResponse
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	if err := requireLogCompletionFields(payload, "schema_version", "container_id", "attempt_id", "state"); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if raw, present := fields["completion"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("completion must be omitted or a complete summary, not null")
	}
	value := LogCompletionResponse(decoded)
	if err := value.Validate(); err != nil {
		return err
	}
	*response = value
	return nil
}

// Validate rejects unsupported states, cross-Attempt cursors and contradictory summary presence without consulting runtime state.
func (response LogCompletionResponse) Validate() error {
	if response.SchemaVersion != LogCompletionSchemaVersion {
		return errors.New("unsupported log completion response schema")
	}
	if err := (GetLogCompletionRequest{ContainerID: response.ContainerID, AttemptID: response.AttemptID}).Validate(); err != nil {
		return err
	}
	switch response.State {
	case LogCompletionUnsealed:
		if response.Completion != nil {
			return errors.New("unsealed output must not claim final counters")
		}
		return nil
	case LogCompletionComplete:
		if response.Completion == nil {
			return errors.New("complete output requires a final summary")
		}
		return response.Completion.ValidateFor(response.ContainerID, response.AttemptID)
	default:
		return errors.New("unsupported log completion state")
	}
}

// requireLogCompletionFields preserves mandatory zero-valued observations; strict decoding of the containing DTO rejects unknown or duplicate fields.
func requireLogCompletionFields(payload []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	for _, name := range names {
		raw, present := fields[name]
		if !present || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("log completion requires non-null %s", name)
		}
	}
	return nil
}
