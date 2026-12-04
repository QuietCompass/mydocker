package v1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"mydocker/internal/outputquota"
	"mydocker/internal/strictjson"
)

// QuotaLogSchemaVersion versions the independent four-state public observation, not on-disk controls.
const QuotaLogSchemaVersion uint32 = 1

// QuotaLogState describes output evidence independently of workload phase or Wait.
type QuotaLogState string

const (
	QuotaLogUnsealed          QuotaLogState = "unsealed"
	QuotaLogTruncatedUnsealed QuotaLogState = "truncated_unsealed"
	QuotaLogFinalComplete     QuotaLogState = "final_complete"
	QuotaLogFinalTruncated    QuotaLogState = "final_truncated"
)

// QuotaLogsRequest selects retained raw frames from one immutable Attempt.
type QuotaLogsRequest struct {
	ContainerID string    `json:"-"`
	AttemptID   string    `json:"-"`
	After       LogCursor `json:"-"`
	Limit       int       `json:"-"`
}

// Validate rejects invalid selectors and unbounded pages before transport or storage access.
func (r QuotaLogsRequest) Validate() error {
	if err := (GetLogCompletionRequest{ContainerID: r.ContainerID, AttemptID: r.AttemptID}).Validate(); err != nil {
		return err
	}
	if _, err := ParseLogCursor(r.After, r.ContainerID, r.AttemptID); err != nil {
		return err
	}
	if r.Limit < 1 || r.Limit > 100 {
		return NewError(CodeInvalidArgument, "limit", "must be between 1 and 100")
	}
	return nil
}

// QuotaLogRetained counts only retained data frames; control records never advance cursors.
type QuotaLogRetained struct {
	Cursor           LogCursor `json:"cursor"`
	StdoutSequence   uint64    `json:"stdout_sequence"`
	StderrSequence   uint64    `json:"stderr_sequence"`
	StdoutBytes      uint64    `json:"stdout_bytes"`
	StderrBytes      uint64    `json:"stderr_bytes"`
	EncodedDataBytes uint64    `json:"encoded_data_bytes"`
}

// UnmarshalJSON requires explicit zero counters and exact field spelling.
func (r *QuotaLogRetained) UnmarshalJSON(p []byte) error {
	type wire QuotaLogRetained
	var v wire
	if err := decodeQuotaLogJSON(p, &v, "cursor", "stdout_sequence", "stderr_sequence", "stdout_bytes", "stderr_bytes", "encoded_data_bytes"); err != nil {
		return err
	}
	*r = QuotaLogRetained(v)
	return nil
}

// QuotaLogDroppedCounts reports durable lower bounds; exactness is asserted only by a matching final record.
type QuotaLogDroppedCounts struct {
	StdoutBytesLowerBound uint64 `json:"stdout_bytes_lower_bound"`
	StderrBytesLowerBound uint64 `json:"stderr_bytes_lower_bound"`
	CountsExact           bool   `json:"counts_exact"`
}

// UnmarshalJSON prevents absent false or zero observations from being invented by decoding.
func (r *QuotaLogDroppedCounts) UnmarshalJSON(p []byte) error {
	type wire QuotaLogDroppedCounts
	var v wire
	if err := decodeQuotaLogJSON(p, &v, "stdout_bytes_lower_bound", "stderr_bytes_lower_bound", "counts_exact"); err != nil {
		return err
	}
	*r = QuotaLogDroppedCounts(v)
	return nil
}

// QuotaLogStatus is shared by paging and completion, all from one synchronized file snapshot.
// Missing Dropped means loss has not been observed, never that zero bytes were lost.
type QuotaLogStatus struct {
	State                 QuotaLogState          `json:"state"`
	PolicyProfile         string                 `json:"policy_profile"`
	OutputSpoolLimitBytes int64                  `json:"output_spool_limit_bytes"`
	EncodedSpoolBytes     uint64                 `json:"encoded_spool_bytes"`
	Retained              QuotaLogRetained       `json:"retained"`
	Dropped               *QuotaLogDroppedCounts `json:"dropped,omitempty"`
}

// UnmarshalJSON rejects partial policy/status objects, null pointers and unsupported vocabulary.
func (r *QuotaLogStatus) UnmarshalJSON(p []byte) error {
	type wire QuotaLogStatus
	var v wire
	if err := decodeQuotaLogJSON(p, &v, "state", "policy_profile", "output_spool_limit_bytes", "encoded_spool_bytes", "retained"); err != nil {
		return err
	}
	*r = QuotaLogStatus(v)
	return nil
}

// ValidateFor binds cursor identity, encoded budget and the four mutually exclusive evidence states.
func (r QuotaLogStatus) ValidateFor(containerID, attemptID string) error {
	policy, err := outputquota.Resolve(r.OutputSpoolLimitBytes)
	if err != nil {
		return err
	}
	if r.PolicyProfile != policy.Profile {
		return errors.New("unsupported quota log policy")
	}
	cursor, err := ParseLogCursor(r.Retained.Cursor, containerID, attemptID)
	if err != nil {
		return err
	}
	v := r.Retained
	if v.StdoutSequence > math.MaxUint64-v.StderrSequence || v.StdoutSequence+v.StderrSequence != cursor {
		return errors.New("retained sequences disagree with cursor")
	}
	if v.StdoutBytes > math.MaxUint64-v.StderrBytes {
		return errors.New("retained bytes overflow")
	}
	for _, s := range []struct{ n, b uint64 }{{v.StdoutSequence, v.StdoutBytes}, {v.StderrSequence, v.StderrBytes}} {
		if (s.n == 0) != (s.b == 0) || s.b < s.n || s.n > math.MaxUint64/32768 || s.b > s.n*32768 {
			return errors.New("retained frame sizes are invalid")
		}
	}
	overhead := uint64(156 + len(containerID) + len(attemptID))
	payload := v.StdoutBytes + v.StderrBytes
	if cursor > (math.MaxUint64-payload)/overhead || v.EncodedDataBytes != payload+cursor*overhead {
		return errors.New("encoded data inventory is inconsistent")
	}
	if v.EncodedDataBytes > uint64(r.OutputSpoolLimitBytes)-65536 || r.EncodedSpoolBytes <= v.EncodedDataBytes || r.EncodedSpoolBytes > uint64(r.OutputSpoolLimitBytes) || r.EncodedSpoolBytes-v.EncodedDataBytes > 65536 {
		return errors.New("encoded spool exceeds quota or control budget")
	}
	switch r.State {
	case QuotaLogUnsealed:
		if r.Dropped != nil {
			return errors.New("unsealed output cannot claim dropped counters")
		}
	case QuotaLogTruncatedUnsealed, QuotaLogFinalTruncated:
		if r.Dropped == nil || (r.Dropped.StdoutBytesLowerBound == 0 && r.Dropped.StderrBytesLowerBound == 0) {
			return errors.New("truncation requires positive loss evidence")
		}
		if r.State == QuotaLogTruncatedUnsealed && r.Dropped.CountsExact {
			return errors.New("unsealed dropped counters cannot be final")
		}
	case QuotaLogFinalComplete:
		if r.Dropped == nil || !r.Dropped.CountsExact || r.Dropped.StdoutBytesLowerBound != 0 || r.Dropped.StderrBytesLowerBound != 0 {
			return errors.New("complete output requires exact zero loss")
		}
	default:
		return errors.New("unknown quota log state")
	}
	return nil
}

// QuotaLogsResponse carries bounded raw bytes and their same-snapshot quota status.
type QuotaLogsResponse struct {
	SchemaVersion uint32         `json:"schema_version"`
	ContainerID   string         `json:"container_id"`
	AttemptID     string         `json:"attempt_id"`
	Status        QuotaLogStatus `json:"status"`
	Frames        []LogFrame     `json:"frames"`
	NextCursor    LogCursor      `json:"next_cursor"`
	HasMore       bool           `json:"has_more"`
}

// UnmarshalJSON requires non-null frames, explicit cursor/has_more and full nested status.
func (r *QuotaLogsResponse) UnmarshalJSON(p []byte) error {
	type wire QuotaLogsResponse
	var v wire
	if err := decodeQuotaLogJSON(p, &v, "schema_version", "container_id", "attempt_id", "status", "frames", "next_cursor", "has_more"); err != nil {
		return err
	}
	value := QuotaLogsResponse(v)
	if err := value.Validate(); err != nil {
		return err
	}
	*r = value
	return nil
}

// Validate reconstructs both stream positions at the page boundary and conserves returned/omitted payload sizes against the retained snapshot, without inferring EOF from HasMore.
func (r QuotaLogsResponse) Validate() error {
	if err := (QuotaLogCompletionResponse{r.SchemaVersion, r.ContainerID, r.AttemptID, r.Status}).Validate(); err != nil {
		return err
	}
	if r.Frames == nil || len(r.Frames) > 100 {
		return errors.New("quota page requires a bounded non-null frame array")
	}
	next, err := ParseLogCursor(r.NextCursor, r.ContainerID, r.AttemptID)
	if err != nil {
		return err
	}
	total, _ := ParseLogCursor(r.Status.Retained.Cursor, r.ContainerID, r.AttemptID)
	if next > total || r.HasMore != (next < total) {
		return errors.New("quota page boundary contradicts retained inventory")
	}
	if len(r.Frames) == 0 {
		if r.HasMore {
			return errors.New("empty quota page omitted retained frames")
		}
		return nil
	}
	var last uint64
	var running, pageCounts, pageBytes [2]uint64
	totals := [2]uint64{r.Status.Retained.StdoutSequence, r.Status.Retained.StderrSequence}
	totalBytes := [2]uint64{r.Status.Retained.StdoutBytes, r.Status.Retained.StderrBytes}
	for i, f := range r.Frames {
		if err := f.Validate(); err != nil {
			return err
		}
		if f.ContainerID != r.ContainerID || f.AttemptID != r.AttemptID || len(f.Payload) > 32768 {
			return errors.New("quota frame identity or payload bound mismatch")
		}
		stream := 0
		if f.Stream == "stderr" {
			stream = 1
		}
		if f.Sequence > f.Cursor {
			return errors.New("stream sequence exceeds global cursor")
		}
		if i == 0 {
			// The first global/stream positions uniquely determine both preceding stream counts.
			running[stream] = f.Sequence - 1
			running[1-stream] = f.Cursor - f.Sequence
		} else if f.Cursor != last+1 {
			return errors.New("non-contiguous quota page")
		}
		if running[stream] == math.MaxUint64 || f.Sequence != running[stream]+1 {
			return errors.New("quota stream sequence contradicts page prefix")
		}
		running[stream]++
		pageCounts[stream]++
		pageBytes[stream] += uint64(len(f.Payload))
		last = f.Cursor
	}
	if last != next {
		return errors.New("next cursor does not identify last returned frame")
	}
	for stream := range running {
		if running[stream] > totals[stream] || pageCounts[stream] > totals[stream] || pageBytes[stream] > totalBytes[stream] {
			return errors.New("quota page exceeds retained stream inventory")
		}
		omittedCount := totals[stream] - pageCounts[stream]
		omittedBytes := totalBytes[stream] - pageBytes[stream]
		if omittedBytes < omittedCount || (omittedCount <= math.MaxUint64/32768 && omittedBytes > omittedCount*32768) {
			return errors.New("unreturned quota frames cannot account for remaining retained bytes")
		}
	}

	return nil
}

// ValidateFor additionally fences the response to the requested cursor and maximum count.
func (r QuotaLogsResponse) ValidateFor(request QuotaLogsRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if err := r.Validate(); err != nil {
		return err
	}
	if r.ContainerID != request.ContainerID || r.AttemptID != request.AttemptID || len(r.Frames) > request.Limit {
		return errors.New("quota page differs from requested Attempt or limit")
	}
	after, _ := ParseLogCursor(request.After, request.ContainerID, request.AttemptID)
	if len(r.Frames) == 0 {
		next, _ := ParseLogCursor(r.NextCursor, r.ContainerID, r.AttemptID)
		if next != after || r.HasMore {
			return errors.New("empty quota page changed cursor or omitted retained frames")
		}
	} else if after == math.MaxUint64 || r.Frames[0].Cursor != after+1 {
		return errors.New("quota page does not continue requested cursor")
	}
	if r.HasMore && len(r.Frames) != request.Limit {
		return errors.New("quota page stopped before its requested limit")
	}
	return nil
}

// QuotaLogCompletionResponse observes output status without collecting data frames or changing lifecycle state.
type QuotaLogCompletionResponse struct {
	SchemaVersion uint32         `json:"schema_version"`
	ContainerID   string         `json:"container_id"`
	AttemptID     string         `json:"attempt_id"`
	Status        QuotaLogStatus `json:"status"`
}

// UnmarshalJSON rejects ambiguous or incomplete status responses before publication.
func (r *QuotaLogCompletionResponse) UnmarshalJSON(p []byte) error {
	type wire QuotaLogCompletionResponse
	var v wire
	if err := decodeQuotaLogJSON(p, &v, "schema_version", "container_id", "attempt_id", "status"); err != nil {
		return err
	}
	value := QuotaLogCompletionResponse(v)
	if err := value.Validate(); err != nil {
		return err
	}
	*r = value
	return nil
}

// Validate requires the supported independent schema and exact-Attempt status invariants.
func (r QuotaLogCompletionResponse) Validate() error {
	if r.SchemaVersion != QuotaLogSchemaVersion {
		return errors.New("unsupported quota log schema")
	}
	if err := (GetLogCompletionRequest{ContainerID: r.ContainerID, AttemptID: r.AttemptID}).Validate(); err != nil {
		return err
	}
	return r.Status.ValidateFor(r.ContainerID, r.AttemptID)
}

// decodeQuotaLogJSON preserves all mandatory zero values and rejects null even for optional pointers.
func decodeQuotaLogJSON(p []byte, v any, required ...string) error {
	if err := strictjson.Decode(p, v); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(p, &fields); err != nil {
		return err
	}
	for key, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("quota logs field %s must not be null", key)
		}
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			return fmt.Errorf("quota logs require %s", key)
		}
	}
	return nil
}
