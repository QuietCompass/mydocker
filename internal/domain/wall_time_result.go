package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"mydocker/internal/strictjson"
	"mydocker/internal/walltime"
)

const (
	// WallTimeResultSchemaVersion identifies the final Attempt budget result.
	WallTimeResultSchemaVersion uint32 = 1
	// WallTimeNotReached means execution was reaped before the immutable deadline.
	WallTimeNotReached = "not_reached"
	// WallTimeReached means the deadline was observed, independently of process exit cause.
	WallTimeReached = "reached"
	// WallTimeUnknown preserves incomplete timer evidence without inventing an exit cause.
	WallTimeUnknown = "unknown"
)

// WallTimeResult is final supervision evidence, separate from exit, signal and OOM facts.
type WallTimeResult struct {
	SchemaVersion     uint32 `json:"schema_version"`
	LimitMilliseconds int64  `json:"limit_milliseconds"`
	State             string `json:"state"`
}

// Validate rejects missing or mutable policy values and unknown result states.
func (result WallTimeResult) Validate() error {
	if result.SchemaVersion != WallTimeResultSchemaVersion {
		return errors.New("unsupported wall-time result schema")
	}
	if _, err := walltime.Resolve(result.LimitMilliseconds); err != nil {
		return err
	}
	switch result.State {
	case WallTimeNotReached, WallTimeReached, WallTimeUnknown:
		return nil
	}
	return errors.New("invalid wall-time result state")
}

// Clone returns an independent value containing no shared mutable fields.
func (result WallTimeResult) Clone() WallTimeResult { return result }

// UnmarshalJSON requires all three canonical non-null fields before accepting final evidence.
func (result *WallTimeResult) UnmarshalJSON(payload []byte) error {
	type wire WallTimeResult
	var value wire
	if err := strictjson.Decode(payload, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	for _, key := range []string{"schema_version", "limit_milliseconds", "state"} {
		raw, found := fields[key]
		if !found || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("wall-time result requires all non-null fields")
		}
	}
	candidate := WallTimeResult(value)
	if err := candidate.Validate(); err != nil {
		return err
	}
	*result = candidate
	return nil
}

// UnmarshalJSON preserves old absent outcome bytes while rejecting explicit null or ambiguous wall-time evidence.
func (outcome *Outcome) UnmarshalJSON(payload []byte) error {
	type wire Outcome
	var value wire
	if err := strictjson.Decode(payload, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if raw, found := fields["wall_time"]; found && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("outcome wall_time must be omitted or non-null")
	}
	*outcome = Outcome(value)
	return nil
}

// ValidateWallTimeOutcome binds a reported final result to the immutable Attempt limit without inventing omitted evidence.
func ValidateWallTimeOutcome(limit *int64, outcome Outcome) error {
	if outcome.WallTime == nil {
		return nil
	}
	if err := outcome.Validate(); err != nil {
		return err
	}
	if limit == nil || *limit != outcome.WallTime.LimitMilliseconds {
		return errors.New("wall-time result differs from Attempt limit")
	}
	return nil
}

// wallTimeResultsEqual compares optional final results without relying on pointer identity.
func wallTimeResultsEqual(left, right *WallTimeResult) bool {
	return (left == nil && right == nil) || (left != nil && right != nil && *left == *right)
}
