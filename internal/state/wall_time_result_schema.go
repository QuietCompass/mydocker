package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"mydocker/internal/domain"
	"mydocker/internal/strictjson"
)

// wallTimeResultWire finds only canonical Attempt outcome slots, preserving null and rejecting path aliases in opaque replay.
func wallTimeResultWire(raw json.RawMessage) ([]json.RawMessage, error) {
	return wallTimeResultPaths(raw, []string{"container_attempt", "container", "status", "outcome", "wall_time"}, []string{"container_attempt", "attempt", "outcome", "wall_time"})
}

// wallTimeResultPaths follows every case-folded candidate only through known outcome slots, rejecting aliases only when new result vocabulary actually exists.
func wallTimeResultPaths(raw json.RawMessage, paths ...[]string) ([]json.RawMessage, error) {
	var values []json.RawMessage
	var walk func(json.RawMessage, []string, bool) error
	walk = func(value json.RawMessage, path []string, alias bool) error {
		if len(path) == 0 {
			if alias {
				return errors.New("wall-time outcome path uses noncanonical vocabulary")
			}
			values = append(values, value)
			return nil
		}
		if len(bytes.TrimSpace(value)) == 0 || bytes.TrimSpace(value)[0] != '{' {
			return nil
		}
		var fields map[string]json.RawMessage
		if err := strictjson.Decode(value, &fields); err != nil {
			return err
		}
		for key, child := range fields {
			if strings.EqualFold(key, path[0]) {
				if err := walk(child, path[1:], alias || key != path[0]); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, path := range paths {
		if err := walk(raw, path, false); err != nil {
			return nil, err
		}
	}
	return values, nil
}

// eventWallTimeResultWire recognizes the engine's actual diagnostic AttemptObservation slot, never an arbitrary label or nested user string.
func eventWallTimeResultWire(raw json.RawMessage) ([]json.RawMessage, error) {
	return wallTimeResultPaths(raw, []string{"Outcome", "wall_time"})
}

// validateEventWallTimeResult validates a newly present diagnostic outcome without promoting an event to durable lifecycle authority.
func validateEventWallTimeResult(raw json.RawMessage) error {
	values, err := eventWallTimeResultWire(raw)
	if err != nil || len(values) == 0 {
		return err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(raw, &fields); err != nil {
		return err
	}
	var outcome domain.Outcome
	if err := strictjson.Decode(fields["Outcome"], &outcome); err != nil {
		return err
	}
	return outcome.Validate()
}

// payloadWireUsesWallTimeResult detects new final-result vocabulary before typed omission can erase presence.
func payloadWireUsesWallTimeResult(fields map[string]json.RawMessage) bool {
	for _, name := range []string{"container_attempts", "operations", "events"} {
		var records []json.RawMessage
		if err := json.Unmarshal(fields[name], &records); err != nil {
			return true
		}
		for _, raw := range records {
			if name == "events" {
				var fields map[string]json.RawMessage
				if strictjson.Decode(raw, &fields) != nil {
					return true
				}
				found, err := eventWallTimeResultWire(fields["details"])
				if err != nil || len(found) != 0 {
					return true
				}
				continue
			}

			if name == "operations" {
				values, err := wallTimeWire(raw, []string{"operation", "response"})
				if err != nil {
					return true
				}
				if len(values) == 0 {
					continue
				}
				raw = values[0]
			}
			found, err := wallTimeResultWire(raw)
			if err != nil || len(found) != 0 {
				return true
			}
		}
	}
	return false
}

// payloadUsesWallTimeResult also closes direct typed historical-load paths, without inferring evidence from an intent.
func payloadUsesWallTimeResult(payload filePayload) bool {
	if payload.wallTimeResultPresent {
		return true
	}
	for _, record := range payload.ContainerAttempts {
		if record.ContainerAttempt.Attempt.Outcome.WallTime != nil || record.ContainerAttempt.Container.Status.Outcome.WallTime != nil {
			return true
		}
	}
	for _, record := range payload.Operations {
		values, err := wallTimeResultWire(record.Operation.Response)
		if err != nil || len(values) != 0 {
			return true
		}
	}
	for _, event := range payload.Events {
		values, err := eventWallTimeResultWire(event.Details)
		if err != nil || len(values) != 0 {
			return true
		}
	}
	return false
}

// filePayloadWithoutWallTimeResult preserves old typed checksums without changing opaque replay bytes or the caller's result pointers.
func filePayloadWithoutWallTimeResult(payload filePayload) filePayload {
	if payload.ContainerAttempts != nil {
		records := append([]ContainerAttemptRecord{}, payload.ContainerAttempts...)
		for i := range records {
			records[i].ContainerAttempt = records[i].ContainerAttempt.Clone()
			records[i].ContainerAttempt.Attempt.Outcome.WallTime = nil
			records[i].ContainerAttempt.Container.Status.Outcome.WallTime = nil
		}
		payload.ContainerAttempts = records
	}
	return payload
}

// validateReplayWallTimeResult validates the actual pair and immutable budget whenever opaque replay carries final timer evidence.
func validateReplayWallTimeResult(raw json.RawMessage) error {
	values, err := wallTimeResultWire(raw)
	if err != nil || len(values) == 0 {
		return err
	}
	for _, value := range values {
		var result domain.WallTimeResult
		if err := strictjson.Decode(value, &result); err != nil {
			return err
		}
	}
	pairRaw, found, err := securityWireMember(raw, "container_attempt")
	if err != nil {
		return err
	}
	if !found {
		return errors.New("wall-time replay result lacks canonical Attempt")
	}
	var pair domain.ContainerAttempt
	if err := strictjson.Decode(pairRaw, &pair); err != nil {
		return err
	}
	return pair.Validate()
}
