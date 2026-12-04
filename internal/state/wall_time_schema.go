package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"mydocker/internal/domain"
	"mydocker/internal/strictjson"
	"mydocker/internal/walltime"
)

// wallTimeWire inspects exact domain limit slots, never arbitrary labels or
// process environment, retaining explicit null for historical vocabulary gates.
func wallTimeWire(raw json.RawMessage, paths ...[]string) ([]json.RawMessage, error) {
	var values []json.RawMessage
	for _, path := range paths {
		value := raw
		present := true
		for _, key := range path {
			if key == "wall_time_limit_ms" {
				var object map[string]json.RawMessage
				if len(bytes.TrimSpace(value)) != 0 && bytes.TrimSpace(value)[0] == '{' {
					if err := json.Unmarshal(value, &object); err != nil {
						return nil, err
					}
					for candidate := range object {
						if candidate != key && strings.EqualFold(candidate, key) {
							return nil, errors.New("replay wall time uses a noncanonical field name")
						}
					}
				}
			}
			var err error
			value, present, err = securityWireMember(value, key)
			if err != nil {
				return nil, err
			}
			if !present {
				break
			}
		}
		if present {
			values = append(values, value)
		}
	}
	return values, nil
}

// replayWallTimeWire finds only canonical Sandbox and Container responses.
func replayWallTimeWire(raw json.RawMessage) ([]json.RawMessage, error) {
	return wallTimeWire(raw,
		[]string{"sandbox", "spec", "resources", "limits", "wall_time_limit_ms"},
		[]string{"container_attempt", "container", "spec", "limits", "wall_time_limit_ms"})
}

// payloadWireUsesWallTime records new presence before typed nil omission and
// scans opaque operation responses without changing their original JSON bytes.
func payloadWireUsesWallTime(fields map[string]json.RawMessage) bool {
	for _, collection := range []string{"sandboxes", "container_attempts", "operations"} {
		var records []json.RawMessage
		if err := json.Unmarshal(fields[collection], &records); err != nil {
			return true
		}
		for _, record := range records {
			if collection == "operations" {
				response, err := wallTimeWire(record, []string{"operation", "response"})
				if err != nil {
					return true
				}
				if len(response) == 0 {
					continue
				}
				record = response[0]
			}
			values, err := replayWallTimeWire(record)
			if err != nil || len(values) != 0 {
				return true
			}
		}
	}
	return false
}

// payloadUsesWallTime closes both raw-file and direct typed migration paths.
func payloadUsesWallTime(payload filePayload) bool {
	if payload.wallTimePresent {
		return true
	}
	for _, value := range payload.Sandboxes {
		if value.Sandbox.Spec.Resources.Limits.WallTimeLimitMilliseconds != nil {
			return true
		}
	}
	for _, value := range payload.ContainerAttempts {
		if value.ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds != nil {
			return true
		}
	}
	for _, value := range payload.Operations {
		found, err := replayWallTimeWire(value.Operation.Response)
		if err != nil || len(found) != 0 {
			return true
		}
	}
	return false
}

// filePayloadWithoutWallTime preserves pre-v14 hashes without changing the
// caller's typed records or the immutable opaque replay bytes.
func filePayloadWithoutWallTime(payload filePayload) filePayload {
	if payload.Sandboxes != nil {
		values := append([]SandboxRecord{}, payload.Sandboxes...)
		for i := range values {
			values[i].Sandbox.Spec.Resources.Limits.WallTimeLimitMilliseconds = nil
		}
		payload.Sandboxes = values
	}
	if payload.ContainerAttempts != nil {
		values := append([]ContainerAttemptRecord{}, payload.ContainerAttempts...)
		for i := range values {
			values[i].ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds = nil
		}
		payload.ContainerAttempts = values
	}
	return payload
}

// validateReplayWallTime refuses null and overflow and requires an explicit
// restricted process for timed Container replay. Nil intent preserves old bytes.
func validateReplayWallTime(raw json.RawMessage) error {
	values, err := replayWallTimeWire(raw)
	if err != nil {
		return err
	}
	for _, value := range values {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("replay wall time must not be null")
		}
		var limit int64
		if err := strictjson.Decode(value, &limit); err != nil {
			return err
		}
		if _, err := walltime.Resolve(limit); err != nil {
			return err
		}
	}
	container, err := wallTimeWire(raw, []string{"container_attempt", "container", "spec", "limits", "wall_time_limit_ms"})
	if err != nil {
		return err
	}
	if len(container) != 0 {
		securityRaw, present, err := replayExecutionSecurityWire(raw)
		if err != nil {
			return err
		}
		if !present {
			return errors.New("replay wall time requires explicit restricted security")
		}
		var security *domain.ExecutionSecuritySpec
		if err := strictjson.Decode(securityRaw, &security); err != nil {
			return err
		}
		if security == nil {
			return errors.New("replay wall time requires non-null restricted security")
		}
		if err := security.Validate(); err != nil {
			return err
		}
	}

	return nil
}
