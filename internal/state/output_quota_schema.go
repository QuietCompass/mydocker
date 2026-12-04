package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"mydocker/internal/outputquota"
	"mydocker/internal/strictjson"
)

// outputQuotaWire inspects exact domain limit slots, never arbitrary labels or
// process environment, retaining explicit null for historical vocabulary gates.
func outputQuotaWire(raw json.RawMessage, paths ...[]string) ([]json.RawMessage, error) {
	var values []json.RawMessage
	for _, path := range paths {
		value := raw
		present := true
		for _, key := range path {
			if key == "output_spool_limit_bytes" {
				var object map[string]json.RawMessage
				if len(bytes.TrimSpace(value)) != 0 && bytes.TrimSpace(value)[0] == '{' {
					if err := json.Unmarshal(value, &object); err != nil {
						return nil, err
					}
					for candidate := range object {
						if candidate != key && strings.EqualFold(candidate, key) {
							return nil, errors.New("replay output quota uses a noncanonical field name")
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

// replayOutputQuotaWire finds only canonical Sandbox and Container responses.
func replayOutputQuotaWire(raw json.RawMessage) ([]json.RawMessage, error) {
	return outputQuotaWire(raw,
		[]string{"sandbox", "spec", "resources", "limits", "output_spool_limit_bytes"},
		[]string{"container_attempt", "container", "spec", "limits", "output_spool_limit_bytes"})
}

// payloadWireUsesOutputQuota records new presence before typed nil omission and
// scans opaque operation responses without changing their original JSON bytes.
func payloadWireUsesOutputQuota(fields map[string]json.RawMessage) bool {
	for _, collection := range []string{"sandboxes", "container_attempts", "operations"} {
		var records []json.RawMessage
		if err := json.Unmarshal(fields[collection], &records); err != nil {
			return true
		}
		for _, record := range records {
			if collection == "operations" {
				response, err := outputQuotaWire(record, []string{"operation", "response"})
				if err != nil {
					return true
				}
				if len(response) == 0 {
					continue
				}
				record = response[0]
			}
			values, err := replayOutputQuotaWire(record)
			if err != nil || len(values) != 0 {
				return true
			}
		}
	}
	return false
}

// payloadUsesOutputQuota closes both raw-file and direct typed migration paths.
func payloadUsesOutputQuota(payload filePayload) bool {
	if payload.outputQuotaPresent {
		return true
	}
	for _, value := range payload.Sandboxes {
		if value.Sandbox.Spec.Resources.Limits.OutputSpoolLimitBytes != nil {
			return true
		}
	}
	for _, value := range payload.ContainerAttempts {
		if value.ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes != nil {
			return true
		}
	}
	for _, value := range payload.Operations {
		found, err := replayOutputQuotaWire(value.Operation.Response)
		if err != nil || len(found) != 0 {
			return true
		}
	}
	return false
}

// filePayloadWithoutOutputQuota preserves pre-v13 hashes without changing the
// caller's typed records or the immutable opaque replay bytes.
func filePayloadWithoutOutputQuota(payload filePayload) filePayload {
	if payload.Sandboxes != nil {
		values := append([]SandboxRecord{}, payload.Sandboxes...)
		for i := range values {
			values[i].Sandbox.Spec.Resources.Limits.OutputSpoolLimitBytes = nil
		}
		payload.Sandboxes = values
	}
	if payload.ContainerAttempts != nil {
		values := append([]ContainerAttemptRecord{}, payload.ContainerAttempts...)
		for i := range values {
			values[i].ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes = nil
		}
		payload.ContainerAttempts = values
	}
	return payload
}

// validateReplayOutputQuota refuses null, overflow and changed fixed limits in
// otherwise opaque terminal responses; absence keeps all historical semantics.
func validateReplayOutputQuota(raw json.RawMessage) error {
	values, err := replayOutputQuotaWire(raw)
	if err != nil {
		return err
	}
	for _, value := range values {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("replay output quota must not be null")
		}
		var limit int64
		if err := strictjson.Decode(value, &limit); err != nil {
			return err
		}
		if _, err := outputquota.Resolve(limit); err != nil {
			return err
		}
	}
	return nil
}
