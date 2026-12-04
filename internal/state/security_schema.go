package state

import (
	"bytes"
	"encoding/json"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/strictjson"
)

// containerAttemptSecurityWire inspects only the domain ProcessSpec slot,
// preserving explicit null without treating labels or environment as vocabulary.
func containerAttemptSecurityWire(encoded json.RawMessage) (json.RawMessage, bool, error) {
	for _, key := range []string{"container", "spec", "process", "security"} {
		value, present, err := securityWireMember(encoded, key)
		if err != nil || !present {
			return nil, false, err
		}
		encoded = value
	}
	return encoded, true, nil
}

// replayExecutionSecurityWire locates the same immutable process intent inside
// create/start/kill replay JSON without imposing a new schema on unrelated responses.
func replayExecutionSecurityWire(encoded json.RawMessage) (json.RawMessage, bool, error) {
	pair, present, err := securityWireMember(encoded, "container_attempt")
	if err != nil || !present {
		return nil, false, err
	}
	return containerAttemptSecurityWire(pair)
}

// securityWireMember examines one exact member in already framed JSON. Other
// value shapes remain opaque legacy data; only an actual ProcessSpec security
// member opts a replay result into the new policy vocabulary.
func securityWireMember(encoded json.RawMessage, key string) (json.RawMessage, bool, error) {
	encoded = bytes.TrimSpace(encoded)
	if len(encoded) == 0 || encoded[0] != '{' {
		return nil, false, nil
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &object); err != nil {
		return nil, false, err
	}
	value, present := object[key]
	return value, present, nil
}

// payloadWireUsesExecutionSecurity retains presence before omitempty can erase
// explicit null from current records or a terminal operation's replay result.
func payloadWireUsesExecutionSecurity(fields map[string]json.RawMessage) bool {
	var records []struct {
		ContainerAttempt json.RawMessage `json:"container_attempt"`
	}
	if raw := fields["container_attempts"]; len(raw) != 0 {
		if err := json.Unmarshal(raw, &records); err != nil {
			return true
		}
		for _, record := range records {
			if _, present, err := containerAttemptSecurityWire(record.ContainerAttempt); present || err != nil {
				return true
			}
		}
	}
	var operations []struct {
		Operation struct {
			Response json.RawMessage `json:"response"`
		} `json:"operation"`
	}
	if raw := fields["operations"]; len(raw) != 0 {
		if err := json.Unmarshal(raw, &operations); err != nil {
			return true
		}
		for _, record := range operations {
			if _, present, err := replayExecutionSecurityWire(record.Operation.Response); present || err != nil {
				return true
			}
		}
	}
	return false
}

// rejectLegacyExecutionSecurity rejects both decoded policy values and raw
// field presence before a v1-v8 snapshot can migrate under the v9 vocabulary.
func rejectLegacyExecutionSecurity(payload filePayload, schema uint32) error {
	if payload.executionSecurityPresent {
		return fmt.Errorf("file schema v%d contains explicit execution security fields: %w", schema, ErrInvalidRecord)
	}
	for index, record := range payload.ContainerAttempts {
		if record.ContainerAttempt.Container.Spec.Process.Security != nil {
			return fmt.Errorf("file schema v%d container attempt %d uses execution security: %w", schema, index, ErrInvalidRecord)
		}
	}
	for index, record := range payload.Operations {
		if _, present, err := replayExecutionSecurityWire(record.Operation.Response); present || err != nil {
			return fmt.Errorf("file schema v%d operation %d contains execution security or malformed replay: %w", schema, index, ErrInvalidRecord)
		}
	}
	return nil
}

// filePayloadWithoutExecutionSecurity projects typed records onto their exact
// pre-v9 ProcessSpec vocabulary without mutating the source payload. Historical
// opaque replay JSON stays byte-semantic intact and is separately vocabulary checked.
func filePayloadWithoutExecutionSecurity(payload filePayload) filePayload {
	if payload.ContainerAttempts != nil {
		records := make([]ContainerAttemptRecord, len(payload.ContainerAttempts))
		copy(records, payload.ContainerAttempts)
		for index := range records {
			records[index].ContainerAttempt.Container.Spec.Process.Security = nil
		}
		payload.ContainerAttempts = records
	}
	return payload
}

// validateReplayExecutionSecurity prevents opaque replay JSON from bypassing
// the policy validator used by current Container records. Explicit null retains nil semantics.
func validateReplayExecutionSecurity(encoded json.RawMessage) error {
	raw, present, err := replayExecutionSecurityWire(encoded)
	if err != nil {
		return fmt.Errorf("decode replay process security: %w", err)
	}
	if !present {
		return nil
	}
	var security *domain.ExecutionSecuritySpec
	if err := strictjson.Decode(raw, &security); err != nil {
		return fmt.Errorf("decode replay execution security: %w", err)
	}
	if security != nil {
		return security.Validate()
	}
	return nil
}
