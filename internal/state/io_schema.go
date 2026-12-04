package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

// ioWire inspects complete policy/journal paths. Historical opaque replay
// prefixes may have arbitrary shapes or spelling; only a real I/O leaf activates
// the canonical-field restriction, including explicit null and prefix aliases.
func ioWire(raw json.RawMessage, paths ...[]string) ([]json.RawMessage, error) {
	var values []json.RawMessage
	var visit func(json.RawMessage, []string, bool) error
	visit = func(value json.RawMessage, path []string, alias bool) error {
		if len(path) == 0 {
			if alias {
				return errors.New("noncanonical I/O field name")
			}
			values = append(values, value)
			return nil
		}
		trimmed := bytes.TrimSpace(value)
		if len(trimmed) == 0 {
			return nil
		}
		if !json.Valid(trimmed) {
			return errors.New("invalid opaque JSON")
		}
		if trimmed[0] != '{' {
			return nil
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &object); err != nil {
			return err
		}
		for actual, child := range object {
			if strings.EqualFold(actual, path[0]) {
				if err := visit(child, path[1:], alias || actual != path[0]); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, path := range paths {
		if err := visit(raw, path, false); err != nil {
			return nil, err
		}
	}
	return values, nil
}

// replayIOWire finds only policy slots used by public Sandbox and Container replies.
func replayIOWire(raw json.RawMessage) ([]json.RawMessage, error) {
	return ioWire(raw, []string{"sandbox", "spec", "resources", "limits", "io"}, []string{"container_attempt", "container", "spec", "limits", "io"})
}

// payloadWireUsesIO remembers new fields including explicit null before pointer
// decoding and preserves opaque replay bytes for historical checksums.
func payloadWireUsesIO(fields map[string]json.RawMessage) bool {
	for _, collection := range []string{"sandboxes", "container_attempts", "operations"} {
		var records []json.RawMessage
		if err := json.Unmarshal(fields[collection], &records); err != nil {
			return true
		}
		for _, record := range records {
			if collection != "sandboxes" {
				found, err := ioWire(record, []string{"io_intent"})
				if err != nil || len(found) != 0 {
					return true
				}
			}
			if collection == "operations" {
				response, err := ioWire(record, []string{"operation", "response"})
				if err != nil {
					return true
				}
				if len(response) == 0 {
					continue
				}
				record = response[0]
			}
			found, err := replayIOWire(record)
			if err != nil || len(found) != 0 {
				return true
			}
		}
	}
	return false
}

// payloadUsesIO closes direct typed migration paths as well as decoded raw files.
func payloadUsesIO(payload filePayload) bool {
	if payload.ioPresent {
		return true
	}
	for _, record := range payload.Sandboxes {
		if record.Sandbox.Spec.Resources.Limits.IO != nil {
			return true
		}
	}
	for _, record := range payload.ContainerAttempts {
		for _, r := range record.HostResources {
			if r.Kind == ownership.KindIOAdmission {
				return true
			}
		}
		if record.IOIntent != nil || record.ContainerAttempt.Container.Spec.Limits.IO != nil {
			return true
		}
	}
	for _, record := range payload.Operations {
		if record.Operation.Stage == operation.StageAdmitIO {
			return true
		}
		for _, r := range record.Receipts {
			if r.Kind == ownership.KindIOAdmission {
				return true
			}
		}
		for _, r := range record.Releases {
			if r.Resource.Kind == ownership.KindIOAdmission {
				return true
			}
		}
		if record.IOIntent != nil {
			return true
		}
		values, err := replayIOWire(record.Operation.Response)
		if err != nil || len(values) != 0 {
			return true
		}
	}
	return false
}

// filePayloadWithoutIO preserves pre-v16 canonical digests without mutating
// callers or rewriting immutable request fingerprints and opaque replay bytes.
func filePayloadWithoutIO(payload filePayload) filePayload {
	if payload.Sandboxes != nil {
		records := append([]SandboxRecord{}, payload.Sandboxes...)
		for i := range records {
			records[i].Sandbox.Spec.Resources.Limits.IO = nil
		}
		payload.Sandboxes = records
	}
	if payload.ContainerAttempts != nil {
		records := append([]ContainerAttemptRecord{}, payload.ContainerAttempts...)
		for i := range records {
			records[i].ContainerAttempt.Container.Spec.Limits.IO = nil
			records[i].IOIntent = nil
		}
		payload.ContainerAttempts = records
	}
	if payload.Operations != nil {
		records := append([]OperationRecord{}, payload.Operations...)
		for i := range records {
			records[i].IOIntent = nil
		}
		payload.Operations = records
	}
	return payload
}

// validateReplayIO forbids incomplete or null policy objects in retained replies.
func validateReplayIO(raw json.RawMessage) error {
	values, err := replayIOWire(raw)
	if err != nil {
		return err
	}
	for _, value := range values {
		var policy domain.IOPolicy
		if err := strictjson.Decode(value, &policy); err != nil {
			return err
		}
	}
	return nil
}

// rejectNullIOIntent distinguishes missing historical intent from explicit null;
// a null cannot be silently normalized into permission for a first controller write.
func rejectNullIOIntent(raw []byte) error {
	values, err := ioWire(raw, []string{"io_intent"})
	if err != nil {
		return err
	}
	for _, value := range values {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("I/O intent must not be null")
		}
	}
	return nil
}

// UnmarshalJSON retains strict operation decoding while rejecting explicit null
// I/O evidence instead of treating a malformed journal as an unused slot.
func (record *OperationRecord) UnmarshalJSON(raw []byte) error {
	if err := rejectNullExecutorBinding(raw); err != nil {
		return err
	}
	type wire OperationRecord
	var decoded wire
	if err := strictjson.Decode(raw, &decoded); err != nil {
		return err
	}
	if err := rejectNullIOIntent(raw); err != nil {
		return err
	}
	*record = OperationRecord(decoded)
	return nil
}
