package state

import (
	"encoding/json"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/strictjson"
)

// containerRootfsViewWire inspects only the exact persisted ContainerSpec slot, including explicit null, without matching labels or unrelated objects.
func containerRootfsViewWire(encoded json.RawMessage) (json.RawMessage, bool, error) {
	for _, key := range []string{"container", "spec", "rootfs_view"} {
		value, present, err := securityWireMember(encoded, key)
		if err != nil || !present {
			return nil, false, err
		}
		encoded = value
	}
	return encoded, true, nil
}

// replayRootfsViewWire restricts new vocabulary detection to the canonical Container/Attempt response aggregate.
func replayRootfsViewWire(encoded json.RawMessage) (json.RawMessage, bool, error) {
	pair, present, err := securityWireMember(encoded, "container_attempt")
	if err != nil || !present {
		return nil, false, err
	}
	return containerRootfsViewWire(pair)
}

// payloadWireUsesRootfsView retains raw presence before omitempty erases null from typed records or retained operation responses.
func payloadWireUsesRootfsView(fields map[string]json.RawMessage) bool {
	var records []struct {
		ContainerAttempt json.RawMessage `json:"container_attempt"`
	}
	if raw := fields["container_attempts"]; len(raw) != 0 {
		if err := json.Unmarshal(raw, &records); err != nil {
			return true
		}
		for _, record := range records {
			if _, present, err := containerRootfsViewWire(record.ContainerAttempt); present || err != nil {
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
			if _, present, err := replayRootfsViewWire(record.Operation.Response); present || err != nil {
				return true
			}
		}
	}
	return false
}

// rejectLegacyRootfsView prevents v1-v9 files from adopting any new view vocabulary, even a null that would otherwise migrate to nil.
func rejectLegacyRootfsView(payload filePayload, schema uint32) error {
	if payload.rootfsViewPresent {
		return fmt.Errorf("file schema v%d contains rootfs view vocabulary: %w", schema, ErrInvalidRecord)
	}
	for index, record := range payload.ContainerAttempts {
		if record.ContainerAttempt.Container.Spec.RootfsView != nil {
			return fmt.Errorf("file schema v%d container %d has rootfs view: %w", schema, index, ErrInvalidRecord)
		}
	}
	for index, record := range payload.Operations {
		if _, present, err := replayRootfsViewWire(record.Operation.Response); present || err != nil {
			return fmt.Errorf("file schema v%d operation %d has rootfs view or malformed replay: %w", schema, index, ErrInvalidRecord)
		}
	}
	return nil
}

// filePayloadWithoutRootfsView preserves exact pre-v10 typed-record checksums without mutating the caller or rewriting opaque replay bytes.
func filePayloadWithoutRootfsView(payload filePayload) filePayload {
	if payload.ContainerAttempts != nil {
		records := make([]ContainerAttemptRecord, len(payload.ContainerAttempts))
		copy(records, payload.ContainerAttempts)
		for index := range records {
			records[index].ContainerAttempt.Container.Spec.RootfsView = nil
		}
		payload.ContainerAttempts = records
	}
	return payload
}

// validateReplayRootfsView validates new view intent and its security/image prerequisites only when an opaque response actually contains the canonical slot.
func validateReplayRootfsView(encoded json.RawMessage) error {
	raw, present, err := replayRootfsViewWire(encoded)
	if err != nil {
		return fmt.Errorf("decode replay rootfs view: %w", err)
	}
	if !present {
		return nil
	}
	var view *domain.AttemptRootfsViewSpec
	if err := strictjson.Decode(raw, &view); err != nil {
		return fmt.Errorf("decode replay rootfs view: %w", err)
	}
	if view == nil {
		return nil
	}
	for _, key := range []string{"container_attempt", "container", "spec"} {
		encoded, _, err = securityWireMember(encoded, key)
		if err != nil {
			return err
		}
	}
	var prerequisites struct {
		ImageDigest string          `json:"image_digest"`
		RootFS      string          `json:"rootfs"`
		Process     json.RawMessage `json:"process"`
	}
	if err := json.Unmarshal(encoded, &prerequisites); err != nil {
		return fmt.Errorf("decode replay view prerequisites: %w", err)
	}
	securityRaw, present, err := securityWireMember(prerequisites.Process, "security")
	if err != nil {
		return err
	}
	var security *domain.ExecutionSecuritySpec
	if present {
		if err := strictjson.Decode(securityRaw, &security); err != nil {
			return fmt.Errorf("decode replay view execution security: %w", err)
		}
	}
	return view.ValidateFor(prerequisites.ImageDigest, prerequisites.RootFS, domain.ProcessSpec{Security: security})
}
