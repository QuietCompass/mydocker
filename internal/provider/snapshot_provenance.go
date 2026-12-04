package provider

import (
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
)

// SnapshotCreateBinding is the complete value projection of the independently
// persisted Container create binding. The engine validates the original pair,
// operation and both digests before constructing it; the provider cannot infer
// provenance from IDs or use this transport value to upgrade an older owner.
// Keeping this projection here avoids a provider dependency on the state store.
type SnapshotCreateBinding struct {
	SchemaVersion      uint32                       `json:"schema_version"`
	ContainerID        domain.ContainerID           `json:"container_id"`
	AttemptID          domain.AttemptID             `json:"attempt_id"`
	CreateOperationID  operation.OperationID        `json:"create_operation_id"`
	RequestFingerprint operation.RequestFingerprint `json:"request_fingerprint"`
	SpecIdentitySHA256 string                       `json:"spec_identity_sha256"`
}

// Validate requires the complete original v1 binding. It checks the transport
// shape only; the engine must compare it with the independently durable record.
func (binding SnapshotCreateBinding) Validate() error {
	if binding.SchemaVersion != 1 {
		return errors.New("snapshot create binding requires original schema 1")
	}
	if err := binding.ContainerID.Validate(); err != nil {
		return fmt.Errorf("snapshot create Container: %w", err)
	}
	if err := binding.AttemptID.Validate(); err != nil {
		return fmt.Errorf("snapshot create Attempt: %w", err)
	}
	if err := binding.CreateOperationID.Validate(); err != nil {
		return fmt.Errorf("snapshot create operation: %w", err)
	}
	if err := binding.RequestFingerprint.Validate(); err != nil {
		return fmt.Errorf("snapshot create fingerprint: %w", err)
	}
	if !validDigest(binding.SpecIdentitySHA256) {
		return errors.New("snapshot create spec identity is not a canonical SHA-256 digest")
	}
	return nil
}
