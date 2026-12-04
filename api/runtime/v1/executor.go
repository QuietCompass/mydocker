package v1

import (
	"bytes"
	"encoding/json"

	"mydocker/internal/strictjson"
)

// ExecutorSpec selects an administrator-approved artifact without exposing
// executable hashes, ABI policy or the persistent Sandbox identity lease.
type ExecutorSpec struct {
	ArtifactID string `json:"artifact_id"`
}

// Validate checks the same opaque catalog ID vocabulary as the domain. It
// neither resolves an artifact nor grants authority to the requested UID/GID.
func (spec ExecutorSpec) Validate() error {
	return validateIdentifier("process.executor.artifact_id", spec.ArtifactID, false)
}

// validateImage rejects Executor selection for prepared-rootfs requests and
// responses; only the managed OCI chain can resolve an approved immutable image.
func (spec *ExecutorSpec) validateImage(imageDigest, rootFS string) error {
	if spec != nil && (imageDigest == "" || rootFS != "") {
		return NewError(CodeInvalidArgument, "process.executor", "requires exactly one immutable image_digest and no prepared rootfs")
	}
	return nil
}

// UnmarshalJSON accepts only the complete selector, rejecting duplicate, alias,
// null and private authority fields before a request or response is trusted.
func (spec *ExecutorSpec) UnmarshalJSON(raw []byte) error {
	type wire ExecutorSpec
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	if err := ExecutorSpec(value).Validate(); err != nil {
		return err
	}
	*spec = ExecutorSpec(value)
	return nil
}

// UnmarshalJSON preserves legacy Process omission while rejecting an explicitly
// null Executor, which must never become a silent request for direct execution.
// Semantic validation remains contextual so legacy image defaults still work.
func (process *ProcessSpec) UnmarshalJSON(raw []byte) error {
	type wire ProcessSpec
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if executor, present := fields["executor"]; present && bytes.Equal(bytes.TrimSpace(executor), []byte("null")) {
		return NewError(CodeInvalidArgument, "process.executor", "must be omitted or a complete artifact selector, not null")
	}
	*process = ProcessSpec(value)
	return nil
}
