package domain

import (
	"bytes"
	"encoding/json"
	"mydocker/internal/strictjson"
)

const (
	// ExecutorApplicationSpoolProfile fixes the trusted application's encoded
	// command-log budget independently of Attempt root stdout/stderr policy.
	ExecutorApplicationSpoolProfile = "executor-application-spool-v1"
	// ExecutorApplicationConfigPath is an immutable root-owned image file whose
	// full original bytes are approved by the operator and checked before E runs.
	ExecutorApplicationConfigPath = "/run/mydocker-executor/application.json"
	// ExecutorApplicationSpoolPath is the sole projected independent source leaf;
	// E creates its fresh application child below this mount, never in upper/work.
	ExecutorApplicationSpoolPath = "/run/mydocker-executor/spool"
)

// ExecutorApplicationSpoolPolicy binds the approved application's exact config
// and bounded command-log state. It does not change encoded-spool-v1 or prove
// an actual source, projection, output write, EOF, or reference closure.
type ExecutorApplicationSpoolPolicy struct {
	Profile      string `json:"profile"`
	ConfigSHA256 string `json:"config_sha256"`
	EncodedBytes int64  `json:"encoded_bytes"`
	MaxCommands  int    `json:"max_commands"`
	MaxActive    int    `json:"max_active"`
	MaxMutations int    `json:"max_mutations"`
}

// Validate matches the reference application's real immutable configuration
// bounds. Mutation capacity may be exhausted before the command tombstone cap.
func (policy ExecutorApplicationSpoolPolicy) Validate() error {
	if policy.Profile != ExecutorApplicationSpoolProfile || policy.EncodedBytes < 1024 || policy.EncodedBytes > 64<<20 || policy.MaxCommands < 1 || policy.MaxCommands > 256 || policy.MaxActive < 1 || policy.MaxActive > 16 || policy.MaxActive > policy.MaxCommands || policy.MaxMutations < 4 || policy.MaxMutations > 4096 {
		return NewError(CodeInvalidArgument, "executor.application_spool", "unsupported profile or invalid independent application budget")
	}
	return ValidateSHA256Digest("executor.application_spool.config_sha256", "sha256:"+policy.ConfigSHA256)
}

// Clone isolates catalog, state, Bundle and runtime ownership while preserving
// legacy omission; none of these copies grants a live directory descriptor.
func (policy *ExecutorApplicationSpoolPolicy) Clone() *ExecutorApplicationSpoolPolicy {
	if policy == nil {
		return nil
	}
	copy := *policy
	return &copy
}

// UnmarshalJSON rejects missing, unknown, null or weakened budget fields before
// the policy can enter a catalog, replay, or runtime binding.
func (policy *ExecutorApplicationSpoolPolicy) UnmarshalJSON(raw []byte) error {
	type wire ExecutorApplicationSpoolPolicy
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	result := ExecutorApplicationSpoolPolicy(value)
	if err := result.Validate(); err != nil {
		return err
	}
	*policy = result
	return nil
}

// UnmarshalJSON preserves omitted historical application policy while refusing
// explicit null; actual execution must independently verify all held originals.
func (binding *ExecutorBinding) UnmarshalJSON(raw []byte) error {
	type wire ExecutorBinding
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if raw, present := fields["application_spool"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return NewError(CodeInvalidArgument, "executor.application_spool", "must be omitted or complete and non-null")
	}
	*binding = ExecutorBinding(value)
	return nil
}
