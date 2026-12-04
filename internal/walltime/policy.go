// Package walltime defines immutable Attempt execution intent. A policy is not
// evidence that a timer was armed or that a process was stopped.
package walltime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/strictjson"
)

const (
	// SchemaVersion identifies the complete fixed first Attempt time policy.
	SchemaVersion uint32 = 1
	// Profile selects a boot-clock budget from gate consumption through ECHILD.
	Profile = "attempt-boottime-v1"
	// MinLimitMilliseconds is admission policy, not a timing precision claim.
	MinLimitMilliseconds int64 = 1000
	// MaxLimitMilliseconds bounds the first profile to seven days.
	MaxLimitMilliseconds int64 = 604800000
	// MaxPolicyJSONBytes bounds strict input decoding before allocation.
	MaxPolicyJSONBytes = 16 << 10
)

// Policy binds all effective semantics; every JSON member must be present.
// This value neither contains a start timestamp nor authorizes timer execution.
type Policy struct {
	SchemaVersion     uint32 `json:"schema_version"`
	Profile           string `json:"profile"`
	LimitMilliseconds int64  `json:"limit_milliseconds"`
	Clock             string `json:"clock"`
	StartBoundary     string `json:"start_boundary"`
	EndBoundary       string `json:"end_boundary"`
	ExpiryAction      string `json:"expiry_action"`
}

// Resolve validates explicit milliseconds without defaulting omitted intent or
// performing any clock, process, filesystem, namespace or cgroup operation.
func Resolve(limitMilliseconds int64) (Policy, error) {
	if limitMilliseconds < MinLimitMilliseconds || limitMilliseconds > MaxLimitMilliseconds {
		return Policy{}, errors.New("wall_time_limit_ms must be from 1000 through 604800000")
	}
	return Policy{SchemaVersion: SchemaVersion, Profile: Profile,
		LimitMilliseconds: limitMilliseconds, Clock: "boottime",
		StartBoundary: "gate_consumed_before_fork", EndBoundary: "namespace_children_reaped",
		ExpiryAction: "kill_attempt_descendants"}, nil
}

// Validate rejects unknown versions, alternative clocks and weakened policy settings.
func (policy Policy) Validate() error {
	want, err := Resolve(policy.LimitMilliseconds)
	if err != nil {
		return err
	}
	if policy != want {
		return errors.New("wall time differs from the fixed attempt-boottime-v1 policy")
	}
	return nil
}

// Clone returns an independent value; Policy has no mutable members.
func (policy Policy) Clone() Policy { return policy }

// EvidenceDigest hashes complete validated typed JSON in declaration order.
func (policy Policy) EvidenceDigest() (string, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// ValidatePolicyJSON rejects omitted/null/unknown/duplicate/case-aliased fields
// and trailing data before accepting a complete immutable policy document.
func ValidatePolicyJSON(payload []byte, policy Policy) error {
	if len(payload) > MaxPolicyJSONBytes {
		return errors.New("wall time policy JSON exceeds its bound")
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	var decoded Policy
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	if decoded != policy {
		return errors.New("wall time policy JSON differs from bound policy")
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	var actual, expected any
	for _, item := range []struct {
		payload     []byte
		destination *any
	}{{payload, &actual}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(item.payload))
		decoder.UseNumber()
		if err := decoder.Decode(item.destination); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("wall time policy requires every canonical non-null member")
	}
	return nil
}
