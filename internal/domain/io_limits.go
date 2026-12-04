package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"mydocker/internal/strictjson"
)

// ProfileManagedOCIIOV1 binds per-device four-axis limits to the final managed
// OCI rootfs inventory. It does not claim a cross-device aggregate budget.
const ProfileManagedOCIIOV1 = "managed-oci-io-v1"

// IOScalar makes unlimited explicit; a finite value is positive and is checked
// against the corresponding kernel byte-rate or IOPS sentinel by IOPolicy.
type IOScalar struct {
	Unlimited bool   `json:"unlimited"`
	Value     uint64 `json:"value"`
}

// IOPolicy is immutable enforcement intent applied separately to every verified
// backing whole device. It contains no host path, device number or lease authority.
type IOPolicy struct {
	Profile             string   `json:"profile"`
	ReadBytesPerSecond  IOScalar `json:"read_bytes_per_second"`
	WriteBytesPerSecond IOScalar `json:"write_bytes_per_second"`
	ReadIOPS            IOScalar `json:"read_iops"`
	WriteIOPS           IOScalar `json:"write_iops"`
}

// Validate rejects missing axes, unlimited/value ambiguity and kernel sentinel
// aliases before any device discovery; at least one axis must impose a limit.
func (policy IOPolicy) Validate() error {
	if policy.Profile != ProfileManagedOCIIOV1 {
		return errors.New("I/O profile must be managed-oci-io-v1")
	}
	finite := false
	for _, item := range []struct {
		name     string
		axis     IOScalar
		sentinel uint64
	}{
		{"read_bytes_per_second", policy.ReadBytesPerSecond, math.MaxUint64},
		{"write_bytes_per_second", policy.WriteBytesPerSecond, math.MaxUint64},
		{"read_iops", policy.ReadIOPS, math.MaxUint32},
		{"write_iops", policy.WriteIOPS, math.MaxUint32},
	} {
		if item.axis.Unlimited {
			if item.axis.Value != 0 {
				return fmt.Errorf("I/O %s unlimited requires value zero", item.name)
			}
		} else {
			if item.axis.Value == 0 || item.axis.Value >= item.sentinel {
				return fmt.Errorf("I/O %s finite value must be positive and below its kernel unlimited sentinel", item.name)
			}
			finite = true
		}
	}
	if !finite {
		return errors.New("I/O policy must limit at least one axis")
	}
	return nil
}

// Clone preserves an omitted policy and copies present intent so Sandbox,
// Attempt and response owners cannot mutate one another through a shared pointer.
func (policy *IOPolicy) Clone() *IOPolicy {
	if policy == nil {
		return nil
	}
	copy := *policy
	return &copy
}

// EvidenceDigest binds validated intent, including every explicit unlimited
// axis. It is not evidence of device identity, enforcement or a sealed start gate.
func (policy IOPolicy) EvidenceDigest() (string, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// UnmarshalJSON rejects absent/null scalar members, aliases and duplicates;
// contextual byte-rate/IOPS ranges remain the containing policy's responsibility.
func (axis *IOScalar) UnmarshalJSON(raw []byte) error {
	type wire IOScalar
	var value wire
	if err := decodeCompleteIOJSON(raw, &value, "unlimited", "value"); err != nil {
		return err
	}
	if (value.Unlimited && value.Value != 0) || (!value.Unlimited && value.Value == 0) {
		return errors.New("I/O scalar must be positive or explicitly unlimited with value zero")
	}
	*axis = IOScalar(value)
	return nil
}

// UnmarshalJSON admits only the complete fixed profile; no omitted axis or null
// scalar can silently become an unlimited dimension during restore or API decode.
func (policy *IOPolicy) UnmarshalJSON(raw []byte) error {
	type wire IOPolicy
	var value wire
	if err := decodeCompleteIOJSON(raw, &value, "profile", "read_bytes_per_second", "write_bytes_per_second", "read_iops", "write_iops"); err != nil {
		return err
	}
	result := IOPolicy(value)
	if err := result.Validate(); err != nil {
		return err
	}
	*policy = result
	return nil
}

// decodeCompleteIOJSON validates a small exact typed object while preserving
// harmless whitespace/member ordering; required false and zero remain explicit.
func decodeCompleteIOJSON(raw []byte, destination any, required ...string) error {
	if len(raw) > 4096 {
		return errors.New("I/O policy JSON exceeds its bound")
	}
	if err := strictjson.Decode(raw, destination); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if len(fields) != len(required) {
		return errors.New("I/O policy requires all exact non-null members")
	}
	for _, name := range required {
		value, exists := fields[name]
		if !exists || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("I/O %s must be present and non-null", name)
		}
	}
	return nil
}
