// Package outputquota defines immutable limits for the complete encoded Attempt
// output spool. A valid policy is intent, never proof that a writer enforces it.
package outputquota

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
	// SchemaVersion identifies the complete fixed encoded-spool policy.
	SchemaVersion uint32 = 1
	// Profile selects byte-exact retained prefixes and explicit quota truncation.
	Profile = "encoded-spool-v1"
	// Overflow names consumption after quota without blocking on a log consumer.
	Overflow = "truncate-and-drain"
	// MinSpoolBytes leaves space for fixed control records and data.
	MinSpoolBytes int64 = 128 << 10
	// MaxSpoolBytes is the first profile's admission ceiling, not a measurement.
	MaxSpoolBytes int64 = 1 << 30
	// ControlReserveBytes is included in MaxSpoolBytes, never added to it.
	ControlReserveBytes int64 = 64 << 10
	// MaxControlRecordBytes includes all framing and commit bytes of one control.
	MaxControlRecordBytes int64 = 16 << 10
	// MaxControlRecords bounds the header, truncation marker and final footer.
	MaxControlRecords uint32 = 3
	// MaxPayloadBytes bounds each encoded data record's raw payload allocation.
	MaxPayloadBytes int64 = 32 << 10
)

// Policy binds all effective settings to a launch. MaxSpoolBytes includes the
// entire workload.log; separate fixed runtime metadata is not part of this file.
type Policy struct {
	SchemaVersion         uint32 `json:"schema_version"`
	Profile               string `json:"profile"`
	MaxSpoolBytes         int64  `json:"max_spool_bytes"`
	ControlReserveBytes   int64  `json:"control_reserve_bytes"`
	MaxControlRecordBytes int64  `json:"max_control_record_bytes"`
	MaxControlRecords     uint32 `json:"max_control_records"`
	MaxPayloadBytes       int64  `json:"max_payload_bytes"`
	Overflow              string `json:"overflow"`
}

// Resolve validates an explicit byte limit without touching files or processes;
// absent legacy limits must be handled by callers rather than passed as zero.
func Resolve(limitBytes int64) (Policy, error) {
	if limitBytes < MinSpoolBytes || limitBytes > MaxSpoolBytes {
		return Policy{}, errors.New("output_spool_limit_bytes must be from 131072 through 1073741824")
	}
	return Policy{SchemaVersion: SchemaVersion, Profile: Profile, MaxSpoolBytes: limitBytes,
		ControlReserveBytes: ControlReserveBytes, MaxControlRecordBytes: MaxControlRecordBytes,
		MaxControlRecords: MaxControlRecords, MaxPayloadBytes: MaxPayloadBytes, Overflow: Overflow}, nil
}

// Validate rejects all policy overrides and future versions before any use.
func (policy Policy) Validate() error {
	want, err := Resolve(policy.MaxSpoolBytes)
	if err != nil {
		return err
	}
	if policy != want {
		return errors.New("output quota differs from the fixed encoded-spool-v1 policy")
	}
	return nil
}

// Clone returns an independent value; the fixed policy has no mutable members.
func (policy Policy) Clone() Policy { return policy }

// EvidenceDigest hashes validated typed JSON in stable declaration order.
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

// ValidatePolicyJSON rejects incomplete/null/duplicate/unknown/case-aliased and
// trailing input without interpreting omitted fields as effective defaults.
func ValidatePolicyJSON(payload []byte, policy Policy) error {
	if len(payload) > int(MaxControlRecordBytes) {
		return errors.New("output quota JSON exceeds its fixed bound")
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	var decoded Policy
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	if decoded != policy {
		return errors.New("output quota JSON differs from bound policy")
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
		return errors.New("output quota JSON requires every canonical non-null field")
	}
	return nil
}
