package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
	"mydocker/internal/walltime"
)

const (
	// WallTimeAnchorSchemaVersion freezes one consumed gate's boot-clock origin.
	WallTimeAnchorSchemaVersion uint32 = 1
	// MaxWallTimeAnchorBytes bounds a complete private anchor document.
	MaxWallTimeAnchorBytes = 16 << 10
	// WallTimeAnchorFilename is resolved only against a retained owner directory.
	WallTimeAnchorFilename = "deadline.json"
)

var (
	// ErrWallTimeAnchorConflict forbids adopting another execution or clock origin.
	ErrWallTimeAnchorConflict = errors.New("wall-time anchor authority differs")
	// ErrWallTimeAnchorCorrupt forbids repairing partial or ambiguous start evidence.
	ErrWallTimeAnchorCorrupt = errors.New("wall-time anchor is incomplete or corrupt")
	wallTimeBootIDPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// WallTimeClockIdentity identifies the clock domain captured by trusted PID1
// before pivot. Its producer must verify the same time-namespace FD around the
// BOOTTIME read; these values alone do not prove live namespace or PID ownership.
type WallTimeClockIdentity struct {
	BootID              string `json:"boot_id"`
	TimeNamespaceDevice uint64 `json:"time_namespace_device"`
	TimeNamespaceInode  uint64 `json:"time_namespace_inode"`
}

// Validate requires an explicit canonical boot and nonzero nsfs identity; it
// never reads a host clock or compares timestamps across boots.
func (identity WallTimeClockIdentity) Validate() error {
	if !wallTimeBootIDPattern.MatchString(identity.BootID) || identity.BootID == "00000000-0000-0000-0000-000000000000" || identity.TimeNamespaceDevice == 0 || identity.TimeNamespaceInode == 0 {
		return errors.New("wall-time clock requires canonical boot ID and complete time namespace identity")
	}
	return nil
}

// WallTimeAnchorBinding fixes the original launch's complete config evidence,
// resource owner and resolved policy. No later init receipt is included: that
// receipt depends on the launch and would introduce a circular authority.
type WallTimeAnchorBinding struct {
	Owner                 ownership.OwnerKey    `json:"owner"`
	SandboxID             domain.SandboxID      `json:"sandbox_id"`
	ContainerID           domain.ContainerID    `json:"container_id"`
	AttemptID             domain.AttemptID      `json:"attempt_id"`
	WrapperEvidenceSHA256 string                `json:"wrapper_evidence_sha256"`
	Policy                walltime.Policy       `json:"policy"`
	PolicySHA256          string                `json:"policy_sha256"`
	Clock                 WallTimeClockIdentity `json:"clock"`
}

// RuntimeWallTimeAnchorBinding verifies the full original RuntimeConfig,
// including all v6 feature combinations, before projecting anchor authority.
// Nil time intent returns nil and leaves historical configs and bytes unchanged.
func RuntimeWallTimeAnchorBinding(config RuntimeConfig, clock WallTimeClockIdentity) (*WallTimeAnchorBinding, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if config.Mode != ModeInit {
		return nil, errors.New("wall-time anchor requires an init config")
	}
	digest, err := RuntimeConfigEvidence(config)
	if err != nil || digest != config.WrapperEvidence || !validDigest(config.WrapperEvidence) {
		return nil, errors.Join(ErrWallTimeAnchorConflict, err)
	}
	if config.EffectiveWallTime == nil {
		return nil, nil
	}
	binding := WallTimeAnchorBinding{Owner: config.Owner, SandboxID: config.SandboxID,
		ContainerID: config.ContainerID, AttemptID: config.AttemptID,
		WrapperEvidenceSHA256: config.WrapperEvidence, Policy: config.EffectiveWallTime.Clone(),
		PolicySHA256: config.WallTimeSHA256, Clock: clock}
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	return &binding, nil
}

// Validate rejects incomplete owner, policy or clock bindings before any store
// operation; the caller remains responsible for obtaining live authority.
func (binding WallTimeAnchorBinding) Validate() error {
	if err := binding.Owner.Validate(); err != nil {
		return err
	}
	if err := binding.SandboxID.Validate(); err != nil {
		return err
	}
	if err := binding.ContainerID.Validate(); err != nil {
		return err
	}
	if err := binding.AttemptID.Validate(); err != nil {
		return err
	}
	if binding.Owner.Target.Kind != "container" || binding.Owner.Target.ID != string(binding.ContainerID) || !validDigest(binding.WrapperEvidenceSHA256) {
		return errors.New("wall-time anchor requires exact Container owner and original config evidence")
	}
	digest, err := binding.Policy.EvidenceDigest()
	if err != nil || digest != binding.PolicySHA256 {
		return errors.Join(errors.New("wall-time anchor policy differs"), err)
	}
	return binding.Clock.Validate()
}

// Clone returns independent immutable authority; all members are value types.
func (binding WallTimeAnchorBinding) Clone() WallTimeAnchorBinding { return binding }

// WallTimeAnchorRecord is immutable consumed-gate evidence, not proof that a
// timer was armed, a child executed, or the deadline was reached.
type WallTimeAnchorRecord struct {
	SchemaVersion      uint32                `json:"schema_version"`
	Binding            WallTimeAnchorBinding `json:"binding"`
	StartBoottimeNS    int64                 `json:"start_boottime_ns"`
	DeadlineBoottimeNS int64                 `json:"deadline_boottime_ns"`
	ChecksumSHA256     string                `json:"checksum_sha256"`
}

// NewWallTimeAnchorRecord fixes t0 once using caller-supplied verified BOOTTIME
// data and checked arithmetic. It performs no clock or process operation.
func NewWallTimeAnchorRecord(binding WallTimeAnchorBinding, startBoottimeNS int64) (WallTimeAnchorRecord, error) {
	if err := binding.Validate(); err != nil {
		return WallTimeAnchorRecord{}, err
	}
	limit := binding.Policy.LimitMilliseconds
	if startBoottimeNS < 0 || limit > math.MaxInt64/1000000 || startBoottimeNS > math.MaxInt64-limit*1000000 {
		return WallTimeAnchorRecord{}, errors.New("wall-time anchor deadline overflows BOOTTIME")
	}
	record := WallTimeAnchorRecord{SchemaVersion: WallTimeAnchorSchemaVersion, Binding: binding.Clone(),
		StartBoottimeNS: startBoottimeNS, DeadlineBoottimeNS: startBoottimeNS + limit*1000000}
	digest, err := wallTimeAnchorChecksum(record)
	if err != nil {
		return WallTimeAnchorRecord{}, err
	}
	record.ChecksumSHA256 = digest
	return record, record.Validate()
}

// Validate checks the complete fixed deadline and checksum without interpreting
// current time. Zero t0 is a legitimate explicit clock value.
func (record WallTimeAnchorRecord) Validate() error {
	if record.SchemaVersion != WallTimeAnchorSchemaVersion {
		return errors.New("unsupported wall-time anchor schema")
	}
	if err := record.Binding.Validate(); err != nil {
		return err
	}
	limit := record.Binding.Policy.LimitMilliseconds
	if record.StartBoottimeNS < 0 || limit > math.MaxInt64/1000000 || record.StartBoottimeNS > math.MaxInt64-limit*1000000 || record.DeadlineBoottimeNS != record.StartBoottimeNS+limit*1000000 {
		return errors.New("wall-time anchor deadline differs from start plus original limit")
	}
	digest, err := wallTimeAnchorChecksum(record)
	if err != nil || !validDigest(record.ChecksumSHA256) || digest != record.ChecksumSHA256 {
		return errors.Join(errors.New("wall-time anchor checksum differs"), err)
	}
	return nil
}

// ValidateFor requires exact original config, owner, policy, boot and time
// namespace identity. A previous boot is rejected, never compared numerically.
func (record WallTimeAnchorRecord) ValidateFor(binding WallTimeAnchorBinding) error {
	if err := binding.Validate(); err != nil {
		return err
	}
	if err := record.Validate(); err != nil {
		return err
	}
	if record.Binding != binding {
		return ErrWallTimeAnchorConflict
	}
	return nil
}

// Clone returns an independent immutable record without changing its checksum.
func (record WallTimeAnchorRecord) Clone() WallTimeAnchorRecord { return record }

// wallTimeAnchorChecksum hashes typed complete JSON with the checksum slot
// explicitly empty; it never re-signs persisted bytes on a read path.
func wallTimeAnchorChecksum(record WallTimeAnchorRecord) (string, error) {
	record.ChecksumSHA256 = ""
	payload, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	return bytesDigest(payload), nil
}

// DecodeWallTimeAnchor rejects missing/null zero-valid fields, aliases,
// duplicates, unknown fields, trailing values and documents over 16 KiB.
// Reordered object keys are valid; checksums use the complete typed schema.
func DecodeWallTimeAnchor(payload []byte) (WallTimeAnchorRecord, error) {
	var record WallTimeAnchorRecord
	if len(payload) > MaxWallTimeAnchorBytes {
		return record, fmt.Errorf("%w: document exceeds byte bound", ErrWallTimeAnchorCorrupt)
	}
	if err := strictjson.Decode(payload, &record); err != nil {
		return WallTimeAnchorRecord{}, errors.Join(ErrWallTimeAnchorCorrupt, err)
	}
	if err := record.Validate(); err != nil {
		return WallTimeAnchorRecord{}, errors.Join(ErrWallTimeAnchorCorrupt, err)
	}
	canonical, err := json.Marshal(record)
	if err != nil {
		return WallTimeAnchorRecord{}, err
	}
	var actual, expected any
	for _, item := range []struct {
		payload []byte
		target  *any
	}{{payload, &actual}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(item.payload))
		decoder.UseNumber()
		if err := decoder.Decode(item.target); err != nil {
			return WallTimeAnchorRecord{}, errors.Join(ErrWallTimeAnchorCorrupt, err)
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return WallTimeAnchorRecord{}, fmt.Errorf("%w: every canonical non-null field is required", ErrWallTimeAnchorCorrupt)
	}
	return record, nil
}
