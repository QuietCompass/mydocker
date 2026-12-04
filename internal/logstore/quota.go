package logstore

import (
	"errors"
	"fmt"
	"math"

	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
	"mydocker/internal/ownership"
)

// QuotaSchemaVersion identifies bounded controls; retained data still uses v1.
const QuotaSchemaVersion uint32 = 3

var (
	ErrQuotaRequired   = errors.New("bounded output requires explicit matching quota authority")
	ErrQuotaIncomplete = errors.New("bounded output contains an incomplete record; repair is forbidden")
	// ErrQuotaConsumeRequired prevents Append from bypassing bounded consumption.
	ErrQuotaConsumeRequired = errors.New("bounded output must use Consume")
)

// QuotaBinding is supplied by trusted config wiring, never adopted from a log.
type QuotaBinding struct {
	Owner                 ownership.OwnerKey `json:"owner"`
	Identity              Identity           `json:"identity"`
	WrapperEvidenceSHA256 string             `json:"wrapper_evidence_sha256"`
	Policy                outputquota.Policy `json:"policy"`
	PolicySHA256          string             `json:"policy_sha256"`
}

// Validate rejects incomplete authority and any policy differing from its digest.
func (b QuotaBinding) Validate() error {
	if err := errors.Join(b.Owner.Validate(), b.Identity.Validate(), b.Policy.Validate()); err != nil {
		return err
	}
	if b.Owner.Target.Kind != operation.TargetContainer || b.Owner.Target.ID != string(b.Identity.ContainerID) || !canonicalSealDigest(b.WrapperEvidenceSHA256) {
		return ErrIdentityMismatch
	}
	digest, err := b.Policy.EvidenceDigest()
	if err != nil || b.PolicySHA256 != digest {
		return errors.Join(ErrQuotaRequired, err)
	}
	return nil
}

// validateFor requires the same owner and wrapper as the independently durable terminal.
func (b QuotaBinding) validateFor(r SealRequest) error {
	if err := errors.Join(b.Validate(), r.Validate()); err != nil {
		return err
	}
	if b.Owner != r.Owner || b.Identity != r.Identity || b.WrapperEvidenceSHA256 != r.WrapperEvidenceSHA256 {
		return ErrIdentityMismatch
	}
	return nil
}

// WithOutputQuota binds writer or reader to an externally validated immutable policy.
// Repeated options are rejected rather than silently replacing authority.
func WithOutputQuota(b QuotaBinding) Option {
	return func(c *openConfig) error {
		if c.quota != nil {
			return errors.New("duplicate output quota option")
		}
		if err := b.Validate(); err != nil {
			return err
		}
		copy := b
		c.quota = &copy
		return nil
	}
}

// ConsumeResult distinguishes deliberate durable discard from an I/O failure.
// Successful calls consume the whole supplied slice; neither stream gets a separate budget.
type ConsumeResult struct {
	Consumed     int
	StoredBytes  uint64
	DroppedBytes uint64
	Truncated    bool
}

// QuotaInventory counts only retained v1 data, so controls never consume cursors.
type QuotaInventory struct {
	FinalCursor      Cursor `json:"final_cursor"`
	StdoutSequence   uint64 `json:"stdout_sequence"`
	StderrSequence   uint64 `json:"stderr_sequence"`
	StdoutBytes      uint64 `json:"stdout_bytes"`
	StderrBytes      uint64 `json:"stderr_bytes"`
	EncodedDataBytes uint64 `json:"encoded_data_bytes"`
}

// validate binds exact encoded overhead and bounded frame counts without overflow.
func (v QuotaInventory) validate(id Identity) error {
	if err := id.Validate(); err != nil {
		return err
	}
	if v.StdoutSequence > math.MaxUint64-v.StderrSequence || uint64(v.FinalCursor) != v.StdoutSequence+v.StderrSequence {
		return ErrCorrupt
	}
	for _, p := range [][2]uint64{{v.StdoutSequence, v.StdoutBytes}, {v.StderrSequence, v.StderrBytes}} {
		if (p[0] == 0) != (p[1] == 0) || p[1] < p[0] || (p[0] <= math.MaxUint64/uint64(outputquota.MaxPayloadBytes) && p[1] > p[0]*uint64(outputquota.MaxPayloadBytes)) {
			return ErrCorrupt
		}
	}
	overhead := uint64(framePrefixBytes + frameFixedBytes + frameCommitBytes + len(id.ContainerID) + len(id.AttemptID))
	if v.StdoutBytes > math.MaxUint64-v.StderrBytes {
		return ErrCorrupt
	}
	bytes := v.StdoutBytes + v.StderrBytes
	if uint64(v.FinalCursor) > (math.MaxUint64-bytes)/overhead || v.EncodedDataBytes != bytes+uint64(v.FinalCursor)*overhead {
		return ErrCorrupt
	}
	return nil
}

// QuotaPolicyRecord is the first durable record, required before workload launch.
type QuotaPolicyRecord struct {
	SchemaVersion  uint32       `json:"schema_version"`
	Kind           string       `json:"kind"`
	Binding        QuotaBinding `json:"binding"`
	ChecksumSHA256 string       `json:"checksum_sha256"`
}

// Validate requires the complete policy authority and its typed record checksum.
func (v QuotaPolicyRecord) Validate() error {
	if v.SchemaVersion != QuotaSchemaVersion || v.Kind != "policy" {
		return ErrUnsupportedSchema
	}
	if err := v.Binding.Validate(); err != nil {
		return err
	}
	return validateQuotaChecksum(v, v.ChecksumSHA256)
}

// QuotaTruncationRecord commits the first discarded bytes before success is reported.
// PrefixSHA256 covers every preceding encoded byte including the policy control.
type QuotaTruncationRecord struct {
	SchemaVersion      uint32         `json:"schema_version"`
	Kind               string         `json:"kind"`
	HeaderSHA256       string         `json:"header_sha256"`
	Inventory          QuotaInventory `json:"inventory"`
	PrefixBytes        uint64         `json:"prefix_bytes"`
	PrefixSHA256       string         `json:"prefix_sha256"`
	FirstDroppedStream Stream         `json:"first_dropped_stream"`
	FirstDroppedBytes  uint64         `json:"first_dropped_bytes"`
	ChecksumSHA256     string         `json:"checksum_sha256"`
}

// validate requires positive first loss while the scanner binds its prefix and identity.
func (v QuotaTruncationRecord) validate() error {
	if v.SchemaVersion != QuotaSchemaVersion || v.Kind != "truncated" {
		return ErrUnsupportedSchema
	}
	if !canonicalSealDigest(v.HeaderSHA256) || !canonicalSealDigest(v.PrefixSHA256) || v.PrefixBytes == 0 || !v.FirstDroppedStream.Valid() || v.FirstDroppedBytes == 0 {
		return ErrCorrupt
	}
	return validateQuotaChecksum(v, v.ChecksumSHA256)
}

// QuotaFinalRecord binds retained output and discard counts to a freshly drained terminal.
// A truncated final is never a complete raw-output proof or a legacy footer.
type QuotaFinalRecord struct {
	SchemaVersion      uint32         `json:"schema_version"`
	Kind               string         `json:"kind"`
	HeaderSHA256       string         `json:"header_sha256"`
	Request            SealRequest    `json:"request"`
	Inventory          QuotaInventory `json:"inventory"`
	PrefixBytes        uint64         `json:"prefix_bytes"`
	PrefixSHA256       string         `json:"prefix_sha256"`
	State              string         `json:"state"`
	StdoutDroppedBytes uint64         `json:"stdout_dropped_bytes"`
	StderrDroppedBytes uint64         `json:"stderr_dropped_bytes"`
	DroppedCountsExact bool           `json:"dropped_counts_exact"`
	ChecksumSHA256     string         `json:"checksum_sha256"`
}

// Validate checks bounded final vocabulary, exact retained counts and checksum.
func (v QuotaFinalRecord) Validate() error {
	if v.SchemaVersion != QuotaSchemaVersion || v.Kind != "final" {
		return ErrUnsupportedSchema
	}
	if err := errors.Join(v.Request.Validate(), v.Inventory.validate(v.Request.Identity)); err != nil {
		return err
	}
	if !canonicalSealDigest(v.HeaderSHA256) || !canonicalSealDigest(v.PrefixSHA256) || v.PrefixBytes == 0 {
		return ErrCorrupt
	}
	switch v.State {
	case "complete":
		if v.StdoutDroppedBytes != 0 || v.StderrDroppedBytes != 0 || !v.DroppedCountsExact {
			return ErrCorrupt
		}
	case "truncated":
		if v.StdoutDroppedBytes == 0 && v.StderrDroppedBytes == 0 {
			return ErrCorrupt
		}
	default:
		return ErrCorrupt
	}
	return validateQuotaChecksum(v, v.ChecksumSHA256)
}

// ValidateFor refuses a final record belonging to another terminal or incarnation.
func (v QuotaFinalRecord) ValidateFor(r SealRequest) error {
	if err := errors.Join(v.Validate(), r.Validate()); err != nil {
		return err
	}
	if v.Request != r {
		return ErrIdentityMismatch
	}
	return nil
}

// OutputFinalization keeps legacy and bounded terminal formats disjoint.
type OutputFinalization struct {
	Legacy *SealRecord
	Quota  *QuotaFinalRecord
}

// ValidateFor rejects missing/ambiguous alternatives and binds the exact terminal.
func (v OutputFinalization) ValidateFor(r SealRequest) error {
	if (v.Legacy == nil) == (v.Quota == nil) {
		return errors.New("output finalization requires one format")
	}
	if v.Legacy != nil {
		return v.Legacy.ValidateFor(r)
	}
	return v.Quota.ValidateFor(r)
}

// QuotaObservation reports only durable records; absent truncation is not no-loss proof.
// Final is omitted unless the caller supplies and matches independent terminal authority.
type QuotaObservation struct {
	Header     QuotaPolicyRecord
	Truncation *QuotaTruncationRecord
	Final      *QuotaFinalRecord
}

// quotaError preserves a stable corruption class and the precise internal cause.
func quotaError(label string, err error) error {
	return fmt.Errorf("%w: %s: %w", ErrCorrupt, label, err)
}
