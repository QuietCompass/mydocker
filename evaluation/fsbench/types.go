// Package fsbench owns deterministic filesystem benchmark fixtures and the
// evaluator-side reference workload. It never reads mydockerd-managed paths.
package fsbench

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
)

const (
	// FixtureSchemaVersion is the closed on-disk filesystem fixture manifest schema.
	FixtureSchemaVersion = uint32(1)
	// WorkloadSpecSchemaVersion is the closed input schema understood by the embedded workload.
	WorkloadSpecSchemaVersion = uint32(1)
	// WorkloadResultSchemaVersion is the path-free output schema emitted by the embedded workload.
	WorkloadResultSchemaVersion = uint32(1)
	// CopyResultSchemaVersion is the path-free byte-copy reference result schema.
	CopyResultSchemaVersion = uint32(1)
	// UsageSchemaVersion is the path-free filesystem usage result schema.
	UsageSchemaVersion = uint32(1)

	// FixtureLayoutID is the stable daemon configuration identity for this evaluator-owned OCI layout.
	FixtureLayoutID = "mydocker-fsbench-v1"
	// FixtureVersion is the semantic fixture/workload contract carried beside its schema number.
	FixtureVersion = "filesystem-fixture-v1"
	// FixtureReference is the stable OCI index reference attached to the fixture manifest.
	FixtureReference = "evaluation.mydocker.invalid/fsbench:fixture-v1"
	// TreeDigestMethod names the canonical directory-tree digest implemented by this package.
	TreeDigestMethod = "mtree-sha256-v1"
	// UsageMethod names the unique-inode lstat accounting implemented by this package.
	UsageMethod = "unique_inode_lstat_v1"
	// CopyMethod names the deliberately ordinary read/write copy reference.
	CopyMethod = "sorted_read_write_fsync_publish_v1"
	// DefaultWorkRoot is the only in-container workload destination.
	DefaultWorkRoot = "/benchmark/work"

	// SyncNone is valid only for the no-op workload.
	SyncNone = "none"
	// SyncData is the fixed sequential/random write durability policy.
	SyncData = "fdatasync_and_directory_fsync"
	// SyncDirectory is the fixed metadata workload durability policy.
	SyncDirectory = "directory_fsync"

	// MaxFixtureBinaryBytes bounds executable capture and OCI fixture memory use.
	MaxFixtureBinaryBytes = uint64(128 << 20)
	// MaxWorkloadBytes bounds any one workload-created regular file.
	MaxWorkloadBytes = uint64(1 << 30)
	// MaxWorkloadBlockBytes bounds one deterministic write buffer.
	MaxWorkloadBlockBytes = uint64(1 << 20)
	// MaxWorkloadOperations bounds random and derived metadata operations.
	MaxWorkloadOperations = uint64(1_000_000)
	// MaxWorkloadFiles bounds one metadata-heavy sample.
	MaxWorkloadFiles = uint64(10_000)
	// MaxWorkloadSeed prevents cross-language signed/unsigned ambiguity in raw evidence.
	MaxWorkloadSeed = uint64(math.MaxInt64)
	// MaxEncodedSpecBytes bounds the command-line base64 input before allocation.
	MaxEncodedSpecBytes = 64 << 10
	// MaxWorkloadResultBytes bounds one workload stdout line before decoding.
	MaxWorkloadResultBytes = 64 << 10
	// MaxCopyTreeBytes bounds evaluator-owned reference materialization.
	MaxCopyTreeBytes = uint64(2 << 30)
	// MaxCopyTreeEntries bounds traversal and metadata allocation.
	MaxCopyTreeEntries = uint64(100_000)
)

const (
	// WorkloadNoop measures no filesystem work and is useful for lifecycle correctness probes.
	WorkloadNoop = "noop"
	// WorkloadSequentialWrite writes one file from offset zero in fixed blocks.
	WorkloadSequentialWrite = "sequential_write"
	// WorkloadRandomWrite performs deterministic aligned writes into one pre-sized file.
	WorkloadRandomWrite = "random_write"
	// WorkloadMetadata performs deterministic create/stat/rename/remove operations.
	WorkloadMetadata = "metadata"
)

var sha256DigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Digest identifies bytes with an explicit, stable digest method.
type Digest struct {
	Method string `json:"method"`
	SHA256 string `json:"sha256"`
}

// FixtureIdentity is the path-free identity printed by fixture preparation and
// embedded unchanged in the durable fixture manifest.
type FixtureIdentity struct {
	SchemaVersion  uint32 `json:"schema_version"`
	Version        string `json:"version"`
	Kind           string `json:"kind"`
	LayoutID       string `json:"layout_id"`
	Reference      string `json:"reference"`
	SourceTree     Digest `json:"source_tree"`
	BinaryDigest   string `json:"binary_digest"`
	ConfigDigest   string `json:"config_digest"`
	LayerDigest    string `json:"layer_digest"`
	DiffID         string `json:"diff_id"`
	ManifestDigest string `json:"manifest_digest"`
}

// FixtureManifest is the strict, deterministic on-disk description used to
// verify that a prepared fixture still matches its original executable.
type FixtureManifest struct {
	SchemaVersion uint32          `json:"schema_version"`
	Version       string          `json:"version"`
	Kind          string          `json:"kind"`
	Architecture  string          `json:"architecture"`
	Identity      FixtureIdentity `json:"identity"`
}

// Usage contains unique-inode apparent and allocated byte accounting without
// disclosing the directory that was scanned.
type Usage struct {
	SchemaVersion  uint32 `json:"schema_version"`
	Method         string `json:"method"`
	ApparentBytes  uint64 `json:"apparent_bytes"`
	AllocatedBytes uint64 `json:"allocated_bytes"`
	Inodes         uint64 `json:"inodes"`
}

// CopyResult describes one fully synchronized and atomically published
// evaluator-owned byte-copy reference without retaining either host path.
type CopyResult struct {
	SchemaVersion    uint32 `json:"schema_version"`
	Method           string `json:"method"`
	SourceTree       Digest `json:"source_tree"`
	DurationNS       int64  `json:"duration_ns"`
	DestinationUsage Usage  `json:"destination_usage"`
}

// WorkloadSpec is the closed canonical input shared by native and OverlayFS
// executions. Fields not owned by the selected kind must remain zero.
type WorkloadSpec struct {
	SchemaVersion uint32 `json:"schema_version"`
	Kind          string `json:"kind"`
	TotalBytes    uint64 `json:"total_bytes,omitempty"`
	BlockBytes    uint64 `json:"block_bytes,omitempty"`
	Operations    uint64 `json:"operations,omitempty"`
	Files         uint64 `json:"files,omitempty"`
	Seed          uint64 `json:"seed,omitempty"`
	SyncPolicy    string `json:"sync_policy"`
}

// WorkloadResult is the single path-free record emitted after all timed work
// and untimed correctness checks have completed.
type WorkloadResult struct {
	SchemaVersion       uint32 `json:"schema_version"`
	Kind                string `json:"kind"`
	SpecDigest          string `json:"spec_digest"`
	SelfBinarySHA256    string `json:"self_binary_sha256"`
	RequestedBytes      uint64 `json:"requested_bytes"`
	CompletedBytes      uint64 `json:"completed_bytes"`
	RequestedOperations uint64 `json:"requested_operations"`
	CompletedOperations uint64 `json:"completed_operations"`
	RequestedFiles      uint64 `json:"requested_files"`
	CompletedFiles      uint64 `json:"completed_files"`
	SyncPolicy          string `json:"sync_policy"`
	DurationNS          int64  `json:"duration_ns"`
	ChecksumSHA256      string `json:"checksum_sha256"`
}

// Validate rejects incomplete or future filesystem usage evidence before it is
// embedded in a copy or raw benchmark record.
func (usage Usage) Validate() error {
	if usage.SchemaVersion != UsageSchemaVersion || usage.Method != UsageMethod || usage.Inodes == 0 {
		return errors.New("invalid filesystem usage evidence")
	}
	return nil
}

// Validate checks the byte-copy method, source identity, monotonic duration,
// and nested usage without introducing either source or destination paths.
func (result CopyResult) Validate() error {
	if result.SchemaVersion != CopyResultSchemaVersion || result.Method != CopyMethod || result.DurationNS < 0 {
		return errors.New("invalid byte-copy result schema or duration")
	}
	if result.SourceTree.Method != TreeDigestMethod || !validDigest(result.SourceTree.SHA256) {
		return errors.New("invalid byte-copy source identity")
	}
	return result.DestinationUsage.Validate()
}

// Validate rejects any fixture identity that is incomplete or uses a future
// vocabulary the current verifier cannot reproduce.
func (identity FixtureIdentity) Validate() error {
	if identity.SchemaVersion != FixtureSchemaVersion || identity.Version != FixtureVersion || identity.Kind != "filesystem_fixture" {
		return errors.New("unsupported fixture identity schema")
	}
	if identity.LayoutID != FixtureLayoutID || identity.Reference != FixtureReference {
		return errors.New("unexpected fixture layout identity")
	}
	if identity.SourceTree.Method != TreeDigestMethod || !validDigest(identity.SourceTree.SHA256) {
		return errors.New("invalid fixture source-tree digest")
	}
	for _, digest := range []string{identity.BinaryDigest, identity.ConfigDigest, identity.LayerDigest, identity.DiffID, identity.ManifestDigest} {
		if !validDigest(digest) {
			return errors.New("invalid fixture content digest")
		}
	}
	if identity.LayerDigest != identity.DiffID {
		return errors.New("uncompressed fixture layer digest must equal diffID")
	}
	return nil
}

// Validate enforces the one workload-kind-specific field set and every size,
// count, seed, sync, and arithmetic bound before filesystem side effects.
func (spec WorkloadSpec) Validate() error {
	if spec.SchemaVersion != WorkloadSpecSchemaVersion {
		return errors.New("unsupported workload spec schema")
	}
	if spec.Seed > MaxWorkloadSeed {
		return errors.New("workload seed exceeds the supported bound")
	}
	switch spec.Kind {
	case WorkloadNoop:
		if spec.TotalBytes != 0 || spec.BlockBytes != 0 || spec.Operations != 0 || spec.Files != 0 || spec.Seed != 0 || spec.SyncPolicy != SyncNone {
			return errors.New("noop workload contains fields owned by another kind")
		}
	case WorkloadSequentialWrite:
		if spec.TotalBytes == 0 || spec.TotalBytes > MaxWorkloadBytes || spec.BlockBytes == 0 || spec.BlockBytes > MaxWorkloadBlockBytes {
			return errors.New("sequential workload size or block is outside the supported bounds")
		}
		if spec.Operations != 0 || spec.Files != 0 || spec.Seed != 0 || spec.SyncPolicy != SyncData {
			return errors.New("sequential workload contains incompatible fields")
		}
		operations := divideRoundUp(spec.TotalBytes, spec.BlockBytes)
		if operations == 0 || operations > MaxWorkloadOperations {
			return errors.New("sequential workload operation count exceeds the supported bound")
		}
	case WorkloadRandomWrite:
		if spec.TotalBytes == 0 || spec.TotalBytes > MaxWorkloadBytes || spec.BlockBytes == 0 || spec.BlockBytes > MaxWorkloadBlockBytes || spec.BlockBytes > spec.TotalBytes {
			return errors.New("random workload size or block is outside the supported bounds")
		}
		if spec.TotalBytes%spec.BlockBytes != 0 {
			return errors.New("random workload file size must be block aligned")
		}
		if spec.Operations == 0 || spec.Operations > MaxWorkloadOperations || spec.Files != 0 || spec.SyncPolicy != SyncData {
			return errors.New("random workload operation count or fields are invalid")
		}
		if spec.Operations > math.MaxUint64/spec.BlockBytes {
			return errors.New("random workload requested bytes overflow")
		}
	case WorkloadMetadata:
		if spec.Files == 0 || spec.Files > MaxWorkloadFiles || spec.TotalBytes != 0 || spec.BlockBytes != 0 || spec.Operations != 0 || spec.Seed != 0 || spec.SyncPolicy != SyncDirectory {
			return errors.New("metadata workload count or fields are invalid")
		}
		if spec.Files > MaxWorkloadOperations/4 {
			return errors.New("metadata workload operation count exceeds the supported bound")
		}
	default:
		return errors.New("unsupported workload kind")
	}
	return nil
}

// CanonicalJSON returns the only accepted JSON representation and is also the
// byte sequence bound by SpecDigest.
func (spec WorkloadSpec) CanonicalJSON() ([]byte, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(spec)
}

// DigestSHA256 returns the OCI-style digest of the canonical workload bytes.
func (spec WorkloadSpec) DigestSHA256() (string, error) {
	payload, err := spec.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return digestBytes(payload), nil
}

// ParseSpecBase64 strictly decodes canonical JSON and refuses whitespace,
// unknown members, trailing documents, alternate field order, and oversized input.
func ParseSpecBase64(encoded string) (WorkloadSpec, error) {
	if encoded == "" || len(encoded) > MaxEncodedSpecBytes {
		return WorkloadSpec{}, errors.New("encoded workload spec is missing or too large")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return WorkloadSpec{}, errors.New("workload spec is not strict standard base64")
	}
	if base64.StdEncoding.EncodeToString(payload) != encoded {
		return WorkloadSpec{}, errors.New("workload spec base64 is not canonical")
	}
	if len(payload) == 0 || len(payload) > MaxEncodedSpecBytes {
		return WorkloadSpec{}, errors.New("decoded workload spec is missing or too large")
	}
	var spec WorkloadSpec
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&spec); err != nil {
		return WorkloadSpec{}, errors.New("workload spec is not strict JSON")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return WorkloadSpec{}, errors.New("workload spec has trailing JSON data")
	}
	canonical, err := spec.CanonicalJSON()
	if err != nil {
		return WorkloadSpec{}, err
	}
	if !bytes.Equal(payload, canonical) {
		return WorkloadSpec{}, errors.New("workload spec is not canonical JSON")
	}
	return spec, nil
}

// Validate checks that a completed result is internally bounded, path-free,
// and consistent with its selected workload kind.
func (result WorkloadResult) Validate() error {
	if result.SchemaVersion != WorkloadResultSchemaVersion || result.DurationNS < 0 {
		return errors.New("invalid workload result schema or duration")
	}
	if !validDigest(result.SpecDigest) || !validDigest(result.SelfBinarySHA256) || !validDigest(result.ChecksumSHA256) {
		return errors.New("invalid workload result digest")
	}
	if result.Kind == "" || result.SyncPolicy == "" {
		return errors.New("incomplete workload result")
	}
	if result.CompletedBytes != result.RequestedBytes || result.CompletedOperations != result.RequestedOperations || result.CompletedFiles != result.RequestedFiles {
		return errors.New("incomplete workload result counts")
	}
	switch result.Kind {
	case WorkloadNoop:
		if result.SyncPolicy != SyncNone || result.RequestedBytes != 0 || result.RequestedOperations != 0 || result.RequestedFiles != 0 {
			return errors.New("noop result contains workload counts")
		}
	case WorkloadSequentialWrite, WorkloadRandomWrite:
		if result.SyncPolicy != SyncData || result.RequestedBytes == 0 || result.RequestedOperations == 0 || result.RequestedFiles != 1 {
			return errors.New("write result contains invalid counts or sync policy")
		}
	case WorkloadMetadata:
		if result.SyncPolicy != SyncDirectory || result.RequestedBytes != 0 || result.RequestedFiles == 0 || result.RequestedFiles > math.MaxUint64/4 || result.RequestedOperations != result.RequestedFiles*4 {
			return errors.New("metadata result contains invalid counts or sync policy")
		}
	default:
		return errors.New("unsupported workload result kind")
	}
	return nil
}

// ParseWorkloadResultLine accepts exactly one canonical JSON line emitted by
// the fixture binary and rejects unknown fields, trailing bytes, and variants.
func ParseWorkloadResultLine(payload []byte) (WorkloadResult, error) {
	if len(payload) == 0 || len(payload) > MaxWorkloadResultBytes || payload[len(payload)-1] != '\n' || bytes.Count(payload, []byte{'\n'}) != 1 {
		return WorkloadResult{}, errors.New("workload output must be exactly one bounded JSON line")
	}
	document := payload[:len(payload)-1]
	var result WorkloadResult
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return WorkloadResult{}, errors.New("workload output is not strict JSON")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return WorkloadResult{}, errors.New("workload output has trailing JSON data")
	}
	if err := result.Validate(); err != nil {
		return WorkloadResult{}, err
	}
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(document, canonical) {
		return WorkloadResult{}, errors.New("workload output is not canonical JSON")
	}
	return result, nil
}

// digestBytes returns a lowercase OCI-style SHA-256 identity.
func digestBytes(payload []byte) string {
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:])
}

// validDigest recognizes the sole digest algorithm used by fixture and workload evidence.
func validDigest(value string) bool {
	return sha256DigestPattern.MatchString(value)
}

// divideRoundUp returns ceil(numerator/denominator) for validated non-zero inputs.
func divideRoundUp(numerator, denominator uint64) uint64 {
	return 1 + (numerator-1)/denominator
}

// safeError removes filesystem and argv detail from errors crossing the workload CLI boundary.
func safeError(operation string, err error) error {
	if err == nil {
		return nil
	}
	operation = strings.TrimSpace(operation)
	if operation == "" {
		operation = "filesystem benchmark operation"
	}
	return fmt.Errorf("%s failed", operation)
}
