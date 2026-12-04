package logstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

// SealSchemaVersion identifies the terminal footer; ordinary data frames retain schema 1.
const SealSchemaVersion uint32 = 2

const maxSealJSONBytes = 16 << 10

var (
	// ErrSealed rejects appends after a footer or a sealing attempt has frozen the log.
	ErrSealed = errors.New("workload log is sealed or sealing")
	// ErrSealUnavailable preserves an uncertain sealing attempt without truncating or appending over it.
	ErrSealUnavailable = errors.New("workload log seal requires inspection after close")
	// ErrSealIncomplete identifies a recognizable interrupted footer that must never be repaired as an append tail.
	ErrSealIncomplete = errors.New("workload log contains an incomplete seal")
)

// SealRequest binds the trusted wrapper's drained child-exit fact to one immutable log owner.
type SealRequest struct {
	Owner                 ownership.OwnerKey `json:"owner"`
	Identity              Identity           `json:"identity"`
	WrapperEvidenceSHA256 string             `json:"wrapper_evidence_sha256"`
	TerminalSHA256        string             `json:"terminal_sha256"`
}

// Validate requires an exact Container owner and canonical digests supplied by trusted runtime wiring.
func (request SealRequest) Validate() error {
	if err := request.Owner.Validate(); err != nil {
		return fmt.Errorf("seal owner: %w", err)
	}
	if err := request.Identity.Validate(); err != nil {
		return err
	}
	if request.Owner.Target.Kind != operation.TargetContainer || request.Owner.Target.ID != string(request.Identity.ContainerID) {
		return fmt.Errorf("%w: seal owner does not target the Container", ErrIdentityMismatch)
	}
	if !canonicalSealDigest(request.WrapperEvidenceSHA256) || !canonicalSealDigest(request.TerminalSHA256) {
		return errors.New("seal requires canonical wrapper and terminal SHA256")
	}
	return nil
}

// SealRecord is the unique footer binding byte-exact v1 history to one drained terminal fact.
// DataBytes and DataSHA256 cover all preceding raw v1 records, including their framing and commit markers.
type SealRecord struct {
	SchemaVersion  uint32      `json:"schema_version"`
	Request        SealRequest `json:"request"`
	FinalCursor    Cursor      `json:"final_cursor"`
	StdoutSequence uint64      `json:"stdout_sequence"`
	StderrSequence uint64      `json:"stderr_sequence"`
	StdoutBytes    uint64      `json:"stdout_bytes"`
	StderrBytes    uint64      `json:"stderr_bytes"`
	DataBytes      uint64      `json:"data_bytes"`
	DataSHA256     string      `json:"data_sha256"`
	ChecksumSHA256 string      `json:"checksum_sha256"`
}

// Clone returns an independent value; all footer fields, including ownership, are value types.
func (record SealRecord) Clone() SealRecord { return record }

// Validate rejects unsupported, inconsistent, overflowing or incorrectly checksummed footer claims.
func (record SealRecord) Validate() error {
	if record.SchemaVersion != SealSchemaVersion {
		return fmt.Errorf("%w: seal version %d", ErrUnsupportedSchema, record.SchemaVersion)
	}
	if err := record.Request.Validate(); err != nil {
		return err
	}
	if record.StdoutSequence > math.MaxUint64-record.StderrSequence || uint64(record.FinalCursor) != record.StdoutSequence+record.StderrSequence {
		return errors.New("seal stream sequences do not equal its final cursor")
	}
	for _, stream := range [][2]uint64{{record.StdoutSequence, record.StdoutBytes}, {record.StderrSequence, record.StderrBytes}} {
		if (stream[0] == 0) != (stream[1] == 0) || stream[1] < stream[0] || (stream[0] <= math.MaxUint64/MaxPayloadBytes && stream[1] > stream[0]*MaxPayloadBytes) {
			return errors.New("seal stream byte count differs from its sequence bounds")
		}
	}
	overhead := uint64(framePrefixBytes + frameFixedBytes + frameCommitBytes + len(record.Request.Identity.ContainerID) + len(record.Request.Identity.AttemptID))
	if record.StdoutBytes > math.MaxUint64-record.StderrBytes {
		return errors.New("seal payload byte count overflows")
	}
	payloadBytes := record.StdoutBytes + record.StderrBytes
	if uint64(record.FinalCursor) > (math.MaxUint64-payloadBytes)/overhead || record.DataBytes != payloadBytes+uint64(record.FinalCursor)*overhead || record.DataBytes > math.MaxInt64 {
		return errors.New("seal raw byte count differs from its frame inventory")
	}
	if !canonicalSealDigest(record.DataSHA256) || !canonicalSealDigest(record.ChecksumSHA256) {
		return errors.New("seal data and record digests must be canonical SHA256")
	}
	if record.DataBytes == 0 && record.DataSHA256 != payloadDigest(nil) {
		return errors.New("empty seal must identify the empty data prefix")
	}
	digest, err := sealChecksum(record)
	if err != nil || record.ChecksumSHA256 != digest {
		return errors.Join(errors.New("seal checksum does not match its complete record"), err)
	}
	return nil
}

// ValidateFor additionally requires the caller's exact owner, Attempt, wrapper and terminal binding.
func (record SealRecord) ValidateFor(request SealRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if err := record.Validate(); err != nil {
		return err
	}
	if record.Request != request {
		return fmt.Errorf("%w: seal differs from the expected terminal binding", ErrIdentityMismatch)
	}
	return nil
}

// canonicalSealDigest recognizes only complete lowercase hexadecimal SHA256 values.
func canonicalSealDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, character := range value {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

// sealChecksum hashes the fixed struct encoding with an explicit empty checksum field.
func sealChecksum(record SealRecord) (string, error) {
	record.ChecksumSHA256 = ""
	payload, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	return payloadDigest(payload), nil
}

// encodeSeal preserves the legacy framing envelope so old decoders reject the new body schema.
func encodeSeal(record SealRecord) ([]byte, error) {
	if err := record.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	if len(payload) > maxSealJSONBytes {
		return nil, errors.New("seal exceeds its bounded JSON size")
	}
	bodyLength := 8 + len(payload)
	encoded := make([]byte, framePrefixBytes+bodyLength+frameCommitBytes)
	binary.BigEndian.PutUint64(encoded[:8], uint64(bodyLength))
	binary.BigEndian.PutUint64(encoded[8:16], ^uint64(bodyLength))
	body := encoded[framePrefixBytes : framePrefixBytes+bodyLength]
	copy(body[:4], frameMagic[:])
	binary.BigEndian.PutUint32(body[4:8], SealSchemaVersion)
	copy(body[8:], payload)
	digest := digestRecord(encoded[:16], body)
	copy(encoded[16:48], digest[:])
	copy(encoded[framePrefixBytes+bodyLength:], frameCommitMagic[:])
	copy(encoded[framePrefixBytes+bodyLength+8:], digest[:])
	return encoded, nil
}

// decodeSeal validates strict JSON including explicit zero-valued and nested fields before accepting a footer.
func decodeSeal(body []byte) (SealRecord, error) {
	if len(body) < frameFixedBytes || len(body)-8 > maxSealJSONBytes || string(body[:4]) != string(frameMagic[:]) || binary.BigEndian.Uint32(body[4:8]) != SealSchemaVersion {
		return SealRecord{}, fmt.Errorf("%w: invalid seal body", ErrCorrupt)
	}
	var record SealRecord
	if err := strictjson.Decode(body[8:], &record); err != nil {
		return SealRecord{}, fmt.Errorf("%w: seal JSON: %v", ErrCorrupt, err)
	}
	canonical, err := json.Marshal(record)
	if err != nil {
		return SealRecord{}, err
	}
	var supplied, expected any
	for _, item := range []struct {
		payload []byte
		target  *any
	}{{body[8:], &supplied}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(item.payload))
		decoder.UseNumber()
		if err := decoder.Decode(item.target); err != nil {
			return SealRecord{}, fmt.Errorf("%w: seal JSON structure: %v", ErrCorrupt, err)
		}
	}
	if !reflect.DeepEqual(supplied, expected) {
		return SealRecord{}, fmt.Errorf("%w: seal requires every canonical field without null", ErrCorrupt)
	}
	if err := record.Validate(); err != nil {
		return SealRecord{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return record, nil
}

// Seal freezes appends, derives evidence from the complete committed prefix and writes one terminal footer.
// Failed attempts retain their bytes and lock until Close; they never authorize repair or another append.
func (store *Store) Seal(request SealRequest) (SealRecord, error) {
	if err := request.Validate(); err != nil {
		return SealRecord{}, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.closed {
		return SealRecord{}, ErrClosed
	}
	if store.quota != nil {
		return SealRecord{}, ErrQuotaRequired
	}
	if request.Identity != store.identity {
		return SealRecord{}, ErrIdentityMismatch
	}
	if store.seal != nil {
		if err := store.seal.ValidateFor(request); err != nil {
			return SealRecord{}, err
		}
		return store.seal.Clone(), nil
	}
	if store.sealPending || store.appendPoisoned != nil {
		return SealRecord{}, ErrSealUnavailable
	}
	store.sealPending = true
	if err := acquireCommitLock(store.file, unix.F_WRLCK, true); err != nil {
		return SealRecord{}, fmt.Errorf("%w: lock: %w", ErrSealUnavailable, err)
	}
	info, err := store.file.Stat()
	if err != nil {
		return SealRecord{}, fmt.Errorf("%w: stat: %w", ErrSealUnavailable, err)
	}
	if info.Size() != store.confirmedSize {
		return SealRecord{}, fmt.Errorf("%w: seal requires the exact confirmed size", ErrSealUnavailable)
	}
	scan, err := scanFramePage(store.file, store.identity, info.Size(), 0, 0, false, false)
	if err != nil {
		return SealRecord{}, fmt.Errorf("%w: %w", ErrSealUnavailable, err)
	}
	if scan.seal != nil || scan.validSize != info.Size() || scan.lastCursor != store.lastCursor || scan.lastSequence[StreamStdout] != store.lastSequence[StreamStdout] || scan.lastSequence[StreamStderr] != store.lastSequence[StreamStderr] {
		return SealRecord{}, fmt.Errorf("%w: seal requires the exact confirmed frame inventory", ErrSealUnavailable)
	}
	record := SealRecord{SchemaVersion: SealSchemaVersion, Request: request, FinalCursor: scan.lastCursor,
		StdoutSequence: scan.lastSequence[StreamStdout], StderrSequence: scan.lastSequence[StreamStderr],
		StdoutBytes: scan.stdoutBytes, StderrBytes: scan.stderrBytes, DataBytes: uint64(scan.validSize), DataSHA256: scan.dataSHA256}
	record.ChecksumSHA256, err = sealChecksum(record)
	if err != nil {
		return SealRecord{}, err
	}
	encoded, err := encodeSeal(record)
	if err != nil {
		return SealRecord{}, err
	}
	if store.confirmedSize > math.MaxInt64-int64(len(encoded)) {
		return SealRecord{}, fmt.Errorf("%w: seal size overflows", ErrSealUnavailable)
	}
	for _, fragment := range [][]byte{encoded[:len(encoded)-frameCommitBytes], encoded[len(encoded)-frameCommitBytes:]} {
		if err := writeFull(store.file, fragment); err != nil {
			return SealRecord{}, fmt.Errorf("%w: write: %w", ErrSealUnavailable, err)
		}
		if err := store.file.Sync(); err != nil {
			return SealRecord{}, fmt.Errorf("%w: sync: %w", ErrSealUnavailable, err)
		}
	}
	finalSize := store.confirmedSize + int64(len(encoded))
	verified, err := scanFramePage(store.file, store.identity, finalSize, 0, 0, false, false)
	if err != nil {
		return SealRecord{}, fmt.Errorf("%w: readback: %w", ErrSealUnavailable, err)
	}
	if verified.seal == nil || *verified.seal != record {
		return SealRecord{}, fmt.Errorf("%w: footer readback differs from the intended record", ErrSealUnavailable)
	}
	if err := releaseCommitLock(store.file); err != nil {
		return SealRecord{}, fmt.Errorf("%w: unlock: %w", ErrSealUnavailable, err)
	}
	store.confirmedSize = finalSize
	store.seal = &record
	return record.Clone(), nil
}

// sealDigestText renders a scan's raw-prefix digest without retaining the complete history.
func sealDigestText(digest []byte) string { return hex.EncodeToString(digest) }
