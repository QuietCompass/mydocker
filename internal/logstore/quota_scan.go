package logstore

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"math"

	"mydocker/internal/outputquota"
)

// quotaScan retains only a bounded page, three controls and fixed counters.
type quotaScan struct {
	frames       []Frame
	header       QuotaPolicyRecord
	headerSHA256 string
	truncation   *QuotaTruncationRecord
	final        *QuotaFinalRecord
	inventory    QuotaInventory
	validSize    int64
	prefixSHA256 string
	digest       hash.Hash
	controls     uint32
	controlBytes uint64
}

// scanQuotaPage validates every encoded byte without any tail repair or authority adoption.
// The caller supplies an immutable expected binding and a synchronized snapshot size.
func scanQuotaPage(file File, b QuotaBinding, size int64, after Cursor, limit int, collect bool) (quotaScan, error) {
	var out quotaScan
	if limit < 0 {
		return out, ErrInvalidLimit
	}
	if err := b.Validate(); err != nil {
		return out, err
	}
	if size <= 0 {
		return out, ErrQuotaIncomplete
	}
	if size > b.Policy.MaxSpoolBytes {
		return out, quotaError("file exceeds total budget", ErrCorrupt)
	}
	digest := sha256.New()
	var scratch []byte
	for offset := int64(0); offset < size; {
		remaining := size - offset
		if remaining < framePrefixBytes+8 {
			return quotaScan{}, ErrQuotaIncomplete
		}
		var prefix [framePrefixBytes]byte
		if err := readFullAt(file, prefix[:], offset); err != nil {
			return quotaScan{}, err
		}
		length := binary.BigEndian.Uint64(prefix[:8])
		if binary.BigEndian.Uint64(prefix[8:16]) != ^length {
			return quotaScan{}, ErrCorrupt
		}
		var header [8]byte
		if err := readFullAt(file, header[:], offset+framePrefixBytes); err != nil {
			return quotaScan{}, err
		}
		if string(header[:4]) != string(frameMagic[:]) {
			return quotaScan{}, ErrCorrupt
		}
		schema := binary.BigEndian.Uint32(header[4:8])
		maximum := uint64(frameFixedBytes+2*maxIdentityBytes) + uint64(outputquota.MaxPayloadBytes)
		if schema == QuotaSchemaVersion {
			maximum = uint64(outputquota.MaxControlRecordBytes) - framePrefixBytes - frameCommitBytes
		} else if schema != SchemaVersion {
			return quotaScan{}, ErrUnsupportedSchema
		}
		if length < 8 || length > maximum {
			return quotaScan{}, ErrCorrupt
		}
		total := uint64(framePrefixBytes) + length + frameCommitBytes
		if total > uint64(remaining) {
			return quotaScan{}, ErrQuotaIncomplete
		}
		if cap(scratch) < int(length) {
			scratch = make([]byte, int(length))
		}
		body := scratch[:int(length)]
		if err := readFullAt(file, body, offset+framePrefixBytes); err != nil {
			return quotaScan{}, err
		}
		recordDigest := digestRecord(prefix[:16], body)
		if !equalDigest(recordDigest[:], prefix[16:]) {
			return quotaScan{}, ErrCorrupt
		}
		var commit [frameCommitBytes]byte
		if err := readFullAt(file, commit[:], offset+framePrefixBytes+int64(length)); err != nil {
			return quotaScan{}, err
		}
		if string(commit[:8]) != string(frameCommitMagic[:]) || !equalDigest(commit[8:], recordDigest[:]) {
			return quotaScan{}, ErrQuotaIncomplete
		}
		if out.final != nil {
			return quotaScan{}, ErrCorrupt
		}
		beforeSHA := sealDigestText(digest.Sum(nil))
		if schema == QuotaSchemaVersion {
			out.controls++
			out.controlBytes += total
			if out.controls > b.Policy.MaxControlRecords || out.controlBytes > uint64(b.Policy.ControlReserveBytes) {
				return quotaScan{}, ErrCorrupt
			}
			value, err := decodeQuotaControl(body)
			if err != nil {
				return quotaScan{}, quotaError("control", err)
			}
			switch v := value.(type) {
			case *QuotaPolicyRecord:
				if offset != 0 || v.Binding != b {
					return quotaScan{}, ErrIdentityMismatch
				}
				out.header = *v
			case *QuotaTruncationRecord:
				if out.header.SchemaVersion == 0 || out.truncation != nil || v.HeaderSHA256 != out.headerSHA256 || v.Inventory != out.inventory || v.PrefixBytes != uint64(offset) || v.PrefixSHA256 != beforeSHA {
					return quotaScan{}, ErrCorrupt
				}
				if err := v.Inventory.validate(b.Identity); err != nil {
					return quotaScan{}, err
				}
				overhead := uint64(framePrefixBytes + frameFixedBytes + frameCommitBytes + len(b.Identity.ContainerID) + len(b.Identity.AttemptID))
				if uint64(b.Policy.MaxSpoolBytes-b.Policy.ControlReserveBytes)-v.Inventory.EncodedDataBytes > overhead {
					return quotaScan{}, ErrCorrupt
				}
				out.truncation = v
			case *QuotaFinalRecord:
				if out.header.SchemaVersion == 0 || v.HeaderSHA256 != out.headerSHA256 || v.Inventory != out.inventory || v.PrefixBytes != uint64(offset) || v.PrefixSHA256 != beforeSHA || int64(total) != remaining {
					return quotaScan{}, ErrCorrupt
				}
				if err := b.validateFor(v.Request); err != nil {
					return quotaScan{}, err
				}
				if out.truncation == nil {
					if v.State != "complete" {
						return quotaScan{}, ErrCorrupt
					}
				} else {
					if v.State != "truncated" {
						return quotaScan{}, ErrCorrupt
					}
					n := v.StdoutDroppedBytes
					if out.truncation.FirstDroppedStream == StreamStderr {
						n = v.StderrDroppedBytes
					}
					if n < out.truncation.FirstDroppedBytes {
						return quotaScan{}, ErrCorrupt
					}
				}
				out.final = v
			}
		} else {
			if out.header.SchemaVersion == 0 || out.truncation != nil {
				return quotaScan{}, ErrCorrupt
			}
			frame, err := decodeFrame(body)
			if err != nil {
				return quotaScan{}, err
			}
			if frame.Identity != b.Identity {
				return quotaScan{}, ErrIdentityMismatch
			}
			if len(frame.Payload) > int(b.Policy.MaxPayloadBytes) || out.inventory.FinalCursor == Cursor(math.MaxUint64) || frame.Cursor != out.inventory.FinalCursor+1 {
				return quotaScan{}, ErrCorrupt
			}
			sequence, count := &out.inventory.StdoutSequence, &out.inventory.StdoutBytes
			if frame.Stream == StreamStderr {
				sequence, count = &out.inventory.StderrSequence, &out.inventory.StderrBytes
			}
			if *sequence == math.MaxUint64 || frame.Sequence != *sequence+1 || *count > math.MaxUint64-uint64(len(frame.Payload)) {
				return quotaScan{}, ErrCorrupt
			}
			*sequence = frame.Sequence
			*count += uint64(len(frame.Payload))
			out.inventory.FinalCursor = frame.Cursor
			out.inventory.EncodedDataBytes += total
			if out.inventory.EncodedDataBytes > uint64(b.Policy.MaxSpoolBytes-b.Policy.ControlReserveBytes) {
				return quotaScan{}, ErrCorrupt
			}
			if collect && frame.Cursor > after && (limit == 0 || len(out.frames) < limit) {
				out.frames = append(out.frames, frame.Clone())
			}
		}
		_, _ = digest.Write(prefix[:])
		_, _ = digest.Write(body)
		_, _ = digest.Write(commit[:])
		offset += int64(total)
		if out.headerSHA256 == "" {
			out.headerSHA256 = sealDigestText(digest.Sum(nil))
		}
	}
	if out.header.SchemaVersion == 0 {
		return quotaScan{}, ErrQuotaIncomplete
	}
	if err := out.inventory.validate(b.Identity); err != nil {
		return quotaScan{}, err
	}
	stat, err := file.Stat()
	if err != nil {
		return quotaScan{}, err
	}
	if stat.Size() < size || stat.Size() > b.Policy.MaxSpoolBytes || (out.final != nil && stat.Size() != size) {
		return quotaScan{}, errors.New("bounded log size changed")
	}
	if after > out.inventory.FinalCursor {
		return quotaScan{}, &CursorGapError{Requested: after, LastAvailable: out.inventory.FinalCursor}
	}
	out.validSize = size
	out.prefixSHA256 = sealDigestText(digest.Sum(nil))
	out.digest = digest
	return out, nil
}
