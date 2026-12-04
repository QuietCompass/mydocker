package logstore

import (
	"bytes"
	"errors"
	"fmt"
	"hash"
	"math"

	"golang.org/x/sys/unix"
)

// quotaState is bounded writer-owned accounting; cancellation never consults it.
type quotaState struct {
	binding       QuotaBinding
	header        QuotaPolicyRecord
	headerSHA256  string
	inventory     QuotaInventory
	truncation    *QuotaTruncationRecord
	final         *QuotaFinalRecord
	digest        hash.Hash
	stdoutDropped uint64
	stderrDropped uint64
	droppedExact  bool
}

// openQuotaStoreLocked initializes or verifies one bound log while Open holds the commit lock.
// Every partial record is preserved; a complete old header is never replaced.
func openQuotaStoreLocked(file File, b QuotaBinding, size int64) (*Store, error) {
	if size == 0 {
		header := QuotaPolicyRecord{SchemaVersion: QuotaSchemaVersion, Kind: "policy", Binding: b}
		var err error
		header.ChecksumSHA256, err = quotaChecksum(header)
		if err != nil {
			return nil, err
		}
		encoded, err := encodeQuotaControl(header)
		if err != nil {
			return nil, err
		}
		if err = writeQuotaRecord(file, encoded); err != nil {
			return nil, err
		}
		size = int64(len(encoded))
	}
	scan, err := scanQuotaPage(file, b, size, 0, 0, false)
	if err != nil {
		return nil, err
	}
	if err = file.Sync(); err != nil {
		return nil, err
	}
	final, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if final.Size() != size {
		return nil, ErrCorrupt
	}
	q := &quotaState{binding: b, header: scan.header, headerSHA256: scan.headerSHA256, inventory: scan.inventory, truncation: scan.truncation, final: scan.final, digest: scan.digest, droppedExact: true}
	if q.truncation != nil {
		q.droppedExact = false
		if q.truncation.FirstDroppedStream == StreamStdout {
			q.stdoutDropped = q.truncation.FirstDroppedBytes
		} else {
			q.stderrDropped = q.truncation.FirstDroppedBytes
		}
	}
	store := &Store{file: file, identity: b.Identity, confirmedSize: size, quota: q, lastSequence: map[Stream]uint64{StreamStdout: scan.inventory.StdoutSequence, StreamStderr: scan.inventory.StderrSequence}, lastCursor: scan.inventory.FinalCursor}
	return store, nil
}

// writeQuotaRecord preserves the existing prepared/sync/commit/sync protocol.
// Callers hold the commit lock and reserve the complete encoded length beforehand.
func writeQuotaRecord(file File, encoded []byte) error {
	if len(encoded) < framePrefixBytes+8+frameCommitBytes {
		return ErrCorrupt
	}
	for _, part := range [][]byte{encoded[:len(encoded)-frameCommitBytes], encoded[len(encoded)-frameCommitBytes:]} {
		if err := writeFull(file, part); err != nil {
			return err
		}
		if err := file.Sync(); err != nil {
			return err
		}
	}
	return nil
}

// appendQuotaEncodedLocked commits one pre-budgeted record and retains the lock on failure.
func (store *Store) appendQuotaEncodedLocked(encoded []byte) error {
	q := store.quota
	poison := func(err error) error {
		store.appendPoisoned = err
		return fmt.Errorf("%w: %w", ErrAppendUnavailable, err)
	}
	if int64(len(encoded)) > q.binding.Policy.MaxSpoolBytes-store.confirmedSize {
		return poison(ErrCorrupt)
	}
	if err := acquireCommitLock(store.file, unix.F_WRLCK, true); err != nil {
		return poison(err)
	}
	before, err := store.file.Stat()
	if err != nil {
		return poison(err)
	}
	if before.Size() != store.confirmedSize {
		return poison(ErrCorrupt)
	}
	if err = writeQuotaRecord(store.file, encoded); err != nil {
		return poison(err)
	}
	actual := make([]byte, len(encoded))
	if err = readFullAt(store.file, actual, store.confirmedSize); err != nil {
		return poison(err)
	}
	after, err := store.file.Stat()
	if err != nil {
		return poison(err)
	}
	if !bytes.Equal(actual, encoded) || after.Size() != store.confirmedSize+int64(len(encoded)) {
		return poison(ErrCorrupt)
	}
	if err = releaseCommitLock(store.file); err != nil {
		return poison(err)
	}
	_, _ = q.digest.Write(encoded)
	store.confirmedSize += int64(len(encoded))
	return nil
}

// Consume durably retains a shared prefix or drains deliberate quota discard.
// Loss is successful consumption only after the first marker is durable; I/O failures remain errors.
func (store *Store) Consume(stream Stream, payload []byte) (ConsumeResult, error) {
	if store == nil {
		return ConsumeResult{}, ErrClosed
	}
	if store.quota == nil {
		if len(payload) == 0 {
			return ConsumeResult{}, nil
		}
		_, err := store.Append(stream, payload)
		if err != nil {
			return ConsumeResult{}, err
		}
		return ConsumeResult{Consumed: len(payload), StoredBytes: uint64(len(payload))}, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	var out ConsumeResult
	if store.closed {
		return out, ErrClosed
	}
	if !stream.Valid() {
		return out, errors.New("invalid quota stream")
	}
	if store.sealPending || store.quota.final != nil {
		return out, ErrSealed
	}
	if store.appendPoisoned != nil {
		return out, fmt.Errorf("%w: %w", ErrAppendUnavailable, store.appendPoisoned)
	}
	q := store.quota
	for len(payload) > 0 {
		if q.truncation != nil {
			n := uint64(len(payload))
			q.addDropped(stream, n)
			out.Consumed += len(payload)
			out.DroppedBytes += n
			out.Truncated = true
			return out, nil
		}
		overhead := int64(framePrefixBytes + frameFixedBytes + frameCommitBytes + len(store.identity.ContainerID) + len(store.identity.AttemptID))
		available := q.binding.Policy.MaxSpoolBytes - q.binding.Policy.ControlReserveBytes - int64(q.inventory.EncodedDataBytes) - overhead
		keep := len(payload)
		if int64(keep) > q.binding.Policy.MaxPayloadBytes {
			keep = int(q.binding.Policy.MaxPayloadBytes)
		}
		if int64(keep) > available {
			keep = int(available)
		}
		if keep <= 0 {
			marker := QuotaTruncationRecord{SchemaVersion: QuotaSchemaVersion, Kind: "truncated", HeaderSHA256: q.headerSHA256, Inventory: q.inventory, PrefixBytes: uint64(store.confirmedSize), PrefixSHA256: sealDigestText(q.digest.Sum(nil)), FirstDroppedStream: stream, FirstDroppedBytes: uint64(len(payload))}
			var err error
			marker.ChecksumSHA256, err = quotaChecksum(marker)
			if err != nil {
				return out, err
			}
			encoded, err := encodeQuotaControl(marker)
			if err != nil {
				return out, err
			}
			if err = store.appendQuotaEncodedLocked(encoded); err != nil {
				return out, err
			}
			q.truncation = &marker
			continue
		}
		if store.lastCursor == Cursor(math.MaxUint64) || store.lastSequence[stream] == math.MaxUint64 {
			return out, ErrCorrupt
		}
		frame := newFrame(store.identity, stream, store.lastCursor+1, store.lastSequence[stream]+1, payload[:keep])
		encoded, err := encodeFrame(frame)
		if err != nil {
			return out, err
		}
		if err = store.appendQuotaEncodedLocked(encoded); err != nil {
			return out, err
		}
		store.lastCursor = frame.Cursor
		store.lastSequence[stream] = frame.Sequence
		q.inventory.FinalCursor = frame.Cursor
		q.inventory.EncodedDataBytes += uint64(len(encoded))
		if stream == StreamStdout {
			q.inventory.StdoutSequence = frame.Sequence
			q.inventory.StdoutBytes += uint64(keep)
		} else {
			q.inventory.StderrSequence = frame.Sequence
			q.inventory.StderrBytes += uint64(keep)
		}
		out.Consumed += keep
		out.StoredBytes += uint64(keep)
		payload = payload[keep:]
	}
	out.Truncated = q.truncation != nil
	return out, nil
}

// addDropped saturates instead of wrapping; false exactness survives all later writes.
func (q *quotaState) addDropped(stream Stream, n uint64) {
	target := &q.stdoutDropped
	if stream == StreamStderr {
		target = &q.stderrDropped
	}
	if *target > math.MaxUint64-n {
		*target = math.MaxUint64
		q.droppedExact = false
	} else {
		*target += n
	}
}

// FinalizeOutput preserves the old footer for nil policy and never converts bounded finals.
// The caller must retain the existing fresh Wait, two-drain and durable-terminal qualification.
func (store *Store) FinalizeOutput(request SealRequest) (OutputFinalization, error) {
	if store == nil {
		return OutputFinalization{}, ErrClosed
	}
	if store.quota == nil {
		record, err := store.Seal(request)
		if err != nil {
			return OutputFinalization{}, err
		}
		return OutputFinalization{Legacy: &record}, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	q := store.quota
	if store.closed {
		return OutputFinalization{}, ErrClosed
	}
	if err := q.binding.validateFor(request); err != nil {
		return OutputFinalization{}, err
	}
	if q.final != nil {
		if err := q.final.ValidateFor(request); err != nil {
			return OutputFinalization{}, err
		}
		copy := *q.final
		return OutputFinalization{Quota: &copy}, nil
	}
	if store.sealPending || store.appendPoisoned != nil {
		return OutputFinalization{}, ErrSealUnavailable
	}
	store.sealPending = true
	scan, err := scanQuotaPage(store.file, q.binding, store.confirmedSize, 0, 0, false)
	if err != nil {
		return OutputFinalization{}, err
	}
	if scan.inventory != q.inventory || scan.prefixSHA256 != sealDigestText(q.digest.Sum(nil)) || scan.final != nil {
		return OutputFinalization{}, ErrCorrupt
	}
	state := "complete"
	if q.truncation != nil {
		state = "truncated"
	}
	record := QuotaFinalRecord{SchemaVersion: QuotaSchemaVersion, Kind: "final", HeaderSHA256: q.headerSHA256, Request: request, Inventory: q.inventory, PrefixBytes: uint64(store.confirmedSize), PrefixSHA256: scan.prefixSHA256, State: state, StdoutDroppedBytes: q.stdoutDropped, StderrDroppedBytes: q.stderrDropped, DroppedCountsExact: q.droppedExact}
	record.ChecksumSHA256, err = quotaChecksum(record)
	if err != nil {
		return OutputFinalization{}, err
	}
	encoded, err := encodeQuotaControl(record)
	if err != nil {
		return OutputFinalization{}, err
	}
	if err = store.appendQuotaEncodedLocked(encoded); err != nil {
		return OutputFinalization{}, err
	}
	q.final = &record
	copy := record
	return OutputFinalization{Quota: &copy}, nil
}
