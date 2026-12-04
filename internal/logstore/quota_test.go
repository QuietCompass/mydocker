package logstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/outputquota"
)

// testQuotaBinding supplies synthetic owner/config authority without any process or kernel action.
func testQuotaBinding(t *testing.T, limit int64) (QuotaBinding, SealRequest) {
	t.Helper()
	r := testSealRequest(t)
	p, err := outputquota.Resolve(limit)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := p.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	return QuotaBinding{Owner: r.Owner, Identity: r.Identity, WrapperEvidenceSHA256: r.WrapperEvidenceSHA256, Policy: p, PolicySHA256: digest}, r
}

// quotaRawRecords splits a known complete fixture independently of the production scanner.
func quotaRawRecords(t *testing.T, raw []byte) [][]byte {
	t.Helper()
	var records [][]byte
	for len(raw) > 0 {
		if len(raw) < framePrefixBytes {
			t.Fatal("fixture prefix")
		}
		n := framePrefixBytes + int(binary.BigEndian.Uint64(raw[:8])) + frameCommitBytes
		if n > len(raw) {
			t.Fatal("fixture length")
		}
		records = append(records, append([]byte(nil), raw[:n]...))
		raw = raw[n:]
	}
	return records
}

// TestQuotaRetainedPrefixAndFinal proves exact bytes, encoded limits, pagination, and disjoint final formats.
func TestQuotaRetainedPrefixAndFinal(t *testing.T) {
	for _, n := range []int{0, 7, 256 << 10} {
		t.Run(string(rune('a'+n%20)), func(t *testing.T) {
			b, request := testQuotaBinding(t, outputquota.MinSpoolBytes)
			path := newLogPath(t)
			store := openTestStore(t, path, b.Identity, WithOutputQuota(b))
			payload := make([]byte, n)
			for i := range payload {
				payload[i] = byte(i*31 + 7)
			}
			result, err := store.Consume(StreamStdout, payload)
			if err != nil || result.Consumed != n || result.StoredBytes+result.DroppedBytes != uint64(n) {
				t.Fatal(result, err)
			}
			reader, err := OpenReader(path, b.Identity, WithOutputQuota(b))
			if err != nil {
				t.Fatal(err)
			}
			before, err := reader.QuotaObservation(context.Background(), nil)
			if err != nil || before.Final != nil {
				t.Fatal(before, err)
			}
			final, err := store.FinalizeOutput(request)
			if err != nil || final.Legacy != nil || final.Quota == nil || final.ValidateFor(request) != nil {
				t.Fatal(final, err)
			}
			if (final.Quota.State == "truncated") != (result.DroppedBytes > 0) || final.Quota.StdoutDroppedBytes != result.DroppedBytes || !final.Quota.DroppedCountsExact {
				t.Fatal(final.Quota)
			}
			obs, err := reader.QuotaObservation(context.Background(), &request)
			if err != nil || obs.Final == nil || *obs.Final != *final.Quota {
				t.Fatal(obs, err)
			}
			obs, err = reader.QuotaObservation(context.Background(), nil)
			if err != nil || obs.Final != nil {
				t.Fatal("unbound final escaped", err)
			}
			var kept []byte
			var after Cursor
			for {
				frames, err := reader.Read(after, 1)
				if err != nil {
					t.Fatal(err)
				}
				if len(frames) == 0 {
					break
				}
				if len(frames) != 1 || frames[0].Cursor != after+1 || len(frames[0].Payload) > int(outputquota.MaxPayloadBytes) {
					t.Fatal(frames)
				}
				kept = append(kept, frames[0].Payload...)
				after = frames[0].Cursor
			}
			if !bytes.Equal(kept, payload[:int(result.StoredBytes)]) {
				t.Fatal("retained bytes differ")
			}
			if _, err = reader.Read(after+1, 1); !errors.Is(err, ErrCursorGap) {
				t.Fatal(err)
			}
			if _, err = reader.Completion(context.Background(), request); !errors.Is(err, ErrQuotaRequired) {
				t.Fatal("quota converted to footer2", err)
			}
			if _, err = store.Seal(request); !errors.Is(err, ErrQuotaRequired) {
				t.Fatal(err)
			}
			if _, err = store.Consume(StreamStderr, []byte("late")); !errors.Is(err, ErrSealed) {
				t.Fatal(err)
			}
			closeTestStore(t, store)
			raw, err := os.ReadFile(path)
			if err != nil || int64(len(raw)) > b.Policy.MaxSpoolBytes {
				t.Fatal(err, len(raw))
			}
			controls := 0
			dataBytes := 0
			for _, record := range quotaRawRecords(t, raw) {
				schema := binary.BigEndian.Uint32(record[framePrefixBytes+4:])
				if schema == 3 {
					controls++
					if len(record) > int(outputquota.MaxControlRecordBytes) {
						t.Fatal("control exceeds reserved size")
					}
				} else {
					dataBytes += len(record)
				}
			}
			wantControls := 2
			if result.DroppedBytes > 0 {
				wantControls = 3
			}
			if controls != wantControls || int64(dataBytes) > b.Policy.MaxSpoolBytes-b.Policy.ControlReserveBytes {
				t.Fatal(controls, dataBytes)
			}
			reopened := openTestStore(t, path, b.Identity, WithOutputQuota(b))
			again, err := reopened.FinalizeOutput(request)
			if err != nil || *again.Quota != *final.Quota {
				t.Fatal(err)
			}
			closeTestStore(t, reopened)
			afterRaw, _ := os.ReadFile(path)
			if !bytes.Equal(raw, afterRaw) {
				t.Fatal("reopen rewrote bounded bytes")
			}
		})
	}
}

// TestQuotaSharedConcurrentDrainAndReopen makes both streams share one prefix and prevents budget reuse.
func TestQuotaSharedConcurrentDrainAndReopen(t *testing.T) {
	b, r := testQuotaBinding(t, outputquota.MinSpoolBytes)
	path := newLogPath(t)
	store := openTestStore(t, path, b.Identity, WithOutputQuota(b))
	var wg sync.WaitGroup
	for _, stream := range []Stream{StreamStdout, StreamStderr} {
		wg.Add(1)
		go func(stream Stream) {
			defer wg.Done()
			for i := 0; i < 12; i++ {
				out, err := store.Consume(stream, bytes.Repeat([]byte{byte(i)}, 32768))
				if err != nil || out.Consumed != 32768 {
					t.Errorf("consume: %+v %v", out, err)
					return
				}
			}
		}(stream)
	}
	wg.Wait()
	if store.quota.truncation == nil {
		t.Fatal("missing loss marker")
	}
	beforeSize := store.confirmedSize
	closeTestStore(t, store)
	reopened := openTestStore(t, path, b.Identity, WithOutputQuota(b))
	out, err := reopened.Consume(StreamStderr, []byte("after reopen"))
	if err != nil || out.StoredBytes != 0 || !out.Truncated || reopened.confirmedSize != beforeSize {
		t.Fatal(out, err)
	}
	final, err := reopened.FinalizeOutput(r)
	if err != nil || final.Quota.State != "truncated" || final.Quota.DroppedCountsExact {
		t.Fatal(final, err)
	}
	closeTestStore(t, reopened)
}

// TestQuotaSaturatingCounts preserves a lower bound instead of wrapping to a false complete result.
func TestQuotaSaturatingCounts(t *testing.T) {
	b, r := testQuotaBinding(t, outputquota.MinSpoolBytes)
	store := openTestStore(t, newLogPath(t), b.Identity, WithOutputQuota(b))
	defer closeTestStore(t, store)
	if _, err := store.Consume(StreamStdout, make([]byte, 128<<10)); err != nil {
		t.Fatal(err)
	}
	store.quota.stdoutDropped = math.MaxUint64 - 1
	if _, err := store.Consume(StreamStdout, []byte("overflow")); err != nil {
		t.Fatal(err)
	}
	final, err := store.FinalizeOutput(r)
	if err != nil || final.Quota.StdoutDroppedBytes != math.MaxUint64 || final.Quota.DroppedCountsExact || final.Quota.State != "truncated" {
		t.Fatal(final, err)
	}
}

// TestQuotaAuthorityAndLegacyGolden forbids policy adoption while nil Consume preserves every old encoded byte.
func TestQuotaAuthorityAndLegacyGolden(t *testing.T) {
	b, r := testQuotaBinding(t, outputquota.MaxSpoolBytes)
	path := newLogPath(t)
	store := openTestStore(t, path, b.Identity, WithOutputQuota(b))
	closeTestStore(t, store)
	before, _ := os.ReadFile(path)
	for _, open := range []func() error{
		func() error {
			s, e := Open(path, b.Identity)
			if s != nil {
				s.Close()
			}
			return e
		},
		func() error { _, e := OpenReader(path, b.Identity); return e },
		func() error {
			wrong := b
			wrong.WrapperEvidenceSHA256 = strings.Repeat("c", 64)
			s, e := Open(path, b.Identity, WithOutputQuota(wrong))
			if s != nil {
				s.Close()
			}
			return e
		},
	} {
		if err := open(); err == nil {
			t.Fatal("quota authority adoption accepted")
		}
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("legacy open rewrote new controls")
	}
	a := newLogPath(t)
	c := newLogPath(t)
	one := openTestStore(t, a, b.Identity)
	two := openTestStore(t, c, b.Identity)
	for _, stream := range []Stream{StreamStdout, StreamStderr} {
		if _, err := one.Append(stream, []byte("legacy\x00\xff")); err != nil {
			t.Fatal(err)
		}
		if _, err := two.Consume(stream, []byte("legacy\x00\xff")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := one.Seal(r); err != nil {
		t.Fatal(err)
	}
	if got, err := two.FinalizeOutput(r); err != nil || got.Quota != nil || got.Legacy == nil {
		t.Fatal(got, err)
	}
	closeTestStore(t, one)
	closeTestStore(t, two)
	rawA, _ := os.ReadFile(a)
	rawB, _ := os.ReadFile(c)
	if !bytes.Equal(rawA, rawB) {
		t.Fatal("nil quota changed legacy raw bytes")
	}
}
