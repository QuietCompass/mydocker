package logstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"mydocker/internal/outputquota"
)

// quotaUnlockFault fails only publication of the current commit lock; Close still uses the real FD.
type quotaUnlockFault struct {
	File
	calls  int
	failAt int
}

// Fd injects one EBADF at the second OFD lock call without losing the owned descriptor.
func (f *quotaUnlockFault) Fd() uintptr {
	f.calls++
	at := f.failAt
	if at == 0 {
		at = 2
	}
	if f.calls == at {
		return ^uintptr(0)
	}
	return f.File.Fd()
}

// fillQuotaData consumes exactly the retained capacity without yet attempting a loss marker.
func fillQuotaData(t *testing.T, store *Store) {
	t.Helper()
	b := store.quota.binding
	overhead := int64(framePrefixBytes + frameFixedBytes + frameCommitBytes + len(b.Identity.ContainerID) + len(b.Identity.AttemptID))
	for {
		remaining := b.Policy.MaxSpoolBytes - b.Policy.ControlReserveBytes - int64(store.quota.inventory.EncodedDataBytes) - overhead
		if remaining <= 0 {
			return
		}
		if remaining > b.Policy.MaxPayloadBytes {
			remaining = b.Policy.MaxPayloadBytes
		}
		out, err := store.Consume(StreamStdout, make([]byte, int(remaining)))
		if err != nil || out.DroppedBytes != 0 {
			t.Fatal(out, err)
		}
	}
}

// TestQuotaControlFaults requires durable marker publication and preserves every uncertain byte across Close.
func TestQuotaControlFaults(t *testing.T) {
	for _, stage := range []string{"header", "data", "marker", "final"} {
		for _, failure := range []string{"partial prefix", "prepared sync", "commit prefix", "commit sync", "unlock"} {
			t.Run(stage+"/"+failure, func(t *testing.T) {
				b, r := testQuotaBinding(t, outputquota.MinSpoolBytes)
				path := newLogPath(t)
				if stage == "header" {
					primitives := &quotaOpenFaultPrimitives{FilePrimitives: osFilePrimitives{}, mode: failure}
					got, err := Open(path, b.Identity, WithOutputQuota(b), WithFilePrimitives(primitives))
					if err == nil || got != nil {
						t.Fatal("uncertain header published", err)
					}
					raw, _ := os.ReadFile(path)
					if len(raw) == 0 {
						t.Fatal("fault fixture lost header bytes")
					}
					reopened, e := Open(path, b.Identity, WithOutputQuota(b))
					if failure == "commit sync" || failure == "unlock" {
						if e != nil {
							t.Fatal(e)
						}
						closeTestStore(t, reopened)
					} else if e == nil || reopened != nil {
						t.Fatal("partial header repaired")
					}
					after, _ := os.ReadFile(path)
					if !bytes.Equal(raw, after) {
						t.Fatal("header rewritten")
					}
					return
				}
				store := openTestStore(t, path, b.Identity, WithOutputQuota(b))
				if stage == "marker" {
					fillQuotaData(t, store)
				}
				base := store.file
				fault := &quotaWriteFault{File: base, mode: failure}
				if failure == "unlock" {
					store.file = &quotaUnlockFault{File: base}
				} else {
					store.file = fault
				}
				if stage == "final" {
					if out, e := store.FinalizeOutput(r); e == nil || out.Quota != nil || out.Legacy != nil {
						t.Fatal("failed final returned proof", e)
					}
				} else {
					out, e := store.Consume(StreamStderr, []byte("cannot claim durable consumption"))
					if e == nil || out.Truncated || out.Consumed != 0 {
						t.Fatal(out, e)
					}
				}
				if _, e := store.Consume(StreamStdout, []byte("retry")); e == nil {
					t.Fatal("uncertain record permits append")
				}
				reader, e := OpenReader(path, b.Identity, WithOutputQuota(b))
				if e == nil {
					readerObservation, observeErr := reader.QuotaObservation(context.Background(), &r)
					if observeErr == nil && readerObservation.Final != nil {
						t.Fatal("uncertain final visible")
					}
				}
				before, _ := os.ReadFile(path)
				if int64(len(before)) > b.Policy.MaxSpoolBytes {
					t.Fatal("fault exceeds hard limit")
				}
				if e := store.Close(); e == nil {
					t.Fatal("Close hid poisoned bounded append")
				}
				after, _ := os.ReadFile(path)
				if !bytes.Equal(before, after) {
					t.Fatal("bounded Close repaired failed append")
				}
				reopened, e := Open(path, b.Identity, WithOutputQuota(b))
				if failure == "commit sync" || failure == "unlock" {
					if e != nil {
						t.Fatal("complete committed bytes cannot be resynchronized", e)
					}
					if stage == "marker" {
						out, e := reopened.Consume(StreamStdout, []byte("still discard"))
						if e != nil || out.StoredBytes != 0 || !out.Truncated {
							t.Fatal(out, e)
						}
					}
					closeTestStore(t, reopened)
				} else if e == nil || reopened != nil {
					t.Fatal("bounded partial tail repaired", e)
				}
			})
		}
	}
}

// quotaWriteFault targets prepared, commit, and sync phases after the header is safely established.
type quotaWriteFault struct {
	File
	mode          string
	writes, syncs int
	syncOffset    int
}

// Write emits real prefix bytes before injecting deterministic record-fragment failures.
func (f *quotaWriteFault) Write(p []byte) (int, error) {
	f.writes++
	if f.mode == "partial prefix" && f.writes == 1 || f.mode == "commit prefix" && f.writes == 2 {
		n, e := f.File.Write(p[:5])
		return n, errors.Join(errInjectedWrite, e)
	}
	return f.File.Write(p)
}

// Sync fails once at a selected durable publication boundary.
func (f *quotaWriteFault) Sync() error {
	f.syncs++
	if f.mode == "prepared sync" && f.syncs == 1+f.syncOffset || f.mode == "commit sync" && f.syncs == 2+f.syncOffset {
		return errInjectedSync
	}
	return f.File.Sync()
}

// TestQuotaEveryShortTailAndLegacyRecognition preserves partial headers, data, markers and finals, even on old Open.
func TestQuotaEveryShortTailAndLegacyRecognition(t *testing.T) {
	b, r := testQuotaBinding(t, outputquota.MinSpoolBytes)
	original := newLogPath(t)
	store := openTestStore(t, original, b.Identity, WithOutputQuota(b))
	if _, e := store.Consume(StreamStdout, make([]byte, 128<<10)); e != nil {
		t.Fatal(e)
	}
	if _, e := store.FinalizeOutput(r); e != nil {
		t.Fatal(e)
	}
	closeTestStore(t, store)
	raw, _ := os.ReadFile(original)
	offset := 0
	for index, record := range quotaRawRecords(t, raw) {
		for _, cut := range []int{1, 7, 47, 48, 55, 56, len(record) - 1} {
			if cut >= len(record) {
				continue
			}
			t.Run(string(rune('a'+index))+"/"+string(rune('a'+cut%23)), func(t *testing.T) {
				prefix := append([]byte(nil), raw[:offset+cut]...)
				path := newLogPath(t)
				if e := os.WriteFile(path, prefix, 0600); e != nil {
					t.Fatal(e)
				}
				if got, e := Open(path, b.Identity, WithOutputQuota(b)); e == nil || got != nil {
					t.Fatal("partial bounded tail recovered", e)
				}
				after, _ := os.ReadFile(path)
				if !bytes.Equal(after, prefix) {
					t.Fatal("bounded tail truncated")
				}
				if index > 0 || cut >= 56 {
					if got, e := Open(path, b.Identity); e == nil || got != nil {
						t.Fatal("legacy adopted recognizable control")
					}
					after, _ = os.ReadFile(path)
					if !bytes.Equal(after, prefix) {
						t.Fatal("legacy repaired recognizable control")
					}
				}
			})
		}
		offset += len(record)
	}
}

// TestQuotaRejectsControlOrderSuffixAndOversize checks physical record grammar independently of stored summaries.
func TestQuotaRejectsControlOrderSuffixAndOversize(t *testing.T) {
	b, r := testQuotaBinding(t, outputquota.MinSpoolBytes)
	path := newLogPath(t)
	store := openTestStore(t, path, b.Identity, WithOutputQuota(b))
	if _, e := store.Consume(StreamStdout, make([]byte, 128<<10)); e != nil {
		t.Fatal(e)
	}
	if _, e := store.FinalizeOutput(r); e != nil {
		t.Fatal(e)
	}
	closeTestStore(t, store)
	raw, _ := os.ReadFile(path)
	records := quotaRawRecords(t, raw)
	for name, changed := range map[string][]byte{
		"missing policy": bytes.Join(records[1:], nil), "duplicate policy": append(append([]byte(nil), records[0]...), raw...), "post final": append(append([]byte(nil), raw...), records[1]...), "marker without data": bytes.Join([][]byte{records[0], records[len(records)-2]}, nil), "fourth control": append(append([]byte(nil), raw...), records[0]...), "total size": make([]byte, b.Policy.MaxSpoolBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			p := newLogPath(t)
			if e := os.WriteFile(p, changed, 0600); e != nil {
				t.Fatal(e)
			}
			if got, e := Open(p, b.Identity, WithOutputQuota(b)); e == nil || got != nil {
				t.Fatal("invalid grammar accepted")
			}
		})
	}
	malformed := append([]byte(nil), records[0]...)
	binary.BigEndian.PutUint64(malformed[:8], 1<<40)
	binary.BigEndian.PutUint64(malformed[8:16], ^(uint64(1) << 40))
	p := newLogPath(t)
	if e := os.WriteFile(p, malformed, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := OpenReader(p, b.Identity, WithOutputQuota(b)); e == nil {
		t.Fatal("oversized allocation accepted")
	}
}

// quotaOpenFaultPrimitives injects header publication failures after the ordinary empty-file sync.
type quotaOpenFaultPrimitives struct {
	FilePrimitives
	mode string
}

// OpenFile wraps only the exact log descriptor; path and parent checks stay real.
func (f *quotaOpenFaultPrimitives) OpenFile(path string, flags int, mode os.FileMode) (File, error) {
	file, err := f.FilePrimitives.OpenFile(path, flags, mode)
	if err != nil {
		return nil, err
	}
	if f.mode == "unlock" {
		return &quotaUnlockFault{File: file, failAt: 3}, nil
	}
	return &quotaWriteFault{File: file, mode: f.mode, syncOffset: 1}, nil
}
