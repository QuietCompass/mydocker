package logstore

import (
	"bytes"
	"context"
	"os"
	"testing"

	"mydocker/internal/outputquota"
)

// TestQuotaObservationDurabilityFailuresEraseAllFacts covers every read/lock/sync/close boundary for bounded proofs.
func TestQuotaObservationDurabilityFailuresEraseAllFacts(t *testing.T) {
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
	for _, stage := range []string{"open", "stat", "lock", "read", "file-sync", "directory-open", "directory-stat", "directory-sync", "directory-close", "unlock", "file-close", "cancel"} {
		t.Run(stage, func(t *testing.T) {
			reader, e := OpenReader(path, b.Identity, WithOutputQuota(b))
			if e != nil {
				t.Fatal(e)
			}
			before, _ := os.ReadFile(path)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &completionFaultPrimitives{FilePrimitives: osFilePrimitives{}, fail: stage}
			if stage == "cancel" {
				f.onDirectoryClose = cancel
			}
			reader.files = f
			out, e := reader.QuotaObservation(ctx, &r)
			if e == nil || out.Header.SchemaVersion != 0 || out.Truncation != nil || out.Final != nil {
				t.Fatal(stage, out, e)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("observation rewrote bytes")
			}
			reader.files = osFilePrimitives{}
			out, e = reader.QuotaObservation(context.Background(), &r)
			if e != nil || out.Final == nil {
				t.Fatal("failed observation leaked FD or lock", e)
			}
		})
	}
}

// TestQuotaObservationCancellationDoesNotTakeWriterMutex keeps cancellation independent from the shared data budget lock.
func TestQuotaObservationCancellationDoesNotTakeWriterMutex(t *testing.T) {
	b, _ := testQuotaBinding(t, outputquota.MinSpoolBytes)
	path := newLogPath(t)
	store := openTestStore(t, path, b.Identity, WithOutputQuota(b))
	defer closeTestStore(t, store)
	reader, e := OpenReader(path, b.Identity, WithOutputQuota(b))
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	store.mu.Lock()
	out, e := reader.QuotaObservation(ctx, nil)
	store.mu.Unlock()
	if e != context.Canceled || out.Header.SchemaVersion != 0 {
		t.Fatal(out, e)
	}
}
