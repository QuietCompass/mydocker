//go:build linux

package shim

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"mydocker/internal/logstore"
)

// quotaConsumerFixture exercises only the writer contract and can deterministically block a sink.
type quotaConsumerFixture struct {
	result  logstore.ConsumeResult
	err     error
	entered chan struct{}
	resume  <-chan struct{}
}

// Append must never be selected when the injected store exposes bounded consumption.
func (f *quotaConsumerFixture) Append(logstore.Stream, []byte) (logstore.Frame, error) {
	return logstore.Frame{}, errors.New("legacy append selected")
}

// Consume returns controlled accounting without allocating an output copy or invoking a kernel action.
func (f *quotaConsumerFixture) Consume(_ logstore.Stream, p []byte) (logstore.ConsumeResult, error) {
	if f.entered != nil {
		close(f.entered)
		<-f.resume
	}
	return f.result, f.err
}

// TestLogWriterQuotaDiscardAndErrors keeps intentional loss out of sticky I/O errors and rejects invalid accounting.
func TestLogWriterQuotaDiscardAndErrors(t *testing.T) {
	failure := errors.New("actual storage failure")
	for _, item := range []struct {
		name    string
		result  logstore.ConsumeResult
		err     error
		want    int
		wantErr bool
	}{
		{"retained", logstore.ConsumeResult{Consumed: 3, StoredBytes: 3}, nil, 3, false},
		{"discard", logstore.ConsumeResult{Consumed: 3, DroppedBytes: 3, Truncated: true}, nil, 3, false},
		{"mixed", logstore.ConsumeResult{Consumed: 3, StoredBytes: 1, DroppedBytes: 2, Truncated: true}, nil, 3, false},
		{"io failure", logstore.ConsumeResult{Consumed: 1, StoredBytes: 1}, failure, 1, true},
		{"negative", logstore.ConsumeResult{Consumed: -1}, nil, 0, true},
		{"too many", logstore.ConsumeResult{Consumed: 4, StoredBytes: 4}, nil, 0, true},
		{"silent loss", logstore.ConsumeResult{Consumed: 3, DroppedBytes: 3}, nil, 0, true},
		{"wrong sum", logstore.ConsumeResult{Consumed: 3, StoredBytes: 1}, nil, 0, true},
		{"short success", logstore.ConsumeResult{Consumed: 2, StoredBytes: 2}, nil, 2, true},
	} {
		t.Run(item.name, func(t *testing.T) {
			f := &quotaConsumerFixture{result: item.result, err: item.err}
			writer, e := NewLogWriter(f, logstore.StreamStdout)
			if e != nil {
				t.Fatal(e)
			}
			sticky := newStickyErrorWriter(writer)
			n, e := sticky.Write([]byte("abc"))
			if n != item.want || (e != nil) != item.wantErr || (sticky.Err() != nil) != item.wantErr {
				t.Fatal(n, e, sticky.Err())
			}
		})
	}
}

// TestQuotaBlockedSinkDoesNotBlockPipeCancellation verifies cancellation never takes the consumer's budget lock.
// The timeout is only a deadlock guard, not a latency requirement.
func TestQuotaBlockedSinkDoesNotBlockPipeCancellation(t *testing.T) {
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer write.Close()
	resume := make(chan struct{})
	f := &quotaConsumerFixture{result: logstore.ConsumeResult{Consumed: 1, DroppedBytes: 1, Truncated: true}, entered: make(chan struct{}), resume: resume}
	writer, e := NewLogWriter(f, logstore.StreamStdout)
	if e != nil {
		t.Fatal(e)
	}
	copied := copyChildOutput(read, newStickyErrorWriter(writer))
	written := make(chan error, 1)
	go func() { _, e := io.Copy(write, bytes.NewReader([]byte("x"))); written <- e }()
	select {
	case <-f.entered:
	case <-time.After(2 * time.Second):
		close(resume)
		t.Fatal("consumer was never entered")
	}
	canceled := make(chan error, 1)
	go func() { canceled <- copied.cancel() }()
	select {
	case e := <-canceled:
		if e != nil {
			t.Error(e)
		}
	case <-time.After(2 * time.Second):
		t.Error("cancellation waited for consumer budget")
	}
	close(resume)
	write.Close()
	select {
	case <-copied.done:
	case <-time.After(2 * time.Second):
		t.Fatal("copy did not finish after explicit release")
	}
	if e := <-written; e != nil {
		t.Fatal(e)
	}
}
