//go:build linux && amd64

package shim

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/pkg/executorabi"
)

// TestExternalExecutorOutputWindowsRetainBackpressure runs more than one
// window through the real state machine, without reading a kernel pipe.
func TestExternalExecutorOutputWindowsRetainBackpressure(t *testing.T) {
	source := bytes.Repeat([]byte("payload"), 9000)
	original := append([]byte(nil), source...)
	calls := 0
	streams := &executorCommandIO{mode: "pipe", streaming: true, stdout: &os.File{}, output: executorSessionOutput{StderrEOF: true}}
	read := func(_ *os.File, buffer []byte) (int, error) {
		calls++
		if len(source) == 0 {
			return 0, nil
		}
		n := copy(buffer, source)
		source = source[n:]
		return n, nil
	}
	var received []byte
	for !streams.output.StdoutEOF {
		if err := streams.sampleExternalRead(true, read); err != nil {
			t.Fatal(err)
		}
		if len(streams.output.Stdout) > executorabi.MaxDataBytes {
			t.Fatal("unbounded retention")
		}
		before := calls
		window := streams.snapshot()
		if err := streams.sampleExternalRead(true, read); err != nil || calls != before || !bytes.Equal(window.Stdout, streams.output.Stdout) {
			t.Fatal("unacknowledged output overwritten")
		}
		received = append(received, window.Stdout...)
		if err := streams.acknowledgeExternalOutput(window.Sequence); err != nil {
			t.Fatal(err)
		}
		if streams.acknowledgeExternalOutput(window.Sequence) == nil {
			t.Fatal("duplicate ACK accepted")
		}
	}
	if !bytes.Equal(received, original) || len(streams.output.Stdout) != 0 || !streams.output.StderrEOF {
		t.Fatal("output window lost or fabricated bytes")
	}
}

// TestExternalExecutorPTYLiveEIONeverBecomesEOF distinguishes a live PTY gap
// from terminal EIO and retains actual n>0 data even when the same read fails.
func TestExternalExecutorPTYLiveEIONeverBecomesEOF(t *testing.T) {
	streams := &executorCommandIO{mode: "pty", streaming: true, stdout: &os.File{}, output: executorSessionOutput{StderrEOF: true}}
	read := func(_ *os.File, buffer []byte) (int, error) { return 0, unix.EIO }
	if err := streams.sampleExternalRead(false, read); err != nil || streams.output.StdoutEOF {
		t.Fatal("live EIO manufactured EOF", err)
	}
	if err := streams.acknowledgeExternalOutput(streams.output.Sequence); err != nil {
		t.Fatal(err)
	}
	if err := streams.sampleExternalRead(true, read); err != nil || !streams.output.StdoutEOF {
		t.Fatal("terminal EIO not observed", err)
	}
	streams = &executorCommandIO{mode: "pipe", streaming: true, stdout: &os.File{}, output: executorSessionOutput{StderrEOF: true}}
	failure := errors.New("actual read error")
	if err := streams.sampleExternalRead(false, func(_ *os.File, b []byte) (int, error) { copy(b, "kept"); return 4, failure }); !errors.Is(err, failure) || string(streams.output.Stdout) != "kept" || !streams.unknown {
		t.Fatal("partial read evidence disappeared", err)
	}
	if streams.acknowledgeExternalOutput(streams.output.Sequence) == nil {
		t.Fatal("unknown window acknowledged")
	}
}
