//go:build linux && amd64

package shim

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// TestExecutorSessionCloseErrorConsumesOriginal verifies the actual shared
// close-once helper never repeats an ambiguous syscall or loses its error.
func TestExecutorSessionCloseErrorConsumesOriginal(t *testing.T) {
	failure := errors.New("close outcome unknown")
	for _, result := range []error{nil, failure} {
		var once executorCloseOnce
		calls := 0
		for i := 0; i < 3; i++ {
			if err := once.close(func() error { calls++; return result }); !errors.Is(err, result) {
				t.Fatalf("close result changed: %v", err)
			}
		}
		if calls != 1 || !once.attempted {
			t.Fatalf("original close repeated: %d", calls)
		}
	}
}

// executorTerminalReader returns a single injected bounded read outcome and
// records calls so failure diagnostics cannot silently retry a consuming read.
type executorTerminalReader struct {
	data  []byte
	err   error
	calls int
}

// Read preserves a prefix even with EOF or another injected terminal error.
func (reader *executorTerminalReader) Read(out []byte) (int, error) {
	reader.calls++
	return copy(out, reader.data), reader.err
}

// TestExecutorSessionTerminalPipeRequiresActualEmptyEOF rejects buffered
// protocol bytes, incomplete reads and errors while preserving observed prefix.
func TestExecutorSessionTerminalPipeRequiresActualEmptyEOF(t *testing.T) {
	for name, reader := range map[string]*executorTerminalReader{"empty EOF": {err: io.EOF}, "extra protocol": {data: []byte("unexpected"), err: io.EOF}, "error with prefix": {data: []byte("failure"), err: errors.New("read failed")}, "empty incomplete": {}, "timeout": {err: errors.New("deadline")}} {
		t.Run(name, func(t *testing.T) {
			raw, err := readExecutorTerminalPipeEOF(reader)
			if (err == nil) != (name == "empty EOF") || !bytes.Equal(raw, reader.data) || reader.calls != 1 {
				t.Fatalf("wrong terminal pipe result: %q %v %d", raw, err, reader.calls)
			}
		})
	}
}

// TestExecutorSessionPipeDrainAndEOF uses ordinary owned pipes only. Raw bytes
// survive partial drains, EOF is explicit, and all six file objects close once.
func TestExecutorSessionPipeDrainAndEOF(t *testing.T) {
	streams, err := openExecutorCommandIO(ExecutorCommandSpec{IOMode: "pipe"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := streams.close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := streams.child[1].Write([]byte("hello\x00world")); err != nil {
		t.Fatal(err)
	}
	if _, err := streams.child[2].Write([]byte("diagnostic")); err != nil {
		t.Fatal(err)
	}
	if err := streams.sample(false); err != nil {
		t.Fatal(err)
	}
	first := streams.snapshot()
	if first.StdoutEOF || first.StderrEOF || string(first.Stdout) != "hello\x00world" || string(first.Stderr) != "diagnostic" {
		t.Fatalf("live bytes lost: %+v", first)
	}
	if err := streams.closeInput(); err != nil {
		t.Fatal(err)
	}
	if err := streams.closeInput(); err == nil {
		t.Fatal("duplicate input close accepted")
	}
	if err := streams.closeChild(); err != nil {
		t.Fatal(err)
	}
	if err := streams.sample(false); err != nil {
		t.Fatal(err)
	}
	last := streams.snapshot()
	if !last.StdoutEOF || !last.StderrEOF || !bytes.Equal(last.Stdout, first.Stdout) {
		t.Fatalf("EOF differs: %+v", last)
	}
	last.Stdout[0] = 'X'
	if streams.output.Stdout[0] != 'h' {
		t.Fatal("output snapshot aliases retained bytes")
	}
	if err := streams.close(); err != nil {
		t.Fatal(err)
	}
	if len(streams.owned.files) != 6 {
		t.Fatalf("unexpected pipe ownership count: %d", len(streams.owned.files))
	}
	for _, owned := range streams.owned.files {
		if !owned.once.attempted || owned.once.err != nil {
			t.Fatal("pipe original not closed")
		}
	}
}

// TestExecutorSessionPipeOutputBoundNeverPretendsEOF fills the bounded retained
// stream incrementally, avoiding a blocking pipe write or unbounded allocation.
func TestExecutorSessionPipeOutputBoundNeverPretendsEOF(t *testing.T) {
	streams, err := openExecutorCommandIO(ExecutorCommandSpec{IOMode: "pipe"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := streams.close(); err != nil {
			t.Error(err)
		}
	}()
	chunk := bytes.Repeat([]byte{'x'}, 1024)
	for i := 0; i < 8; i++ {
		if _, err := streams.child[1].Write(chunk); err != nil {
			t.Fatal(err)
		}
		if err := streams.sample(false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := streams.child[1].Write([]byte("!")); err != nil {
		t.Fatal(err)
	}
	if err := streams.sample(false); err == nil || !streams.unknown || streams.output.StdoutEOF || len(streams.output.Stdout) != executorSessionOutputLimit {
		t.Fatalf("output overflow mislabeled: %v %+v", err, streams.output)
	}
	if err := streams.write([]byte("x")); err == nil {
		t.Fatal("unknown stream accepted another mutation")
	}
}

// TestExecutorSessionPTYHalfCloseRefusedWithoutEffects proves the semantic
// refusal happens before dereferencing any terminal or closing a master.
func TestExecutorSessionPTYHalfCloseRefusedWithoutEffects(t *testing.T) {
	streams := &executorCommandIO{mode: "pty"}
	if err := streams.closeInput(); err == nil || streams.inputClosed || streams.unknown {
		t.Fatal("PTY half-close produced an effect")
	}
	if err := streams.resize(0, 80); err == nil || streams.unknown {
		t.Fatal("invalid resize touched terminal")
	}
}

// TestExecutorSessionFrozenAdmissionDoesNotTaintExistingOwners checks that a
// refused new request cannot poison the command wait path after a real freeze.
func TestExecutorSessionFrozenAdmissionDoesNotTaintExistingOwners(t *testing.T) {
	session := &ExecutorSession{evidence: ExecutorSessionEvidence{AdmissionFrozen: true}, commands: map[uint32]*ExecutorSessionCommand{}}
	if _, err := session.StartFixedCommand(ExecutorCommandSpec{IOMode: "pipe"}); err == nil {
		t.Fatal("frozen session accepted birth")
	}
	if session.evidence.Unknown || !session.evidence.AdmissionFrozen || len(session.commands) != 0 {
		t.Fatal("pre-effect refusal tainted known owners")
	}
}
