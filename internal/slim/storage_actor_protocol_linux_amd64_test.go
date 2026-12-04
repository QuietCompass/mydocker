//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// storageActorInputFixture models exact syscall facts for ordinary adversarial
// reader tests; it never impersonates root on an actual AutoDL descriptor.
type storageActorInputFixture struct {
	raw                                      []byte
	before, after                            unix.Stat_t
	bits                                     int
	closes, reads, stats                     int
	closeErr, readErr, errorStat, errorSeals error
}

// stat returns the original metadata then a deterministic changed second read.
func (fixture *storageActorInputFixture) stat() (unix.Stat_t, error) {
	fixture.stats++
	if fixture.stats == 1 {
		return fixture.before, fixture.errorStat
	}
	return fixture.after, fixture.errorStat
}

// seals returns only injected immutable original facts, with no native syscall.
func (fixture *storageActorInputFixture) seals() (int, error) {
	return fixture.bits, fixture.errorSeals
}

// ReadAt exposes the exact bytes without changing any implicit writer cursor.
func (fixture *storageActorInputFixture) ReadAt(out []byte, offset int64) (int, error) {
	fixture.reads++
	if fixture.readErr != nil {
		return 0, fixture.readErr
	}
	return bytes.NewReader(fixture.raw).ReadAt(out, offset)
}

// close records the one ownership consumption even if its response is lost.
func (fixture *storageActorInputFixture) close() error { fixture.closes++; return fixture.closeErr }

// TestStorageActorSealedInputRejectsUnknown checks strict original owner/seals,
// pre-read type admission and loss of decode authority on any Close/read fault.
func TestStorageActorSealedInputRejectsUnknown(t *testing.T) {
	for _, scenario := range []string{"success", "keep-for-reexec", "fifo", "nonroot", "group", "mode", "linked", "empty", "oversize", "missing-seal", "extra-seal", "short", "read", "close", "inode-change", "stat", "seals"} {
		t.Run(scenario, func(t *testing.T) {
			data := []byte("exact sealed original")
			st := unix.Stat_t{Dev: 5, Ino: 9, Mode: unix.S_IFREG | 0600, Size: int64(len(data))}
			fixture := &storageActorInputFixture{raw: data, before: st, after: st, bits: storageActorInputSeals}
			consume := scenario != "keep-for-reexec"
			switch scenario {
			case "fifo":
				fixture.before.Mode = unix.S_IFIFO | 0600
			case "nonroot":
				fixture.before.Uid = 1002
			case "group":
				fixture.before.Gid = 1002
			case "mode":
				fixture.before.Mode = unix.S_IFREG | 0644
			case "linked":
				fixture.before.Nlink = 1
			case "empty":
				fixture.before.Size = 0
			case "oversize":
				fixture.before.Size = storageActorFrameLimit + 1
			case "missing-seal":
				fixture.bits &^= unix.F_SEAL_EXEC
			case "extra-seal":
				fixture.bits |= unix.F_SEAL_FUTURE_WRITE
			case "short":
				fixture.raw = fixture.raw[:len(data)-1]
			case "read":
				fixture.readErr = io.ErrUnexpectedEOF
			case "close":
				fixture.closeErr = errors.New("Close outcome unknown")
			case "inode-change":
				fixture.after.Ino++
			case "stat":
				fixture.errorStat = errors.New("stat unknown")
			case "seals":
				fixture.errorSeals = errors.New("seals unknown")
			}
			raw, err := readStorageActorSealedInput(fixture, consume)
			good := scenario == "success" || scenario == "keep-for-reexec"
			if (err == nil) != good || good && !bytes.Equal(raw, data) || !good && raw != nil {
				t.Fatalf("unsafe reader output: %q %v", raw, err)
			}
			expectedCloses := 1
			if !consume {
				expectedCloses = 0
			}
			if fixture.closes != expectedCloses {
				t.Fatal("input ownership consumed incorrectly")
			}
			if scenario == "fifo" || scenario == "nonroot" || scenario == "group" || scenario == "mode" || scenario == "linked" || scenario == "missing-seal" || scenario == "extra-seal" || scenario == "stat" || scenario == "seals" {
				if fixture.reads != 0 {
					t.Fatal("read unsafe original before admission")
				}
			}
		})
	}
}

// TestStorageActorFramesAreCanonical exercises actual header/body readers;
// duplicate fields, unknown keys, reordering and truncated data cannot be ACKs.
func TestStorageActorFramesAreCanonical(t *testing.T) {
	frame := storageActorFrame{SchemaVersion: 1, Binding: strings.Repeat("a", 64), Sequence: 1, Action: "cancel"}
	var buffer bytes.Buffer
	if err := writeStorageActorFrame(&buffer, frame); err != nil {
		t.Fatal(err)
	}
	parsed, err := readStorageActorFrame(bytes.NewReader(buffer.Bytes()))
	if err != nil || storageActorReplyMatches(parsed, frame.Binding, 1, "cancel", nil) != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"short-header", "short-body", "zero", "large", "duplicate", "extra", "whitespace"} {
		t.Run(scenario, func(t *testing.T) {
			raw := append([]byte(nil), buffer.Bytes()...)
			switch scenario {
			case "short-header":
				raw = raw[:2]
			case "short-body":
				raw = raw[:len(raw)-1]
			case "zero":
				binary.LittleEndian.PutUint32(raw, 0)
			case "large":
				binary.LittleEndian.PutUint32(raw, storageActorFrameLimit+1)
			default:
				body := raw[4:]
				switch scenario {
				case "duplicate":
					body = append([]byte(`{"schema_version":1,`), body[1:]...)
				case "extra":
					body = append([]byte(`{"extra":0,`), body[1:]...)
				case "whitespace":
					body = append([]byte(" "), body...)
				}
				raw = make([]byte, 4+len(body))
				binary.LittleEndian.PutUint32(raw, uint32(len(body)))
				copy(raw[4:], body)
			}
			if _, err := readStorageActorFrame(bytes.NewReader(raw)); err == nil {
				t.Fatal("noncanonical frame accepted")
			}
		})
	}
}

// TestStorageActorFailureBound checks the same byte limit on the writer and the
// raw reader, including a correctly encoded but oversized final error frame.
func TestStorageActorFailureBound(t *testing.T) {
	frame := storageActorFrame{SchemaVersion: 1, Binding: strings.Repeat("a", 64), Action: "bundle-result", Failure: strings.Repeat("x", storageActorFailureLimit)}
	var wire bytes.Buffer
	if err := writeStorageActorFrame(&wire, frame); err != nil {
		t.Fatal(err)
	}
	decoded, err := readStorageActorFrame(&wire)
	if err != nil || decoded.Failure != frame.Failure {
		t.Fatal("bounded error did not round trip", err)
	}
	frame.Failure += "x"
	if err := writeStorageActorFrame(&wire, frame); err == nil || wire.Len() != 0 {
		t.Fatal("oversized failure written")
	}
	body, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&wire, binary.LittleEndian, uint32(len(body))); err != nil {
		t.Fatal(err)
	}
	wire.Write(body)
	if _, err := readStorageActorFrame(&wire); err == nil || strings.Contains(err.Error(), frame.Failure) {
		t.Fatal("oversized failure disclosed")
	}
}

// TestStorageActorRecordCannotMutateLiveBytes preserves the original child
// frame even if a journal or diagnostics caller modifies its returned snapshot.
func TestStorageActorRecordCannotMutateLiveBytes(t *testing.T) {
	child := &storageActorChild{ready: storageActorFrame{Payload: []byte(`{"original":true}`)}, cancelled: storageActorFrame{Payload: []byte(`{"other":true}`)}, diagnosticPrefix: []byte("kept")}
	record := child.record()
	record.Ready.Payload[0] = '!'
	record.Cancelled.Payload[0] = '!'
	record.DiagnosticPrefix[0] = '!'
	if child.ready.Payload[0] != '{' || child.cancelled.Payload[0] != '{' || child.diagnosticPrefix[0] != 'k' {
		t.Fatal("diagnostics snapshot shares original mutable bytes")
	}
}

// TestStorageActorNewbornFailureRetainsCause exercises a failed original
// control exchange using normal pipes, including empty, truncated and mismatched diagnostics.
func TestStorageActorNewbornFailureRetainsCause(t *testing.T) {
	binding := strings.Repeat("a", 64)
	for _, raw := range []string{"", "storage actor PID1: missing original", strings.Repeat("x", 2050)} {
		input, output, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(output, raw); err != nil {
			t.Fatal(err)
		}
		if err = output.Close(); err != nil {
			t.Fatal(err)
		}
		child := &storageActorChild{binding: binding, diagnostic: input}
		err = child.newbornFailure(context.Background(), storageActorFrame{}, io.EOF)
		if closeErr := input.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		want := raw
		if len(want) > 2048 {
			want = want[:2048]
		}
		if !errors.Is(err, io.EOF) || string(child.diagnosticPrefix) != want ||
			!strings.Contains(err.Error(), want) || child.diagnosticEOF != (len(raw) <= 2048) ||
			(child.diagnosticError != "") != (len(raw) > 2048) {
			t.Fatalf("incorrect failed pipe observation: size=%d, error=%v", len(raw), err)
		}
	}
	child := &storageActorChild{binding: binding}
	cause := errors.New("birth ACK differs")
	frame := storageActorFrame{SchemaVersion: storageActorProtocolVersion, Binding: binding, Action: "newborn-failed", Failure: "private proc setup failed"}
	for _, tc := range []struct {
		change func(*storageActorFrame)
		match  bool
	}{
		{func(*storageActorFrame) {}, true},
		{func(f *storageActorFrame) { f.Binding = strings.Repeat("b", 64) }, false},
		{func(f *storageActorFrame) { f.Sequence++ }, false},
		{func(f *storageActorFrame) { f.Action = "newborn" }, false},
		{func(f *storageActorFrame) { f.SchemaVersion++ }, false},
	} {
		observed := frame
		tc.change(&observed)
		err := child.newbornFailure(context.Background(), observed, cause)
		if !errors.Is(err, cause) || strings.Contains(err.Error(), frame.Failure) != tc.match {
			t.Fatal(err)
		}
	}
}

// TestStorageActorNamespaceCheckPreservesBorrow verifies that both a successful
// and failed observation leave the caller's original nsfs descriptor open after GC.
func TestStorageActorNamespaceCheckPreservesBorrow(t *testing.T) {
	file, err := os.Open("/proc/self/ns/uts")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd := int(file.Fd())
	original, err := readStorageActorFile(file)
	if err != nil {
		t.Fatal(err)
	}
	want := isolation.NamespaceEvidence{Inode: original.Inode}
	if err := verifyStorageActorNamespaceFD(fd, want, unix.CLONE_NEWUTS); err != nil {
		t.Fatal(err)
	}
	if err := verifyStorageActorNamespaceFD(fd, want, unix.CLONE_NEWNET); err == nil {
		t.Fatal("accepted the wrong namespace type")
	}
	runtime.GC()
	runtime.GC()
	got, err := readStorageActorFile(file)
	if err != nil || got != original {
		t.Fatalf("caller lost the original namespace: %v", err)
	}
}

// TestStorageActorControlPipesAcrossReexec sends two frames through actual
// inherited standard pipes. Only the named unprivileged helper reexecutes;
// the parent requires the exact post-exec ACK and a clean helper exit.
func TestStorageActorControlPipesAcrossReexec(t *testing.T) {
	const mode = "MYDOCKER_TEST_STORAGE_ACTOR_PIPE_REEXEC"
	binding := strings.Repeat("e", 64)
	switch os.Getenv(mode) {
	case "before":
		if err := storageActorReadGate(context.Background(), binding); err != nil {
			t.Fatal(err)
		}
		if err := os.Setenv(mode, "after"); err != nil {
			t.Fatal(err)
		}
		if err := unix.Exec(os.Args[0], os.Args, os.Environ()); err != nil {
			t.Fatal(err)
		}
		t.Fatal("reexec returned")
	case "after":
		until := time.Now().Add(5 * time.Second)
		if err := errors.Join(os.Stdin.SetReadDeadline(until), os.Stdout.SetWriteDeadline(until)); err != nil {
			t.Fatal(err)
		}
		frame, err := readStorageActorFrame(os.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		if err := storageActorReplyMatches(frame, binding, 1, "verify", nil); err != nil {
			t.Fatal(err)
		}
		frame.Action = "verified"
		if err := writeStorageActorFrame(os.Stdout, frame); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStorageActorControlPipesAcrossReexec$")
	command.Env = append(os.Environ(), mode+"=before")
	var input, output, diagnostic bytes.Buffer
	for seq, action := range []string{"begin", "verify"} {
		if err := writeStorageActorFrame(&input, storageActorFrame{SchemaVersion: storageActorProtocolVersion, Binding: binding, Sequence: uint64(seq), Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	command.Stdin, command.Stdout, command.Stderr = &input, &output, &diagnostic
	if err := command.Run(); err != nil {
		t.Fatalf("pipe helper: %v, stdout=%q stderr=%q", err, output.Bytes(), diagnostic.Bytes())
	}
	frame, err := readStorageActorFrame(&output)
	if err != nil || storageActorReplyMatches(frame, binding, 1, "verified", nil) != nil || output.Len() != 0 || diagnostic.Len() != 0 {
		t.Fatalf("invalid reexec reply: %+v, err=%v", frame, err)
	}
}

// TestStorageActorFailedFinalizePipe retains the actual scoped failure using
// ordinary pipes, rejects a second command and keeps PID1 stderr out of the
// returned RPC error. No process, private namespace or kernel policy is created.
func TestStorageActorFailedFinalizePipe(t *testing.T) {
	ctx := context.Background()
	_, journal, scope := storageActorJournalFixture(t)
	binding := strings.Repeat("a", 64)
	pair := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		return r, w
	}
	input, inputWriter := pair()
	output, outputWriter := pair()
	diagnostic, diagnosticWriter := pair()
	anchor := &storageActorTestAnchor{}
	child := &storageActorChild{journal: journal, scope: scope, anchor: anchor, sequence: 1, binding: binding, input: inputWriter, output: output, diagnostic: diagnostic}
	original := []byte("storage actor PID1 finalize prepare-artifact: fixed original changed\n")
	if _, err := diagnosticWriter.Write(original); err != nil {
		t.Fatal(err)
	}
	if err := diagnosticWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := outputWriter.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := child.exchange(ctx, "finalize", "finalized", map[string]string{"private": "request"})
	if !errors.Is(err, io.EOF) || strings.Contains(err.Error(), "fixed original") || !strings.Contains(err.Error(), "read-reply") || child.uncertain == nil || anchor.reaps != 0 {
		t.Fatalf("exchange lost the original cause or exposed private stderr: %v", err)
	}
	received, err := readStorageActorFrame(input)
	if err != nil || received.Action != "finalize" || received.Sequence != 1 {
		t.Fatalf("wrong original request: %v", err)
	}
	record := journal.records[len(journal.records)-1]
	var failed storageActorPipeFailure
	if err = json.Unmarshal(record.Payload, &failed); err != nil {
		t.Fatal(err)
	}
	if record.Scope == nil || *record.Scope != scope || record.Phase != "pid1-exchange-unknown" || failed.Sequence != 1 || failed.Action != "finalize" || failed.Step != "read-reply" || failed.Error != "EOF" || !failed.DiagnosticRead || !failed.DiagnosticEOF || failed.DiagnosticError != "" || !bytes.Equal(failed.DiagnosticPrefix, original) || bytes.Contains(record.Payload, []byte("request")) {
		t.Fatalf("private evidence differs: %s", record.Payload)
	}
	count := len(journal.records)
	if _, err = child.exchange(ctx, "finalize", "finalized", nil); err == nil || len(journal.records) != count || child.sequence != 2 || anchor.reaps != 0 {
		t.Fatal("uncertain child accepted a replay")
	}
	if err = journal.verify(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestStorageActorPID1FinalizeStage reports the exact pre-effect child stage;
// an invalid plan cannot produce a finalized frame or consume a sequence.
func TestStorageActorPID1FinalizeStage(t *testing.T) {
	ctx := context.Background()
	role := &storageActorNewbornRuntime{sequence: 1, input: storageActorBirthInput{ApplicationSpool: &storageActorApplicationSpoolRecord{}}}
	if err := role.finalize(ctx, storageActorFrame{Payload: json.RawMessage("nullx")}); err == nil || !strings.Contains(err.Error(), "PID1 finalize decode-plan:") || role.sequence != 1 {
		t.Fatalf("child plan failure lost its stage: %v", err)
	}
	child := &storageActorChild{}
	incident, readErr := child.pipeFailure(ctx, "finalize", "authenticate-reply", 1, errors.New("invalid ACK"))
	if readErr != nil || incident.DiagnosticRead || incident.DiagnosticEOF || len(incident.DiagnosticPrefix) != 0 || incident.Error != "invalid ACK" {
		t.Fatalf("absent diagnostics were reported as stderr: %+v", incident)
	}
}
