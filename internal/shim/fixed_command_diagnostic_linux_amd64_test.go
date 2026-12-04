//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// TestFixedCommandDiagnosticOneRead preserves partial data and distinguishes
// true EOF, interruption, would-block and exact capacity without any retry.
func TestFixedCommandDiagnosticOneRead(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		content    []byte
		n          int
		err        error
		eof, limit bool
	}{
		{"EOF", nil, 0, nil, true, false},
		{"partial", []byte{0xff, 0, 'x'}, 3, nil, false, false},
		{"partial error", []byte("raw"), 3, io.ErrUnexpectedEOF, false, false},
		{"would block", nil, -1, unix.EAGAIN, false, false},
		{"interrupt", nil, -1, unix.EINTR, false, false},
		{"limit", bytes.Repeat([]byte{'x'}, 1025), 1025, nil, false, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			calls := 0
			got := readFixedCommandDiagnostic(func(buffer []byte) (int, error) {
				calls++
				if len(buffer) != 1025 {
					t.Fatal(len(buffer))
				}
				copy(buffer, scenario.content)
				return scenario.n, scenario.err
			})
			if calls != 1 || !bytes.Equal(got.Bytes, scenario.content) || got.EOF != scenario.eof || got.LimitReached != scenario.limit || (got.Error != "") != (scenario.err != nil) {
				t.Fatal(calls, got)
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var roundtrip fixedCommandPipeDiagnostic
			if err := json.Unmarshal(raw, &roundtrip); err != nil || !reflect.DeepEqual(got, roundtrip) {
				t.Fatal(roundtrip, err)
			}
		})
	}
	got := readFixedCommandDiagnostic(func([]byte) (int, error) { return 1026, nil })
	if got.Error == "" || got.EOF || len(got.Bytes) != 0 {
		t.Fatal(got)
	}
	got = readFixedCommandDiagnostic(func([]byte) (int, error) { return 0, errors.New(strings.Repeat("e", 2048)) })
	if len(got.Error) != 1024 || got.EOF {
		t.Fatal(got)
	}
}

// fixedDiagnosticErrorReader exposes the prefix-plus-error Read contract without
// creating host processes, real descriptors or native security state.
type fixedDiagnosticErrorReader struct{ called bool }

// Read returns real bytes with an error once, proving a sampled prefix cannot
// cause the later original drain to discard trailing partial failure evidence.
func (reader *fixedDiagnosticErrorReader) Read(buffer []byte) (int, error) {
	if reader.called {
		return 0, io.EOF
	}
	reader.called = true
	return copy(buffer, []byte("tail")), io.ErrUnexpectedEOF
}

// TestFixedCommandDiagnosticPrefixDrain keeps the old aggregate bound and order;
// a 1025-byte prefix is still overflow and no diagnostic bytes disappear.
func TestFixedCommandDiagnosticPrefixDrain(t *testing.T) {
	for _, scenario := range []struct {
		prefix, tail string
		size         int
	}{
		{"fixed-", "C\n", 8}, {"", "fixed-C\n", 8}, {strings.Repeat("x", 1025), "ignored", 1025}, {strings.Repeat("x", 1024), "ab", 1025},
	} {
		got, err := drainFixedCommandOutput(strings.NewReader(scenario.tail), []byte(scenario.prefix))
		if err != nil || len(got) != scenario.size || string(got) != (scenario.prefix + scenario.tail)[:scenario.size] {
			t.Fatal(len(got), err)
		}
	}
	got, err := drainFixedCommandOutput(&fixedDiagnosticErrorReader{}, []byte("head"))
	if string(got) != "headtail" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(string(got), err)
	}
	if _, err := drainFixedCommandOutput(strings.NewReader(""), make([]byte, 1026)); err == nil {
		t.Fatal("oversized prefix accepted")
	}
}

// TestFixedCommandTerminalObservationBeforeApproval preserves all strictly
// decoded fields of same-session rejected terminals without approving any reap.
func TestFixedCommandTerminalObservationBeforeApproval(t *testing.T) {
	for _, scenario := range []string{"valid", "pid", "uid", "code", "status", "optional pid", "optional fd", "payload", "stdio", "output", "fork", "nil exit", "prelive failure", "foreign nonce", "error"} {
		t.Run(scenario, func(t *testing.T) {
			frame := fixedControlFixture("terminal")
			frame.Exit = &isolation.CommandAnchorExit{PID: 12, UID: 65532, Code: 1, Status: 0}
			frame.Diagnostic = &fixedCommandTerminalDiagnostic{Stdout: fixedCommandPipeDiagnostic{Bytes: []byte{0xff, 0}, LimitReached: false}, Stderr: fixedCommandPipeDiagnostic{Error: "resource temporarily unavailable"}}
			switch scenario {
			case "pid":
				frame.Exit.PID = 13
			case "uid":
				frame.Exit.UID = 0
			case "code":
				frame.Exit.Code = 2
			case "status":
				frame.Exit.Status = 1
			case "optional pid":
				frame.PID = 12
			case "optional fd":
				frame.FD = 9
			case "payload":
				frame.Payload = &anchorBootstrapPayload{}
			case "stdio":
				frame.Stdio = []CommandAnchorDescriptor{{Number: 0}}
			case "output":
				frame.Output = "fixed-C\n"
			case "fork":
				frame.ForkAttempted = true
			case "nil exit":
				frame.Exit = nil
			case "foreign nonce":
				frame.Nonce = strings.Repeat("c", 64)
			case "error":
				frame.Error = "actual terminal failure"
			}
			evidence := FixedCommandEvidence{}
			calls := 0
			got, receiveErr := receiveFixedCommandObservation(bytes.NewReader(encodeFixedFrames(t, frame)), "terminal", strings.Repeat("a", 64), strings.Repeat("b", 64), &evidence, func() error {
				calls++
				if scenario == "prelive failure" {
					return errors.New("original E no longer live")
				}
				return nil
			})
			if scenario == "foreign nonce" {
				if receiveErr == nil || len(evidence.TerminalFrame) != 0 {
					t.Fatal(evidence, receiveErr)
				}
				return
			}
			expected, err := json.Marshal(frame)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(evidence.TerminalFrame, expected) || evidence.TerminalObserved || evidence.Exit != (isolation.CommandAnchorExit{}) || evidence.EReportedReap {
				t.Fatal(evidence)
			}
			if scenario == "prelive failure" || scenario == "error" {
				if receiveErr == nil || !evidence.Unknown {
					t.Fatal(evidence, receiveErr)
				}
				return
			}
			if receiveErr != nil || calls != 2 {
				t.Fatal(receiveErr, calls)
			}
			approvalErr := validateFixedCommandTerminal(got, 12, 65532)
			if (approvalErr == nil) != (scenario == "valid") {
				t.Fatal(approvalErr)
			}
			session := FixedCommandBirth{evidence: evidence}
			copy := session.Evidence()
			copy.TerminalFrame[0] = 'x'
			if !bytes.Equal(session.evidence.TerminalFrame, expected) {
				t.Fatal("aliased evidence")
			}
		})
	}
}

// TestFixedCommandDiagnosticCannotBecomeControl rejects diagnostics on ACKs or
// offers and bounds their bytes before they can enter retained evidence.
func TestFixedCommandDiagnosticCannotBecomeControl(t *testing.T) {
	frame := fixedControlFixture("copy-ack")
	frame.Diagnostic = &fixedCommandTerminalDiagnostic{}
	if fixedCommandControl(frame, "copy-ack", frame.Nonce, frame.Digest) == nil {
		t.Fatal("diagnostic became ACK")
	}
	evidence := FixedCommandEvidence{}
	if _, err := receiveFixedCommandObservation(bytes.NewReader(encodeFixedFrames(t, frame)), "copy-ack", frame.Nonce, frame.Digest, &evidence, func() error { return nil }); err == nil || !evidence.Unknown {
		t.Fatal(err, evidence)
	}
	frame = fixedControlFixture("terminal")
	frame.Diagnostic = &fixedCommandTerminalDiagnostic{Stdout: fixedCommandPipeDiagnostic{Bytes: make([]byte, 1026)}}
	if _, err := readFixedCommandFrame(bytes.NewReader(encodeFixedFrames(t, frame))); err == nil {
		t.Fatal("unbounded diagnostic accepted")
	}
}
