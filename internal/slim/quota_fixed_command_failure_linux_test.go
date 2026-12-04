//go:build linux && amd64

package slim

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestQuotaFixedPipeTerminalContract binds every fixed quota phase to the
// pipe-only branch of ExecutorSession.Close: no terminal owner means no claimed
// terminal Close, while all ordinary process and pipe closure facts still apply.
func TestQuotaFixedPipeTerminalContract(t *testing.T) {
	for _, phase := range []string{"ready", "written", "frozen", "closed"} {
		t.Run(phase, func(t *testing.T) {
			facts := fixedSessionFacts(phase)
			if facts.TerminalView != nil || facts.TerminalOriginalsClosed || validateQuotaFixedSession(nil, &facts, phase) != nil {
				t.Fatal("actual pipe terminal semantics rejected")
			}
			facts.TerminalOriginalsClosed = true
			if validateQuotaFixedSession(nil, &facts, phase) == nil {
				t.Fatal("fabricated terminal Close accepted")
			}
		})
	}
}

// TestQuotaFixedFailureFrameDiagnosticOnly verifies bounded failure retention
// without converting even complete-looking session evidence into authority.
func TestQuotaFixedFailureFrameDiagnosticOnly(t *testing.T) {
	const binding = "original"
	facts := fixedSessionFacts("closed")
	var output bytes.Buffer
	if err := writeQuotaFixedFailure(&output, binding, facts, nil); err == nil || output.Len() != 0 {
		t.Fatal("success fabricated a failure diagnostic")
	}
	if err := writeQuotaFixedFailure(&output, binding, facts, errors.New(strings.Repeat("x", 5000))); err != nil {
		t.Fatal(err)
	}
	frame, err := readQuotaFixedFrame(&output)
	if err != nil || len(frame.Failure) != 4096 || frame.Session == nil || !frame.Session.Closed {
		t.Fatal("bounded original snapshot lost", err)
	}
	child := &quotaFixedCommandProcess{binding: binding}
	if err := child.retainFailure(frame); err == nil || len(child.failureFrame) == 0 || child.last.Session != nil || child.stopped {
		t.Fatal("diagnostic failed to remain separate from accepted state")
	}
	want, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(want, child.failureFrame) {
		t.Fatal("retained canonical frame changed", err)
	}
	for _, fault := range []string{"version", "binding", "action", "session", "empty", "oversize"} {
		invalid := frame
		switch fault {
		case "version":
			invalid.Version++
		case "binding":
			invalid.Binding = "foreign"
		case "action":
			invalid.Action = "closed"
		case "session":
			invalid.Session = nil
		case "empty":
			invalid.Failure = ""
		case "oversize":
			invalid.Failure += "x"
		}
		other := &quotaFixedCommandProcess{binding: binding}
		if err := other.retainFailure(invalid); err != nil || other.failureFrame != nil {
			t.Fatal("malformed diagnostic acquired original binding", fault)
		}
	}
}
