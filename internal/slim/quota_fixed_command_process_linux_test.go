//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"mydocker/internal/isolation"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fixedSessionFacts supplies role-specific deterministic evidence; this fixture
// never starts E, A, C, a namespace, or a kernel security policy.
func fixedSessionFacts(phase string) shim.ExecutorSessionEvidence {
	value := shim.ExecutorSessionEvidence{SchemaVersion: 2, Nonce: strings.Repeat("a", 64), ReadyFrame: json.RawMessage(`{"ready":true}`)}
	value.Executor = shim.CommandAnchorBirthEvidence{Forked: true, FinalReadbackPassed: true, Adopted: true, Ready: true, Identity: &isolation.CommandAnchorIdentity{PID: 2, Start: 102}, PayloadSHA256: strings.Repeat("b", 64)}
	if phase == "ready" {
		return value
	}
	command := shim.ExecutorCommandEvidence{Command: 1, Nonce: strings.Repeat("c", 64), InputSHA256: strings.Repeat("d", 64), Spec: shim.ExecutorCommandSpec{IOMode: "pipe"}, GuardReady: true, ControlCopies: 3}
	command.Guard = shim.ExecutorProcessEvidence{PID: 3, ParentPID: 2, StartTicks: 103, Bound: true, CopyAcknowledged: true, FinalVerified: true, Detached: true}
	command.Child = shim.ExecutorProcessEvidence{PID: 4, ParentPID: 3, StartTicks: 104, Bound: true, CopyAcknowledged: true, FinalVerified: true, Detached: true}
	command.Output.Stdout = []byte("session-C-ready\nquota-write-read-close:4096\n")
	if phase == "frozen" || phase == "closed" {
		value.AdmissionFrozen = true
		value.AdmissionFreezeFrame = json.RawMessage(`{"frozen":true}`)
	}
	if phase == "closed" {
		value.Closed = true
		value.ProgramClosed = true
		// The actual ExecutorSession.Close path has no terminal owner for pipe.
		value.TerminalOriginalsClosed = false
		value.ControlEOFObserved = true
		value.DiagnosticEOFObserved = true
		value.Executor.Closed = true
		value.Executor.Reaped = true
		command.CommandClosed = true
		command.GuardClosed = true
		command.Guard.OriginalClosed = true
		command.Child.OriginalClosed = true
		command.Guard.ParentReportedReap = true
		command.Child.ParentReportedReap = true
		command.Guard.ParentReportedClose = true
		command.Child.ParentReportedClose = true
		command.Output.StdoutEOF = true
		command.Output.StderrEOF = true
		command.ControlCopiesClosed = 3
		command.ControlEOFObserved = true
		command.DiagnosticEOFObserved = true
		command.Exit = isolation.CommandAnchorExit{PID: 4, UID: 65532, Code: 1, Status: 0}
	}
	value.Commands = []shim.ExecutorCommandEvidence{command}
	if phase == "closed" {
		value.Exit = isolation.CommandAnchorExit{PID: 2, UID: 65532, Code: 1, Status: 0}
		request, _ := json.Marshal(struct {
			Command uint32                   `json:"command"`
			Nonce   string                   `json:"nonce"`
			Digest  string                   `json:"digest"`
			Spec    shim.ExecutorCommandSpec `json:"spec"`
		}{command.Command, command.Nonce, command.InputSHA256, command.Spec})
		for i, action := range []string{"terminal", "closed", "closed"} {
			frame := quotaFixedRetirementFrame{Version: 2, Action: action}
			frame.Key.Session = value.Nonce
			if i == 2 {
				frame.Key.Command = command.Command
				frame.Key.Nonce = command.Nonce
				frame.Key.Digest = command.InputSHA256
				frame.Exit = &command.Exit
				frame.Output, _ = json.Marshal(command.Output)
			} else {
				frame.Key.Nonce = value.Nonce
				frame.Key.Digest = value.Executor.PayloadSHA256
				frame.Request = request
				frame.Exit = &isolation.CommandAnchorExit{PID: 3, UID: 65532, Code: 1, Status: 0}
			}
			raw, _ := json.Marshal(frame)
			switch i {
			case 0:
				value.Commands[0].GuardTerminalFrame = raw
			case 1:
				value.Commands[0].GuardClosedFrame = raw
			case 2:
				value.Commands[0].CommandClosedFrame = raw
			}
		}
	}
	return value
}

// TestQuotaFixedSessionEvidenceRequiresOriginalClosure rejects each omitted
// ready, parent, freeze, wait, stream and descriptor observation independently.
func TestQuotaFixedSessionEvidenceRequiresOriginalClosure(t *testing.T) {
	for _, phase := range []string{"ready", "written", "frozen", "closed"} {
		value := fixedSessionFacts(phase)
		original := fixedSessionFacts("ready")
		if err := validateQuotaFixedSession(&original, &value, phase); err != nil {
			t.Fatal(phase, err)
		}
	}
	for _, fault := range []string{"unknown", "ready", "nonce", "original-E", "ready-changed", "terminal-view", "extra-command", "wrong-io", "parent", "not-bound", "copy-ack", "final", "detached", "cancel", "freeze", "freeze-ack", "E-close", "E-reap", "program-close", "terminal-close", "root-EOF", "root-diag", "C-close", "A-close", "C-original", "A-original", "C-reap", "A-parent-close", "stdout-EOF", "stderr-EOF", "control-copies", "command-EOF", "command-diag", "exit", "unknown-phase", "E-exit", "A-terminal-frame", "A-closed-frame", "C-closed-frame"} {
		t.Run(fault, func(t *testing.T) {
			original := fixedSessionFacts("ready")
			value := fixedSessionFacts("closed")
			phase := "closed"
			switch fault {
			case "unknown":
				value.Unknown = true
			case "ready":
				value.ReadyFrame = nil
			case "nonce":
				value.Nonce = "changed"
			case "original-E":
				value.Executor.Identity.Start++
			case "ready-changed":
				value.ReadyFrame = json.RawMessage(`{"ready":false}`)
			case "terminal-view":
				value.TerminalView = &isolation.RootfsViewEvidence{}
			case "extra-command":
				value.Commands = append(value.Commands, value.Commands[0])
			case "wrong-io":
				value.Commands[0].Spec.IOMode = "pty"
			case "parent":
				value.Commands[0].Child.ParentPID = 2
			case "not-bound":
				value.Commands[0].Child.Bound = false
			case "copy-ack":
				value.Commands[0].Guard.CopyAcknowledged = false
			case "final":
				value.Commands[0].Child.FinalVerified = false
			case "detached":
				value.Commands[0].Guard.Detached = false
			case "cancel":
				value.Commands[0].CancelAttempted = true
			case "freeze":
				value.AdmissionFrozen = false
			case "freeze-ack":
				value.AdmissionFreezeFrame = nil
			case "E-close":
				value.Executor.Closed = false
			case "E-reap":
				value.Executor.Reaped = false
			case "program-close":
				value.ProgramClosed = false
			case "terminal-close":
				value.TerminalOriginalsClosed = true
			case "root-EOF":
				value.ControlEOFObserved = false
			case "root-diag":
				value.DiagnosticEOFObserved = false
			case "C-close":
				value.Commands[0].CommandClosed = false
			case "A-close":
				value.Commands[0].GuardClosed = false
			case "C-original":
				value.Commands[0].Child.OriginalClosed = false
			case "A-original":
				value.Commands[0].Guard.OriginalClosed = false
			case "C-reap":
				value.Commands[0].Child.ParentReportedReap = false
			case "A-parent-close":
				value.Commands[0].Guard.ParentReportedClose = false
			case "stdout-EOF":
				value.Commands[0].Output.StdoutEOF = false
			case "stderr-EOF":
				value.Commands[0].Output.StderrEOF = false
			case "control-copies":
				value.Commands[0].ControlCopiesClosed = 2
			case "command-EOF":
				value.Commands[0].ControlEOFObserved = false
			case "command-diag":
				value.Commands[0].DiagnosticEOFObserved = false
			case "exit":
				value.Commands[0].Exit.Status = 7
			case "E-exit":
				value.Exit.Status = 1
			case "A-terminal-frame":
				value.Commands[0].GuardTerminalFrame = nil
			case "A-closed-frame":
				value.Commands[0].GuardClosedFrame = nil
			case "C-closed-frame":
				value.Commands[0].CommandClosedFrame = nil
			case "unknown-phase":
				phase = "retired"
			}
			if err := validateQuotaFixedSession(&original, &value, phase); err == nil {
				t.Fatal("incomplete fixed-session closure passed")
			}
		})
	}
	for _, phase := range []string{"written", "frozen"} {
		for _, fault := range []string{"marker", "already-exited"} {
			t.Run(phase+"/"+fault, func(t *testing.T) {
				value := fixedSessionFacts(phase)
				if fault == "marker" {
					value.Commands[0].Output.Stdout = nil
				} else {
					value.Commands[0].Exit.PID = 4
				}
				if validateQuotaFixedSession(nil, &value, phase) == nil {
					t.Fatal("non-live or unwritten command accepted")
				}
			})
		}
	}
}

// TestQuotaFixedFrameBounds rejects oversized, partial, duplicate and unknown
// fields before any protocol message can authorize a fixed command transition.
func TestQuotaFixedFrameBounds(t *testing.T) {
	frame := quotaFixedFrame{Version: 1, Binding: strings.Repeat("a", 64), Action: "freeze"}
	var valid bytes.Buffer
	if err := writeQuotaFixedFrame(&valid, frame); err != nil {
		t.Fatal(err)
	}
	out, err := readQuotaFixedFrame(bytes.NewReader(valid.Bytes()))
	if err != nil || out.Action != frame.Action {
		t.Fatal(out, err)
	}
	for _, raw := range [][]byte{nil, valid.Bytes()[:3], valid.Bytes()[:valid.Len()-1], {0, 0, 0, 0}, {0xff, 0xff, 0xff, 0x7f}} {
		if _, err := readQuotaFixedFrame(bytes.NewReader(raw)); err == nil {
			t.Fatal("partial or oversized frame passed")
		}
	}
	for _, raw := range []string{`{"version":1,"version":1,"binding":"x","action":"freeze"}`, `{"version":1,"binding":"x","action":"freeze","unknown":true}`, `{ "version":1,"binding":"x","action":"freeze"}`} {
		var packet bytes.Buffer
		var header [4]byte
		binary.LittleEndian.PutUint32(header[:], uint32(len(raw)))
		packet.Write(header[:])
		packet.WriteString(raw)
		if _, err := readQuotaFixedFrame(&packet); err == nil {
			t.Fatal("noncanonical or unknown frame passed")
		}
	}
}

// fixedProcessTestAnchor models the sole original PID1 wait with synchronized
// live-to-terminal transition; competing numeric waits or signals are absent.
type fixedProcessTestAnchor struct {
	mu                  sync.Mutex
	terminal            bool
	identity            isolation.CommandAnchorIdentity
	exit                isolation.CommandAnchorExit
	reaped              bool
	reaps               int
	observeErr, reapErr error
}

// Identity retains immutable birth values in the pure original-owner model.
func (a *fixedProcessTestAnchor) Identity() isolation.CommandAnchorIdentity { return a.identity }

// ObserveExit leaves the original terminal unconsumed until ReapAfter.
func (a *fixedProcessTestAnchor) ObserveExit(context.Context) (isolation.CommandAnchorExit, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.exit, a.terminal, a.observeErr
}

// ReapAfter invokes the actual predecessor checker before a single modeled wait.
func (a *fixedProcessTestAnchor) ReapAfter(_ context.Context, verify func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := verify(a.identity, a.exit); err != nil {
		return err
	}
	a.reaps++
	if a.reapErr != nil {
		return a.reapErr
	}
	a.reaped = true
	return nil
}

// Released reports only the original wait-plus-pidfd-close result.
func (a *fixedProcessTestAnchor) Released() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.reaped }

// TestQuotaFixedProcessNormalCloseAndUncertainty drives real ordinary pipes
// through run/freeze/finish, preserving every uncertain wait/Close without retry.
func TestQuotaFixedProcessNormalCloseAndUncertainty(t *testing.T) {
	for _, fault := range []string{"success", "run-response", "freeze-response", "closed-response", "failure-frame", "foreign-failure", "input-close", "stdout-extra", "abnormal-exit", "terminal-pid", "terminal-uid", "reap", "output-close", "stderr-close", "process-close", "stderr-bytes", "stderr-oversize"} {
		t.Run(fault, func(t *testing.T) {
			inputRead, inputWrite, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			outputRead, outputWrite, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			stderr, stderrWrite, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range []*os.File{inputRead, inputWrite, outputRead, outputWrite, stderr, stderrWrite} {
				t.Cleanup(func() { _ = f.Close() })
			}
			failure := errors.New("fixed process unknown")
			anchor := &fixedProcessTestAnchor{identity: isolation.CommandAnchorIdentity{PID: 42, Start: 142}, exit: isolation.CommandAnchorExit{PID: 42, Code: 1, Status: 0}}
			if fault == "abnormal-exit" {
				anchor.exit.Status = 1
			}
			if fault == "terminal-pid" {
				anchor.exit.PID++
			}
			if fault == "terminal-uid" {
				anchor.exit.UID = 65532
			}
			if fault == "reap" {
				anchor.reapErr = failure
			}
			ready := fixedSessionFacts("ready")
			child := &quotaFixedCommandProcess{anchor: anchor, pidfd: 99, process: &os.Process{Pid: 42}, input: inputWrite, output: outputRead, stderr: stderr, binding: strings.Repeat("a", 64), ready: quotaFixedFrame{Version: 1, Binding: strings.Repeat("a", 64), Action: "ready", Session: &ready}, releaseProcess: func(*os.Process) error {
				if fault == "process-close" {
					return failure
				}
				return nil
			}}
			closes := map[*os.File]int{}
			child.close = func(file *os.File) error {
				closes[file]++
				err := file.Close()
				if fault == "input-close" && file == inputWrite || fault == "output-close" && file == outputRead || fault == "stderr-close" && file == stderr {
					return errors.Join(err, failure)
				}
				return err
			}
			done := make(chan error, 1)
			go func() {
				defer stderrWrite.Close()
				defer outputWrite.Close()
				defer inputRead.Close()
				for i, step := range []struct{ request, response string }{{"run", "written"}, {"freeze", "frozen"}, {"finish", "closed"}} {
					frame, err := readQuotaFixedFrame(inputRead)
					if err != nil {
						done <- err
						return
					}
					if frame.Action != step.request {
						done <- errors.New("wrong request order")
						return
					}
					facts := fixedSessionFacts(step.response)
					reply := quotaFixedFrame{Version: 1, Binding: child.binding, Action: step.response, Session: &facts}
					if (fault == "failure-frame" || fault == "foreign-failure") && i == 2 {
						binding := child.binding
						if fault == "foreign-failure" {
							binding = "foreign"
						}
						done <- writeQuotaFixedFailure(outputWrite, binding, facts, failure)
						return
					}
					if fault == "run-response" && i == 0 || fault == "freeze-response" && i == 1 || fault == "closed-response" && i == 2 {
						reply.Binding = "foreign"
					}
					if err := writeQuotaFixedFrame(outputWrite, reply); err != nil {
						done <- err
						return
					}
					if reply.Binding == "foreign" {
						done <- nil
						return
					}
				}
				var extra [1]byte
				n, err := inputRead.Read(extra[:])
				if n != 0 || !errors.Is(err, io.EOF) {
					done <- errors.New("normal PID1 EOF absent")
					return
				}
				anchor.mu.Lock()
				anchor.terminal = true
				anchor.mu.Unlock()
				if fault == "stdout-extra" {
					_, _ = outputWrite.Write([]byte("x"))
				}
				if fault == "stderr-bytes" {
					_, _ = stderrWrite.Write([]byte("unexpected"))
				}
				if fault == "stderr-oversize" {
					_ = outputWrite.Close()
					_, _ = stderrWrite.Write(bytes.Repeat([]byte("x"), 65537))
				}
				done <- nil
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err = child.run(ctx, snapshot.QuotaNamespaceRuntimeRootfs{})
			if err == nil {
				err = child.freeze(ctx)
			}
			if err == nil {
				err = child.stop(ctx)
			}
			if fault == "success" {
				if err != nil || !child.stopped || !anchor.Released() || child.process != nil || child.output != nil || child.stderr != nil {
					t.Fatal(err)
				}
			} else if err == nil || child.uncertain == nil {
				t.Fatal("unknown process accepted", err)
			}
			if fault == "failure-frame" {
				var retained quotaFixedFrame
				if json.Unmarshal(child.failureFrame, &retained) != nil || retained.Failure != failure.Error() || retained.Session == nil || !retained.Session.Closed || retained.Session.TerminalOriginalsClosed || child.last.Action != "frozen" || child.stopped || anchor.reaps != 0 {
					t.Fatal("failed original was lost or promoted to accepted closure")
				}
			}
			if fault == "foreign-failure" && len(child.failureFrame) != 0 {
				t.Fatal("foreign diagnostic acquired original binding")
			}
			if (fault == "terminal-pid" || fault == "terminal-uid") && anchor.reaps != 0 {
				t.Fatal("foreign terminal reached consuming wait")
			}
			before := anchor.reaps
			if err := child.stop(ctx); err == nil || anchor.reaps != before {
				t.Fatal("uncertain or closed owner reaped twice")
			}
			for _, count := range closes {
				if count != 1 {
					t.Fatal("owned Close repeated")
				}
			}
			_ = inputWrite.Close()
			_ = outputRead.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("fixture producer did not close")
			}
		})
	}
}
