//go:build linux && amd64

package executorabi

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

type fakeParentOperations struct {
	calls   []string
	fail    string
	wait    Terminal
	payload Payload
}

// effect records deterministic original effects without creating any process,
// descriptor, namespace or security policy in an ordinary test.
func (ops *fakeParentOperations) effect(name string) error {
	ops.calls = append(ops.calls, name)
	if ops.fail == name {
		return errors.New("injected " + name)
	}
	return nil
}

// birth returns a three-pipe observation only after recording a real-call seam.
func (ops *fakeParentOperations) birth(guard *parentGuard, payload Payload) (Offer, error) {
	ops.payload = payload
	guard.forkAttempted = true
	guard.uid = 1002
	guard.pid, guard.pidfd, guard.start = 123, 8, 900
	if err := ops.effect("birth"); err != nil {
		return Offer{}, err
	}
	offer := Offer{PID: 123, PIDFD: 8, ForkAttempted: true}
	for i := 0; i < 3; i++ {
		d := Descriptor{Number: i, Device: 1, Inode: uint64(50 + i), Mode: 0010600, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
		offer.Stdio = append(offer.Stdio, d)
		offer.Handles = append(offer.Handles, Handle{Purpose: []string{"control", "observations", "diagnostic"}[i], FD: 10 + i, Descriptor: d})
	}
	return offer, nil
}

// copied records the three original escrow-copy closes as one ordered seam.
func (ops *fakeParentOperations) copied(*parentGuard) error { return ops.effect("copied") }

// bootstrap records the sole byte/EOF gate release.
func (ops *fakeParentOperations) bootstrap(*parentGuard) error { return ops.effect("bootstrap") }

// verify records a nonconsuming original identity check before wait handoff.
func (ops *fakeParentOperations) verify(*parentGuard) error { return ops.effect("verify") }

// observe distinguishes WNOWAIT from the single consuming parent wait.
func (ops *fakeParentOperations) observe(_ *parentGuard, reap bool) (Terminal, error) {
	name := "observe"
	if reap {
		name = "reap"
	}
	if err := ops.effect(name); err != nil {
		return Terminal{}, err
	}
	return ops.wait, nil
}

// closePIDFD records one consuming close and never manufactures a fresh FD.
func (ops *fakeParentOperations) closePIDFD(guard *parentGuard) error {
	guard.pidfd = -1
	return ops.effect("close")
}

// parentFixture creates private deterministic protocol ownership, without
// exposing this fake construction to the exported production adapter.
func parentFixture() (*Parent, *fakeParentOperations, Frame) {
	binding := Binding{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	ops := &fakeParentOperations{wait: Terminal{PID: 123, UID: 1002, Code: 1, Status: 0}}
	parent := &Parent{binding: binding, sequence: 2, guards: map[uint64]*parentGuard{}, ops: ops}
	raw := []byte("canonical root bytes, opaque to E")
	request := NewFrame(binding, 2, 1, "birth")
	request.Payload = &Payload{raw, Digest(raw)}
	request.Nonce = strings.Repeat("c", 64)
	request.Digest = request.Payload.SHA256
	return parent, ops, request
}

// parentRequest preserves the retained command envelope while selecting the
// next root-owned operation and clearing the earlier opaque birth body.
func parentRequest(birth Frame, action string) Frame {
	request := birth
	request.Action = action
	request.Payload = nil
	return request
}

// TestParentOriginalWaitOwnership exercises offer→copy→bootstrap→handoff→
// WNOWAIT→reap→Close, with no early wait and exact opaque byte preservation.
func TestParentOriginalWaitOwnership(t *testing.T) {
	parent, ops, birth := parentFixture()
	offer, err := parent.handle(birth)
	if err != nil || offer.Action != "offer" || !bytes.Equal(ops.payload.Bytes, birth.Payload.Bytes) {
		t.Fatal("opaque birth failed", err)
	}
	for _, action := range []string{"copy-ack", "bootstrap", "wait-handoff", "observe"} {
		if _, err := parent.handle(parentRequest(birth, action)); err != nil {
			t.Fatal(action, err)
		}
	}
	request := parentRequest(birth, "reap")
	request.Terminal = &ops.wait
	reply, err := parent.handle(request)
	if err != nil || reply.Action != "closed" || parent.guards[1].stage != "closed" {
		t.Fatal("original close failed", err)
	}
	want := []string{"birth", "copied", "bootstrap", "verify", "observe", "reap", "close"}
	if !reflect.DeepEqual(ops.calls, want) {
		t.Fatal(ops.calls)
	}
	before := len(ops.calls)
	if _, err := parent.handle(request); err == nil || len(ops.calls) != before {
		t.Fatal("duplicate consuming wait accepted")
	}
}

// TestParentCannotWaitBeforeTraceHandoff rejects early terminal observation
// while root still owns ptrace; no parent wait syscall may compete with it.
func TestParentCannotWaitBeforeTraceHandoff(t *testing.T) {
	parent, ops, birth := parentFixture()
	if _, err := parent.handle(birth); err != nil {
		t.Fatal(err)
	}
	if _, err := parent.handle(parentRequest(birth, "observe")); err == nil {
		t.Fatal("early wait accepted")
	}
	if !reflect.DeepEqual(ops.calls, []string{"birth"}) || parent.guards[1].failure == nil {
		t.Fatal("early wait effect or missing taint")
	}
}

// TestParentLateErrorsNeverRetry covers copy/gate/identity/wait/Close failures;
// a second request cannot consume another original after the first ambiguity.
func TestParentLateErrorsNeverRetry(t *testing.T) {
	for _, fault := range []string{"birth", "copied", "bootstrap", "verify", "observe", "reap", "close"} {
		t.Run(fault, func(t *testing.T) {
			parent, ops, birth := parentFixture()
			ops.fail = fault
			_, err := parent.handle(birth)
			if err == nil {
				for _, action := range []string{"copy-ack", "bootstrap", "wait-handoff", "observe", "reap"} {
					request := parentRequest(birth, action)
					if action == "reap" {
						request.Terminal = &ops.wait
					}
					if _, err = parent.handle(request); err != nil {
						break
					}
				}
			}
			if err == nil || parent.guards[1].failure == nil || parent.guards[1].stage != "unknown" {
				t.Fatal("late failure forgotten")
			}
			before := len(ops.calls)
			request := parentRequest(birth, "reap")
			request.Terminal = &ops.wait
			if _, err := parent.handle(request); err == nil || len(ops.calls) != before {
				t.Fatal("unknown retried consuming effect")
			}
		})
	}
}

// TestParentRejectsForeignEnvelopeAndWait never converts modified opaque bytes,
// a stale binding or another child terminal into authority over this guard.
func TestParentRejectsForeignEnvelopeAndWait(t *testing.T) {
	for _, scenario := range []string{"payload", "binding", "nonce", "terminal"} {
		t.Run(scenario, func(t *testing.T) {
			parent, ops, birth := parentFixture()
			if scenario == "payload" {
				birth.Payload.Bytes[0] ^= 1
			}
			if scenario == "binding" {
				birth.Binding.Session = strings.Repeat("d", 64)
			}
			if scenario == "payload" || scenario == "binding" {
				if _, err := parent.handle(birth); err == nil || len(ops.calls) != 0 {
					t.Fatal("foreign birth reached effect")
				}
				return
			}
			if _, err := parent.handle(birth); err != nil {
				t.Fatal(err)
			}
			for _, action := range []string{"copy-ack", "bootstrap", "wait-handoff", "observe"} {
				if _, err := parent.handle(parentRequest(birth, action)); err != nil {
					t.Fatal(err)
				}
			}
			before := len(ops.calls)
			request := parentRequest(birth, "reap")
			actual := ops.wait
			request.Terminal = &actual
			if scenario == "nonce" {
				request.Nonce = strings.Repeat("e", 64)
			} else {
				request.Terminal.PID++
			}
			if _, err := parent.handle(request); err == nil || len(ops.calls) != before {
				t.Fatal("foreign terminal consumed")
			}
		})
	}
}

// TestParentApplicationReplyFailureIsSticky keeps wrong-sequence/EOF/unknown
// replies from being retried as a fresh mutation against the same stream.
func TestParentApplicationReplyFailureIsSticky(t *testing.T) {
	for _, scenario := range []string{"sequence", "binding", "EOF", "unknown"} {
		t.Run(scenario, func(t *testing.T) {
			parent, _, _ := parentFixture()
			var wire, output bytes.Buffer
			reply := NewFrame(parent.binding, 2, 0, "ack")
			if scenario == "sequence" {
				reply.Sequence++
			}
			if scenario == "binding" {
				reply.Binding.Session = strings.Repeat("e", 64)
			}
			if scenario == "unknown" {
				reply.Action = "unknown"
				reply.Error = "original lost"
			}
			sender, _ := NewConn(bytes.NewReader(nil), &wire)
			if scenario != "EOF" {
				if err := sender.Send(reply); err != nil {
					t.Fatal(err)
				}
			}
			parent.conn, _ = NewConn(&wire, &output)
			if _, err := parent.Exchange(0, "freeze", nil, nil, 0, 0); err == nil {
				t.Fatal("bad reply accepted")
			}
			before := output.Len()
			if _, err := parent.Exchange(0, "freeze", nil, nil, 0, 0); err == nil || output.Len() != before {
				t.Fatal("ambiguous request retried")
			}
		})
	}
}

// TestParentStreamFailureNamesOriginalAction checks that poll and output ACK
// failures retain the original diagnostic and that neither frame is resent.
func TestParentStreamFailureNamesOriginalAction(t *testing.T) {
	for _, action := range []string{"poll", "output-ack"} {
		t.Run(action, func(t *testing.T) {
			parent, _, _ := parentFixture()
			var input, output bytes.Buffer
			reply := NewFrame(parent.binding, parent.sequence, 1, "unknown")
			reply.Error = "resource temporarily unavailable"
			sender, _ := NewConn(bytes.NewReader(nil), &input)
			if err := sender.Send(reply); err != nil {
				t.Fatal(err)
			}
			parent.conn, _ = NewConn(&input, &output)
			_, err := parent.Exchange(1, action, nil, nil, 0, 0)
			if err == nil || err.Error() != "PID1 command "+action+": "+reply.Error {
				t.Fatalf("unexpected error for %s: %v", action, err)
			}
			receiver, _ := NewConn(&output, io.Discard)
			request, readErr := receiver.Receive()
			if readErr != nil || request.Action != action {
				t.Fatalf("expected one %s frame, got %+v, %v", action, request, readErr)
			}
			if _, again := parent.Exchange(1, "poll", nil, nil, 0, 0); again != err || output.Len() != 0 {
				t.Fatalf("failed exchange was not retained: %v", again)
			}
		})
	}
}

// TestParentApplicationCannotInvokeKernelOwnership rejects attempts to turn
// ordinary application calls into birth payloads or consuming parent waits.
func TestParentApplicationCannotInvokeKernelOwnership(t *testing.T) {
	for _, action := range []string{"birth", "copy-ack", "bootstrap", "wait-handoff", "observe", "reap"} {
		parent, _, _ := parentFixture()
		if _, err := parent.Exchange(1, action, nil, nil, 0, 0); err == nil {
			t.Fatal("application ownership action accepted", action)
		}
	}
}

// TestParentGuardPIDFDReadiness observes one ordinary direct child through its
// clone pidfd before exit, while waitable and after its parent consumes the exit.
// The in-process ABI tests cover the actual one-shot parent ownership transitions.
func TestParentGuardPIDFDReadiness(t *testing.T) {
	if os.Getenv("MYDOCKER_ABI_PIDFD_TEST_CHILD") == "1" {
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	reader, gate, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer gate.Close()
	guard := parentGuard{pidfd: -1}
	child := exec.Command(os.Args[0], "-test.run=^TestParentGuardPIDFDReadiness$")
	child.Env = append(os.Environ(), "MYDOCKER_ABI_PIDFD_TEST_CHILD=1")
	child.Stdin = reader
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true, PidFD: &guard.pidfd}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		gate.Close()
		if child.ProcessState == nil {
			child.Wait()
		}
		syscall.Close(guard.pidfd)
	})
	guard.pid = child.Process.Pid
	guard.start, err = parentGuardStat(guard.pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	ops := systemParentOperations{}
	if err := ops.verify(&guard); err != nil {
		t.Fatal("live child", err)
	}
	if exit, err := ops.observe(&guard, false); err != nil || exit != (Terminal{}) {
		t.Fatal("live guard yielded a terminal wait", exit, err)
	}
	foreign := guard
	foreign.start++
	if _, err := parentGuardIdentity(&foreign); err == nil {
		t.Fatal("accepted different start identity")
	}
	if err := gate.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		ready, err := parentGuardIdentity(&guard)
		if err != nil {
			t.Fatal(err)
		}
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("original child never became waitable")
		}
		time.Sleep(time.Millisecond)
	}
	if err := ops.verify(&guard); err == nil {
		t.Fatal("waitable original accepted for live handoff")
	}
	if os.Geteuid() != 0 {
		guard.uid = uint32(os.Geteuid())
		observed, err := ops.observe(&guard, false)
		if err != nil || observed != (Terminal{PID: guard.pid, UID: guard.uid, Code: 1, Status: 0}) {
			t.Fatal("nonconsuming original terminal differs", observed, err)
		}
	}
	if err := child.Wait(); err != nil {
		t.Fatal("nonconsuming observations consumed the child", err)
	}
	if _, err := parentGuardIdentity(&guard); err == nil {
		t.Fatal("reaped child accepted as an original")
	}
}

// TestParentStartDiagnosticBinding distinguishes the validated original birth
// from a rejected nonce and a PID1 failure without retrying any child operation.
func TestParentStartDiagnosticBinding(t *testing.T) {
	for _, scenario := range []string{"birth", "foreign-binding", "PID1"} {
		t.Run(scenario, func(t *testing.T) {
			parent, ops, birth := parentFixture()
			request := abiTestFrame().Command
			var input, output bytes.Buffer
			frame := birth
			expected := "external Executor parent birth: injected birth"
			switch scenario {
			case "birth":
				ops.fail = "birth"
			case "foreign-binding":
				if _, err := parent.handle(birth); err != nil {
					t.Fatal(err)
				}
				frame = parentRequest(birth, "copy-ack")
				frame.Nonce = strings.Repeat("d", 64)
				expected = "external Executor parent copy-ack: nested guard original differs"
			case "PID1":
				frame = NewFrame(parent.binding, 2, 1, "unknown")
				frame.Error = "operation not permitted"
				expected = "PID1 command start: operation not permitted"
			}
			sender, _ := NewConn(bytes.NewReader(nil), &input)
			if err := sender.Send(frame); err != nil {
				t.Fatal(err)
			}
			parent.conn, _ = NewConn(&input, &output)
			if _, err := parent.Exchange(1, "start", request, nil, 0, 0); err == nil || err.Error() != expected {
				t.Fatalf("start error %v, want %q", err, expected)
			}
			n := output.Len()
			if _, err := parent.Exchange(1, "start", request, nil, 0, 0); err == nil || err.Error() != expected || n != output.Len() {
				t.Fatal("failed start was retried", err)
			}
			receiver, _ := NewConn(&output, io.Discard)
			if _, err := receiver.Receive(); err != nil {
				t.Fatal(err)
			}
			if scenario == "PID1" {
				if output.Len() != 0 {
					t.Fatal("replied again to a PID1 failure")
				}
				return
			}
			reply, err := receiver.Receive()
			want := NewFrame(parent.binding, 2, 1, "unknown")
			want.Error = expected
			if scenario == "birth" {
				want.Nonce, want.Digest, want.ForkAttempted = birth.Nonce, birth.Digest, true
			}
			if err != nil || !reflect.DeepEqual(reply, want) {
				t.Fatalf("received %#v, want %#v: %v", reply, want, err)
			}
		})
	}
}
