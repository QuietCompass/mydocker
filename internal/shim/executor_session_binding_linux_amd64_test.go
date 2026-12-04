//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mydocker/internal/isolation"
	"os"
	"reflect"
	"strings"
	"testing"
)

// executorGuardFixture constructs only explicit synthetic resource/profile
// inputs; it never reads or changes host namespaces, labels or credentials.
func executorGuardFixture(t *testing.T) executorGuardInput {
	t.Helper()
	return executorGuardInput{Version: executorSessionVersion, Session: strings.Repeat("a", 64), Command: 1, Nonce: strings.Repeat("b", 64), ParentPID: 17, Bootstrap: anchorBootstrapFixture(t), Spec: ExecutorCommandSpec{IOMode: "pipe"}}
}

// TestExecutorSessionResizeKeepsActualACKSeparateFromPlan requires exact live
// command binding and dimensions and refuses extra fields or a request-as-ACK.
func TestExecutorSessionResizeKeepsActualACKSeparateFromPlan(t *testing.T) {
	request := newExecutorSessionFrame(executorSessionTestKey(2), "resize")
	request.Rows, request.Columns = 40, 100
	reply := newExecutorSessionFrame(request.Key, "ack")
	reply.Rows, reply.Columns = 40, 100
	raw, err := retainExecutorResizeFrame(request, reply)
	want, _ := json.Marshal(reply)
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("actual ACK not retained: %s %v", raw, err)
	}
	for name, mutate := range map[string]func(*executorSessionFrame){"planned rows": func(v *executorSessionFrame) { v.Rows = 24 }, "wrong columns": func(v *executorSessionFrame) { v.Columns = 80 }, "request reused": func(v *executorSessionFrame) { v.Action = "resize" }, "other command": func(v *executorSessionFrame) { v.Key.Command = 1 }, "foreign nonce": func(v *executorSessionFrame) { v.Key.Nonce = strings.Repeat("f", 64) }, "extra effect": func(v *executorSessionFrame) { v.ForkAttempted = true }, "missing value": func(v *executorSessionFrame) { v.Rows = 0 }} {
		t.Run(name, func(t *testing.T) {
			changed := reply
			mutate(&changed)
			if raw, err := retainExecutorResizeFrame(request, changed); err == nil || raw != nil {
				t.Fatal("wrong ACK became resize evidence")
			}
		})
	}
	request.Rows = 0
	if raw, err := retainExecutorResizeFrame(request, reply); err == nil || raw != nil {
		t.Fatal("invalid requested resize recorded")
	}
}

// TestExecutorSessionFailureDiagnosticRequiresBoundOriginal uses ordinary pipes
// to prove unbound descriptors are untouched and bound stderr is sampled once.
// A repeated error cannot drain a second prefix or turn unknown into success.
func TestExecutorSessionFailureDiagnosticRequiresBoundOriginal(t *testing.T) {
	for _, bound := range []bool{false, true} {
		t.Run(fmt.Sprint(bound), func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			if _, err := w.Write([]byte("original failure")); err != nil {
				t.Fatal(err)
			}
			session := &ExecutorSession{commands: map[uint32]*ExecutorSessionCommand{}}
			command := &ExecutorSessionCommand{session: session, diagnosticBound: bound}
			command.controls[2] = r
			session.commands[1] = command
			session.fail(errors.New("strict admission failed"))
			if !session.evidence.Unknown {
				t.Fatal("failure did not preserve unknown")
			}
			if !bound {
				if command.evidence.FailureDiagnostic != nil {
					t.Fatal("unbound object read")
				}
				var got [16]byte
				if _, err := io.ReadFull(r, got[:]); err != nil || string(got[:]) != "original failure" {
					t.Fatalf("unbound bytes consumed: %q %v", got, err)
				}
				return
			}
			observed := command.evidence.FailureDiagnostic
			if observed == nil || string(observed.Bytes) != "original failure" || observed.Error != "" || observed.EOF {
				t.Fatalf("wrong original diagnostic: %+v", observed)
			}
			if _, err := w.Write([]byte("later")); err != nil {
				t.Fatal(err)
			}
			session.fail(errors.New("later error"))
			if command.evidence.FailureDiagnostic != observed {
				t.Fatal("diagnostic sampled twice")
			}
			var later [5]byte
			if _, err := io.ReadFull(r, later[:]); err != nil || string(later[:]) != "later" {
				t.Fatalf("later prefix consumed: %q %v", later, err)
			}
			copied := session.Evidence()
			copied.Commands[0].FailureDiagnostic.Bytes[0] = 'X'
			if observed.Bytes[0] != 'o' {
				t.Fatal("diagnostic bytes escaped owner")
			}
		})
	}
}

// TestExecutorSessionRetainsOnlyBoundFailureFrames distinguishes observation
// from action authorization: a strict terminal failure remains visible but an
// unrelated incarnation or over-bound payload cannot be recorded as this owner.
func TestExecutorSessionRetainsOnlyBoundFailureFrames(t *testing.T) {
	key := executorSessionTestKey(1)
	frame := newExecutorSessionFrame(key, "terminal")
	frame.Exit = &isolation.CommandAnchorExit{PID: 30, UID: 65532, Code: 1, Status: 1}
	raw := retainExecutorSessionFrame(frame, key, "terminal")
	if len(raw) == 0 {
		t.Fatal("actual rejected terminal lost")
	}
	want := newExecutorSessionFrame(key, "terminal")
	normal := *frame.Exit
	normal.Status = 0
	want.Exit = &normal
	if err := executorSessionExact(frame, want); err == nil {
		t.Fatal("retention authorized wrong terminal")
	}
	other := key
	other.Nonce = strings.Repeat("f", 64)
	if retainExecutorSessionFrame(frame, other, "terminal") != nil {
		t.Fatal("foreign frame retained")
	}
	frame.Error = strings.Repeat("x", 2049)
	if retainExecutorSessionFrame(frame, key, "terminal") != nil {
		t.Fatal("oversized frame retained")
	}
}

// executorOfferFake models copy returning a valid-but-foreign live pidfd as
// well as failures before and after copy; it performs no process syscalls.
type executorOfferFake struct {
	calls                  []string
	fail                   string
	expectedPID, actualPID int
}

// effect records which original checks actually ran before a failure.
func (fake *executorOfferFake) effect(name string) error {
	fake.calls = append(fake.calls, name)
	if fake.fail == name {
		return errors.New("injected " + name)
	}
	return nil
}

// verifyParent represents the complete original E/A ancestry check before copy.
func (fake *executorOfferFake) verifyParent() error { return fake.effect("parent") }

// copyOffer records the one descriptor duplication while retaining its identity.
func (fake *executorOfferFake) copyOffer(executorSessionFrame) error { return fake.effect("copy") }

// verifyPIDFD distinguishes a well-formed foreign live pidfd from the offered C.
func (fake *executorOfferFake) verifyPIDFD(bool) error {
	if err := fake.effect("pidfd"); err != nil {
		return err
	}
	if fake.actualPID != fake.expectedPID {
		return errors.New("wrong live pidfd")
	}
	return nil
}

// captureStart models actual start identity, unavailable after a foreign pidfd.
func (fake *executorOfferFake) captureStart() error { return fake.effect("start") }

// verify represents the final live namespace/cgroup/executable/parent readback.
func (fake *executorOfferFake) verify(bool, bool, bool) error { return fake.effect("graph") }

// TestExecutorSessionWrongLiveOfferCannotBecomeAuthority uses the same accept
// sequence as actual E/A copies and rejects a foreign live pidfd before any
// start capture, tracer attachment, gate release, signal or consuming wait.
func TestExecutorSessionWrongLiveOfferCannotBecomeAuthority(t *testing.T) {
	steps := []string{"parent", "copy", "pidfd", "start", "graph"}
	for i, step := range steps {
		t.Run(step, func(t *testing.T) {
			fake := &executorOfferFake{fail: step, expectedPID: 30, actualPID: 30}
			var evidence ExecutorProcessEvidence
			if err := bindExecutorSessionOffer(fake, executorSessionFrame{}, &evidence); err == nil || evidence.Bound || !evidence.Unknown || !reflect.DeepEqual(fake.calls, steps[:i+1]) {
				t.Fatalf("failed binding advanced: %+v %v %v", evidence, fake.calls, err)
			}
		})
	}
	fake := &executorOfferFake{expectedPID: 30, actualPID: 31}
	var evidence ExecutorProcessEvidence
	if err := bindExecutorSessionOffer(fake, executorSessionFrame{}, &evidence); err == nil || evidence.Bound || !evidence.Unknown || !reflect.DeepEqual(fake.calls, steps[:3]) {
		t.Fatalf("foreign live original admitted: %+v %v", evidence, err)
	}
	original := &executorSessionOriginal{evidence: evidence}
	if err := original.attach(); err == nil {
		t.Fatal("unbound copied object reached native tracer")
	}
	fake = &executorOfferFake{expectedPID: 30, actualPID: 30}
	evidence = ExecutorProcessEvidence{}
	if err := bindExecutorSessionOffer(fake, executorSessionFrame{}, &evidence); err != nil || !evidence.Bound || evidence.Unknown || !reflect.DeepEqual(fake.calls, steps) {
		t.Fatalf("complete binding rejected: %v", err)
	}
}

// TestExecutorSessionTerminalCannotBecomeRunning rejects a changed terminal
// before any procfs access or later effect; only the retained original outcome
// may proceed to the independent actual-zombie verifier.
func TestExecutorSessionTerminalCannotBecomeRunning(t *testing.T) {
	command := &ExecutorSessionCommand{key: executorSessionTestKey(1), evidence: ExecutorCommandEvidence{Exit: isolation.CommandAnchorExit{PID: 30, UID: 65532, Code: 1, Status: 0}}}
	for _, action := range []string{"running", "cancel-delivered", "terminal"} {
		reply := newExecutorSessionFrame(command.key, action)
		reply.Output = &executorSessionOutput{}
		if action == "terminal" {
			changed := command.evidence.Exit
			changed.Status = 1
			reply.Exit = &changed
		}
		if err := command.acceptObservation(reply, false); err == nil {
			t.Fatal("terminal history regressed")
		}
	}
	if command.evidence.Exit.Status != 0 || command.evidence.Exit.PID != 30 {
		t.Fatal("failed observation overwrote original terminal")
	}
}

// TestExecutorSessionSealedInputBindsEveryAuthority checks canonical immutable
// transport, independent resource/E profile authority and command parent scope.
func TestExecutorSessionSealedInputBindsEveryAuthority(t *testing.T) {
	input := executorGuardFixture(t)
	raw, digest, err := encodeExecutorGuardInput(input)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeExecutorGuardInput(raw, digest)
	if err != nil || !reflect.DeepEqual(input, decoded) {
		t.Fatalf("roundtrip: %v", err)
	}
	for name, mutate := range map[string]func(*executorGuardInput){
		"version":               func(v *executorGuardInput) { v.Version-- },
		"missing session":       func(v *executorGuardInput) { v.Session = "" },
		"command zero":          func(v *executorGuardInput) { v.Command = 0 },
		"command beyond budget": func(v *executorGuardInput) { v.Command = 3 },
		"root parent":           func(v *executorGuardInput) { v.ParentPID = 1 },
		"missing nonce":         func(v *executorGuardInput) { v.Nonce = "" },
		"missing E profile":     func(v *executorGuardInput) { v.Bootstrap.ExecutionProfile = AnchorExecutionProfile{} },
		"foreign cgroup":        func(v *executorGuardInput) { v.Bootstrap.ResourceBinding.Cgroup += "-other" },
		"missing namespace":     func(v *executorGuardInput) { v.Bootstrap.Namespaces = v.Bootstrap.Namespaces[:4] },
		"implicit IO":           func(v *executorGuardInput) { v.Spec = ExecutorCommandSpec{} },
		"pipe dimensions":       func(v *executorGuardInput) { v.Spec.Rows = 24 },
		"PTY dimensions":        func(v *executorGuardInput) { v.Spec = ExecutorCommandSpec{IOMode: "pty", Rows: 4097, Columns: 80} },
	} {
		t.Run(name, func(t *testing.T) {
			changed, err := decodeExecutorGuardInput(raw, digest)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&changed)
			if _, _, err := encodeExecutorGuardInput(changed); err == nil {
				t.Fatal("invalid sealed authority accepted")
			}
		})
	}
	for _, changed := range [][]byte{append(append([]byte(nil), raw...), ' '), bytes.Replace(raw, []byte(`"version":2`), []byte(`"Version":2`), 1), bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":2,"version":2`), 1), bytes.Replace(raw, []byte(`,"rows":0`), nil, 1)} {
		if bytes.Equal(changed, raw) {
			t.Fatal("negative mutation was a no-op")
		}
		if _, err := decodeExecutorGuardInput(changed, bytesDigest(changed)); err == nil {
			t.Fatal("ambiguous canonical input accepted")
		}
	}
	if _, err := decodeExecutorGuardInput(raw, strings.Repeat("0", 64)); err == nil {
		t.Fatal("foreign digest accepted")
	}
	changed := input
	changed.ParentPID++
	_, other, err := encodeExecutorGuardInput(changed)
	if err != nil || other == digest {
		t.Fatalf("parent did not change input binding: %v", err)
	}
}

// TestExecutorSessionReadyAndFreezeRequireOriginalACK exercises the same exact
// response/error seam used by controls: EOF, lost ACK and foreign incarnation
// taint the owner even if a syntactically valid buffered frame is present.
func TestExecutorSessionReadyAndFreezeRequireOriginalACK(t *testing.T) {
	key := executorSessionTestKey(0)
	for _, action := range []string{"ready", "frozen"} {
		want := newExecutorSessionFrame(key, action)
		for name, mutate := range map[string]func(*executorSessionFrame){"same": func(*executorSessionFrame) {}, "old incarnation": func(v *executorSessionFrame) { v.Key.Session = strings.Repeat("d", 64); v.Key.Nonce = v.Key.Session }, "wrong digest": func(v *executorSessionFrame) { v.Key.Digest = strings.Repeat("f", 64) }, "unexpected effect": func(v *executorSessionFrame) { v.ForkAttempted = true }, "other action": func(v *executorSessionFrame) { v.Action = "ack" }} {
			t.Run(action+"/"+name, func(t *testing.T) {
				reply := want
				mutate(&reply)
				taints := 0
				err := executeExecutorSessionAction(func() (executorSessionFrame, error) { return reply, nil }, want, func(error) { taints++ })
				if (err == nil) != (name == "same") || taints != map[bool]int{true: 0, false: 1}[name == "same"] {
					t.Fatalf("ACK authorization differed: %v/%d", err, taints)
				}
			})
		}
		for _, failure := range []error{io.EOF, io.ErrUnexpectedEOF, errors.New("parent died after ACK"), errors.New("ACK deadline expired")} {
			taints := 0
			if err := executeExecutorSessionAction(func() (executorSessionFrame, error) { return want, failure }, want, func(error) { taints++ }); !errors.Is(err, failure) || taints != 1 {
				t.Fatalf("failure hidden by buffered ACK: %v", err)
			}
		}
	}
}

// TestExecutorSessionEvidenceDoesNotExposeMutableControl preserves retained
// ACK bytes and nested process/output evidence when callers edit a snapshot.
func TestExecutorSessionEvidenceDoesNotExposeMutableControl(t *testing.T) {
	session := &ExecutorSession{evidence: ExecutorSessionEvidence{ReadyFrame: json.RawMessage(`{"ready":true}`), AdmissionFreezeFrame: json.RawMessage(`{"frozen":true}`)}, commands: map[uint32]*ExecutorSessionCommand{}}
	command := &ExecutorSessionCommand{session: session, evidence: ExecutorCommandEvidence{Command: 1, TerminalFrame: json.RawMessage(`{"terminal":true}`)}}
	command.evidence.Output.Stdout = []byte("original")
	command.guard = &executorSessionOriginal{evidence: ExecutorProcessEvidence{Snapshot: &FixedCommandSnapshot{Namespaces: map[string]uint64{"mnt": 9}}}}
	session.commands[1] = command
	copy := session.Evidence()
	copy.ReadyFrame[0] = 'X'
	copy.AdmissionFreezeFrame[0] = 'X'
	copy.Commands[0].TerminalFrame[0] = 'X'
	copy.Commands[0].Output.Stdout[0] = 'X'
	copy.Commands[0].Guard.Snapshot.Namespaces["mnt"] = 10
	actual := session.Evidence()
	if actual.ReadyFrame[0] != '{' || actual.AdmissionFreezeFrame[0] != '{' || actual.Commands[0].TerminalFrame[0] != '{' || string(actual.Commands[0].Output.Stdout) != "original" || actual.Commands[0].Guard.Snapshot.Namespaces["mnt"] != 9 {
		t.Fatal("diagnostic snapshot mutated retained owner")
	}
}
