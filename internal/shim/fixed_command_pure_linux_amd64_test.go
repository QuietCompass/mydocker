//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fixedControlFixture supplies canonical immutable identities without reading
// a host, spawning a process or invoking any privileged/native operation.
func fixedControlFixture(action string) fixedCommandFrame {
	return fixedCommandFrame{Version: 1, Action: action, Nonce: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64)}
}

// encodeFixedFrames concatenates bounded control frames for pure pipe tests.
func encodeFixedFrames(t *testing.T, frames ...fixedCommandFrame) []byte {
	t.Helper()
	var result bytes.Buffer
	for _, frame := range frames {
		if err := writeFixedCommandFrame(&result, frame); err != nil {
			t.Fatal(err)
		}
	}
	return result.Bytes()
}

// TestFixedCommandCanonicalProtocol rejects aliases, duplicates, unknown keys,
// excessive/truncated data and cross-session controls without consuming actions.
func TestFixedCommandCanonicalProtocol(t *testing.T) {
	frame := fixedControlFixture("copy-ack")
	encoded := encodeFixedFrames(t, frame)
	actual, err := readFixedCommandFrame(bytes.NewReader(encoded))
	if err != nil || !reflect.DeepEqual(actual, frame) {
		t.Fatal(actual, err)
	}
	for _, scenario := range []string{"empty", "truncated header", "truncated body", "extra field", "duplicate", "alias", "noncanonical", "oversize", "zero version"} {
		t.Run(scenario, func(t *testing.T) {
			bad := append([]byte(nil), encoded...)
			switch scenario {
			case "empty":
				bad = nil
			case "truncated header":
				bad = bad[:3]
			case "truncated body":
				bad = bad[:len(bad)-1]
			case "oversize":
				binary.BigEndian.PutUint32(bad[:4], maxWorkloadBootstrapBytes+1)
			default:
				raw := string(bad[4:])
				switch scenario {
				case "extra field":
					raw = strings.Replace(raw, "{", "{\"grant\":true,", 1)
				case "duplicate":
					raw = strings.Replace(raw, "{", "{\"version\":1,", 1)
				case "alias":
					raw = strings.Replace(raw, "\"action\"", "\"Action\"", 1)
				case "noncanonical":
					raw = " " + raw
				case "zero version":
					raw = strings.Replace(raw, "\"version\":1", "\"version\":0", 1)
				}
				bad = append(make([]byte, 4), []byte(raw)...)
				binary.BigEndian.PutUint32(bad[:4], uint32(len(raw)))
			}
			if _, err := readFixedCommandFrame(bytes.NewReader(bad)); err == nil {
				t.Fatal("invalid frame accepted")
			}
		})
	}
	for _, mutate := range []func(*fixedCommandFrame){func(f *fixedCommandFrame) { f.Action = "bootstrap" }, func(f *fixedCommandFrame) { f.Nonce = strings.Repeat("c", 64) }, func(f *fixedCommandFrame) { f.FD = 7 }, func(f *fixedCommandFrame) { f.PID = 99 }, func(f *fixedCommandFrame) { f.Error = "unexpected" }} {
		bad := frame
		mutate(&bad)
		if fixedCommandControl(bad, "copy-ack", frame.Nonce, frame.Digest) == nil {
			t.Fatal("extra authority accepted")
		}
	}
}

// TestFixedCommandReleaseRequiresBothMessages proves copy ACK is not release;
// EOF/replay/cross-session frames and release close errors leave sticky unknown.
func TestFixedCommandReleaseRequiresBothMessages(t *testing.T) {
	begin := fixedControlFixture("begin")
	for _, scenario := range []string{"complete", "EOF", "ACK only", "replayed ACK", "foreign nonce", "release close error"} {
		t.Run(scenario, func(t *testing.T) {
			frames := []fixedCommandFrame{fixedControlFixture("copy-ack"), fixedControlFixture("bootstrap")}
			switch scenario {
			case "EOF":
				frames = nil
			case "ACK only":
				frames = frames[:1]
			case "replayed ACK":
				frames[1] = frames[0]
			case "foreign nonce":
				frames[1].Nonce = strings.Repeat("d", 64)
			}
			owner := fixedCommandOwnership{stage: "offered"}
			calls := 0
			err := releaseFixedCommandBootstrap(bytes.NewReader(encodeFixedFrames(t, frames...)), begin, &owner, func() error {
				calls++
				if scenario == "release close error" {
					return errors.New("consumed gate close failure")
				}
				return nil
			})
			want := 0
			if scenario == "complete" || scenario == "release close error" {
				want = 1
			}
			if calls != want || (err == nil) != (scenario == "complete") || owner.unknown != (err != nil) {
				t.Fatal(calls, owner, err)
			}
		})
	}
}

// TestFixedCommandWaitAndCloseConsumeOnce prevents a lost response, ambiguous
// consuming wait or close error from granting a second destructive operation.
func TestFixedCommandWaitAndCloseConsumeOnce(t *testing.T) {
	for _, scenario := range []string{"success", "wait error", "close error"} {
		t.Run(scenario, func(t *testing.T) {
			owner := fixedCommandOwnership{stage: "terminal"}
			waits, closes := 0, 0
			wait := func() error {
				waits++
				if scenario == "wait error" {
					return errors.New("wait ambiguous")
				}
				return nil
			}
			close := func() error {
				closes++
				if scenario == "close error" {
					return errors.New("close consumed")
				}
				return nil
			}
			err := owner.consumeReap(wait)
			if owner.consumeReap(wait) == nil || waits != 1 {
				t.Fatal("second reap")
			}
			if err == nil {
				err = owner.consumeClose(close)
			}
			if owner.consumeClose(close) == nil || closes > 1 {
				t.Fatal("second close")
			}
			if (err == nil) != (scenario == "success") || owner.unknown != (scenario != "success") {
				t.Fatal(owner, err)
			}
		})
	}
	for _, stage := range []string{"", "fork-attempted", "born", "offered", "copied", "bootstrap", "waiting"} {
		owner := fixedCommandOwnership{stage: stage}
		if owner.consumeReap(func() error { t.Fatal("early wait"); return nil }) == nil {
			t.Fatal(stage)
		}
	}
}

// fakeFixedAdmission records actual production sequencing and controlled
// failures; no fake operation installs a filter or touches a host process.
type fakeFixedAdmission struct {
	calls  []string
	fail   string
	status unix.WaitStatus
}

// call injects failure before the named stage and records attempted ownership.
func (f *fakeFixedAdmission) call(name string) error {
	f.calls = append(f.calls, name)
	if f.fail == name {
		return errors.New(name)
	}
	return nil
}

// acceptOffer models original-E pidfd duplication and strong identity checks.
func (f *fakeFixedAdmission) acceptOffer() error { return f.call("copy") }

// attach models SEIZE/INTERRUPT and post-stop original-pidfd rechecking.
func (f *fakeFixedAdmission) attach() error { return f.call("attach") }

// send records each independently authorized control action.
func (f *fakeFixedAdmission) send(action string) error { return f.call(action) }

// continueCommand models only original tracee continuation.
func (f *fakeFixedAdmission) continueCommand() error { return f.call("continue") }

// waitStop supplies a raw kernel-shaped status or a wait error without hiding it.
func (f *fakeFixedAdmission) waitStop() (unix.WaitStatus, error) { return f.status, f.call("wait") }

// verifyFinal models full independent C/E byte and original-resource readback.
func (f *fakeFixedAdmission) verifyFinal() error { return f.call("verify") }

// checkLive covers late cancellation and E death just before final detach.
func (f *fakeFixedAdmission) checkLive() error { return f.call("late-live") }

// detachCommand transfers only ptrace ownership, never a final reap itself.
func (f *fakeFixedAdmission) detachCommand() error { return f.call("detach") }

// TestFixedCommandAdmissionFailureOrdering tests every gate edge, including E
// death/late cancellation, failed detach and lost handoff ACK. No failed path
// reaches a later release or ordinary wait stage.
func TestFixedCommandAdmissionFailureOrdering(t *testing.T) {
	steps := []string{"copy", "attach", "copy-ack", "bootstrap", "continue", "wait", "verify", "late-live", "detach", "wait-handoff"}
	for i := -1; i < len(steps); i++ {
		fake := &fakeFixedAdmission{status: workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_EXEC)}
		if i >= 0 {
			fake.fail = steps[i]
		}
		var facts FixedCommandEvidence
		err := admitFixedCommand(fake, &facts)
		want := steps
		if i >= 0 {
			want = steps[:i+1]
		}
		if !reflect.DeepEqual(fake.calls, want) || (err != nil) != (i >= 0) || facts.Unknown != (i >= 0) {
			t.Fatal(i, fake.calls, facts, err)
		}
		if i >= 0 && i < 8 && facts.Detached {
			t.Fatal("failed validation detached")
		}
		if i >= 0 && facts.WaitHandedToE {
			t.Fatal("failed gate transferred final wait")
		}
	}
	for _, status := range []unix.WaitStatus{0, unix.WaitStatus(unix.SIGKILL), workloadTraceStop(unix.SIGSTOP, 0), workloadTraceStop(unix.SIGTRAP, unix.PTRACE_EVENT_STOP)} {
		fake := &fakeFixedAdmission{status: status}
		var facts FixedCommandEvidence
		if admitFixedCommand(fake, &facts) == nil || facts.FinalVerified || facts.Detached || !facts.Unknown {
			t.Fatal("early exit/wrong stop accepted")
		}
	}
}

// TestFixedCommandIdentityAndWaitABIPure checks real-parent/PGID/SID/start and
// tracer thread fields, plus the exact 128-byte amd64 SIGCHLD union offsets.
func TestFixedCommandIdentityAndWaitABIPure(t *testing.T) {
	var info fixedCommandSiginfo
	if unsafe.Sizeof(info) != 128 || unsafe.Offsetof(info.PID) != 16 || unsafe.Offsetof(info.UID) != 20 || unsafe.Offsetof(info.Status) != 24 {
		t.Fatal("SIGCHLD ABI drift")
	}
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0], fields[1], fields[2], fields[3], fields[19] = "t", "9", "9", "9", "123"
	raw := []byte("10 (fixture with ) comm) " + strings.Join(fields, " "))
	if err := validateFixedCommandStat(raw, 10, 9, 123, false); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(string(raw), "t 9 9 9", "Z 9 9 9", 1), strings.Replace(string(raw), "t 9 9 9", "t 1 9 9", 1), strings.Replace(string(raw), "t 9 9 9", "t 9 10 10", 1)} {
		if validateFixedCommandStat([]byte(bad), 10, 9, 123, false) == nil {
			t.Fatal("foreign original accepted")
		}
	}
	for _, raw := range []string{"State:\tt (tracing stop)\nTracerPid:\t1\n", "State:\tT (stopped)\nTracerPid:\t77\n", "State:\tt\nTracerPid:\t77\nTracerPid:\t77\n"} {
		if validateFixedTracer([]byte(raw), 77) == nil {
			t.Fatal("wrong tracer accepted")
		}
	}
	if err := validateFixedTracer([]byte("State:\tt (tracing stop)\nTracerPid:\t77\n"), 77); err != nil {
		t.Fatal(err)
	}
}

// TestFixedCommandDefaultRolesDoNotBecomePublicSelector verifies the runtime
// role remains fixed, has no user argv/env forwarding, and no new runtime binary.
func TestFixedCommandDefaultRolesDoNotBecomePublicSelector(t *testing.T) {
	raw, err := os.ReadFile("fixed_command_roles_linux_amd64.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"UseCgroupFD:", "Ptrace:", "Credential:", "Pdeathsig:", "Setsid:", "Setpgid:", "command.Wait()", "Process.Kill()"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatal("incompatible C birth", forbidden)
		}
	}
	parsed, err := parser.ParseFile(token.NewFileSet(), "fixed_command_roles_linux_amd64.go", raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	ast.Inspect(parsed, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		kind, ok := literal.Type.(*ast.SelectorExpr)
		if !ok || kind.Sel.Name != "SysProcAttr" {
			return true
		}
		found++
		if len(literal.Elts) != 1 {
			t.Error("C birth has unrelated credential/namespace/trace settings")
		}
		for _, item := range literal.Elts {
			field, ok := item.(*ast.KeyValueExpr)
			if !ok {
				t.Error("positional child attributes")
				continue
			}
			key, ok := field.Key.(*ast.Ident)
			if !ok || key.Name != "PidFD" {
				t.Error("C birth lacks only original clone pidfd")
			}
		}
		return true
	})
	if found != 1 {
		t.Fatal("missing exact C clone caller")
	}
}

// fixedShortWriter models a partially consumed control frame; the caller must
// retain unknown rather than retrying the write as a fresh lifecycle action.
type fixedShortWriter struct{ calls int }

// Write reports one fewer byte without inventing a full protocol delivery.
func (w *fixedShortWriter) Write(data []byte) (int, error) { w.calls++; return len(data) - 1, nil }

// TestFixedCommandShortWriteStopsBeforeBody keeps partial framing separate from
// successful delivery, including the zero-error/short-count Writer contract.
func TestFixedCommandShortWriteStopsBeforeBody(t *testing.T) {
	w := &fixedShortWriter{}
	if !errors.Is(writeFixedCommandFrame(w, fixedControlFixture("copy-ack")), io.ErrShortWrite) || w.calls != 1 {
		t.Fatal("short write retried")
	}
}

// TestFixedCommandUnknownOriginalCannotBeSignaled protects an unrelated live
// process when an offered descriptor slot is wrong, stale, or fails strong
// binding; only a retained bound original may receive the abort signal.
func TestFixedCommandUnknownOriginalCannotBeSignaled(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		fd        int
		bound     bool
		signalErr error
		wantCall  bool
		wantErr   bool
	}{
		{"wrong live pidfd", 17, false, nil, false, false},
		{"failed parent or namespace bind", 18, false, nil, false, false},
		{"already consumed", -1, true, nil, false, false},
		{"bound original", 19, true, nil, true, false},
		{"original already exited", 20, true, unix.ESRCH, true, false},
		{"signal denied stays unknown", 21, true, unix.EPERM, true, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			calls := 0
			err := abortFixedCommandOriginal(scenario.fd, scenario.bound, func(fd int) error {
				calls++
				if fd != scenario.fd {
					t.Fatal("signal target changed")
				}
				return scenario.signalErr
			})
			if (calls == 1) != scenario.wantCall || (err != nil) != scenario.wantErr {
				t.Fatal(calls, err)
			}
		})
	}
}

// TestFixedCommandProgramMetadataDetectsInPlaceChange proves inode equality
// alone is insufficient and ignores access-time changes caused by our own reads.
func TestFixedCommandProgramMetadataDetectsInPlaceChange(t *testing.T) {
	original := unix.Stat_t{Dev: 1, Ino: 2, Mode: unix.S_IFREG | 0755, Size: 40, Mtim: unix.Timespec{Sec: 1, Nsec: 2}, Ctim: unix.Timespec{Sec: 3, Nsec: 4}}
	if !sameFixedProgram(original, original) {
		t.Fatal("original rejected")
	}
	for _, mutate := range []func(*unix.Stat_t){func(s *unix.Stat_t) { s.Ino++ }, func(s *unix.Stat_t) { s.Size++ }, func(s *unix.Stat_t) { s.Mtim.Nsec++ }, func(s *unix.Stat_t) { s.Ctim.Nsec++ }, func(s *unix.Stat_t) { s.Mode |= 0020 }, func(s *unix.Stat_t) { s.Uid++ }} {
		changed := original
		mutate(&changed)
		if sameFixedProgram(changed, original) {
			t.Fatal("modified program accepted")
		}
	}
	accessed := original
	accessed.Atim.Sec++
	if !sameFixedProgram(accessed, original) {
		t.Fatal("our own read invalidated original")
	}
}

// TestFixedCommandEvidenceIsDetached prevents callers from changing the
// retained actual namespace, descriptor and BPF observations after admission.
func TestFixedCommandEvidenceIsDetached(t *testing.T) {
	session := &FixedCommandBirth{evidence: FixedCommandEvidence{Snapshot: &FixedCommandSnapshot{Namespaces: map[string]uint64{"mnt": 17}, Descriptors: []CommandAnchorDescriptor{{Number: 0, Inode: 19}}}}}
	copy := session.Evidence()
	copy.Snapshot.Namespaces["mnt"] = 99
	copy.Snapshot.Descriptors[0].Inode = 99
	if session.evidence.Snapshot.Namespaces["mnt"] != 17 || session.evidence.Snapshot.Descriptors[0].Inode != 19 {
		t.Fatal("evidence mutation changed owner")
	}
}

// fakeFixedOffer drives the production acceptOffer seam through a copied but
// wrong-live pidfd, parent mismatch or successful strong identity validation.
type fakeFixedOffer struct {
	session     *FixedCommandBirth
	actualPID   int
	parent      int
	copies      int
	verifyCalls int
}

// checkLive models a still-live original E at the exact pre-copy boundary.
func (fake *fakeFixedOffer) checkLive() error { return nil }

// duplicateOfferedDescriptor records one original-E slot copy without a host
// syscall; the distinct returned descriptor can only be considered after bind.
func (fake *fakeFixedOffer) duplicateOfferedDescriptor(slot int) (int, error) {
	fake.copies++
	if slot != 19 {
		return -1, errors.New("slot differs")
	}
	return 31, nil
}

// verifyOfferedChild reproduces the meaningful strong-identity counterexamples
// at the real production stage: the copied live pidfd or E parent is different.
func (fake *fakeFixedOffer) verifyOfferedChild() error {
	fake.verifyCalls++
	if fake.actualPID != fake.session.pid {
		return errors.New("copied live pidfd reports another PID")
	}
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0], fields[1], fields[2], fields[3], fields[19] = "S", strconv.Itoa(fake.parent), "9", "9", "123"
	return validateFixedCommandStat([]byte("10 (trusted bootstrap) "+strings.Join(fields, " ")), 10, 9, 123, false)
}

// TestFixedCommandOfferFailureDoesNotGrantAbort exercises the real acceptance
// pipeline then its actual abort seam. A wrong-live FD must remain owned unknown
// without becoming a kill target or allowing getfd retry after slot reuse.
func TestFixedCommandOfferFailureDoesNotGrantAbort(t *testing.T) {
	for _, scenario := range []struct {
		name              string
		actualPID, parent int
		wantBound         bool
	}{{"wrong live pidfd", 11, 9, false}, {"wrong parent", 10, 8, false}, {"verified original", 10, 9, true}} {
		t.Run(scenario.name, func(t *testing.T) {
			session := &FixedCommandBirth{pidfd: -1, offer: fixedCommandFrame{ForkAttempted: true, PID: 10, FD: 19, Stdio: make([]CommandAnchorDescriptor, 3)}}
			ops := &fakeFixedOffer{session: session, actualPID: scenario.actualPID, parent: scenario.parent}
			err := acceptFixedCommandOffer(session, ops)
			if (err == nil) != scenario.wantBound || session.pidfdBound != scenario.wantBound || session.pidfd != 31 || !session.evidence.OriginalCopied {
				t.Fatal(err, session.evidence)
			}
			kills := 0
			if err := abortFixedCommandOriginal(session.pidfd, session.pidfdBound, func(fd int) error {
				kills++
				if fd != 31 {
					t.Fatal("foreign numeric signal")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if (kills == 1) != scenario.wantBound {
				t.Fatal("unverified live descriptor signaled")
			}
			if acceptFixedCommandOffer(session, ops) == nil || ops.copies != 1 || ops.verifyCalls != 1 {
				t.Fatal("offered slot copied twice")
			}
		})
	}
}

// TestFixedCommandInitialExecFailureDoesNotOwnStalePIDFD runs the actual E
// Start boundary with an error after a slot was written: that number may have
// already been closed by os/exec and cannot authorize a signal, wait or retry.
func TestFixedCommandInitialExecFailureDoesNotOwnStalePIDFD(t *testing.T) {
	for _, scenario := range []string{"initial exec failed", "no pidfd", "invalid PID", "success"} {
		t.Run(scenario, func(t *testing.T) {
			owner := fixedCommandOwnership{}
			fd := -1
			calls := 0
			start := func() error {
				calls++
				fd = 27
				if scenario == "initial exec failed" {
					return unix.EACCES
				}
				if scenario == "no pidfd" {
					fd = -1
				}
				return nil
			}
			pid := func() int {
				if scenario == "invalid PID" {
					return 1
				}
				return 10
			}
			actual, err := startFixedExecutorChild(&owner, &fd, start, pid)
			ok := scenario == "success"
			if (err == nil) != ok || owner.birthEstablished != ok || owner.unknown == ok || ok && actual != 10 {
				t.Fatal(owner, actual, err)
			}
			kills := 0
			if err := abortFixedCommandOriginal(fd, owner.birthEstablished, func(int) error { kills++; return nil }); err != nil {
				t.Fatal(err)
			}
			if (kills == 1) != ok {
				t.Fatal("failed initial exec signaled a possibly consumed slot")
			}
			if _, err := startFixedExecutorChild(&owner, &fd, start, pid); err == nil || calls != 1 {
				t.Fatal("initial birth retried")
			}
		})
	}
}

// fixedObservationErrorReader models a timed-out or failed private pipe after
// an optional consumed prefix; no kernel FD or host process is involved.
type fixedObservationErrorReader struct {
	prefix []byte
	err    error
}

// Read returns the original partial bytes and failure without fabricating EOF.
func (reader *fixedObservationErrorReader) Read(out []byte) (int, error) {
	n := copy(out, reader.prefix)
	reader.prefix = reader.prefix[n:]
	return n, reader.err
}

// TestFixedCommandBufferedFailureNeverOverridesLiveness retains a trustworthy
// E fork-attempted report even after E exits, without authorizing an action from
// buffered success, stale state, malformed/foreign input or a deadline failure.
func TestFixedCommandBufferedFailureNeverOverridesLiveness(t *testing.T) {
	died := errors.New("original E exited")
	for _, scenario := range []string{"live offer", "buffered failure then E death", "buffered offer after E death", "E dies during read", "prior unknown", "foreign nonce", "malformed", "timeout", "partial timeout"} {
		t.Run(scenario, func(t *testing.T) {
			frame := fixedControlFixture("offer")
			frame.ForkAttempted = true
			if scenario == "buffered failure then E death" {
				frame.Action = "unknown"
				frame.Error = "fixed C initial exec failed"
			}
			if scenario == "foreign nonce" {
				frame.Nonce = strings.Repeat("c", 64)
			}
			raw := encodeFixedFrames(t, frame)
			var reader io.Reader = bytes.NewReader(raw)
			switch scenario {
			case "malformed":
				reader = bytes.NewReader(raw[:len(raw)-1])
			case "timeout":
				reader = &fixedObservationErrorReader{err: os.ErrDeadlineExceeded}
			case "partial timeout":
				reader = io.MultiReader(bytes.NewReader(raw[:4]), &fixedObservationErrorReader{prefix: raw[4:12], err: os.ErrDeadlineExceeded})
			}
			facts := FixedCommandEvidence{Unknown: scenario == "prior unknown"}
			checks := 0
			live := func() error {
				checks++
				if scenario == "buffered failure then E death" || scenario == "buffered offer after E death" || scenario == "E dies during read" && checks == 2 {
					return died
				}
				return nil
			}
			got, err := receiveFixedCommandObservation(reader, "offer", strings.Repeat("a", 64), strings.Repeat("b", 64), &facts, live)
			wantSuccess := scenario == "live offer"
			if (err == nil) != wantSuccess || facts.Unknown == wantSuccess {
				t.Fatal(got, facts, err)
			}
			wantAttempt := scenario != "foreign nonce" && scenario != "malformed" && scenario != "timeout" && scenario != "partial timeout"
			if facts.CForkAttempted != wantAttempt {
				t.Fatal("untrusted or lost attempted-fork evidence", facts, err)
			}
			if strings.Contains(scenario, "E death") || scenario == "E dies during read" {
				if !errors.Is(err, died) {
					t.Fatal("liveness error overwritten", err)
				}
			}
			if strings.Contains(scenario, "timeout") && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("deadline error overwritten", err)
			}
		})
	}
}
