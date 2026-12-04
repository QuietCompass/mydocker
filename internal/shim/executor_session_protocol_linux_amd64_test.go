//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// executorSessionTestKey supplies distinct bounded synthetic identity without
// opening a process, descriptor or security installation path.
func executorSessionTestKey(command uint32) executorSessionKey {
	return executorSessionKey{Session: strings.Repeat("a", 64), Command: command, Nonce: strings.Repeat("a", 64), Digest: strings.Repeat("b", 64)}
}

// TestExecutorSessionProtocolRejectsAmbiguity checks actual framed decoding,
// including EOF, oversized lengths, omitted zero fields and cross-version data.
func TestExecutorSessionProtocolRejectsAmbiguity(t *testing.T) {
	frame := newExecutorSessionFrame(executorSessionTestKey(1), "observe")
	var encoded bytes.Buffer
	if err := writeExecutorSessionFrame(&encoded, frame); err != nil {
		t.Fatal(err)
	}
	actual, err := readExecutorSessionFrame(bytes.NewReader(encoded.Bytes()))
	if err != nil || !reflect.DeepEqual(actual, frame) {
		t.Fatalf("roundtrip: %+v %v", actual, err)
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"truncated header":  encoded.Bytes()[:3],
		"truncated payload": encoded.Bytes()[:encoded.Len()-1],
		"empty":             {0, 0, 0, 0},
		"huge":              {0xff, 0xff, 0xff, 0xff},
	}
	for name, payload := range map[string]string{
		"duplicate action":  strings.Replace(string(raw), `"action":"observe"`, `"action":"observe","action":"observe"`, 1),
		"case alias":        strings.Replace(string(raw), `"action"`, `"Action"`, 1),
		"unknown":           strings.TrimSuffix(string(raw), "}") + `,"unknown":true}`,
		"whitespace":        " " + string(raw),
		"old version":       strings.Replace(string(raw), `"version":2`, `"version":1`, 1),
		"zero slot omitted": strings.Replace(string(raw), `"command":1,`, "", 1),
		"oversize input":    strings.TrimSuffix(string(raw), "}") + `,"input":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'a'}, executorSessionInputLimit+1)) + `"}`,
	} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
		cases[name] = append(append([]byte(nil), header[:]...), payload...)
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := readExecutorSessionFrame(bytes.NewReader(input)); err == nil {
				t.Fatal("ambiguous frame accepted")
			}
		})
	}
}

// executorShortWriter injects a prefix side effect without writing a descriptor.
type executorShortWriter struct {
	calls   int
	shortAt int
}

// Write fails the selected exact write, preserving the number of attempted effects.
func (writer *executorShortWriter) Write(data []byte) (int, error) {
	writer.calls++
	if writer.calls == writer.shortAt {
		return len(data) - 1, nil
	}
	return len(data), nil
}

// TestExecutorSessionPartialFrameNeverRetries checks both header and payload
// partial writes; neither is silently repeated as a command mutation.
func TestExecutorSessionPartialFrameNeverRetries(t *testing.T) {
	for _, at := range []int{1, 2} {
		writer := &executorShortWriter{shortAt: at}
		if err := writeExecutorSessionFrame(writer, newExecutorSessionFrame(executorSessionTestKey(1), "cancel")); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("short %d: %v", at, err)
		}
		if writer.calls != at {
			t.Fatalf("short write retried: %d", writer.calls)
		}
	}
}

// TestExecutorSessionControlsRejectOtherOwners proves that a canonical frame
// from another command/incarnation or carrying optional data cannot be an ACK.
func TestExecutorSessionControlsRejectOtherOwners(t *testing.T) {
	want := newExecutorSessionFrame(executorSessionTestKey(1), "ack")
	for name, change := range map[string]func(*executorSessionFrame){
		"other command":     func(v *executorSessionFrame) { v.Key.Command = 2 },
		"other nonce":       func(v *executorSessionFrame) { v.Key.Nonce = strings.Repeat("c", 64) },
		"other incarnation": func(v *executorSessionFrame) { v.Key.Session = strings.Repeat("d", 64) },
		"other input":       func(v *executorSessionFrame) { v.Key.Digest = strings.Repeat("e", 64) },
		"unexpected output": func(v *executorSessionFrame) { v.Output = &executorSessionOutput{} },
		"unexpected pidfd":  func(v *executorSessionFrame) { v.FD = 10 },
		"wrong action":      func(v *executorSessionFrame) { v.Action = "closed" },
	} {
		t.Run(name, func(t *testing.T) {
			actual := want
			change(&actual)
			tainted, effects := false, 0
			err := executeExecutorSessionAction(func() (executorSessionFrame, error) { effects++; return actual, nil }, want, func(error) { tainted = true })
			if err == nil || !tainted || effects != 1 {
				t.Fatalf("reply mismatch escaped: %v %v %d", err, tainted, effects)
			}
		})
	}
	for _, failure := range []error{io.EOF, io.ErrUnexpectedEOF, errors.New("read deadline"), errors.New("original parent died after reply")} {
		tainted := false
		if err := executeExecutorSessionAction(func() (executorSessionFrame, error) { return want, failure }, want, func(error) { tainted = true }); !errors.Is(err, failure) || !tainted {
			t.Fatal("valid-looking reply hid failure")
		}
	}
}

// TestExecutorSessionOwnerWaitCloseAndCancel tests ambiguous destructive calls,
// natural terminal versus cancel, and isolation between two independent owners.
func TestExecutorSessionOwnerWaitCloseAndCancel(t *testing.T) {
	first, second := executorSessionOwner{stage: "running"}, executorSessionOwner{stage: "running"}
	signals := 0
	if err := first.cancel(func() error { signals++; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := first.cancel(func() error { signals++; return nil }); err == nil || signals != 1 {
		t.Fatal("duplicate signal delivered")
	}
	if second.cancelAttempted || second.stage != "running" || second.unknown {
		t.Fatal("other command changed")
	}
	if err := second.advance("running", "terminal"); err != nil {
		t.Fatal(err)
	}
	if err := second.cancel(func() error { signals++; return nil }); err == nil || signals != 1 {
		t.Fatal("natural terminal was signalled")
	}
	failure := errors.New("ambiguous syscall")
	for _, effect := range []string{"reap", "close", "cancel"} {
		t.Run(effect, func(t *testing.T) {
			owner := executorSessionOwner{stage: map[string]string{"reap": "terminal", "close": "reaped", "cancel": "running"}[effect]}
			calls := 0
			operation := func() error { calls++; return failure }
			invoke := func() error {
				switch effect {
				case "reap":
					return owner.reap(operation)
				case "close":
					return owner.close(operation)
				default:
					return owner.cancel(operation)
				}
			}
			if err := invoke(); !errors.Is(err, failure) || !owner.unknown {
				t.Fatalf("failure lost: %v", err)
			}
			if err := invoke(); err == nil || calls != 1 {
				t.Fatalf("ambiguous effect repeated: %d", calls)
			}
			if err := owner.advance(owner.stage, "closed"); err == nil {
				t.Fatal("unknown promoted to closed")
			}
		})
	}
	closed := executorSessionOwner{stage: "terminal"}
	if err := closed.reap(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := closed.close(func() error { return nil }); err != nil || closed.stage != "closed" {
		t.Fatalf("successful lifetime: %+v %v", closed, err)
	}
}

// executorAdmissionFake records actual ordering without native process effects.
type executorAdmissionFake struct {
	fail   string
	calls  []string
	status unix.WaitStatus
}

// effect injects failure at exactly one real admission boundary.
func (fake *executorAdmissionFake) effect(name string) error {
	fake.calls = append(fake.calls, name)
	if fake.fail == name {
		return errors.New("injected " + name)
	}
	return nil
}

// attach models exclusive tracer acquisition before either release gate.
func (fake *executorAdmissionFake) attach() error { return fake.effect("attach") }

// control records ACK, bootstrap release or final wait handoff separately.
func (fake *executorAdmissionFake) control(action string) error { return fake.effect(action) }

// continueChild records the real continuation to the final exec stop.
func (fake *executorAdmissionFake) continueChild() error { return fake.effect("continue") }

// waitStop returns only the selected actual-shaped ptrace result.
func (fake *executorAdmissionFake) waitStop() (unix.WaitStatus, error) {
	return fake.status, fake.effect("wait")
}

// verifyFinal models independent actual kernel policy and FD validation.
func (fake *executorAdmissionFake) verifyFinal() error { return fake.effect("verify") }

// checkLive models the final original-parent/context check before detach.
func (fake *executorAdmissionFake) checkLive() error { return fake.effect("live") }

// detach records end of exclusive tracer ownership.
func (fake *executorAdmissionFake) detach() error { return fake.effect("detach") }

// TestExecutorSessionAdmissionEveryFailurePreventsHandoff tests each concrete
// boundary plus early exit and unexpected signal stops; none can become success.
func TestExecutorSessionAdmissionEveryFailurePreventsHandoff(t *testing.T) {
	steps := []string{"attach", "copy-ack", "bootstrap", "continue", "wait", "verify", "live", "detach", "wait-handoff"}
	good := unix.WaitStatus(0x7f | int(unix.SIGTRAP)<<8 | unix.PTRACE_EVENT_EXEC<<16)
	for index, step := range steps {
		t.Run(step, func(t *testing.T) {
			fake := &executorAdmissionFake{fail: step, status: good}
			var evidence ExecutorProcessEvidence
			if err := admitExecutorSessionOriginal(fake, &evidence); err == nil || !evidence.Unknown || evidence.WaitHandedToParent {
				t.Fatalf("failed admission passed: %+v %v", evidence, err)
			}
			if !reflect.DeepEqual(fake.calls, steps[:index+1]) {
				t.Fatalf("continued after failure: %v", fake.calls)
			}
		})
	}
	for name, status := range map[string]unix.WaitStatus{"exit": 0, "signal": unix.WaitStatus(unix.SIGKILL), "sigurg": unix.WaitStatus(0x7f | int(unix.SIGURG)<<8), "plain trap": unix.WaitStatus(0x7f | int(unix.SIGTRAP)<<8)} {
		t.Run(name, func(t *testing.T) {
			fake := &executorAdmissionFake{status: status}
			var evidence ExecutorProcessEvidence
			if err := admitExecutorSessionOriginal(fake, &evidence); err == nil || !evidence.Unknown || len(fake.calls) != 5 {
				t.Fatal("unexpected stop admitted")
			}
		})
	}
	fake := &executorAdmissionFake{status: good}
	var evidence ExecutorProcessEvidence
	if err := admitExecutorSessionOriginal(fake, &evidence); err != nil || evidence.Unknown || !evidence.WaitHandedToParent || !reflect.DeepEqual(fake.calls, steps) {
		t.Fatalf("successful admission: %+v %v", evidence, err)
	}
}

// TestExecutorSessionStatDistinguishesParentFromGroup checks E→A and A→C
// explicitly, including reused PID/start, wrong parent and zombie state drift.
func TestExecutorSessionStatDistinguishesParentFromGroup(t *testing.T) {
	stat := func(pid, parent, group int, state string, start string) []byte {
		fields := []string{state, strconv.Itoa(parent), strconv.Itoa(group), strconv.Itoa(group)}
		for len(fields) < 19 {
			fields = append(fields, "0")
		}
		fields = append(fields, start)
		return []byte(strconv.Itoa(pid) + " (name with ) inside) " + strings.Join(fields, " "))
	}
	if err := validateExecutorSessionStat(stat(20, 10, 20, "S", "100"), 20, 10, 20, 100, false); err != nil {
		t.Fatal(err)
	}
	if err := validateExecutorSessionStat(stat(30, 20, 20, "Z", "101"), 30, 20, 20, 101, true); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{stat(30, 1, 20, "Z", "101"), stat(30, 20, 30, "Z", "101"), stat(30, 20, 20, "Z", "102"), stat(30, 20, 20, "S", "101"), stat(31, 20, 20, "Z", "101")} {
		if err := validateExecutorSessionStat(raw, 30, 20, 20, 101, true); err == nil {
			t.Fatal("wrong original stat accepted")
		}
	}
}

// TestExecutorSessionStdioRejectsControlAliases verifies private E/A pipes
// cannot become command stdio while one exact devpts slave may occupy 0/1/2.
func TestExecutorSessionStdioRejectsControlAliases(t *testing.T) {
	pipe := []CommandAnchorDescriptor{{Number: 0, Device: 14, Inode: 100, Mode: unix.S_IFIFO | 0600}, {Number: 1, Device: 14, Inode: 101, Mode: unix.S_IFIFO | 0600}, {Number: 2, Device: 14, Inode: 102, Mode: unix.S_IFIFO | 0600}}
	private := []CommandAnchorDescriptor{{Device: 14, Inode: 200, Mode: unix.S_IFIFO | 0600}}
	if err := validateExecutorSessionStdio(pipe, "pipe", private); err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{0, 1, 2} {
		changed := append([]CommandAnchorDescriptor(nil), pipe...)
		changed[index].Inode = 200
		if err := validateExecutorSessionStdio(changed, "pipe", private); err == nil {
			t.Fatal("private control pipe exported")
		}
	}
	changed := append([]CommandAnchorDescriptor(nil), pipe...)
	changed[1].Inode = 100
	if err := validateExecutorSessionStdio(changed, "pipe", private); err == nil {
		t.Fatal("pipe alias accepted")
	}
	pty := make([]CommandAnchorDescriptor, 3)
	for i := range pty {
		pty[i] = CommandAnchorDescriptor{Number: i, Device: 40, Inode: 3, Mode: unix.S_IFCHR | 0600, UID: 65532, GID: 65532}
	}
	if err := validateExecutorSessionStdio(pty, "pty", private); err != nil {
		t.Fatal(err)
	}
	pty[2].Inode++
	if err := validateExecutorSessionStdio(pty, "pty", private); err == nil {
		t.Fatal("foreign PTY accepted")
	}
}
