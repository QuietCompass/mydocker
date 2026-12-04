package executorabi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// TestCodecRootScopeOnlyInHello prevents caller-supplied command fields or
// ambiguous JSON from replacing root's original application routing scope.
func TestCodecRootScopeOnlyInHello(t *testing.T) {
	hello := NewFrame(abiTestFrame().Binding, 1, 0, "hello")
	if _, err := Marshal(hello); err == nil {
		t.Fatal("missing original scope accepted")
	}
	hello.Scope = &Scope{SandboxID: "sandbox-original", AttemptID: "attempt-original"}
	raw, err := Marshal(hello)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := Unmarshal(raw)
	if err != nil || !reflect.DeepEqual(actual, hello) {
		t.Fatalf("scope changed: %#v %v", actual, err)
	}
	for _, value := range []string{"", "../other", "Upper", strings.Repeat("a", 65), "a\x00b"} {
		bad := hello
		bad.Scope = &Scope{SandboxID: value, AttemptID: "attempt"}
		if _, err := Marshal(bad); err == nil {
			t.Fatal("invalid scope accepted", value)
		}
	}
	for _, action := range []string{"ready", "freeze", "finish"} {
		bad := hello
		bad.Action = action
		if _, err := Marshal(bad); err == nil {
			t.Fatal("application action changed scope", action)
		}
	}
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"scope":{"sandbox_id":"sandbox-original","attempt_id":"attempt-original"}`), []byte(`"scope":null`), 1),
		bytes.Replace(raw, []byte(`"sandbox_id":"sandbox-original"`), []byte(`"sandbox_id":"other","sandbox_id":"sandbox-original"`), 1),
	} {
		if _, err := Unmarshal(bad); err == nil {
			t.Fatal("ambiguous scope accepted")
		}
	}
}

// abiTestFrame represents an explicit command with shell metacharacters kept as
// individual argv bytes rather than interpreted by the adapter.
func abiTestFrame() Frame {
	frame := NewFrame(Binding{strings.Repeat("a", 64), strings.Repeat("b", 64)}, 1, 1, "start")
	frame.Command = &Command{Argv: []string{"/usr/bin/printf", "%s", "$(touch /tmp/no)"}, Environment: []Environment{}, WorkingDirectory: "/workspace", IOMode: "pipe"}
	return frame
}

// TestCodecCanonicalRoundTrip verifies both endpoints preserve structured bytes
// while refusing JSON ambiguity before returning any partially decoded value.
func TestCodecCanonicalRoundTrip(t *testing.T) {
	frame := abiTestFrame()
	raw, err := Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Unmarshal(raw)
	if err != nil || !reflect.DeepEqual(decoded, frame) {
		t.Fatalf("round trip: %#v %v", decoded, err)
	}
	for name, changed := range map[string][]byte{
		"duplicate":             bytes.Replace(raw, []byte(`"action":"start"`), []byte(`"action":"observe","action":"start"`), 1),
		"case alias":            bytes.Replace(raw, []byte(`"action"`), []byte(`"Action"`), 1),
		"unknown":               append([]byte(`{"unexpected":0,`), raw[1:]...),
		"second value":          append(append([]byte(nil), raw...), []byte(`{}`)...),
		"omitted required zero": bytes.Replace(raw, []byte(`"rows":0,`), nil, 1),
		"whitespace":            append([]byte(" "), raw...),
		"invalid utf8":          bytes.Replace(raw, []byte("printf"), []byte{0xff}, 1),
		"escaped surrogate":     bytes.Replace(raw, []byte("printf"), []byte(`\ud800`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Unmarshal(changed)
			if err == nil || !reflect.DeepEqual(got, Frame{}) {
				t.Fatalf("ambiguous frame accepted: %#v %v", got, err)
			}
		})
	}
}

// TestCommandIntentRejectsAmbientAndAmbiguousInputs validates environment and
// path boundaries without resolving or executing any program.
func TestCommandIntentRejectsAmbientAndAmbiguousInputs(t *testing.T) {
	for _, name := range []string{"nil env", "duplicate env", "unsorted env", "nul arg", "relative path", "unclean cwd", "pipe size", "huge argv", "aggregate", "invalid env key"} {
		t.Run(name, func(t *testing.T) {
			c := abiTestFrame().Command.Clone()
			switch name {
			case "nil env":
				c.Environment = nil
			case "duplicate env":
				c.Environment = []Environment{{"A", "x"}, {"A", "y"}}
			case "unsorted env":
				c.Environment = []Environment{{"Z", "x"}, {"A", "y"}}
			case "nul arg":
				c.Argv[1] = "x\x00y"
			case "relative path":
				c.Argv[0] = "bin/x"
			case "unclean cwd":
				c.WorkingDirectory = "/workspace/../tmp"
			case "pipe size":
				c.Rows = 1
			case "huge argv":
				c.Argv = make([]string, 129)
				c.Argv[0] = "/bin/x"
			case "aggregate":
				c.Argv = []string{"/bin/x", strings.Repeat("a", 16384), strings.Repeat("b", 16384), strings.Repeat("c", 16384), strings.Repeat("d", 16384)}
			case "invalid env key":
				c.Environment = []Environment{{"LD_PRELOAD=x", "y"}}
			}
			if c.Validate() == nil {
				t.Fatal("invalid intent accepted")
			}
		})
	}
	c := abiTestFrame().Command.Clone()
	c.Environment = []Environment{{"A", "literal; $(x)"}}
	env, err := c.Env()
	if err != nil || !reflect.DeepEqual(env, []string{"A=literal; $(x)"}) {
		t.Fatalf("explicit env changed: %v %v", env, err)
	}
	c.Argv[1] = "mutated"
	if abiTestFrame().Command.Argv[1] != "%s" {
		t.Fatal("clone shares argument storage")
	}
}

// abiFaultWriter exposes complete-looking writes with errors and short writes;
// subsequent protocol calls must never issue another byte after ambiguity.
type abiFaultWriter struct {
	calls   int
	at      int
	count   int
	failure error
}

// Write counts actual effects and injects one precisely selected write outcome.
func (writer *abiFaultWriter) Write(raw []byte) (int, error) {
	writer.calls++
	if writer.calls == writer.at {
		n := writer.count
		if n < 0 {
			n = len(raw)
		}
		return n, writer.failure
	}
	return len(raw), nil
}

// TestConnPartialWriteIsSticky distinguishes rejected intent from an ambiguous
// physical write and verifies neither concurrent nor later calls retry effects.
func TestConnPartialWriteIsSticky(t *testing.T) {
	for _, at := range []int{1, 2} {
		for _, count := range []int{0, -1} {
			t.Run(string(rune('0'+at))+string(rune('0'+count+1)), func(t *testing.T) {
				fault := errors.New("write original failure")
				writer := &abiFaultWriter{at: at, count: count, failure: fault}
				conn, _ := NewConn(bytes.NewReader(nil), writer)
				if err := conn.Send(abiTestFrame()); !errors.Is(err, fault) {
					t.Fatalf("lost error: %v", err)
				}
				var wait sync.WaitGroup
				for i := 0; i < 4; i++ {
					wait.Add(1)
					go func() {
						defer wait.Done()
						if conn.Send(abiTestFrame()) == nil {
							t.Error("poisoned send passed")
						}
					}()
				}
				wait.Wait()
				if writer.calls != at {
					t.Fatalf("effect repeated %d", writer.calls)
				}
				if _, err := conn.Receive(); !errors.Is(err, fault) {
					t.Fatalf("opposite direction forgot error: %v", err)
				}
			})
		}
	}
	writer := &abiFaultWriter{}
	conn, _ := NewConn(bytes.NewReader(nil), writer)
	bad := abiTestFrame()
	bad.Action = "reap"
	if conn.Send(bad) == nil || writer.calls != 0 || conn.Err() != nil {
		t.Fatal("invalid outgoing union wrote or poisoned unused stream")
	}
}

// abiCountReader records how much original input was consumed by the decoder.
type abiCountReader struct {
	raw   *bytes.Reader
	calls int
}

// Read delegates only bounded reads and records repeated attempts after errors.
func (reader *abiCountReader) Read(raw []byte) (int, error) {
	reader.calls++
	return reader.raw.Read(raw)
}

// TestConnLengthAndTruncationNeverResynchronize proves a malformed original
// cannot be followed by a valid frame to regain action authority.
func TestConnLengthAndTruncationNeverResynchronize(t *testing.T) {
	for _, size := range []uint32{0, MaxFrameBytes + 1, 0xffffffff} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], size)
		reader := &abiCountReader{raw: bytes.NewReader(append(header[:], []byte("unused")...))}
		conn, _ := NewConn(reader, io.Discard)
		if _, err := conn.Receive(); err == nil {
			t.Fatal("invalid length accepted")
		}
		calls := reader.calls
		if _, err := conn.Receive(); err == nil || reader.calls != calls || reader.raw.Len() != 6 {
			t.Fatal("re-read after length failure")
		}
	}
	var wire bytes.Buffer
	sender, _ := NewConn(bytes.NewReader(nil), &wire)
	if err := sender.Send(abiTestFrame()); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 3, 4, wire.Len() - 1} {
		reader := &abiCountReader{raw: bytes.NewReader(wire.Bytes()[:n])}
		conn, _ := NewConn(reader, io.Discard)
		want := error(io.ErrUnexpectedEOF)
		if n == 0 {
			want = io.EOF
		}
		if _, err := conn.Receive(); err != want {
			t.Fatalf("size %d: got %v, want %v", n, err, want)
		}
		calls := reader.calls
		if _, err := conn.Receive(); err == nil || reader.calls != calls {
			t.Fatal("resynchronized original after EOF")
		}
	}
}

// TestOpaquePayloadAndUnionRejectConfusion ensures opaque bytes are exact and
// cannot smuggle additional signals, output or descriptor actions.
func TestOpaquePayloadAndUnionRejectConfusion(t *testing.T) {
	f := NewFrame(abiTestFrame().Binding, 1, 1, "birth")
	raw := []byte(`{"private_runtime":"not decoded by E"}`)
	f.Payload = &Payload{raw, Digest(raw)}
	f.Nonce = strings.Repeat("c", 64)
	f.Digest = f.Payload.SHA256
	if _, err := Marshal(f); err != nil {
		t.Fatal(err)
	}
	f.Payload.Bytes[0] = '['
	if _, err := Marshal(f); err == nil {
		t.Fatal("changed opaque input accepted")
	}
	f.Payload.Bytes[0] = '{'
	for _, action := range []string{"ack", "bootstrap", "reap", "input", "unknown"} {
		bad := f
		bad.Action = action
		if _, err := Marshal(bad); err == nil {
			t.Fatalf("action %s accepted opaque payload", action)
		}
	}
}
