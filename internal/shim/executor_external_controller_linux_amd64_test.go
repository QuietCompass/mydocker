//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"mydocker/internal/walltime"
	"mydocker/pkg/executorabi"
)

// TestExternalExecutorApplicationReplyAfterIdle exercises the original ABI pipes
// with an already expired handshake write deadline. A fresh request must receive
// either its own ACK or its own rejection, without resending either frame.
func TestExternalExecutorApplicationReplyAfterIdle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frozen bool
		action string
	}{
		{"finish", true, "ack"},
		{"rejected-finish", false, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipe := func() (*os.File, *os.File) {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := errors.Join(r.Close(), w.Close()); err != nil {
						t.Error(err)
					}
				})
				return r, w
			}
			requests, submit := pipe()
			replies, respond := pipe()
			parent, err := executorabi.NewConn(requests, respond)
			if err != nil {
				t.Fatal(err)
			}
			app, err := executorabi.NewConn(replies, submit)
			if err != nil {
				t.Fatal(err)
			}
			binding := executorabi.Binding{Session: strings.Repeat("a", 64), BootstrapSHA256: strings.Repeat("b", 64)}
			session := &ExecutorSession{anchor: &CommandAnchorBirth{ready: requests, finalGate: respond}}
			session.evidence.AdmissionFrozen = tc.frozen
			controller := &externalExecutorController{session: session, binding: binding, conn: parent, next: 2}
			request := executorabi.NewFrame(binding, 2, 0, "finish")
			if err := app.Send(request); err != nil {
				t.Fatal(err)
			}
			if err := respond.SetWriteDeadline(time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
			err = controller.serve()
			if (err == nil) != tc.frozen || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("application serve after idle: %v", err)
			}
			if err := replies.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			reply, err := app.Receive()
			if err != nil || reply.Binding != binding || reply.Sequence != request.Sequence || reply.Action != tc.action {
				t.Fatalf("reply after idle = %+v, err = %v", reply, err)
			}
			session.deadline = time.Unix(1, 0)
			if err := controller.sendApplicationReply(reply); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("reply outside the active budget: %v", err)
			}
		})
	}
}

// TestExternalExecutorOutputWindowOrdering rejects lost ACKs, altered retained
// bytes, skipped sequences and data after EOF without any process/kernel effects.
func TestExternalExecutorOutputWindowOrdering(t *testing.T) {
	initial := executorSessionOutput{Sequence: 1, Stdout: []byte("first")}
	command := &ExecutorSessionCommand{key: executorSessionKey{External: true}}
	if err := command.acceptExternalWindow(initial); err != nil {
		t.Fatal(err)
	}
	command.evidence.Output = initial
	if err := command.acceptExternalWindow(initial); err != nil {
		t.Fatal("exact retained repeat", err)
	}
	for _, bad := range []executorSessionOutput{{Sequence: 1, Stdout: []byte("changed")}, {Sequence: 2}, {Sequence: 0}, {Sequence: 3}} {
		if command.acceptExternalWindow(bad) == nil {
			t.Fatal("unacknowledged drift accepted", bad)
		}
	}
	command.externalOutputAck = 1
	command.evidence.Output.Stdout = nil
	if command.acceptExternalWindow(initial) == nil {
		t.Fatal("consumed window replay accepted")
	}
	next := executorSessionOutput{Sequence: 2, StdoutEOF: true, StderrEOF: true}
	if err := command.acceptExternalWindow(next); err != nil {
		t.Fatal(err)
	}
	command.evidence.Output = next
	command.externalOutputAck = 2
	if command.acceptExternalWindow(executorSessionOutput{Sequence: 3, StdoutEOF: true, StderrEOF: true, Stdout: []byte("late")}) == nil {
		t.Fatal("data after EOF accepted")
	}
}

// TestExternalExecutorControllerReadinessAndUnknownCommand keeps application
// metadata on the injected output writer and refuses duplicate/unowned actions.
func TestExternalExecutorControllerReadinessAndUnknownCommand(t *testing.T) {
	binding := executorabi.Binding{Session: strings.Repeat("a", 64), BootstrapSHA256: strings.Repeat("b", 64)}
	var output bytes.Buffer
	spool := executorabi.ApplicationSpool{Profile: "executor-application-spool-v1", ConfigSHA256: strings.Repeat("c", 64), EncodedBytes: 1024, MaxCommands: 2, MaxActive: 1, MaxMutations: 4}
	controller := &externalExecutorController{applicationSpool: &spool, binding: binding, session: &ExecutorSession{}, commands: map[uint64]*externalExecutorCommand{}, output: &output}
	ready := executorabi.NewFrame(binding, 2, 0, "application-ready")
	metadata := []byte(`{"endpoint":"127.0.0.1:1234"}`)
	ready.Data, _ = executorabi.MarshalApplicationReady(executorabi.ApplicationReady{Spool: spool, Metadata: metadata})
	if _, err := controller.application(ready); err != nil {
		t.Fatal(err)
	}
	if output.String() != string(metadata)+"\n" {
		t.Fatal("application metadata changed")
	}
	if _, err := controller.application(ready); err == nil {
		t.Fatal("readiness repeated")
	}
	if _, err := controller.application(executorabi.NewFrame(binding, 3, 9, "poll")); err == nil {
		t.Fatal("unowned command accepted")
	}
	if _, err := controller.application(executorabi.NewFrame(binding, 3, 0, "finish")); err == nil {
		t.Fatal("unfrozen finish accepted")
	}
}

// TestExternalExecutorRunnerRejectsMissingOriginals proves selector/config data
// alone cannot construct the actual runner or bypass the inherited-owner gate.
func TestExternalExecutorRunnerRejectsMissingOriginals(t *testing.T) {
	payload := externalBootstrapFixture(t)
	if runner, close, err := NewRuntimeChildRunnerWithExecutorOriginals(payload.Config, payload.Originals, nil, nil, nil, nil, nil, nil, ExecutorCgroupOriginal{}); err == nil || runner != nil || close != nil {
		t.Fatal("missing originals accepted")
	}
	if _, _, err := NewRuntimeChildRunner(payload.Config); err == nil {
		t.Fatal("legacy runner accepted external binding")
	}
}

// TestExternalExecutorTimerRequiresBothPolicies rejects an incomplete requested
// or effective time limit before the constructor opens any kernel originals.
func TestExternalExecutorTimerRequiresBothPolicies(t *testing.T) {
	value := int64(1000)
	for _, config := range []RuntimeConfig{{WallTimeLimitMilliseconds: &value}, {EffectiveWallTime: &walltime.Policy{}}} {
		_, close, err := NewRuntimeChildRunnerWithExecutorOriginals(config, ExecutorLaunchOriginals{}, nil, nil, nil, nil, nil, nil, ExecutorCgroupOriginal{})
		if err == nil || !strings.Contains(err.Error(), "wall-time") || close != nil {
			t.Fatal("timer reached original acquisition", err)
		}
	}
}

// TestExternalExecutorSpoolEchoRejectsBeforePublication preserves the actual
// frame for diagnostics but never emits endpoint bytes for missing or altered
// budget/config evidence; a retained diagnostic cannot authorize the request.
func TestExternalExecutorSpoolEchoRejectsBeforePublication(t *testing.T) {
	spool := executorabi.ApplicationSpool{Profile: "executor-application-spool-v1", ConfigSHA256: strings.Repeat("c", 64), EncodedBytes: 1024, MaxCommands: 2, MaxActive: 1, MaxMutations: 4}
	for _, kind := range []string{"missing approved", "config", "bytes", "commands", "active", "mutations"} {
		t.Run(kind, func(t *testing.T) {
			var output bytes.Buffer
			binding := executorabi.Binding{Session: strings.Repeat("a", 64), BootstrapSHA256: strings.Repeat("b", 64)}
			controller := &externalExecutorController{binding: binding, session: &ExecutorSession{}, output: &output, applicationSpool: &spool}
			echo := spool
			switch kind {
			case "missing approved":
				controller.applicationSpool = nil
			case "config":
				echo.ConfigSHA256 = strings.Repeat("d", 64)
			case "bytes":
				echo.EncodedBytes++
			case "commands":
				echo.MaxCommands++
			case "active":
				echo.MaxActive++
			case "mutations":
				echo.MaxMutations++
			}
			frame := executorabi.NewFrame(binding, 2, 0, "application-ready")
			frame.Data, _ = executorabi.MarshalApplicationReady(executorabi.ApplicationReady{Spool: echo, Metadata: []byte(`{"address":"127.0.0.1:1234"}`)})
			if _, err := controller.application(frame); err == nil {
				t.Fatal("unapproved spool accepted")
			}
			if output.Len() != 0 || controller.applicationReady {
				t.Fatal("failed readiness published")
			}
			raw, _ := json.Marshal(frame)
			if !bytes.Equal(raw, controller.session.evidence.ApplicationReadyFrame) {
				t.Fatal("actual failed frame lost")
			}
		})
	}
}
