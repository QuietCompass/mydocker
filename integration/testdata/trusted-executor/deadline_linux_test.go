//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mydocker/pkg/executorabi"
)

// deadlineParent provides controlled original Wait/output observations. Tests
// independently release those facts, regardless of the preceding Cancel reply.
type deadlineParent struct {
	outputs   chan executorabi.Output
	cancels   chan uint64
	acks      chan struct{}
	delivered bool
	cancelErr error
}

// Exchange records the exact command-domain selector and supplies only the
// explicit Wait and EOF observations sent by the test. It never launches C.
func (p *deadlineParent) Exchange(id uint64, action string, spec *executorabi.Command, data []byte, rows, cols uint16) (executorabi.Frame, error) {
	reply := executorabi.Frame{Action: "ack"}
	switch action {
	case "poll":
		select {
		case out := <-p.outputs:
			reply.Action, reply.Output = "output", &out
		case <-time.After(5 * time.Second):
			return reply, errors.New("test did not release original observation")
		}
	case "cancel":
		p.cancels <- id
		reply.Action, reply.Cancel = "cancel-result", &executorabi.CancelResult{Delivered: p.delivered}
		return reply, p.cancelErr
	case "output-ack":
		p.acks <- struct{}{}
	}
	return reply, nil
}

// newDeadlineFixture attaches the controlled parent to a fresh application
// configured to admit bounded deadlines; cleanup closes the original files.
func newDeadlineFixture(t *testing.T) (*executor, *deadlineParent) {
	t.Helper()
	c := fixtureConfig(t)
	c.MaxCommandDeadlineMS = 60000
	e := fixtureExecutor(t, c)
	p := &deadlineParent{outputs: make(chan executorabi.Output, 2), cancels: make(chan uint64, 2), acks: make(chan struct{}, 2)}
	e.parent = p
	return e, p
}

// TestRuntimeCommandDeadlineRequiresOptIn rejects unsupported configuration
// and requests without consuming a command, replay sequence or process budget.
func TestRuntimeCommandDeadlineRequiresOptIn(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	spec := helperStart(t, e, "fixed", "emit", 1)
	ms := 10
	spec.Start.DeadlineMS = &ms
	fixtureCall(t, e, spec, "invalid")
	e.config.MaxCommandDeadlineMS = 50
	for _, v := range []int{-1, 0, 51} {
		ms = v
		fixtureCall(t, e, spec, "invalid")
	}
	ms = 10
	fixtureCall(t, e, spec, "unsupported_action")
	if len(e.commands) != 0 || len(e.replay) != 0 || e.next != 1 {
		t.Fatal("disabled deadline consumed a command or replay slot")
	}
	for _, v := range []int{-1, 3600001} {
		c := fixtureConfig(t)
		c.MaxCommandDeadlineMS = v
		if c.validate() == nil {
			t.Fatal("invalid deadline policy accepted", v)
		}
	}
}

// TestRuntimeCommandDeadlineDiscovery exposes the selected bound only to an
// authenticated client of an opted-in runtime and rejects unauthenticated Start.
func TestRuntimeCommandDeadlineDiscovery(t *testing.T) {
	e, _ := newDeadlineFixture(t)
	server := httptest.NewServer(http.HandlerFunc(e.serveHTTP))
	defer server.Close()
	status, raw := httpCall(t, server.URL, e.config.Token, "GET", "/v1/info", nil)
	var info struct {
		Maximum    int      `json:"max_command_deadline_ms"`
		Operations []string `json:"operations"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &info) != nil || info.Maximum != 60000 {
		t.Fatal("missing actual runtime deadline policy", status, string(raw))
	}
	for _, op := range info.Operations {
		if op == "signal" {
			t.Fatal("raw runtime signal advertised")
		}
	}
	req := helperStart(t, e, "fixed", "emit", 1)
	ms := 10
	req.Start.DeadlineMS = &ms
	wire, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	status, _ = httpCall(t, server.URL, "wrong", "POST", "/v1/control", wire)
	if status != http.StatusUnauthorized || len(e.commands) != 0 || len(e.replay) != 0 {
		t.Fatal("unauthenticated deadline start accepted")
	}
}

// TestRuntimeCommandDeadlineOriginalOutcome uses the real timer and typed
// exchange while the original wait owner separately supplies exit or signal.
// An exact replay after expiry cannot start another timer or command.
func TestRuntimeCommandDeadlineOriginalOutcome(t *testing.T) {
	for _, tc := range []struct {
		name         string
		ack          bool
		lost         bool
		want         string
		code, status int32
	}{
		{"signalled", true, false, "expired_delivered", 2, 9},
		{"natural-race", false, false, "expired_no_delivery", 1, 37},
		{"natural-after-request", true, false, "expired_delivered", 1, 37},
		{"lost-ack", false, true, "expired_unknown", 1, 37},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, p := newDeadlineFixture(t)
			p.delivered = tc.ack
			if tc.lost {
				p.cancelErr = errors.New("original cancel acknowledgement lost")
			}
			req := helperStart(t, e, "fixed", "emit", 1)
			ms := 1
			req.Start.DeadlineMS = &ms
			first := e.handle(context.Background(), req)
			var admitted response
			if json.Unmarshal(first, &admitted) != nil || admitted.Code != "ok" || admitted.Command == nil || admitted.Command.DeadlineState != "armed" {
				t.Fatal(string(first))
			}
			select {
			case id := <-p.cancels:
				if id != 1 {
					t.Fatal("wrong runtime command", id)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("deadline did not request original command cancellation")
			}
			if replay := e.handle(context.Background(), req); !bytes.Equal(first, replay) {
				t.Fatal("start replay changed")
			}
			ms = 2
			fixtureCall(t, e, req, "conflict")
			explicit := commandRequest(e, "fixed", "cancel", 2)
			got := fixtureCall(t, e, explicit, "deadline_cancel_requested")
			if got.Command.DeadlineState != tc.want || got.Command.CancelSequence != 0 || got.Command.CancelDelivered || (got.Command.DeadlineError != "") != tc.lost || e.next != 2 {
				t.Fatal(got)
			}
			terminal := executorabi.Terminal{PID: 123, UID: 1002, Code: tc.code, Status: tc.status}
			p.outputs <- executorabi.Output{Sequence: 1, Terminal: &terminal, StdoutEOF: true, StderrEOF: true, Closed: true}
			waitRuntimeFixture(t, e.commands["fixed"])
			done := fixtureCall(t, e, commandRequest(e, "fixed", "wait", 0), "ok")
			c := done.Command
			if !done.Satisfied || c.State != "exited" || !c.OutputComplete || c.DeadlineState != tc.want || c.DeadlineMS != 1 || tc.code == 2 && (c.ExitCode != nil || c.Signal != 9) || tc.code == 1 && (c.ExitCode == nil || *c.ExitCode != 37 || c.Signal != 0) || len(p.cancels) != 0 {
				t.Fatal(c)
			}
		})
	}
}

// TestRuntimeCommandDeadlineEarlierBoundary keeps the first prior observation
// distinct from expiry, including real explicit cancellation, session Close,
// and a natural Wait witnessed before pipes and the original owner are closed.
func TestRuntimeCommandDeadlineEarlierBoundary(t *testing.T) {
	for _, reason := range []string{"terminal_observed", "command_cancel", "session_close"} {
		t.Run(reason, func(t *testing.T) {
			e, p := newDeadlineFixture(t)
			p.delivered = true
			req := helperStart(t, e, "fixed", "emit", 1)
			ms := 60000
			req.Start.DeadlineMS = &ms
			fixtureCall(t, e, req, "ok")
			c := e.commands["fixed"]
			wait := commandRequest(e, "fixed", "wait", 0)
			wait.WaitMS = 1
			if got := fixtureCall(t, e, wait, "ok"); got.Satisfied || got.Command.DeadlineState != "armed" {
				t.Fatal("wait consumed deadline", got)
			}
			wait.WaitMS = 10000
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			var disconnected response
			raw := e.handle(ctx, wait)
			if json.Unmarshal(raw, &disconnected) != nil || disconnected.Code != "observation_canceled" {
				t.Fatal(string(raw))
			}
			closeDone := make(chan error, 1)
			end := executorabi.Terminal{PID: 123, UID: 1002, Code: 1, Status: 37}
			switch reason {
			case "command_cancel":
				fixtureCall(t, e, commandRequest(e, "fixed", "cancel", 2), "ok")
			case "session_close":
				go func() { closeDone <- e.close(context.Background()) }()
			case "terminal_observed":
				p.outputs <- executorabi.Output{Sequence: 1, Terminal: &end}
				select {
				case <-p.acks:
				case <-time.After(5 * time.Second):
					t.Fatal("original terminal not acknowledged")
				}
			}
			seq := uint64(1)
			if reason == "terminal_observed" {
				seq++
			} else {
				select {
				case id := <-p.cancels:
					if id != 1 {
						t.Fatal(id)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("missing original cancel")
				}
			}
			e.mu.Lock()
			disarmed := c.snapshot.DeadlineState == reason && c.deadlineTimer == nil
			e.mu.Unlock()
			if !disarmed {
				t.Fatal("wrong deadline boundary", reason)
			}
			p.outputs <- executorabi.Output{Sequence: seq, Terminal: &end, StdoutEOF: true, StderrEOF: true, Closed: true}
			waitRuntimeFixture(t, c)
			if reason == "session_close" {
				if err := <-closeDone; err != nil {
					t.Fatal(err)
				}
			}
			got := fixtureCall(t, e, commandRequest(e, "fixed", "wait", 0), "ok")
			if !got.Satisfied || got.Command.DeadlineState != reason || got.Command.ExitCode == nil || *got.Command.ExitCode != 37 || len(p.cancels) != 0 {
				t.Fatal(got)
			}
		})
	}
}
