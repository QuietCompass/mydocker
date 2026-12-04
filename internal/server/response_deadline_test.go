package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/pkg/client"
)

// responsePhaseListener models a handler that outlives an early socket write
// deadline without relying on elapsed-time thresholds or a slow filesystem.
type responsePhaseListener struct {
	net.Listener
	returned *atomic.Bool
	early    *atomic.Int32
	late     *atomic.Int32
	cleared  *atomic.Int32
}

// Accept wraps only this test's accepted UDS connection to observe deadline phase.
func (l responsePhaseListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return responsePhaseConn{Conn: c, returned: l.returned, early: l.early, late: l.late, cleared: l.cleared}, nil
}

// responsePhaseConn makes a premature positive deadline already expired; a
// response-phase deadline retains its normal bounded transport semantics.
type responsePhaseConn struct {
	net.Conn
	returned *atomic.Bool
	early    *atomic.Int32
	late     *atomic.Int32
	cleared  *atomic.Int32
}

// SetWriteDeadline injects the deterministic expired-handler boundary before
// the service returns, preserving real socket errors and final response writes.
func (c responsePhaseConn) SetWriteDeadline(deadline time.Time) error {
	if deadline.IsZero() && !c.returned.Load() {
		c.cleared.Add(1)
	}
	if !deadline.IsZero() {
		if !c.returned.Load() {
			c.early.Add(1)
			deadline = time.Now().Add(-time.Hour)
		} else {
			c.late.Add(1)
		}
	}
	return c.Conn.SetWriteDeadline(deadline)
}

// TestResponseDeadlineStartsAfterService preserves a correlated deadline
// envelope when a cooperative handler returns after a prior write budget would
// have expired. The actual UDS response must not degrade into a transport EOF.
func TestResponseDeadlineStartsAfterService(t *testing.T) {
	root, err := os.MkdirTemp("", "mydocker-response-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	path := filepath.Join(root, "api.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var returned atomic.Bool
	var early, late, cleared atomic.Int32
	service := newFakeService()
	service.getSandboxHook = func(context.Context, v1.RequestContext, string) (v1.SandboxResponse, error) {
		returned.Store(true)
		return v1.SandboxResponse{}, context.DeadlineExceeded
	}
	s, err := New(Config{SocketPath: path, WriteTimeout: time.Minute}, service)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.http.Serve(responsePhaseListener{listener, &returned, &early, &late, &cleared}) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.http.Shutdown(ctx); err != nil {
			t.Error(err)
			_ = s.http.Close()
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("server exit: %v", err)
		}
	})
	api, err := client.New(client.Config{SocketPath: path, Timeout: 5 * time.Second, TransportRetries: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer api.CloseIdleConnections()
	_, err = api.GetSandbox(context.Background(), "sandbox-one")
	var remote *client.RemoteError
	if !errors.As(err, &remote) || remote.Code() != v1.CodeDeadlineExceeded || remote.Envelope.RequestID == "" {
		t.Fatalf("lost correlated deadline response: %v", err)
	}
	if early.Load() != 1 || cleared.Load() != 1 || late.Load() != 1 {
		t.Fatalf("write budget phase: before service=%d, cleared=%d, after service=%d", early.Load(), cleared.Load(), late.Load())
	}
}

// deadlineRecorder observes controller calls without sleeping or connecting a
// slow client; an injected failure must stop the exchange before any payload.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	err       error
}

// SetWriteDeadline records each attempted budget and returns the chosen failure.
func (r *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.deadlines = append(r.deadlines, deadline)
	return r.err
}

// TestResponseDeadlineCannotRenew proves a slow multi-write response gets one
// total budget, while an unenforceable budget aborts without writing the body.
func TestResponseDeadlineCannotRenew(t *testing.T) {
	t.Run("single-budget", func(t *testing.T) {
		r := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		w := &responseDeadlineWriter{ResponseWriter: r, timeout: time.Minute}
		before := time.Now()
		w.WriteHeader(http.StatusServiceUnavailable)
		for _, data := range []string{"first", "second"} {
			if _, err := w.Write([]byte(data)); err != nil {
				t.Fatal(err)
			}
		}
		after := time.Now()
		if len(r.deadlines) != 1 || r.deadlines[0].Before(before.Add(time.Minute)) || r.deadlines[0].After(after.Add(time.Minute)) || r.Body.String() != "firstsecond" || r.Code != http.StatusServiceUnavailable {
			t.Fatalf("delivery budget or body changed: %+v status=%d body=%q", r.deadlines, r.Code, r.Body.String())
		}
	})
	t.Run("unenforceable", func(t *testing.T) {
		r := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder(), err: errors.New("closed connection")}
		w := &responseDeadlineWriter{ResponseWriter: r, timeout: time.Minute}
		defer func() {
			if recovered := recover(); recovered != http.ErrAbortHandler || r.Body.Len() != 0 {
				t.Fatalf("unenforceable write did not abort: panic=%v body=%q", recovered, r.Body.String())
			}
		}()
		_, _ = w.Write([]byte("must not be sent"))
	})
}
