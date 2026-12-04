//go:build linux

package shim

import (
	"errors"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
)

// wallTimeWaitInventory injects a failed first inventory, a held descendant,
// and final ECHILD; zero-PID cases that could call a real kill seam never occur.
type wallTimeWaitInventory struct {
	calls           atomic.Int32
	entered, resume chan struct{}
}

// WaitForExit exposes only complete scripted global inventories to the one waiter.
func (r *wallTimeWaitInventory) WaitForExit() (int, error) {
	switch r.calls.Add(1) {
	case 1:
		return -1, errors.New("inventory unavailable")
	case 2:
		close(r.entered)
		<-r.resume
		return 77, nil
	case 3:
		return -1, unix.ECHILD
	default:
		return -1, errors.New("unexpected competing waiter")
	}
}

// TestWallTimeBackgroundWaitCannotUseDirectExitOrError proves expiry cancellation
// does not stop the sole adopted-child cleanup owner before positive global ECHILD.
func TestWallTimeBackgroundWaitCannotUseDirectExitOrError(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	f.clock.set(1_000_000_100, nil)
	if s.Check() == nil {
		t.Fatal("missing expiry")
	}
	r := &wallTimeWaitInventory{entered: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan struct{})
	go func() { finishTimedDescendants(r, s); close(done) }()
	<-r.entered
	if _, err := s.Evidence(); err == nil {
		t.Fatal("partial inventory became final result")
	}
	if f.c.Close() == nil {
		t.Fatal("closed budget while a descendant remained")
	}
	close(r.resume)
	<-done
	e, err := s.Evidence()
	if err != nil {
		t.Fatal(err)
	}
	result, _ := e.Result()
	if result.State != domain.WallTimeReached || r.calls.Load() != 3 {
		t.Fatalf("final %+v calls=%d", result, r.calls.Load())
	}
}
