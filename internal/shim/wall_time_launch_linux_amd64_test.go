//go:build linux && amd64

package shim

import (
	"errors"
	"testing"
	"time"

	"mydocker/internal/domain"
)

// TestWallTimeLaunchBoundariesBeforeEffects uses deliberately absent command
// descriptors so any post-expiry fork/ptrace/release access would fail the test.
// The actual host is never forked, ptraced or signaled.
func TestWallTimeLaunchBoundariesBeforeEffects(t *testing.T) {
	for _, phase := range []string{"initial", "options", "continue", "release", "wait", "final", "detach"} {
		t.Run(phase, func(t *testing.T) {
			f := newWallTimeExecutionFixture(t)
			s := f.begin(t)
			f.clock.set(1_000_000_100, nil)
			if s.Check() == nil {
				t.Fatal("deadline not reached")
			}
			work := &restrictedWorkload{wallTime: s}
			var err error
			switch phase {
			case "initial":
				err = work.VerifyInitial()
			case "options":
				err = work.SetOptions()
			case "continue":
				err = work.Continue(0)
			case "release":
				err = work.release()
			case "wait":
				_, err = work.Wait(time.Time{})
			case "final":
				err = work.VerifyFinal()
			case "detach":
				err = work.Detach()
			}
			if !errors.Is(err, errWallTimeExpired) {
				t.Fatalf("%s crossed expired boundary: %v", phase, err)
			}
			f.finish(t, s, domain.WallTimeReached)
		})
	}
}

// TestWallTimeInFlightActionDoesNotBlockExpiry models an action already in
// progress: no timer lock is held, kills proceed, and post-check refuses success.
func TestWallTimeInFlightActionDoesNotBlockExpiry(t *testing.T) {
	f := newWallTimeExecutionFixture(t)
	s := f.begin(t)
	entered, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- wallTimeBoundary(s, func() error { close(entered); <-resume; return nil }) }()
	<-entered
	f.clock.set(1_000_000_100, nil)
	f.timer.events <- nil
	<-f.killed
	close(resume)
	if !errors.Is(<-done, errWallTimeExpired) {
		t.Fatal("in-flight expiry escaped post-check")
	}
	f.finish(t, s, domain.WallTimeReached)
}
