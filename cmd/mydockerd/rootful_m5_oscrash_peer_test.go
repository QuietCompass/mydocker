//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// osCrashCompletionRaceContext publishes retained Wait completion only when
// await has selected cancellation. The barrier makes the cleanup race exact
// without relying on scheduler timing or a millisecond latency assertion.
type osCrashCompletionRaceContext struct {
	context.Context
	canceled  <-chan struct{}
	completed chan struct{}
	once      sync.Once
}

// Done supplies the already-ready cancellation arm while Wait remains hidden.
func (ctx *osCrashCompletionRaceContext) Done() <-chan struct{} { return ctx.canceled }

// Err releases the retained Wait result after cancellation has won selection;
// repeated checks remain safe and preserve the same cancellation result.
func (ctx *osCrashCompletionRaceContext) Err() error {
	ctx.once.Do(func() { close(ctx.completed) })
	return context.Canceled
}

// TestOSCrashFinishRetainsPIDFDWhenWaitCompletesAfterCancellation recreates a
// real direct-child SIGKILL, then deterministically exposes its completed Wait
// during cancellation. The daemon must retain ownership until a fresh Stop
// closes the pidfd; a complete ProcessState alone cannot release that authority.
// This tagged peer test performs no privileged or runtime resource operations.
func TestOSCrashFinishRetainsPIDFDWhenWaitCompletesAfterCancellation(t *testing.T) {
	process, _, _ := startOSCrashInertChild(t)
	if err := unix.PidfdSendSignal(process.pidfd, unix.SIGKILL, nil, 0); err != nil {
		t.Fatal(err)
	}
	process.requested = unix.SIGKILL
	waitContext, waitCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer waitCancel()
	select {
	case <-process.done:
	case <-waitContext.Done():
		t.Fatal("direct child Wait did not complete")
	}
	if process.closed || !process.evidence().WaitConfirmed {
		t.Fatal("fixture must retain completed Wait and an open clone-time pidfd")
	}
	// The actual waiter has returned, so replacing its closed notification is
	// race-free. Its original ProcessState and Wait error remain untouched.
	process.done = make(chan struct{})
	canceled := make(chan struct{})
	close(canceled)
	raceContext := &osCrashCompletionRaceContext{
		Context: context.Background(), canceled: canceled, completed: process.done,
	}
	daemon := &rootfulM5OSDaemon{
		harness: &rootfulDaemonHarness{}, root: t.TempDir(), sequence: 1, process: process,
	}
	err := daemon.Crash(raceContext)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled finish returned %v", err)
	}
	if daemon.process != process || process.closed || !process.evidence().WaitConfirmed {
		t.Fatal("canceled finish discarded completed Wait before releasing its pidfd")
	}
	stopContext, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopCancel()
	if err := daemon.Stop(stopContext); err != nil {
		t.Fatalf("fresh cleanup did not retain the original SIGKILL result: %v", err)
	}
	if daemon.process != nil || !process.closed {
		t.Fatal("fresh cleanup did not release both pidfd and process authority")
	}
}
