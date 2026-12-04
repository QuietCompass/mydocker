//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestOSCrashInertChild is an unprivileged subprocess fixture. It acknowledges
// ignored TERM through stdout and exits only when the parent closes its stdin.
func TestOSCrashInertChild(t *testing.T) {
	if os.Getenv("MYDOCKER_TEST_OSCRASH_CHILD") != "1" {
		return
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGTERM)
	defer signal.Stop(signals)
	fmt.Fprintln(os.Stdout, "ready")
	go func() {
		for range signals {
			fmt.Fprintln(os.Stdout, "term")
		}
	}()
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

// startOSCrashInertChild launches only this test binary without namespaces,
// mounts, cgroups, root, or daemon runtime and waits for its signal handler.
func startOSCrashInertChild(t *testing.T) (*osCrashProcess, io.WriteCloser, *bufio.Reader) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run=^TestOSCrashInertChild$")
	cmd.Env = append(os.Environ(), "MYDOCKER_TEST_OSCRASH_CHILD=1")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	process, err := startOSCrashProcess(cmd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		request := process.requested
		if request == 0 {
			request = unix.SIGKILL
		}
		_ = process.terminate(ctx, request)
		if !process.evidence().WaitConfirmed {
			t.Error("inert child Wait unconfirmed")
		}
	})
	reader := bufio.NewReader(output)
	if line, err := reader.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("child readiness %q: %v", line, err)
	}
	return process, input, reader
}

// TestOSCrashProcessSIGKILL verifies a real direct-child SIGKILL and one reusable
// Wait result; the requested signal alone can never constitute a passing result.
func TestOSCrashProcessSIGKILL(t *testing.T) {
	process, _, _ := startOSCrashInertChild(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := process.terminate(ctx, unix.SIGKILL)
	if check := verifyOSCrashWait(process, err, true); check != nil {
		t.Fatal(check)
	}
	if process.evidence().Signal != int(unix.SIGKILL) || !process.closed {
		t.Fatalf("missing Wait/pidfd close: %+v", process.evidence())
	}
	again := process.terminate(ctx, unix.SIGKILL)
	if again == nil || again.Error() != err.Error() {
		t.Fatalf("Wait result changed: %v / %v", err, again)
	}
	if err := process.terminate(ctx, unix.SIGTERM); err == nil {
		t.Fatal("KILL request changed to TERM")
	}
	if verifyOSCrashWait(process, err, false) == nil {
		t.Fatal("crash misclassified as graceful")
	}
}

// TestOSCrashProcessTimedOutRequestRetained proves a real live child survives a
// bounded wait, its TERM request cannot become KILL, and later Wait is retained.
func TestOSCrashProcessTimedOutRequestRetained(t *testing.T) {
	process, input, reader := startOSCrashInertChild(t)
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := process.terminate(expired, unix.SIGTERM); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected incomplete Wait: %v", err)
	}
	if process.evidence().WaitConfirmed || process.closed {
		t.Fatal("timeout dropped child ownership")
	}
	if line, err := reader.ReadString('\n'); err != nil || line != "term\n" {
		t.Fatalf("TERM not delivered: %q %v", line, err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	if err := process.terminate(ctx, unix.SIGKILL); err == nil {
		t.Fatal("pending request changed")
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := process.terminate(ctx, unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := verifyOSCrashWait(process, nil, false); err != nil {
		t.Fatal(err)
	}
	if verifyOSCrashWait(process, nil, true) == nil {
		t.Fatal("graceful exit misclassified as SIGKILL")
	}
}

// TestOSCrashProcessIncompleteEvidenceRejects ensures startup/timeout states
// and invalid command input cannot masquerade as a successfully reaped daemon.
func TestOSCrashProcessIncompleteEvidenceRejects(t *testing.T) {
	process := &osCrashProcess{cmd: &exec.Cmd{Process: &os.Process{Pid: 123}}, done: make(chan struct{}), pidfd: -1}
	if verifyOSCrashWait(process, nil, true) == nil || verifyOSCrashWait(process, nil, false) == nil {
		t.Fatal("incomplete Wait accepted")
	}
	close(process.done)
	if verifyOSCrashWait(process, nil, true) == nil || verifyOSCrashWait(process, nil, false) == nil {
		t.Fatal("missing ProcessState accepted")
	}
	if _, err := startOSCrashProcess(nil); err == nil {
		t.Fatal("nil command accepted")
	}
	if err := process.terminate(context.Background(), unix.Signal(0)); err == nil {
		t.Fatal("zero signal accepted")
	}
}
