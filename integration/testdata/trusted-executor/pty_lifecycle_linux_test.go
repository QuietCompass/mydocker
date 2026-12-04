//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestPTYDescriptorsRemainPollable validates Close's prerequisite before/after resize while the inherited slave remains blocking.
func TestPTYDescriptorsRemainPollable(t *testing.T) {
	streams, err := openCommandIO(startSpec{IOMode: "pty", Rows: 24, Columns: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer streams.closeChild()
	defer streams.closeParent()
	for _, stage := range []string{"prepared", "resized"} {
		if stage == "resized" {
			if err := setWindow(streams.terminal, 40, 90); err != nil {
				t.Fatal(err)
			}
		}
		for name, file := range map[string]*os.File{"input": streams.input, "output": streams.outputs[0].file, "control": streams.terminal, "slave": streams.child[0]} {
			flags := 0
			if err := terminalControl(file, func(fd uintptr) error { var err error; flags, err = unix.FcntlInt(fd, unix.F_GETFL, 0); return err }); err != nil {
				t.Fatal(err)
			}
			if (flags&unix.O_NONBLOCK != 0) != (name != "slave") {
				t.Errorf("%s %s blocking mode differs: %x", stage, name, flags)
			}
			if name != "slave" {
				if err := file.SetDeadline(time.Now().Add(time.Hour)); err != nil {
					t.Errorf("%s %s not pollable: %v", stage, name, err)
				}
			}
		}
	}
}

// TestPTYCloseInterruptsReadyPollWaiters handshakes at real EAGAIN with the slave retained; descriptor Close must wake both read and write polling.
func TestPTYCloseInterruptsReadyPollWaiters(t *testing.T) {
	for _, write := range []bool{false, true} {
		t.Run(fmt.Sprint(write), func(t *testing.T) {
			streams, err := openCommandIO(startSpec{IOMode: "pty", Rows: 24, Columns: 80})
			if err != nil {
				t.Fatal(err)
			}
			defer streams.closeChild()
			defer streams.closeParent()
			if err := terminalControl(streams.child[0], func(fd uintptr) error {
				value, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
				if err != nil {
					return err
				}
				value.Lflag &^= unix.ICANON | unix.ECHO | unix.ECHONL | unix.ISIG
				value.Cc[unix.VMIN] = 1
				return unix.IoctlSetTermios(int(fd), unix.TCSETS, value)
			}); err != nil {
				t.Fatal(err)
			}
			file := streams.outputs[0].file
			if write {
				file = streams.input
			}
			connection, err := file.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			ready, done := make(chan struct{}), make(chan error, 1)
			go func() {
				announced := false
				var callbackErr error
				operation := func(fd uintptr) bool {
					buffer := make([]byte, 16384)
					for i := 0; i < 1024; i++ {
						var err error
						if write {
							_, err = unix.Write(int(fd), buffer)
						} else {
							_, err = unix.Read(int(fd), buffer)
						}
						if errors.Is(err, unix.EAGAIN) {
							if !announced {
								close(ready)
								announced = true
							}
							return false
						}
						if err != nil {
							callbackErr = err
							return true
						}
					}
					callbackErr = errors.New("PTY did not reach bounded EAGAIN")
					return true
				}
				if write {
					err = connection.Write(operation)
				} else {
					err = connection.Read(operation)
				}
				done <- errors.Join(err, callbackErr)
			}()
			select {
			case <-ready:
			case err := <-done:
				t.Fatalf("I/O never entered poll wait: %v", err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			// RawConn returns poll.ErrFileClosing directly, before os.File wraps it.
			if err := <-done; err == nil || err.Error() != "use of closed file" {
				t.Fatalf("Close did not interrupt poll waiter: %v", err)
			}
		})
	}
}

// TestPTYHeldDescendantDrainIsUnknown isolates subreaping in a helper OS process and requires unknown, never success, while an actual descendant retains the slave.
func TestPTYHeldDescendantDrainIsUnknown(t *testing.T) {
	if os.Getenv("FIXTURE_PTY_SUBREAPER") != "1" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPTYHeldDescendantDrainIsUnknown$", "-test.timeout=25s")
		cmd.Env = []string{"FIXTURE_PTY_SUBREAPER=1"}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated PTY lifecycle: %v\n%s", err, output)
		}
		return
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	cfg := fixtureConfig(t)
	cfg.DrainTimeoutMS = 20
	e, err := newExecutor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	t.Cleanup(func() {
		if err := os.WriteFile(filepath.Join(directory, "release"), nil, 0600); err != nil {
			t.Error(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := e.close(ctx); err == nil || !strings.Contains(err.Error(), "unknown command state") {
			t.Errorf("unknown shutdown was not explicit: %v", err)
		}
		raw, err := os.ReadFile(filepath.Join(directory, "pid"))
		if err != nil {
			t.Error(err)
			return
		}
		pid, err := strconv.Atoi(string(raw))
		if err != nil || pid <= 0 {
			t.Errorf("invalid trusted descendant PID: %q", raw)
			return
		}
		var status syscall.WaitStatus
		// The private subreaper owns this adopted child; the PID is used only
		// for wait, never signal/adoption of an arbitrary host process.
		got, err := syscall.Wait4(pid, &status, 0, nil)
		if err != nil || got != pid || !status.Exited() || status.ExitStatus() != 0 {
			t.Errorf("descendant reap: %d %v %v", got, status, err)
		}
	})
	start := helperStart(t, e, "held-terminal", "pty_hold_parent", 1)
	start.Start.IOMode, start.Start.Rows, start.Start.Columns = "pty", 24, 80
	start.Start.EnvironmentSet = append(start.Start.EnvironmentSet, environmentEntry{"FIXTURE_PTY_HOLD", directory})
	fixtureCall(t, e, start, "ok")
	result := awaitCommand(t, e, "held-terminal")
	if result.State != "unknown" || result.ExitCode == nil || *result.ExitCode != 0 || result.PTY.EOF || result.OutputComplete || !strings.Contains(result.OutputError, "drain not proven") {
		t.Fatalf("held descendant falsely quiescent: %+v", result)
	}
	fixtureCall(t, e, commandRequest(e, "held-terminal", "clean", 2), "not_quiescent")
	fixtureCall(t, e, helperStart(t, e, "after-held", "empty", 3), "busy")
}

// runPTYHoldParent publishes a known child's identity and waits for its ready pipe before exiting; failure reaps its own child through retained authority.
func runPTYHoldParent() {
	root := os.Getenv("FIXTURE_PTY_HOLD")
	executable, err := os.Executable()
	if err != nil {
		os.Exit(120)
	}
	read, write, err := os.Pipe()
	if err != nil {
		os.Exit(121)
	}
	pidfd := -1
	cmd := exec.Command(executable, "-test.run=^TestFixtureChild$")
	cmd.Env = []string{"FIXTURE_CHILD_MODE=pty_hold_slave", "FIXTURE_PTY_HOLD=" + root}
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = os.Stdin, os.Stdout, os.Stderr, []*os.File{write}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, PidFD: &pidfd}
	if err := cmd.Start(); err != nil {
		os.Exit(122)
	}
	_ = write.Close()
	if pidfd < 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		os.Exit(123)
	}
	fail := func() {
		_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
		_ = cmd.Wait()
		_ = unix.Close(pidfd)
		os.Exit(124)
	}
	if err := os.WriteFile(filepath.Join(root, "pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0600); err != nil {
		fail()
	}
	var ready [1]byte
	if _, err := io.ReadFull(read, ready[:]); err != nil || ready[0] != 1 {
		fail()
	}
	_ = read.Close()
	_ = unix.Close(pidfd)
	os.Exit(0)
}

// runPTYHoldSlave retains inherited terminal endpoints until explicit test release; its isolated subreaper performs the final actual Wait.
func runPTYHoldSlave() {
	signal.Ignore(syscall.SIGHUP)
	ready := os.NewFile(3, "test-ready")
	if _, err := ready.Write([]byte{1}); err != nil {
		os.Exit(125)
	}
	_ = ready.Close()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(os.Getenv("FIXTURE_PTY_HOLD"), "release")); err == nil {
			os.Exit(0)
		}
		if time.Now().After(deadline) {
			os.Exit(126)
		}
		time.Sleep(time.Millisecond)
	}
}
