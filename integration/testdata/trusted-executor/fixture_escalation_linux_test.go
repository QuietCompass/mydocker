//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// TestFixedEscalationChildrenSurviveTERMUntilKILL checks only two freshly started fixture children.
// Input and a subsequent byte-exact response establish progress after TERM; the sole Wait must report SIGKILL.
func TestFixedEscalationChildrenSurviveTERMUntilKILL(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		ready string
		input byte
		next  []byte
	}{
		{"gated_flood", "ready\n", 1, []byte{0, 255, 'a', '\n'}},
		{"escalation_background", "BACKGROUND\n", 42, []byte("INPUT=42\n")},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFixtureChild$")
			cmd.Env = append(cmd.Environ(), "FIXTURE_CHILD_MODE="+tc.mode)
			input, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			reader := bufio.NewReader(out)
			if got, err := reader.ReadString('\n'); err != nil || got != tc.ready {
				t.Fatalf("ready %q: %v", got, err)
			}
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if _, err := input.Write([]byte{tc.input}); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, len(tc.next))
			if _, err := io.ReadFull(reader, reply); err != nil || !bytes.Equal(reply, tc.next) {
				t.Fatalf("post-TERM progress %q: %v", reply, err)
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			var exit *exec.ExitError
			if err := cmd.Wait(); !errors.As(err, &exit) || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("wait=%v", err)
			}
		})
	}
}
