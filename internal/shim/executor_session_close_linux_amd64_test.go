//go:build linux && amd64

package shim

import (
	"os"
	"testing"
)

// TestExecutorSessionCloseOriginalsUsesActualTerminal exercises the exact
// post-wait phase called by Close with real ordinary file descriptors. It does
// not start E or claim that descriptor closure alone proves process retirement.
func TestExecutorSessionCloseOriginalsUsesActualTerminal(t *testing.T) {
	for _, mode := range []string{"pipe", "terminal", "program-close-error", "terminal-close-error"} {
		t.Run(mode, func(t *testing.T) {
			program, err := os.CreateTemp(t.TempDir(), "program-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = program.Close() })
			terminal, err := retainExecutorSessionTerminal(nil, nil)
			if err != nil || terminal != nil {
				t.Fatal("pipe path fabricated a terminal owner", err)
			}
			session := &ExecutorSession{program: executorSessionProgram{file: program}, terminal: terminal}
			if mode == "terminal" || mode == "terminal-close-error" {
				session.terminal = &executorSessionTerminal{}
				for i := range session.terminal.objects {
					file, err := os.CreateTemp(t.TempDir(), "terminal-original-")
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = file.Close() })
					session.terminal.objects[i] = session.terminal.files.add(file)
				}
			}
			if mode == "program-close-error" {
				if err := program.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "terminal-close-error" {
				if err := session.terminal.objects[1].Close(); err != nil {
					t.Fatal(err)
				}
			}
			err = session.closeOriginals()
			failed := mode == "program-close-error" || mode == "terminal-close-error"
			if (err != nil) != failed || session.evidence.Closed == failed || session.evidence.TerminalOriginalsClosed != (mode == "terminal") || session.evidence.ProgramClosed != (mode != "program-close-error") {
				t.Fatalf("wrong original closure evidence: %+v, %v", session.evidence, err)
			}
			if _, err := program.Stat(); err == nil {
				t.Fatal("original program FD remains open")
			}
			if session.terminal != nil {
				for _, file := range session.terminal.objects {
					if _, err := file.Stat(); err == nil {
						t.Fatal("original terminal FD remains open")
					}
				}
			}
			if failed && session.closeOriginals() == nil {
				t.Fatal("uncertain original Close became successful on retry")
			}
		})
	}
}
