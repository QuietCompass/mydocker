//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
)

// runPTYFixtureChild proves a real controlling terminal, chooses raw byte I/O, then reports the resized kernel geometry.
func runPTYFixtureChild() {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		os.Exit(108)
	}
	_ = terminal.Close()
	termios, err := unix.IoctlGetTermios(0, unix.TCGETS)
	if err != nil {
		os.Exit(109)
	}
	termios.Iflag &^= unix.ICRNL | unix.INLCR | unix.IGNCR | unix.IXON
	termios.Oflag &^= unix.OPOST
	termios.Lflag &^= unix.ICANON | unix.ECHO | unix.ECHONL | unix.ISIG
	termios.Cc[unix.VMIN], termios.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(0, unix.TCSETS, termios); err != nil {
		os.Exit(110)
	}
	_, _ = os.Stdout.WriteString("READY\n")
	data := make([]byte, 4)
	if _, err := io.ReadFull(os.Stdin, data); err != nil {
		os.Exit(111)
	}
	window, err := unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
	if err != nil {
		os.Exit(112)
	}
	_, _ = fmt.Fprintf(os.Stdout, "SIZE=%d,%d\n", window.Row, window.Col)
	_, _ = os.Stdout.Write(data)
	_, _ = os.Stderr.Write([]byte{0, 255, 'E'})
	os.Exit(23)
}

// runInteractiveBackground writes an observable input receipt and stays alive
// on its original pipe through TERM so the fixed shutdown and deadline cases exercise
// escalation. An explicit pipe EOF after the input receipt still exits naturally.
func runInteractiveBackground() int {
	signal.Ignore(unix.SIGTERM)
	if _, err := io.WriteString(os.Stdout, "BACKGROUND\n"); err != nil {
		return 108
	}
	var input [1]byte
	if _, err := io.ReadFull(os.Stdin, input[:]); err != nil || input[0] != 42 {
		return 109
	}
	if _, err := io.WriteString(os.Stdout, "INPUT=42\n"); err != nil {
		return 110
	}
	if _, err := io.ReadFull(os.Stdin, input[:]); err == io.EOF {
		return 37
	}
	return 111
}

// checkInteractiveShutdown is used only by the fixed OCI test image. Its E
// can return success only after its own Wait and EOF evidence for both commands
// and the runtime's acknowledged finish. Public cancel is never issued here.
func (e *executor) checkInteractiveShutdown() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	bg, fg := e.commands["back"], e.commands["front"]
	if !e.closed || bg == nil || fg == nil || len(e.commands) != 2 {
		return errors.New("interactive shutdown lacks both original commands")
	}
	b, f := bg.snapshot, fg.snapshot
	if b.State != "exited" || b.ExitCode != nil || b.Signal != int(unix.SIGKILL) || !b.Background || b.IOMode != "pipe" || !b.Stdout.EOF || !b.Stderr.EOF || !b.OutputComplete || b.InputWrittenBytes != 1 || b.CancelSequence != 0 {
		return errors.New("interactive shutdown lacks background sole wait and pipe EOF")
	}
	if f.State != "exited" || f.ExitCode == nil || *f.ExitCode != 23 || f.Signal != 0 || f.Background || f.IOMode != "pty" || !f.PTY.EOF || !f.OutputComplete || f.Rows != 41 || f.Columns != 93 || f.InputWrittenBytes != 4 {
		return errors.New("interactive shutdown lacks original foreground terminal")
	}
	return nil
}
