//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// commandOutput gives each independent pipe or merged PTY one continuous drain owner.
type commandOutput struct {
	stream string
	file   *os.File
}

// commandIO separates inherited child descriptors from retained input, drain and terminal-control handles.
type commandIO struct {
	child    [3]*os.File
	input    *os.File
	outputs  []commandOutput
	terminal *os.File
}

// openCommandIO allocates only ordinary pipes or one host PTY; it never mounts devpts or establishes a security boundary.
func openCommandIO(spec startSpec) (_ *commandIO, resultErr error) {
	streams := &commandIO{}
	defer func() {
		if resultErr != nil {
			streams.closeChild()
			streams.closeParent()
		}
	}()
	if spec.IOMode == "pipe" {
		reader, writer, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		streams.child[0], streams.input = reader, writer
		for i, name := range []string{"stdout", "stderr"} {
			reader, writer, err := os.Pipe()
			if err != nil {
				return nil, err
			}
			streams.child[i+1] = writer
			streams.outputs = append(streams.outputs, commandOutput{name, reader})
		}
		return streams, nil
	}
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	streams.terminal = master
	var peer uintptr
	// The master stays nonblocking and pollable; only the inherited slave is
	// blocking. File.Fd must not clear O_NONBLOCK on the shared master OFD.
	if err := terminalControl(master, func(fd uintptr) error {
		if err := unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); err != nil {
			return err
		}
		var errno unix.Errno
		peer, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
		if errno != 0 {
			return fmt.Errorf("open exact PTY peer: %w", errno)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	slave := os.NewFile(peer, "pty-slave")
	streams.child = [3]*os.File{slave, slave, slave}
	var fs unix.Statfs_t
	if err := terminalControl(slave, func(fd uintptr) error { return unix.Fstatfs(int(fd), &fs) }); err != nil || fs.Type != unix.DEVPTS_SUPER_MAGIC {
		return nil, errors.New("exact PTY slave is not from devpts")
	}
	if err := setWindow(master, spec.Rows, spec.Columns); err != nil {
		return nil, err
	}
	input, err := duplicateTerminal(master, "pty-input")
	if err != nil {
		return nil, err
	}
	streams.input = input
	output, err := duplicateTerminal(master, "pty-output")
	if err != nil {
		return nil, err
	}
	streams.outputs = []commandOutput{{"pty", output}}
	return streams, nil
}

// terminalControl borrows a live descriptor without File.Fd's blocking-mode side effect; the callback must not retain it.
func terminalControl(file *os.File, operation func(uintptr) error) error {
	connection, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var operationErr error
	err = connection.Control(func(fd uintptr) { operationErr = operation(fd) })
	return errors.Join(err, operationErr)
}

// duplicateTerminal retains nonblocking master identity so each NewFile registers with the runtime poller and Close interrupts pending I/O.
func duplicateTerminal(file *os.File, name string) (*os.File, error) {
	fd := -1
	err := terminalControl(file, func(raw uintptr) error {
		flags, err := unix.FcntlInt(raw, unix.F_GETFL, 0)
		if err != nil {
			return err
		}
		if flags&unix.O_NONBLOCK == 0 {
			return errors.New("PTY master lost nonblocking mode")
		}
		fd, err = unix.FcntlInt(raw, unix.F_DUPFD_CLOEXEC, 0)
		return err
	})
	if err != nil {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// closeChild closes each inherited endpoint once after Start, including the shared PTY slave.
func (streams *commandIO) closeChild() {
	seen := map[*os.File]bool{}
	for _, file := range streams.child {
		if file != nil && !seen[file] {
			_ = file.Close()
			seen[file] = true
		}
	}
}

// closeParent releases partially prepared parent endpoints before any worker can own them.
func (streams *commandIO) closeParent() {
	if streams.input != nil {
		_ = streams.input.Close()
	}
	for _, output := range streams.outputs {
		_ = output.file.Close()
	}
	if streams.terminal != nil {
		_ = streams.terminal.Close()
	}
}

// setWindow applies and reads back kernel terminal geometry; it does not claim the child handled SIGWINCH.
func setWindow(terminal *os.File, rows, columns uint16) error {
	return terminalControl(terminal, func(fd uintptr) error {
		wanted := unix.Winsize{Row: rows, Col: columns}
		if err := unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &wanted); err != nil {
			return err
		}
		actual, err := unix.IoctlGetWinsize(int(fd), unix.TIOCGWINSZ)
		if err != nil {
			return err
		}
		if *actual != wanted {
			return errors.New("PTY window readback mismatch")
		}
		return nil
	})
}

// resizeLocked changes only this retained live PTY; terminal-close serialization prevents descriptor reuse races.
func (e *executor) resizeLocked(r request, c *command) response {
	if c.snapshot.IOMode != "pty" {
		return e.reply(r, "unsupported_mode", "resize applies only to PTY commands")
	}
	if e.parent != nil {
		return e.resizeRuntimeLocked(r, c)
	}
	if c.snapshot.State != "running" || c.terminal == nil {
		return e.reply(r, "not_running", "PTY control authority is no longer live")
	}
	if err := setWindow(c.terminal, r.Rows, r.Columns); err != nil {
		return e.reply(r, "resize_failed", err.Error())
	}
	c.snapshot.Rows, c.snapshot.Columns = r.Rows, r.Columns
	result := e.reply(r, "ok", "kernel geometry read back; child SIGWINCH handling is not acknowledged")
	value := snapshotCopy(c)
	result.Command = &value
	return result
}
