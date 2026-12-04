//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/pkg/executorabi"
)

// sampleExternal retains one bounded output window until the actual external
// spool ACK. Saturation applies backpressure, not truncation or fictional EOF.
func (streams *executorCommandIO) sampleExternal(terminal bool) error {
	return streams.sampleExternalRead(terminal, readExternalExecutorStream)
}

// sampleExternalRead exercises actual retention/backpressure ordering through a
// private bounded read seam; callers cannot replace original runtime IO.
func (streams *executorCommandIO) sampleExternalRead(terminal bool, read func(*os.File, []byte) (int, error)) error {
	if streams.unknown || !streams.streaming {
		return errors.New("external stream owner unavailable")
	}
	if streams.pendingOutput {
		return nil
	}
	if len(streams.output.Stdout)+len(streams.output.Stderr) != 0 {
		return errors.New("external output window was not acknowledged")
	}
	streams.output.Sequence++
	streams.pendingOutput = true
	for _, stream := range []struct {
		file *os.File
		data *[]byte
		eof  *bool
		pty  bool
	}{{streams.stdout, &streams.output.Stdout, &streams.output.StdoutEOF, streams.mode == "pty"}, {streams.stderr, &streams.output.Stderr, &streams.output.StderrEOF, false}} {
		if stream.file == nil || *stream.eof {
			continue
		}
		for attempt := 0; attempt < 16; attempt++ {
			remaining := executorabi.MaxDataBytes - len(streams.output.Stdout) - len(streams.output.Stderr)
			if remaining == 0 {
				break
			}
			var buffer [1024]byte
			if remaining > len(buffer) {
				remaining = len(buffer)
			}
			n, err := read(stream.file, buffer[:remaining])
			if n < 0 || n > remaining {
				streams.unknown = true
				return errors.New("external output read count invalid")
			}
			if n > 0 {
				*stream.data = append(*stream.data, buffer[:n]...)
			}
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				break
			}
			if stream.pty && errors.Is(err, unix.EIO) {
				if terminal {
					*stream.eof = true
				}
				break
			}
			if err != nil {
				streams.unknown = true
				return fmt.Errorf("external output read: %w", err)
			}
			if n == 0 {
				*stream.eof = true
				break
			}
		}
	}
	return nil
}

// acknowledgeExternalOutput consumes one exact retained window, preserving
// EOF independently. A duplicate ACK cannot skip or discard another window.
func (streams *executorCommandIO) acknowledgeExternalOutput(sequence uint64) error {
	if streams.unknown || !streams.streaming || !streams.pendingOutput || sequence == 0 || sequence != streams.output.Sequence {
		return errors.New("external output acknowledgement differs")
	}
	streams.output.Stdout = nil
	streams.output.Stderr = nil
	streams.pendingOutput = false
	return nil
}

// writeExternal reports the actual nonblocking write count. E retains any
// suffix itself; EAGAIN does not trigger a hidden replay or poison the owner.
func (streams *executorCommandIO) writeExternal(data []byte) (executorabi.InputResult, error) {
	result := executorabi.InputResult{Closed: streams.inputClosed}
	if streams.unknown || !streams.streaming || len(data) == 0 || len(data) > executorabi.MaxDataBytes {
		return result, errors.New("external input request unavailable")
	}
	if streams.inputClosed {
		return result, nil
	}
	n := 0
	err := executorFileControl(streams.input, func(fd uintptr) error {
		flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
		if err != nil {
			return err
		}
		if flags&unix.O_NONBLOCK == 0 {
			return errors.New("external input lost nonblocking mode")
		}
		n, err = unix.Write(int(fd), data)
		return err
	})
	if n < 0 {
		n = 0
	}
	result.Written = uint32(n)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
		return result, nil
	}
	if errors.Is(err, unix.EPIPE) {
		streams.inputClosed = true
		result.Closed = true
		return result, nil
	}
	if err != nil {
		streams.unknown = true
	}
	return result, err
}

// externalStreamControl preserves the same A-owned original pipes but uses
// explicit write counts and output window ACKs for unbounded application runs.
func (command *executorGuardCommand) externalStreamControl(frame executorSessionFrame) (executorSessionFrame, error) {
	reply := newExecutorSessionFrame(command.key, "ack")
	want := newExecutorSessionFrame(command.key, frame.Action)
	switch frame.Action {
	case "write":
		want.Input = frame.Input
	case "output-ack":
		want.OutputSequence = frame.OutputSequence
	case "close-input":
	default:
		return reply, errors.New("unknown external stream action")
	}
	if err := executorSessionExact(frame, want); err != nil {
		return reply, err
	}
	if command.owner.unknown || command.owner.stage != "running" && command.owner.stage != "terminal" {
		return reply, errors.New("external command stream phase unavailable")
	}
	if frame.Action == "output-ack" {
		if err := command.streams.acknowledgeExternalOutput(frame.OutputSequence); err != nil {
			return reply, err
		}
		reply.OutputSequence = frame.OutputSequence
		return reply, nil
	}
	if frame.Action == "close-input" {
		if command.streams.mode != "pipe" {
			return reply, errors.New("PTY has no input half-close")
		}
		if command.streams.inputClosed {
			return reply, nil
		}
		return reply, command.streams.closeInput()
	}
	if command.owner.stage == "terminal" {
		reply.InputResult = &executorabi.InputResult{Closed: true}
		return reply, nil
	}
	result, err := command.streams.writeExternal(frame.Input)
	reply.InputResult = &result
	return reply, err
}

// readExternalExecutorStream checks the original nonblocking OFD before one
// syscall; SyscallConn does not clear O_NONBLOCK as File.Fd can do.
func readExternalExecutorStream(file *os.File, buffer []byte) (int, error) {
	n := 0
	err := executorFileControl(file, func(fd uintptr) error {
		flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
		if err != nil {
			return err
		}
		if flags&unix.O_NONBLOCK == 0 {
			return errors.New("external output lost original nonblocking mode")
		}
		n, err = unix.Read(int(fd), buffer)
		return err
	})
	if n < 0 {
		n = 0
	}
	return n, err
}
