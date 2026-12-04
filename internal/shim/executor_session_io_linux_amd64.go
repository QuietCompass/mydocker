//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// executorOwnedFile consumes even a failed close so descriptor-number reuse
// cannot turn error cleanup into a second close of an unrelated object.
type executorOwnedFile struct {
	file *os.File
	once executorCloseOnce
}

// executorCloseOnce retains the actual first result, including an ambiguous
// Close error, so a recycled descriptor number never receives a second close.
type executorCloseOnce struct {
	attempted bool
	err       error
}

// close consumes the effect before invoking it and returns its cached outcome.
func (once *executorCloseOnce) close(operation func() error) error {
	if !once.attempted {
		once.attempted = true
		once.err = operation()
	}
	return once.err
}

// close returns the original close outcome without repeating its side effect.
func (owned *executorOwnedFile) close() error {
	if owned == nil || owned.file == nil {
		return nil
	}
	return owned.once.close(owned.file.Close)
}

// executorOwnedFiles retains each os.File once; shared PTY stdio is not triple
// closed. This ledger owns only files constructed by the current real parent.
type executorOwnedFiles struct{ files []*executorOwnedFile }

// add records a newly constructed original before a later operation can fail.
func (owned *executorOwnedFiles) add(file *os.File) *os.File {
	if file == nil {
		return nil
	}
	for _, existing := range owned.files {
		if existing.file == file {
			return file
		}
	}
	owned.files = append(owned.files, &executorOwnedFile{file: file})
	return file
}

// close accepts a recorded object only, and preserves its first close error.
func (owned *executorOwnedFiles) close(file *os.File) error {
	if file == nil {
		return nil
	}
	for _, existing := range owned.files {
		if existing.file == file {
			return existing.close()
		}
	}
	return errors.New("executor attempted to close an unowned file")
}

// closeAll unwinds originals in reverse creation order without close retries.
func (owned *executorOwnedFiles) closeAll() error {
	var result error
	for i := len(owned.files) - 1; i >= 0; i-- {
		result = errors.Join(result, owned.files[i].close())
	}
	return result
}

// pipe records both newly allocated ends before returning them to the caller.
func (owned *executorOwnedFiles) pipe() (*os.File, *os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	return owned.add(r), owned.add(w), nil
}

// executorCommandIO keeps the private A control pipes out of C's I/O objects.
// A owns the controlling PTY and its drain; C only inherits the exact slave.
type executorCommandIO struct {
	owned         executorOwnedFiles
	mode          string
	child         [3]*os.File
	input         *os.File
	stdout        *os.File
	stderr        *os.File
	terminal      *os.File
	output        executorSessionOutput
	inputClosed   bool
	unknown       bool
	streaming     bool
	pendingOutput bool
}

// openExecutorCommandIO allocates concrete stream originals after A's verified
// birth. Failure returns its partial owner for symmetric, error-preserving close.
func openExecutorCommandIO(spec ExecutorCommandSpec) (streams *executorCommandIO, result error) {
	streams = &executorCommandIO{mode: spec.IOMode, streaming: spec.Workload != nil}
	if err := spec.Validate(); err != nil {
		return streams, err
	}
	if spec.IOMode == "pipe" {
		var err error
		streams.child[0], streams.input, err = streams.owned.pipe()
		if err != nil {
			return streams, err
		}
		streams.stdout, streams.child[1], err = streams.owned.pipe()
		if err != nil {
			return streams, err
		}
		streams.stderr, streams.child[2], err = streams.owned.pipe()
		return streams, err
	}
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return streams, err
	}
	streams.terminal = streams.owned.add(master)
	peer := -1
	err = executorFileControl(master, func(fd uintptr) error {
		if err := unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); err != nil {
			return err
		}
		value, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
		if errno != 0 {
			return errno
		}
		peer = int(value)
		return nil
	})
	if err != nil {
		return streams, err
	}
	slave := streams.owned.add(os.NewFile(uintptr(peer), "executor-command-pty-slave"))
	streams.child = [3]*os.File{slave, slave, slave}
	if err := executorFileControl(slave, func(fd uintptr) error {
		var fs unix.Statfs_t
		if err := unix.Fstatfs(int(fd), &fs); err != nil {
			return err
		}
		if fs.Type != unix.DEVPTS_SUPER_MAGIC {
			return errors.New("executor PTY slave is not devpts")
		}
		// A is already its own SID/PGID leader. It acquires the terminal here;
		// the later C clone never sets a session or a controlling terminal.
		if err := unix.IoctlSetInt(int(fd), unix.TIOCSCTTY, 0); err != nil {
			return err
		}
		term, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
		if err != nil {
			return err
		}
		term.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		term.Oflag &^= unix.OPOST
		term.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.IEXTEN
		term.Cflag = term.Cflag&^(unix.CSIZE|unix.PARENB) | unix.CS8
		term.Cc[unix.VMIN], term.Cc[unix.VTIME] = 1, 0
		return unix.IoctlSetTermios(int(fd), unix.TCSETS, term)
	}); err != nil {
		return streams, err
	}
	streams.input, streams.stdout = master, master
	streams.output.StderrEOF = true
	if err := streams.resize(spec.Rows, spec.Columns); err != nil {
		return streams, err
	}
	return streams, nil
}

// executorFileControl borrows an original file without File.Fd clearing the
// shared open-file description's O_NONBLOCK flag.
func executorFileControl(file *os.File, operation func(uintptr) error) error {
	if file == nil {
		return errors.New("executor file is absent")
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var actual error
	err = connection.Control(func(fd uintptr) { actual = operation(fd) })
	return errors.Join(err, actual)
}

// closeChild drops parent copies only after successful clone. A shared slave
// closes once; any failure taints this command rather than inventing future EOF.
func (streams *executorCommandIO) closeChild() error {
	var err error
	for _, file := range streams.child {
		err = errors.Join(err, streams.owned.close(file))
	}
	if err != nil {
		streams.unknown = true
	}
	return err
}

// descriptors reports the actual inherited three objects before their parent
// copies close; the root final-exec verifier compares every object independently.
func (streams *executorCommandIO) descriptors() ([]CommandAnchorDescriptor, error) {
	result := make([]CommandAnchorDescriptor, 0, 3)
	for number, file := range streams.child {
		var actual unix.Stat_t
		if err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &actual) }); err != nil {
			return nil, err
		}
		result = append(result, CommandAnchorDescriptor{Number: number, Device: uint64(actual.Dev), Inode: actual.Ino, Mode: actual.Mode, UID: actual.Uid, GID: actual.Gid})
	}
	return result, nil
}

// write sends bounded bytes to the original nonblocking input. A partial write
// is retained as a failure and never silently replayed.
func (streams *executorCommandIO) write(data []byte) error {
	if streams.unknown || streams.inputClosed || len(data) == 0 || len(data) > executorSessionInputLimit {
		return errors.New("executor stdin write refused")
	}
	err := executorFileControl(streams.input, func(fd uintptr) error {
		n, err := unix.Write(int(fd), data)
		if n != len(data) {
			err = errors.Join(io.ErrShortWrite, err)
		}
		return err
	})
	if err != nil {
		streams.unknown = true
	}
	return err
}

// closeInput implements only pipe EOF. Closing a PTY master is not half-close
// and could signal its session, so it cannot implement this operation.
func (streams *executorCommandIO) closeInput() error {
	if streams.unknown || streams.mode != "pipe" || streams.inputClosed {
		return errors.New("executor stdin EOF refused")
	}
	streams.inputClosed = true
	err := streams.owned.close(streams.input)
	if err != nil {
		streams.unknown = true
	}
	return err
}

// resize checks actual kernel readback; planned dimensions alone are not ACK.
func (streams *executorCommandIO) resize(rows, columns uint16) error {
	if streams.unknown || streams.mode != "pty" || rows == 0 || rows > 4096 || columns == 0 || columns > 4096 {
		return errors.New("executor resize refused")
	}
	err := executorFileControl(streams.terminal, func(fd uintptr) error {
		want := &unix.Winsize{Row: rows, Col: columns}
		if err := unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, want); err != nil {
			return err
		}
		actual, err := unix.IoctlGetWinsize(int(fd), unix.TIOCGWINSZ)
		if err != nil {
			return err
		}
		if *actual != *want {
			return errors.New("executor PTY resize readback differs")
		}
		return nil
	})
	if err != nil {
		streams.unknown = true
	}
	return err
}

// sample performs a bounded nonblocking drain. It never interprets live PTY
// EIO as EOF and never claims that C terminal proves descendant quiescence.
func (streams *executorCommandIO) sample(terminal bool) error {
	if streams.streaming {
		return streams.sampleExternal(terminal)
	}
	if streams.unknown {
		return errors.New("executor stream owner is unknown")
	}
	for _, stream := range []struct {
		file  *os.File
		bytes *[]byte
		eof   *bool
		pty   bool
	}{
		{streams.stdout, &streams.output.Stdout, &streams.output.StdoutEOF, streams.mode == "pty"},
		{streams.stderr, &streams.output.Stderr, &streams.output.StderrEOF, false},
	} {
		if stream.file == nil || *stream.eof {
			continue
		}
		var buffer [1024]byte
		for attempts := 0; attempts < 9; attempts++ {
			n := 0
			err := executorFileControl(stream.file, func(fd uintptr) error {
				flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
				if err != nil {
					return err
				}
				if flags&unix.O_NONBLOCK == 0 {
					return errors.New("executor drain lost nonblocking mode")
				}
				n, err = unix.Read(int(fd), buffer[:])
				return err
			})
			if n > 0 {
				if len(streams.output.Stdout)+len(streams.output.Stderr)+n > executorSessionOutputLimit {
					streams.unknown = true
					return errors.New("executor output exceeded fixed command bound")
				}
				*stream.bytes = append(*stream.bytes, buffer[:n]...)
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
				return fmt.Errorf("executor output read: %w", err)
			}
			if n == 0 {
				*stream.eof = true
				break
			}
		}
	}
	return nil
}

// snapshot copies retained output so later drains cannot mutate old evidence.
func (streams *executorCommandIO) snapshot() executorSessionOutput {
	value := streams.output
	value.Stdout = append([]byte(nil), value.Stdout...)
	value.Stderr = append([]byte(nil), value.Stderr...)
	return value
}

// close joins all owned file outcomes and preserves unknown on any failure.
func (streams *executorCommandIO) close() error {
	err := streams.owned.closeAll()
	if err != nil {
		streams.unknown = true
	}
	return err
}

// readExecutorTerminalPipeEOF reads once after the caller has verified the
// original terminal. Partial bytes survive any error; they never count as EOF.
func readExecutorTerminalPipeEOF(reader io.Reader) ([]byte, error) {
	var raw [2049]byte
	n, err := reader.Read(raw[:])
	if n < 0 || n > len(raw) {
		return nil, errors.New("executor terminal reader count invalid")
	}
	observed := append([]byte(nil), raw[:n]...)
	if n != 0 || err != io.EOF {
		return observed, errors.Join(errors.New("executor terminal control/diagnostic pipe not empty EOF"), err)
	}
	return observed, nil
}
