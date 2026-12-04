//go:build linux && amd64

package shim

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const fixedCommandDiagnosticLimit = 1025

// fixedCommandPipeDiagnostic retains at most one raw nonblocking read from an
// E-owned original pipe. EOF is true only for an actual zero-byte successful
// read; reaching the byte bound never proves EOF or complete output.
type fixedCommandPipeDiagnostic struct {
	Bytes        []byte `json:"bytes"`
	EOF          bool   `json:"eof"`
	LimitReached bool   `json:"limit_reached"`
	Error        string `json:"error,omitempty"`
}

// fixedCommandTerminalDiagnostic is observational data from the fixed trusted
// childless role after E's original pidfd WNOWAIT. It never authorizes reap.
type fixedCommandTerminalDiagnostic struct {
	Stdout fixedCommandPipeDiagnostic `json:"stdout"`
	Stderr fixedCommandPipeDiagnostic `json:"stderr"`
}

// sampleFixedCommandPipe uses the retained os.File without exposing its numeric
// descriptor or clearing O_NONBLOCK. Control pins the original during one raw
// read; errors are evidence and cannot trigger a wait, close, reopen or retry.
func sampleFixedCommandPipe(file *os.File) fixedCommandPipeDiagnostic {
	return readFixedCommandDiagnostic(func(buffer []byte) (int, error) {
		conn, err := file.SyscallConn()
		if err != nil {
			return 0, err
		}
		n := 0
		var readErr error
		controlErr := conn.Control(func(fd uintptr) {
			flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
			if err != nil {
				readErr = err
				return
			}
			if flags&unix.O_NONBLOCK == 0 {
				readErr = errors.New("original pipe is not nonblocking")
				return
			}
			n, readErr = unix.Read(int(fd), buffer)
		})
		return n, errors.Join(readErr, controlErr)
	})
}

// readFixedCommandDiagnostic makes one bounded observation, preserving bytes
// returned together with an error. It never treats EAGAIN, EINTR or a full
// buffer as EOF, and cannot loop on a still-open or malicious writer.
func readFixedCommandDiagnostic(read func([]byte) (int, error)) fixedCommandPipeDiagnostic {
	buffer := make([]byte, fixedCommandDiagnosticLimit)
	n, err := read(buffer)
	result := fixedCommandPipeDiagnostic{}
	if n < 0 && err != nil {
		n = 0
	}
	if n < 0 || n > len(buffer) {
		err = errors.Join(err, errors.New("invalid diagnostic read length"))
		n = 0
	}
	result.Bytes = append([]byte(nil), buffer[:n]...)
	result.EOF = n == 0 && err == nil
	result.LimitReached = n == len(buffer)
	if err != nil {
		result.Error = err.Error()
		if len(result.Error) > 1024 {
			result.Error = result.Error[:1024]
		}
	}
	return result
}

// drainFixedCommandOutput reuses the sampled prefix only after the original
// final reap at the existing caller. Its total bound remains 1025 bytes, so the
// caller still rejects output exceeding 1024; sampling cannot erase overflow.
func drainFixedCommandOutput(reader io.Reader, prefix []byte) ([]byte, error) {
	if len(prefix) > fixedCommandDiagnosticLimit {
		return nil, errors.New("diagnostic prefix exceeds output bound")
	}
	suffix, err := io.ReadAll(io.LimitReader(reader, int64(fixedCommandDiagnosticLimit-len(prefix))))
	return append(append([]byte(nil), prefix...), suffix...), err
}
