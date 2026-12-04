package executorabi

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"unicode/utf8"
)

// Marshal validates an action before producing canonical complete frame bytes.
func Marshal(frame Frame) ([]byte, error) {
	if err := frame.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > MaxFrameBytes {
		return nil, errors.New("executor ABI frame exceeds bound")
	}
	return raw, nil
}

// Unmarshal rejects unknown, duplicate, aliased, omitted or noncanonical fields.
// The returned zero frame on failure cannot accidentally retain partial authority.
func Unmarshal(raw []byte) (Frame, error) {
	var frame Frame
	if len(raw) == 0 || len(raw) > MaxFrameBytes || !utf8.Valid(raw) {
		return frame, errors.New("invalid executor ABI bytes")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&frame); err != nil {
		return Frame{}, err
	}
	canonical, err := Marshal(frame)
	if err != nil {
		return Frame{}, err
	}
	if !bytes.Equal(raw, canonical) {
		return Frame{}, errors.New("executor ABI frame is not canonical")
	}
	return frame, nil
}

// Conn serializes each pipe direction and permanently records any ambiguous
// read/write. It borrows the streams; their original owner alone closes them.
// Concurrent application requests still require their own ordered RPC lock.
type Conn struct {
	reader  io.Reader
	writer  io.Writer
	readMu  sync.Mutex
	writeMu sync.Mutex
	mu      sync.Mutex
	failure error
}

// NewConn binds explicit original streams; no fd number or path is opened here.
func NewConn(reader io.Reader, writer io.Writer) (*Conn, error) {
	if reader == nil || writer == nil {
		return nil, errors.New("executor ABI requires both original streams")
	}
	return &Conn{reader: reader, writer: writer}, nil
}

// Err returns the retained first transport ambiguity, if any.
func (conn *Conn) Err() error { conn.mu.Lock(); defer conn.mu.Unlock(); return conn.failure }

// fail preserves the first error and prevents further effects in either direction.
func (conn *Conn) fail(err error) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.failure == nil {
		conn.failure = err
	}
	return conn.failure
}

// Send validates before touching the pipe, then performs exactly one header and
// body write. Partial writes are never silently retried as new protocol actions.
func (conn *Conn) Send(frame Frame) error {
	raw, err := Marshal(frame)
	if err != nil {
		return err
	}
	conn.writeMu.Lock()
	defer conn.writeMu.Unlock()
	if err := conn.Err(); err != nil {
		return err
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(raw)))
	if n, err := conn.writer.Write(header[:]); err != nil || n != len(header) {
		return conn.fail(errors.Join(io.ErrShortWrite, err))
	}
	if n, err := conn.writer.Write(raw); err != nil || n != len(raw) {
		return conn.fail(errors.Join(io.ErrShortWrite, err))
	}
	return conn.Err()
}

// Receive bounds the advertised length before allocation and consumes one
// canonical frame. EOF or malformed data poisons the original stream forever.
func (conn *Conn) Receive() (Frame, error) {
	conn.readMu.Lock()
	defer conn.readMu.Unlock()
	if err := conn.Err(); err != nil {
		return Frame{}, err
	}
	var header [4]byte
	if _, err := io.ReadFull(conn.reader, header[:]); err != nil {
		return Frame{}, conn.fail(err)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > MaxFrameBytes {
		return Frame{}, conn.fail(errors.New("invalid executor ABI length"))
	}
	raw := make([]byte, int(size))
	if _, err := io.ReadFull(conn.reader, raw); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, conn.fail(err)
	}
	frame, err := Unmarshal(raw)
	if err != nil {
		return Frame{}, conn.fail(err)
	}
	if err = conn.Err(); err != nil {
		return Frame{}, err
	}
	return frame, nil
}
