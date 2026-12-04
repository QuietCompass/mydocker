//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"mydocker/internal/isolation"
	"mydocker/internal/strictjson"
)

const fixedCommandExecutable = "/opt/mydocker-fixed-command"

// fixedCommandFrame is an ephemeral, bounded, canonical pipe protocol. It has
// no persisted/reopen interpretation. E/root control pipes are never C stdio.
// An fd slot is an offer only; root must duplicate from the original E pidfd.
type fixedCommandFrame struct {
	Diagnostic    *fixedCommandTerminalDiagnostic `json:"diagnostic,omitempty"`
	ForkAttempted bool                            `json:"fork_attempted,omitempty"`
	Version       uint32                          `json:"version"`
	Action        string                          `json:"action"`
	Nonce         string                          `json:"nonce"`
	Digest        string                          `json:"digest"`
	Payload       *anchorBootstrapPayload         `json:"payload,omitempty"`
	PID           int                             `json:"pid,omitempty"`
	FD            int                             `json:"fd,omitempty"`
	Stdio         []CommandAnchorDescriptor       `json:"stdio,omitempty"`
	Exit          *isolation.CommandAnchorExit    `json:"exit,omitempty"`
	Output        string                          `json:"output,omitempty"`
	Error         string                          `json:"error,omitempty"`
}

// writeFixedCommandFrame writes exactly one length-prefixed canonical frame;
// any short write makes the session unknown and is never retried as an action.
func writeFixedCommandFrame(writer io.Writer, frame fixedCommandFrame) error {
	raw, err := json.Marshal(frame)
	if err != nil || len(raw) == 0 || len(raw) > maxWorkloadBootstrapBytes {
		return errors.Join(errors.New("fixed command frame exceeds bound"), err)
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(raw)))
	if n, err := writer.Write(header[:]); err != nil || n != len(header) {
		return errors.Join(io.ErrShortWrite, err)
	}
	if n, err := writer.Write(raw); err != nil || n != len(raw) {
		return errors.Join(io.ErrShortWrite, err)
	}
	return nil
}

// readFixedCommandFrame rejects truncated, aliased, duplicate and noncanonical
// input. Reading one frame never consumes the following action or grants it.
func readFixedCommandFrame(reader io.Reader) (fixedCommandFrame, error) {
	var frame fixedCommandFrame
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return frame, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maxWorkloadBootstrapBytes {
		return frame, errors.New("invalid fixed command frame length")
	}
	raw := make([]byte, int(size))
	if _, err := io.ReadFull(reader, raw); err != nil {
		return frame, err
	}
	if err := strictjson.Decode(raw, &frame); err != nil {
		return frame, err
	}
	canonical, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(raw, canonical) || frame.Version != 1 || !validDigest(frame.Nonce) || !validDigest(frame.Digest) {
		return frame, errors.Join(errors.New("invalid fixed command frame"), err)
	}
	if frame.Diagnostic != nil && (len(frame.Diagnostic.Stdout.Bytes) > fixedCommandDiagnosticLimit || len(frame.Diagnostic.Stderr.Bytes) > fixedCommandDiagnosticLimit || len(frame.Diagnostic.Stdout.Error) > 1024 || len(frame.Diagnostic.Stderr.Error) > 1024) {
		return frame, errors.New("fixed command diagnostic exceeds bound")
	}
	return frame, nil
}

// fixedCommandControl permits no optional payload on acknowledgements. The
// action, nonce and original sealed digest must all match this live session.
func fixedCommandControl(frame fixedCommandFrame, action, nonce, digest string) error {
	want := fixedCommandFrame{Version: 1, Action: action, Nonce: nonce, Digest: digest}
	a, _ := json.Marshal(frame)
	b, _ := json.Marshal(want)
	if !bytes.Equal(a, b) {
		return errors.New("fixed command control is out of order or belongs elsewhere")
	}
	return nil
}

// fixedCommandOwnership is the actual E wait owner's one-way journal. Unknown
// prevents further success transitions; closing a consumed descriptor is never
// retried and ACK alone neither releases the bootstrap nor allows final reap.
type fixedCommandOwnership struct {
	birthEstablished bool
	stage            string
	unknown          bool
	closeAttempted   bool
	reapAttempted    bool
}

// advance checks exact predecessor state before a concrete successful effect.
func (owner *fixedCommandOwnership) advance(from, to string) error {
	if owner.unknown || owner.stage != from {
		return errors.New("fixed command ownership transition refused")
	}
	owner.stage = to
	return nil
}

// consumeReap marks the sole consuming wait before calling it, preserving an
// ambiguous syscall error as unknown instead of allowing a second attempt.
func (owner *fixedCommandOwnership) consumeReap(wait func() error) error {
	if owner.stage != "terminal" || owner.unknown || owner.reapAttempted {
		return errors.New("fixed command reap is not owned")
	}
	owner.reapAttempted = true
	if err := wait(); err != nil {
		owner.unknown = true
		return err
	}
	owner.stage = "reaped"
	return nil
}

// consumeClose consumes the original pidfd once after the final wait. An error
// never justifies closing the same numeric descriptor again after possible reuse.
func (owner *fixedCommandOwnership) consumeClose(close func() error) error {
	if owner.stage != "reaped" || owner.unknown || owner.closeAttempted {
		return errors.New("fixed command close is not owned")
	}
	owner.closeAttempted = true
	if err := close(); err != nil {
		owner.unknown = true
		return err
	}
	owner.stage = "closed"
	return nil
}

// receiveFixedCommandObservation separates evidence retention from admission.
// A pre-live failure or existing unknown is sticky even if a buffered frame is
// valid. The real caller has already set an absolute private-pipe read deadline;
// EOF, malformed/foreign input and timeout cannot contribute attempt authority.
func receiveFixedCommandObservation(reader io.Reader, action, nonce, digest string, evidence *FixedCommandEvidence, live func() error) (frame fixedCommandFrame, result error) {
	defer func() {
		if result != nil {
			evidence.Unknown = true
		}
	}()
	before := live()
	if evidence.Unknown {
		before = errors.Join(before, errors.New("fixed command already unknown"))
	}
	frame, err := readFixedCommandFrame(reader)
	if err != nil {
		return frame, errors.Join(before, err)
	}
	if frame.Version != 1 || frame.Nonce != nonce || frame.Digest != digest {
		return frame, errors.Join(before, errors.New("fixed E observation session differs"))
	}
	if (frame.Action == "offer" || frame.Action == "unknown") && frame.ForkAttempted {
		evidence.CForkAttempted = true
	}
	if frame.Action == "terminal" {
		// Canonical decoding guarantees these are exactly the received JSON
		// bytes. Retention precedes terminal approval and grants no authority.
		evidence.TerminalFrame, _ = json.Marshal(frame)
	}
	var observation error
	if frame.Diagnostic != nil && frame.Action != "terminal" {
		observation = errors.New("diagnostic on nonterminal observation")
	}
	if frame.Action != action || frame.Error != "" {
		observation = errors.Join(observation, fmt.Errorf("fixed E observation differs: %s: %s", frame.Action, frame.Error))
	}
	return frame, errors.Join(before, observation, live())
}

// validateFixedCommandTerminal retains the original fixed-success predicate.
// Diagnostic bytes are not approval: any wrong PID, UID, code, status or
// authority-bearing optional field remains a failure before final reap.
func validateFixedCommandTerminal(terminal fixedCommandFrame, pid int, uid uint32) error {
	if terminal.Exit == nil || terminal.PID != 0 || terminal.FD != 0 || terminal.Payload != nil || len(terminal.Stdio) != 0 || terminal.Output != "" || terminal.ForkAttempted || terminal.Exit.PID != pid || terminal.Exit.UID != uid || terminal.Exit.Code != 1 || terminal.Exit.Status != 0 {
		return fmt.Errorf("fixed C terminal facts differ: received exit=%+v expected PID=%d UID=%d code=1 status=0; frame fields retained", terminal.Exit, pid, uid)
	}
	return nil
}
