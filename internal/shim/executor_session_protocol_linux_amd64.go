//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"mydocker/internal/isolation"
	"mydocker/internal/strictjson"
	"mydocker/pkg/executorabi"
	"reflect"
)

const executorSessionVersion uint32 = 2
const executorSessionCommands uint32 = 2
const executorExternalSessionVersion uint32 = 3
const executorExternalSessionCommands uint32 = 256
const executorSessionOutputLimit = 8192
const executorSessionInputLimit = 256

// ExecutorCommandSpec selects an implemented fixed childless program and its
// stream shape. It is private runtime input, never arbitrary argv or a public
// hostile-workload selector. PTY explicitly has no pipe half-close.
type ExecutorCommandSpec struct {
	IOMode   string                   `json:"io_mode"`
	Rows     uint16                   `json:"rows"`
	Columns  uint16                   `json:"columns"`
	Tree     *ExecutorCommandTreeSpec `json:"tree,omitempty"`
	Workload *executorabi.Command     `json:"workload,omitempty"`
}

// Validate rejects implicit modes and terminal dimensions on pipe commands.
func (spec ExecutorCommandSpec) Validate() error {
	if spec.Workload != nil {
		if spec.Workload.Validate() != nil || spec.Tree == nil || spec.Tree.Version != 2 || spec.Tree.Scenario != "workload" || spec.Tree.Validate() != nil || spec.IOMode != spec.Workload.IOMode || spec.Rows != spec.Workload.Rows || spec.Columns != spec.Workload.Columns {
			return errors.New("external command tree intent differs")
		}
		return nil
	}
	if spec.Tree != nil && spec.Tree.Version != 1 {
		return errors.New("fixed command requires version1 tree")
	}
	if spec.Tree != nil {
		if err := spec.Tree.Validate(); err != nil {
			return err
		}
		if spec.IOMode != "pipe" || spec.Rows != 0 || spec.Columns != 0 {
			return errors.New("command tree requires explicit pipe mode")
		}
	}
	if spec.IOMode == "pipe" && spec.Rows == 0 && spec.Columns == 0 {
		return nil
	}
	if spec.IOMode == "pty" && spec.Rows > 0 && spec.Rows <= 4096 && spec.Columns > 0 && spec.Columns <= 4096 {
		return nil
	}
	return errors.New("executor command requires explicit pipe or bounded PTY dimensions")
}

// executorSessionKey separates the E session and both command owners. A command
// nonce and sealed input digest cannot authorize another command or incarnation.
type executorSessionKey struct {
	Session  string `json:"session"`
	Command  uint32 `json:"command"`
	Nonce    string `json:"nonce"`
	Digest   string `json:"digest"`
	External bool   `json:"external,omitempty"`
}

// validate checks complete key shape; the receiver separately requires its
// exact retained key before interpreting a frame as an action.
func (key executorSessionKey) validate() error {
	if !validDigest(key.Session) || !validDigest(key.Nonce) || !validDigest(key.Digest) || key.Command > executorSessionCommandLimit(key.External) {
		return errors.New("invalid executor session binding")
	}
	if key.Command == 0 && key.Nonce != key.Session {
		return errors.New("executor session nonce differs")
	}
	return nil
}

// executorGuardRequest fixes one never-reused slot in a live E incarnation.
type executorGuardRequest struct {
	Command uint32              `json:"command"`
	Nonce   string              `json:"nonce"`
	Digest  string              `json:"digest"`
	Spec    ExecutorCommandSpec `json:"spec"`
}

// validate rejects the E slot and malformed sealed command inputs.
func (request executorGuardRequest) validate() error {
	if request.Command == 0 || request.Command > executorSessionCommandLimit(request.Spec.Workload != nil) || !validDigest(request.Nonce) || !validDigest(request.Digest) {
		return errors.New("invalid executor guard request")
	}
	return request.Spec.Validate()
}

// executorGuardInput is sealed by the real E parent. It carries original
// resource/profile binding and one fixed command; no persisted authority exists.
type executorGuardInput struct {
	Version   uint32                            `json:"version"`
	Session   string                            `json:"session"`
	Command   uint32                            `json:"command"`
	Nonce     string                            `json:"nonce"`
	ParentPID int                               `json:"parent_pid"`
	Bootstrap anchorBootstrapPayload            `json:"bootstrap"`
	Spec      ExecutorCommandSpec               `json:"spec"`
	External  *externalExecutorBootstrapPayload `json:"external,omitempty"`
}

// encodeExecutorGuardInput validates every field before hashing canonical bytes.
func encodeExecutorGuardInput(input executorGuardInput) ([]byte, string, error) {
	if input.Version != executorSessionProtocolVersion(input.External != nil) || !validDigest(input.Session) || !validDigest(input.Nonce) || input.Command == 0 || input.Command > executorSessionCommandLimit(input.External != nil) || input.ParentPID <= 1 {
		return nil, "", errors.New("invalid sealed executor guard input")
	}
	if input.External == nil {
		if input.Spec.Workload != nil {
			return nil, "", errors.New("legacy guard cannot receive arbitrary command")
		}
		if err := input.Bootstrap.validate(); err != nil {
			return nil, "", err
		}
	} else {
		if input.Spec.Workload == nil {
			return nil, "", errors.New("external guard lacks real command")
		}
		if err := input.External.validate(); err != nil {
			return nil, "", err
		}
		expected := anchorBootstrapPayload{SchemaVersion: 1, ResourceBinding: WorkloadBootstrapPayload{SchemaVersion: 1, Config: input.External.Config, Cgroup: input.External.Cgroup}, ExecutionProfile: input.External.Profile, Namespaces: input.External.Namespaces}
		if !reflect.DeepEqual(input.Bootstrap, expected) {
			return nil, "", errors.New("external guard resource projection differs")
		}
	}
	if err := input.Spec.Validate(); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > maxWorkloadBootstrapBytes {
		return nil, "", errors.Join(errors.New("executor guard input exceeds bound"), err)
	}
	return raw, bytesDigest(raw), nil
}

// decodeExecutorGuardInput refuses aliases, omitted fields and altered sealed
// bytes before any child performs session or terminal operations.
func decodeExecutorGuardInput(raw []byte, digest string) (executorGuardInput, error) {
	var input executorGuardInput
	if !validDigest(digest) || len(raw) == 0 || len(raw) > maxWorkloadBootstrapBytes || bytesDigest(raw) != digest {
		return input, errors.New("executor guard input digest differs")
	}
	if err := strictjson.Decode(raw, &input); err != nil {
		return input, err
	}
	canonical, _, err := encodeExecutorGuardInput(input)
	if err != nil || !bytes.Equal(canonical, raw) {
		return input, errors.Join(errors.New("executor guard input is not canonical"), err)
	}
	return input, nil
}

// key binds every guard and C frame to the same sealed command input.
func (input executorGuardInput) key(digest string) executorSessionKey {
	return executorSessionKey{Session: input.Session, Command: input.Command, Nonce: input.Nonce, Digest: digest, External: input.External != nil}
}

// executorSessionHandle reports an E-owned descriptor slot for one-shot getfd.
// The number is never authority: root checks the copied type and original inode.
type executorSessionHandle struct {
	Purpose    string                  `json:"purpose"`
	FD         int                     `json:"fd"`
	Descriptor CommandAnchorDescriptor `json:"descriptor"`
}

// executorSessionOutput retains bounded raw bytes and independently observed
// EOF. PTY EIO becomes EOF only after this owner observes its original C terminal.
type executorSessionOutput struct {
	Sequence  uint64 `json:"sequence,omitempty"`
	Stdout    []byte `json:"stdout"`
	Stderr    []byte `json:"stderr"`
	StdoutEOF bool   `json:"stdout_eof"`
	StderrEOF bool   `json:"stderr_eof"`
}

// executorSessionFrame is a separate versioned protocol. Each concrete handler
// also checks exact action shape; decoding never grants a signal or wait.
type executorSessionFrame struct {
	Version        uint32                       `json:"version"`
	Key            executorSessionKey           `json:"key"`
	Action         string                       `json:"action"`
	Bootstrap      *anchorBootstrapPayload      `json:"bootstrap,omitempty"`
	GuardInput     *executorGuardInput          `json:"guard_input,omitempty"`
	Request        *executorGuardRequest        `json:"request,omitempty"`
	PID            int                          `json:"pid,omitempty"`
	FD             int                          `json:"fd,omitempty"`
	Handles        []executorSessionHandle      `json:"handles,omitempty"`
	Stdio          []CommandAnchorDescriptor    `json:"stdio,omitempty"`
	Exit           *isolation.CommandAnchorExit `json:"exit,omitempty"`
	Output         *executorSessionOutput       `json:"output,omitempty"`
	Input          []byte                       `json:"input,omitempty"`
	Rows           uint16                       `json:"rows,omitempty"`
	Columns        uint16                       `json:"columns,omitempty"`
	Signal         int                          `json:"signal,omitempty"`
	ForkAttempted  bool                         `json:"fork_attempted,omitempty"`
	Error          string                       `json:"error,omitempty"`
	TreeMember     *ExecutorTreeMemberIdentity  `json:"tree_member,omitempty"`
	OutputSequence uint64                       `json:"output_sequence,omitempty"`
	InputResult    *executorabi.InputResult     `json:"input_result,omitempty"`
}

// newExecutorSessionFrame produces only the immutable envelope for a control.
func newExecutorSessionFrame(key executorSessionKey, action string) executorSessionFrame {
	return executorSessionFrame{Version: executorSessionProtocolVersion(key.External), Key: key, Action: action}
}

// retainExecutorSessionFrame keeps bounded, session-bound observations before
// strict action predicates run. Recorded bytes never grant a gate or wait.
func retainExecutorSessionFrame(frame executorSessionFrame, key executorSessionKey, action string) json.RawMessage {
	if frame.Key != key || frame.Action != action || validateExecutorSessionFrame(frame) != nil {
		return nil
	}
	raw, err := json.Marshal(frame)
	if err != nil || len(raw) > maxWorkloadBootstrapBytes {
		return nil
	}
	return raw
}

// retainExecutorResizeFrame preserves the actual strict ACK only after its
// requested dimensions and original command envelope agree. It never rewrites
// the initial command spec or substitutes the planned ACK for received bytes.
func retainExecutorResizeFrame(request, reply executorSessionFrame) (json.RawMessage, error) {
	if request.Action != "resize" || request.Rows == 0 || request.Columns == 0 || request.Rows > 4096 || request.Columns > 4096 {
		return nil, errors.New("invalid resize diagnostic request")
	}
	wantRequest := newExecutorSessionFrame(request.Key, "resize")
	wantRequest.Rows, wantRequest.Columns = request.Rows, request.Columns
	if err := executorSessionExact(request, wantRequest); err != nil {
		return nil, err
	}
	want := newExecutorSessionFrame(request.Key, "ack")
	want.Rows, want.Columns = request.Rows, request.Columns
	if err := executorSessionExact(reply, want); err != nil {
		return nil, err
	}
	return json.Marshal(reply)
}

// validateExecutorSessionFrame checks bounded fields without granting optional
// fields to an action which does not accept them.
func validateExecutorSessionFrame(frame executorSessionFrame) error {
	if frame.Version != executorSessionProtocolVersion(frame.Key.External) || frame.Action == "" || len(frame.Action) > 32 || len(frame.Error) > 2048 || len(frame.Input) > executorInputLimit(frame.Key.External) || len(frame.Handles) > 3 || len(frame.Stdio) > 3 {
		return errors.New("executor session frame exceeds its contract")
	}
	if !frame.Key.External && (frame.OutputSequence != 0 || frame.InputResult != nil || frame.Output != nil && frame.Output.Sequence != 0) {
		return errors.New("legacy session cannot carry external stream state")
	}
	if err := frame.Key.validate(); err != nil {
		return err
	}
	if frame.Output != nil && len(frame.Output.Stdout)+len(frame.Output.Stderr) > executorOutputLimit(frame.Key.External) {
		return errors.New("executor session output exceeds bound")
	}
	if frame.TreeMember != nil && (frame.TreeMember.Version != 1 || frame.TreeMember.PID <= 1 || frame.TreeMember.Start == 0) {
		return errors.New("invalid command tree member identity")
	}
	if frame.Request != nil {
		return frame.Request.validate()
	}
	return nil
}

// writeExecutorSessionFrame performs one bounded canonical write. Partial
// writes remain unknown and must not be retried as an action.
func writeExecutorSessionFrame(writer io.Writer, frame executorSessionFrame) error {
	if err := validateExecutorSessionFrame(frame); err != nil {
		return err
	}
	raw, err := json.Marshal(frame)
	if err != nil || len(raw) == 0 || len(raw) > maxWorkloadBootstrapBytes {
		return errors.Join(errors.New("executor session frame size differs"), err)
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

// readExecutorSessionFrame consumes exactly one frame and rejects noncanonical
// or ambiguous JSON. A later live-owner check still precedes every side effect.
func readExecutorSessionFrame(reader io.Reader) (executorSessionFrame, error) {
	var frame executorSessionFrame
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return frame, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maxWorkloadBootstrapBytes {
		return frame, errors.New("invalid executor frame length")
	}
	raw := make([]byte, int(size))
	if _, err := io.ReadFull(reader, raw); err != nil {
		return frame, err
	}
	if err := strictjson.Decode(raw, &frame); err != nil {
		return frame, err
	}
	canonical, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(raw, canonical) {
		return frame, errors.Join(errors.New("noncanonical executor session frame"), err)
	}
	return frame, validateExecutorSessionFrame(frame)
}

// executorSessionExact requires every field, including omitted optional fields,
// to match the retained command state before an action is authorized.
func executorSessionExact(actual, expected executorSessionFrame) error {
	a, err := json.Marshal(actual)
	if err != nil {
		return err
	}
	b, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return errors.New("executor session action belongs elsewhere or is out of order")
	}
	return nil
}

// executorSessionOwner journals one real child and consumes ambiguous effects.
// It is used at both E→A and A→C; it cannot be reconstructed from a numeric PID.
type executorSessionOwner struct {
	stage           string
	unknown         bool
	reapAttempted   bool
	closeAttempted  bool
	cancelAttempted bool
	cancelDelivered bool
}

// advance changes state only after the corresponding concrete effect succeeds.
func (owner *executorSessionOwner) advance(from, to string) error {
	if owner.unknown || owner.stage != from {
		return errors.New("executor ownership transition refused")
	}
	owner.stage = to
	return nil
}

// cancel records the one delivery attempt before calling the original-pidfd
// operation; even an ambiguous failure never permits a duplicate signal.
func (owner *executorSessionOwner) cancel(signal func() error) error {
	if owner.unknown || owner.stage != "running" || owner.cancelAttempted {
		return errors.New("executor cancel is not available")
	}
	owner.cancelAttempted = true
	if err := signal(); err != nil {
		owner.unknown = true
		return err
	}
	owner.cancelDelivered = true
	return nil
}

// reap consumes the only destructive wait, including failure or mismatch.
func (owner *executorSessionOwner) reap(wait func() error) error {
	if owner.unknown || owner.stage != "terminal" || owner.reapAttempted {
		return errors.New("executor final wait refused")
	}
	owner.reapAttempted = true
	if err := wait(); err != nil {
		owner.unknown = true
		return err
	}
	owner.stage = "reaped"
	return nil
}

// close consumes a known original descriptor exactly once after its final wait.
func (owner *executorSessionOwner) close(closeOriginal func() error) error {
	if owner.unknown || owner.stage != "reaped" || owner.closeAttempted {
		return errors.New("executor original close refused")
	}
	owner.closeAttempted = true
	if err := closeOriginal(); err != nil {
		owner.unknown = true
		return err
	}
	owner.stage = "closed"
	return nil
}

// executorSessionProtocolVersion keeps the old fixed role canonical envelope
// unchanged; only complete externally bound guard input can select v3.
func executorSessionProtocolVersion(external bool) uint32 {
	if external {
		return executorExternalSessionVersion
	}
	return executorSessionVersion
}

// executorSessionCommandLimit makes the new actor lifetime bound explicit while
// preserving the previously verified two-command private probe.
func executorSessionCommandLimit(external bool) uint32 {
	if external {
		return executorExternalSessionCommands
	}
	return executorSessionCommands
}

// executorInputLimit keeps old single-byte probe bounds and gives real external
// input a bounded transfer window with explicit actual partial-write results.
func executorInputLimit(external bool) int {
	if external {
		return executorabi.MaxDataBytes
	}
	return executorSessionInputLimit
}

// executorOutputLimit bounds retained unacknowledged bytes, not total output.
func executorOutputLimit(external bool) int {
	if external {
		return executorabi.MaxDataBytes
	}
	return executorSessionOutputLimit
}
