// Package executorabi defines the bounded inherited-pipe contract shared by an
// approved external Executor and its original runtime supervisor. Wire values
// are observations or requests; they never replace retained kernel authorities.
package executorabi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	// Version identifies the first public external-parent birth wire contract.
	Version = "executor-birth-v1"
	// MaxPayloadBytes bounds opaque canonical runtime input without interpreting it.
	MaxPayloadBytes = 1 << 20
	// MaxFrameBytes includes base64 expansion and the bounded command envelope.
	MaxFrameBytes = 2 << 20
	// MaxDataBytes bounds one input or output transfer; spool policy belongs to E.
	MaxDataBytes = 16 << 10
)

// Binding joins a live external E to the exact root-generated bootstrap bytes.
// Neither value can reopen a process or authorize an unrelated incarnation.
type Binding struct {
	Session         string `json:"session"`
	BootstrapSHA256 string `json:"bootstrap_sha256"`
}

// Scope is supplied only by the original root endpoint's hello, from its
// already validated runtime config. It is application routing data, not a
// request to create or reopen a Sandbox or Attempt.
type Scope struct {
	SandboxID string `json:"sandbox_id"`
	AttemptID string `json:"attempt_id"`
}

// Validate accepts the bounded canonical identifiers used by both endpoints;
// knowing these identifiers does not grant any original-object authority.
func (scope Scope) Validate() error {
	for _, value := range []string{scope.SandboxID, scope.AttemptID} {
		if len(value) == 0 || len(value) > 64 {
			return errors.New("invalid executor application scope")
		}
		for _, character := range value {
			if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' || character == '_') {
				return errors.New("invalid executor application scope")
			}
		}
	}
	return nil
}

// Validate checks canonical digests before an endpoint accepts the binding.
func (binding Binding) Validate() error {
	if !ValidDigest(binding.Session) || !ValidDigest(binding.BootstrapSHA256) {
		return errors.New("invalid executor ABI binding")
	}
	return nil
}

// Environment is a complete explicit environment entry, never an ambient merge.
type Environment struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Command carries application command intent, separate from the approved E
// launch. Root validates it before creating an opaque command birth payload.
type Command struct {
	Argv             []string      `json:"argv"`
	Environment      []Environment `json:"environment"`
	WorkingDirectory string        `json:"working_directory"`
	IOMode           string        `json:"io_mode"`
	Rows             uint16        `json:"rows"`
	Columns          uint16        `json:"columns"`
}

// Validate accepts bounded structured arguments, sorted unique environment and
// clean absolute paths. It does not resolve a file or grant execution authority.
func (command Command) Validate() error {
	if len(command.Argv) == 0 || len(command.Argv) > 128 || !absolute(command.Argv[0]) || !absolute(command.WorkingDirectory) || len(command.Environment) > 128 || command.Environment == nil {
		return errors.New("invalid executor command shape")
	}
	size := len(command.WorkingDirectory)
	for _, arg := range command.Argv {
		if !text(arg, 16<<10) {
			return errors.New("invalid executor command argument")
		}
		size += len(arg)
	}
	previous := ""
	for _, entry := range command.Environment {
		if !environmentName(entry.Name) || entry.Name <= previous || !text(entry.Value, 16<<10) {
			return errors.New("invalid executor command environment")
		}
		previous = entry.Name
		size += len(entry.Name) + len(entry.Value) + 1
	}
	if size > 64<<10 {
		return errors.New("executor command exceeds aggregate bound")
	}
	if command.IOMode == "pipe" && command.Rows == 0 && command.Columns == 0 {
		return nil
	}
	if command.IOMode == "pty" && command.Rows > 0 && command.Rows <= 4096 && command.Columns > 0 && command.Columns <= 4096 {
		return nil
	}
	return errors.New("executor command requires explicit pipe or bounded PTY")
}

// Clone detaches mutable request data before another goroutine can change it.
func (command Command) Clone() Command {
	command.Argv = append([]string(nil), command.Argv...)
	if command.Environment != nil {
		command.Environment = append([]Environment{}, command.Environment...)
	}
	return command
}

// Env returns a fresh complete exec environment after validating its order.
func (command Command) Env() ([]string, error) {
	if err := command.Validate(); err != nil {
		return nil, err
	}
	result := make([]string, len(command.Environment))
	for i, entry := range command.Environment {
		result[i] = entry.Name + "=" + entry.Value
	}
	return result, nil
}

// Payload contains root-generated canonical bytes. E verifies their digest and
// seals them unchanged, without importing or decoding internal runtime schemas.
type Payload struct {
	Bytes  []byte `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Validate verifies size and exact contents, without asserting their authority.
func (payload Payload) Validate() error {
	if len(payload.Bytes) == 0 || len(payload.Bytes) > MaxPayloadBytes || !ValidDigest(payload.SHA256) || Digest(payload.Bytes) != payload.SHA256 {
		return errors.New("executor opaque payload differs")
	}
	return nil
}

// Descriptor describes an offered FD's observed inode; the recipient must copy
// it through the original parent's pidfd and independently compare these fields.
type Descriptor struct {
	Number int    `json:"number"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

// Handle identifies one original parent control end until the exact copy ACK.
type Handle struct {
	Purpose    string     `json:"purpose"`
	FD         int        `json:"fd"`
	Descriptor Descriptor `json:"descriptor"`
}

// Offer reports A's actual clone-time PIDFD and its three original private pipes.
// Numeric slots alone grant no signal, trace, close, or wait authority.
type Offer struct {
	PID           int          `json:"pid"`
	PIDFD         int          `json:"pidfd"`
	Stdio         []Descriptor `json:"stdio"`
	Handles       []Handle     `json:"handles"`
	ForkAttempted bool         `json:"fork_attempted"`
}

// Terminal is a retained kernel waitid observation, not an approval to reap.
type Terminal struct {
	PID    int    `json:"pid"`
	UID    uint32 `json:"uid"`
	Code   int32  `json:"code"`
	Status int32  `json:"status"`
}

// Member binds an adopted child request to its original process start ticks.
type Member struct {
	PID   int    `json:"pid"`
	Start uint64 `json:"start"`
}

// Output transfers one bounded ordered delta; EOF remains independently observed.
// A producer must retain the delta until the exact sequence is acknowledged.
type Output struct {
	Sequence  uint64    `json:"sequence"`
	Stdout    []byte    `json:"stdout"`
	Stderr    []byte    `json:"stderr"`
	StdoutEOF bool      `json:"stdout_eof"`
	StderrEOF bool      `json:"stderr_eof"`
	Terminal  *Terminal `json:"terminal,omitempty"`
	Closed    bool      `json:"closed"`
}

// InputResult reports only bytes actually written by the original stream owner.
// A closed stream may retain an unwritten suffix; acceptance is not delivery.
type InputResult struct {
	Written uint32 `json:"written"`
	Closed  bool   `json:"closed"`
}

// CancelResult distinguishes a delivered original-domain signal from a cancel
// request that raced an already observed natural terminal state.
type CancelResult struct {
	Delivered bool `json:"delivered"`
}

// Frame has a fixed envelope and action-specific data. Sequence belongs to the
// application RPC; command nonce/digest bind nested root-to-E parent operations.
type Frame struct {
	ABI           string        `json:"abi"`
	Binding       Binding       `json:"binding"`
	Sequence      uint64        `json:"sequence"`
	CommandID     uint64        `json:"command_id"`
	Nonce         string        `json:"nonce"`
	Digest        string        `json:"digest"`
	Action        string        `json:"action"`
	Scope         *Scope        `json:"scope,omitempty"`
	Command       *Command      `json:"command,omitempty"`
	Payload       *Payload      `json:"payload,omitempty"`
	Offer         *Offer        `json:"offer,omitempty"`
	Terminal      *Terminal     `json:"terminal,omitempty"`
	Member        *Member       `json:"member,omitempty"`
	Output        *Output       `json:"output,omitempty"`
	Input         *InputResult  `json:"input,omitempty"`
	Cancel        *CancelResult `json:"cancel,omitempty"`
	Data          []byte        `json:"data,omitempty"`
	Rows          uint16        `json:"rows,omitempty"`
	Columns       uint16        `json:"columns,omitempty"`
	ForkAttempted bool          `json:"fork_attempted,omitempty"`
	Error         string        `json:"error,omitempty"`
}

// NewFrame creates only the immutable envelope; callers add the action's data.
func NewFrame(binding Binding, sequence, command uint64, action string) Frame {
	return Frame{ABI: Version, Binding: binding, Sequence: sequence, CommandID: command, Action: action}
}

// Validate checks the complete tagged union before writing or acting. Exact
// session, operation ordering and original-process checks remain endpoint duties.
func (frame Frame) Validate() error {
	if frame.ABI != Version || frame.Binding.Validate() != nil || frame.Sequence == 0 || frame.CommandID > 1<<20 {
		return errors.New("invalid executor ABI envelope")
	}
	if frame.Nonce != "" && !ValidDigest(frame.Nonce) || frame.Digest != "" && !ValidDigest(frame.Digest) {
		return errors.New("invalid executor command binding")
	}
	if (frame.Nonce == "") != (frame.Digest == "") {
		return errors.New("incomplete executor command binding")
	}
	switch frame.Action {
	case "hello", "ready", "freeze", "finish", "application-ready":
		if frame.CommandID != 0 || frame.Nonce != "" {
			return errors.New("session action has command authority")
		}
	case "start", "input", "input-result", "resize", "resize-result", "close-stdin", "cancel", "cancel-result", "poll", "output", "output-ack":
		if frame.CommandID == 0 || frame.Nonce != "" {
			return errors.New("application action has wrong command scope")
		}
	case "birth", "offer", "copy-ack", "bootstrap", "wait-handoff", "observe", "running", "terminal", "reap", "closed", "tree-observe", "tree-reap", "tree-terminal", "tree-reaped":
		if frame.CommandID == 0 || frame.Nonce == "" {
			return errors.New("parent action lacks complete command authority")
		}
	}
	allowed := map[string]bool{}
	switch frame.Action {
	case "hello":
		allowed["scope"] = true
		if frame.Scope == nil || frame.Scope.Validate() != nil {
			return errors.New("hello lacks original runtime scope")
		}
	case "ready", "freeze", "finish", "ack", "copy-ack", "bootstrap", "wait-handoff", "observe", "running", "close-stdin", "cancel", "poll", "output-ack":
	case "start":
		allowed["command"] = true
		if frame.Command == nil || frame.CommandID == 0 {
			return errors.New("start lacks command")
		}
	case "birth":
		allowed["payload"] = true
		if frame.Payload == nil || frame.CommandID == 0 || frame.Nonce == "" || frame.Digest != frame.Payload.SHA256 {
			return errors.New("birth lacks exact opaque binding")
		}
	case "offer":
		allowed["offer"] = true
		if frame.Offer == nil {
			return errors.New("offer lacks originals")
		}
	case "terminal", "reap", "closed":
		allowed["terminal"] = true
		if frame.Terminal == nil {
			return errors.New("terminal operation lacks observation")
		}
	case "tree-observe":
		allowed["member"] = true
		if frame.Member == nil {
			return errors.New("tree operation lacks original")
		}
	case "tree-reap", "tree-terminal", "tree-reaped":
		allowed["member"], allowed["terminal"] = true, true
		if frame.Member == nil || frame.Terminal == nil {
			return errors.New("tree wait lacks retained original")
		}
	case "input":
		allowed["data"] = true
		if len(frame.Data) == 0 {
			return errors.New("empty input mutation")
		}
	case "input-result":
		allowed["input"] = true
		if frame.Input == nil || frame.Input.Written > MaxDataBytes {
			return errors.New("invalid input observation")
		}
	case "cancel-result":
		allowed["cancel"] = true
		if frame.Cancel == nil {
			return errors.New("missing cancellation delivery observation")
		}
	case "resize":
		allowed["size"] = true
		if frame.Rows == 0 || frame.Columns == 0 || frame.Rows > 4096 || frame.Columns > 4096 {
			return errors.New("invalid terminal size")
		}
	case "resize-result":
		allowed["size"] = true
		if frame.Rows == 0 || frame.Columns == 0 || frame.Rows > 4096 || frame.Columns > 4096 {
			return errors.New("invalid terminal readback")
		}
	case "output":
		allowed["output"] = true
		if frame.Output == nil {
			return errors.New("output lacks observed delta")
		}
	case "application-ready":
		allowed["data"] = true
		if len(frame.Data) == 0 {
			return errors.New("application readiness is empty")
		}
	case "unknown":
		allowed["error"], allowed["fork"] = true, true
		if frame.Error == "" {
			return errors.New("unknown lacks diagnostic")
		}
	default:
		return errors.New("unknown executor ABI action")
	}
	fields := map[string]bool{"scope": frame.Scope != nil, "command": frame.Command != nil, "payload": frame.Payload != nil, "offer": frame.Offer != nil, "terminal": frame.Terminal != nil, "member": frame.Member != nil, "output": frame.Output != nil, "input": frame.Input != nil, "cancel": frame.Cancel != nil, "data": len(frame.Data) > 0, "size": frame.Rows != 0 || frame.Columns != 0, "fork": frame.ForkAttempted, "error": frame.Error != ""}
	for field, present := range fields {
		if present && !allowed[field] {
			return errors.New("unexpected executor ABI action field")
		}
	}
	if frame.Command != nil {
		if err := frame.Command.Validate(); err != nil {
			return err
		}
	}
	if frame.Payload != nil {
		if err := frame.Payload.Validate(); err != nil {
			return err
		}
	}
	if frame.Offer != nil {
		if err := frame.Offer.validate(); err != nil {
			return err
		}
	}
	if frame.Terminal != nil {
		t := frame.Terminal
		if t.PID <= 1 || t.UID == 0 || !(t.Code == 1 && t.Status >= 0 && t.Status <= 255 || (t.Code == 2 || t.Code == 3) && t.Status > 0 && t.Status <= 64) {
			return errors.New("invalid terminal observation")
		}
	}
	if frame.Member != nil && (frame.Member.PID <= 1 || frame.Member.Start == 0) {
		return errors.New("invalid adopted child identity")
	}
	if frame.Output != nil {
		if frame.Output.Sequence == 0 || len(frame.Output.Stdout)+len(frame.Output.Stderr) > MaxDataBytes {
			return errors.New("invalid output delta")
		}
		if frame.Output.Terminal != nil {
			t := *frame.Output.Terminal
			if t.PID <= 1 || t.UID == 0 || !(t.Code == 1 && t.Status >= 0 && t.Status <= 255 || (t.Code == 2 || t.Code == 3) && t.Status > 0 && t.Status <= 64) {
				return errors.New("invalid output terminal observation")
			}
		}
		if frame.Output.Closed && (frame.Output.Terminal == nil || !frame.Output.StdoutEOF || !frame.Output.StderrEOF) {
			return errors.New("output closure lacks independent terminal and EOF")
		}
	}
	if len(frame.Data) > MaxDataBytes || !text(frame.Error, 2048) {
		return errors.New("executor ABI transfer exceeds bound")
	}
	return nil
}

// validate rejects duplicate pipe objects/slots before root performs its own
// live pidfd_getfd checks; it never opens an offered numeric descriptor.
func (offer Offer) validate() error {
	if offer.PID <= 1 || offer.PIDFD < 3 || !offer.ForkAttempted || len(offer.Stdio) != 3 || len(offer.Handles) != 3 {
		return errors.New("incomplete executor birth offer")
	}
	objects := map[[2]uint64]bool{}
	slots := map[int]bool{offer.PIDFD: true}
	for index, d := range offer.Stdio {
		key := [2]uint64{d.Device, d.Inode}
		if d.Number != index || d.Inode == 0 || d.Mode&0170000 != 0010000 || objects[key] {
			return errors.New("invalid offered stdio original")
		}
		objects[key] = true
	}
	for index, h := range offer.Handles {
		d := h.Descriptor
		want := offer.Stdio[index]
		if h.Purpose != []string{"control", "observations", "diagnostic"}[index] || h.FD < 3 || slots[h.FD] || d != want {
			return errors.New("invalid offered control original")
		}
		slots[h.FD] = true
	}
	return nil
}

// Digest returns lower-case SHA-256 evidence for the supplied bytes.
func Digest(raw []byte) string { value := sha256.Sum256(raw); return hex.EncodeToString(value[:]) }

// ValidDigest accepts only the canonical wire representation of SHA-256.
func ValidDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// absolute rejects path normalization, NUL and implicit working directories.
func absolute(value string) bool {
	return text(value, 4096) && strings.HasPrefix(value, "/") && path.Clean(value) == value
}

// text preserves exact valid UTF-8 and forbids C-string truncation at NUL.
func text(value string, limit int) bool {
	return len(value) <= limit && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

// environmentName restricts names to the portable explicit environment grammar.
func environmentName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i, r := range value {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
