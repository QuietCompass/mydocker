// Package main is an external, trusted-workload reference fixture, not a runtime entry point.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

const protocolVersion = 2
const maxRequestBytes = 64 << 10
const maxInputBytes = 16 << 10
const maxInputQueue = 16
const outputChunkBytes = 4096

// binding prevents a client from applying an old command handle to another live executor.
type binding struct {
	SandboxID   string `json:"sandbox_id"`
	AttemptID   string `json:"attempt_id"`
	Incarnation string `json:"incarnation"`
}

// environmentEntry is structured input; the fixture never inherits its own environment.
type environmentEntry struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// config fixes trusted host paths and lifetime budgets before the listener is opened.
type config struct {
	SchemaVersion        int                `json:"schema_version"`
	SandboxID            string             `json:"sandbox_id"`
	AttemptID            string             `json:"attempt_id"`
	Token                string             `json:"token"`
	ListenAddress        string             `json:"listen_address,omitempty"`
	SpoolRoot            string             `json:"spool_root"`
	SpoolLimitBytes      int64              `json:"spool_limit_bytes"`
	MaxCommands          int                `json:"max_commands"`
	MaxActive            int                `json:"max_active"`
	MaxMutations         int                `json:"max_mutations"`
	BaseEnvironment      []environmentEntry `json:"base_environment"`
	MaxCommandDeadlineMS int                `json:"max_command_deadline_ms,omitempty"`
	DrainTimeoutMS       int                `json:"drain_timeout_ms"`
}

// validate rejects unsafe shapes and unreasonable allocations, without claiming path isolation.
func (c config) validate() error {
	if c.SchemaVersion != protocolVersion || !validID(c.SandboxID) || !validID(c.AttemptID) {
		return errors.New("invalid config version or owner")
	}
	if len(c.Token) < 32 || len(c.Token) > 256 || strings.ContainsAny(c.Token, "\r\n\x00") {
		return errors.New("token must contain 32 through 256 non-control bytes")
	}
	if !cleanAbsolute(c.SpoolRoot) || c.SpoolRoot == "/" {
		return errors.New("spool_root must be a fresh clean absolute directory")
	}
	if c.SpoolLimitBytes < 1024 || c.SpoolLimitBytes > 64<<20 || c.MaxCommands < 1 || c.MaxCommands > 256 || c.MaxMutations < 4 || c.MaxMutations > 4096 {
		return errors.New("invalid lifetime budgets")
	}
	if c.MaxActive < 1 || c.MaxActive > 16 || c.MaxActive > c.MaxCommands {
		return errors.New("max_active must be between 1 and the smaller of 16 and max_commands")
	}
	if c.MaxCommandDeadlineMS < 0 || c.MaxCommandDeadlineMS > 3600000 {
		return errors.New("max_command_deadline_ms must be between 0 and 3600000")
	}
	if c.DrainTimeoutMS < 10 || c.DrainTimeoutMS > 10000 {
		return errors.New("drain_timeout_ms must be between 10 and 10000")
	}
	return validateEnvironment(c.BaseEnvironment)
}

// startSpec describes one trusted direct child; PTY and background do not confer descendant isolation.
type startSpec struct {
	DeadlineMS       *int               `json:"deadline_ms,omitempty"`
	Argv             []string           `json:"argv"`
	WorkingDirectory string             `json:"working_directory"`
	EnvironmentSet   []environmentEntry `json:"env_set"`
	EnvironmentUnset []string           `json:"env_unset"`
	OutputLimitBytes int64              `json:"output_limit_bytes"`
	IOMode           string             `json:"io_mode"`
	Background       bool               `json:"background"`
	Rows             uint16             `json:"rows,omitempty"`
	Columns          uint16             `json:"columns,omitempty"`
}

// validate checks explicit argv, cwd and output bounds before consuming a command identity.
func (s startSpec) validate(c config) error {
	if s.DeadlineMS != nil && (*s.DeadlineMS < 1 || *s.DeadlineMS > c.MaxCommandDeadlineMS) {
		return errors.New("deadline_ms exceeds the enabled command policy or is less than one")
	}
	if s.IOMode != "pipe" && s.IOMode != "pty" {
		return errors.New("io_mode must explicitly select pipe or pty")
	}
	if s.IOMode == "pipe" && (s.Rows != 0 || s.Columns != 0) || s.IOMode == "pty" && !validWindow(s.Rows, s.Columns) {
		return errors.New("only PTY mode requires rows and columns between 1 and 4096")
	}
	if len(s.Argv) == 0 || len(s.Argv) > 128 || !cleanAbsolute(s.Argv[0]) || !cleanAbsolute(s.WorkingDirectory) {
		return errors.New("argv[0] and cwd must be clean absolute paths; argv must have 1 through 128 entries")
	}
	for _, arg := range s.Argv {
		if strings.ContainsRune(arg, 0) {
			return errors.New("argv contains NUL")
		}
	}
	if err := validateEnvironment(s.EnvironmentSet); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, entry := range s.EnvironmentSet {
		seen[entry.Name] = true
	}
	if len(s.EnvironmentUnset) > 128 {
		return errors.New("too many unset environment names")
	}
	for _, name := range s.EnvironmentUnset {
		if !validEnvironmentName(name) || seen[name] {
			return errors.New("duplicate or invalid unset name, or name both set and unset")
		}
		seen[name] = true
	}
	if s.OutputLimitBytes < 512 || s.OutputLimitBytes > c.SpoolLimitBytes {
		return errors.New("command output limit must be between 512 and the executor spool limit")
	}
	return nil
}

// request uses a global mutation sequence; reads use sequence zero and never consume replay capacity.
type request struct {
	SchemaVersion int        `json:"schema_version"`
	Owner         binding    `json:"owner"`
	Action        string     `json:"action"`
	Sequence      uint64     `json:"sequence"`
	CommandID     string     `json:"command_id,omitempty"`
	Start         *startSpec `json:"start,omitempty"`
	Data          []byte     `json:"data,omitempty"`
	After         uint64     `json:"after,omitempty"`
	Limit         int        `json:"limit,omitempty"`
	WaitMS        int        `json:"wait_ms,omitempty"`
	Rows          uint16     `json:"rows,omitempty"`
	Columns       uint16     `json:"columns,omitempty"`
	Signal        int        `json:"signal,omitempty"`
}

// mutation identifies the only actions that may change executor or child state.
func (r request) mutation() bool {
	return r.Action == "start" || r.Action == "write_stdin" || r.Action == "close_stdin" || r.Action == "clean" || r.Action == "resize_pty" || r.Action == "signal" || r.Action == "cancel"
}

// validate rejects extra action fields rather than silently discarding caller intent.
func (r request) validate(c config) error {
	if r.SchemaVersion != protocolVersion || !validID(r.Owner.SandboxID) || !validID(r.Owner.AttemptID) || !validID(r.Owner.Incarnation) {
		return errors.New("invalid version or owner")
	}
	if r.Action != "list" && !validID(r.CommandID) || r.Action == "list" && r.CommandID != "" {
		return errors.New("invalid command selector")
	}
	if r.mutation() != (r.Sequence > 0) {
		return errors.New("mutations require a sequence; reads require zero")
	}
	if (r.Action == "start") != (r.Start != nil) {
		return errors.New("start payload is required only for start")
	}
	if r.Action != "write_stdin" && len(r.Data) != 0 || r.Action == "write_stdin" && (len(r.Data) == 0 || len(r.Data) > maxInputBytes) {
		return errors.New("stdin data must contain 1 through 16384 bytes")
	}
	if r.Action != "attach" && (r.After != 0 || r.Limit != 0) || r.Action == "attach" && (r.Limit < 1 || r.Limit > 64) {
		return errors.New("attach requires limit 1 through 64; other actions reject cursors")
	}
	if r.Action != "wait" && r.WaitMS != 0 || r.WaitMS < 0 || r.WaitMS > 10000 {
		return errors.New("wait_ms is bounded to 10000 and applies only to wait")
	}
	if r.Action != "resize_pty" && (r.Rows != 0 || r.Columns != 0) || r.Action == "resize_pty" && !validWindow(r.Rows, r.Columns) {
		return errors.New("only resize_pty requires rows and columns between 1 and 4096")
	}
	if r.Action != "signal" && r.Signal != 0 || r.Action == "signal" && r.Signal != 1 && r.Signal != 2 && r.Signal != 15 {
		return errors.New("signal accepts only SIGHUP, SIGINT or SIGTERM; cancel separately requests direct-child SIGKILL")
	}
	switch r.Action {
	case "start":
		return r.Start.validate(c)
	case "write_stdin", "close_stdin", "clean", "list", "wait", "attach", "resize_pty", "signal", "cancel":
		return nil
	default:
		return errors.New("unsupported action")
	}
}

// validWindow bounds terminal geometry without treating a successful resize as child acknowledgement.
func validWindow(rows, columns uint16) bool {
	return rows > 0 && rows <= 4096 && columns > 0 && columns <= 4096
}

// streamCounts distinguishes bytes observed from those retained, including explicit dropped output.
type streamCounts struct {
	Sequence      uint64 `json:"sequence"`
	ObservedBytes uint64 `json:"observed_bytes"`
	RetainedBytes uint64 `json:"retained_bytes"`
	DroppedBytes  uint64 `json:"dropped_bytes"`
	EOF           bool   `json:"eof"`
}

// commandSnapshot is an incarnation-local fact, never a durable process-recovery authority.
type commandSnapshot struct {
	DeadlineMS        int          `json:"deadline_ms,omitempty"`
	DeadlineState     string       `json:"deadline_state,omitempty"`
	DeadlineError     string       `json:"deadline_error,omitempty"`
	CommandID         string       `json:"command_id"`
	State             string       `json:"state"`
	ExitCode          *int         `json:"exit_code,omitempty"`
	Signal            int          `json:"signal,omitempty"`
	Error             string       `json:"error,omitempty"`
	Stdout            streamCounts `json:"stdout"`
	Stderr            streamCounts `json:"stderr"`
	PTY               streamCounts `json:"pty"`
	IOMode            string       `json:"io_mode"`
	Background        bool         `json:"background"`
	Rows              uint16       `json:"rows,omitempty"`
	Columns           uint16       `json:"columns,omitempty"`
	FinalCursor       uint64       `json:"final_cursor"`
	ObservedCursor    uint64       `json:"observed_cursor"`
	SpoolBytes        int64        `json:"spool_bytes"`
	Truncated         bool         `json:"truncated"`
	OutputComplete    bool         `json:"output_complete"`
	OutputError       string       `json:"output_error,omitempty"`
	RawSHA256         string       `json:"raw_sha256,omitempty"`
	InputQueuedBytes  uint64       `json:"input_queued_bytes"`
	InputWrittenBytes uint64       `json:"input_written_bytes"`
	InputLostBytes    uint64       `json:"input_lost_bytes"`
	InputClosed       bool         `json:"input_closed"`
	InputError        string       `json:"input_error,omitempty"`
	CleanupSequence   uint64       `json:"cleanup_sequence,omitempty"`
	CleanupError      string       `json:"cleanup_error,omitempty"`
	CancelSequence    uint64       `json:"cancel_sequence,omitempty"`
	CancelDelivered   bool         `json:"cancel_delivered"`
	CancelError       string       `json:"cancel_error,omitempty"`
}

// frame retains byte-exact payload and checksum with per-stream and observed cross-stream ordering.
type frame struct {
	Owner     binding `json:"owner"`
	CommandID string  `json:"command_id"`
	Cursor    uint64  `json:"cursor"`
	Stream    string  `json:"stream"`
	Sequence  uint64  `json:"sequence"`
	Data      []byte  `json:"data"`
	SHA256    string  `json:"sha256"`
}

// response is bounded and safe to replay byte-for-byte, including rejected admitted mutations.
type response struct {
	SchemaVersion int               `json:"schema_version"`
	Owner         binding           `json:"owner"`
	Sequence      uint64            `json:"sequence"`
	Code          string            `json:"code"`
	Message       string            `json:"message,omitempty"`
	Command       *commandSnapshot  `json:"command,omitempty"`
	Commands      []commandSnapshot `json:"commands,omitempty"`
	Frames        []frame           `json:"frames,omitempty"`
	NextCursor    uint64            `json:"next_cursor,omitempty"`
	HasMore       bool              `json:"has_more"`
	Satisfied     bool              `json:"satisfied"`
}

// validID keeps identities bounded and usable as one private path component.
func validID(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if c < 'a' || c > 'z' {
			if c < '0' || c > '9' {
				if c != '-' && c != '_' {
					return false
				}
			}
		}
	}
	return true
}

// cleanAbsolute validates path syntax only; commands remain trusted and unsandboxed in this fixture.
func cleanAbsolute(value string) bool {
	return filepath.IsAbs(value) && filepath.Clean(value) == value && !strings.ContainsRune(value, 0)
}

// validEnvironmentName rejects exec-inexpressible environment keys without consulting the host.
func validEnvironmentName(name string) bool {
	return name != "" && !strings.ContainsAny(name, "=\x00")
}

// validateEnvironment bounds explicit variables and rejects duplicate names.
func validateEnvironment(entries []environmentEntry) error {
	if len(entries) > 128 {
		return errors.New("too many environment entries")
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if !validEnvironmentName(entry.Name) || strings.ContainsRune(entry.Value, 0) || seen[entry.Name] {
			return errors.New("invalid or duplicate environment entry")
		}
		seen[entry.Name] = true
	}
	return nil
}

// commandEnvironment applies explicit removals and replacements to a fixed baseline, never os.Environ.
func commandEnvironment(base []environmentEntry, spec startSpec) []string {
	values := map[string]string{}
	for _, entry := range base {
		values[entry.Name] = entry.Value
	}
	for _, name := range spec.EnvironmentUnset {
		delete(values, name)
	}
	for _, entry := range spec.EnvironmentSet {
		values[entry.Name] = entry.Value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]string, 0, len(keys))
	for _, key := range keys {
		result = append(result, key+"="+values[key])
	}
	return result
}

// randomIncarnation creates a fresh process-lifetime identity; previous identities are never resumed.
func randomIncarnation() (string, error) {
	var data [24]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(data[:]), nil
}

// fingerprint hashes the canonical parsed request, including owner and mutation sequence.
func fingerprint(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(fmt.Sprintf("fixture internal JSON type is not encodable: %v", err))
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
