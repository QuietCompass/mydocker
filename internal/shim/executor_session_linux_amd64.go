//go:build linux && amd64

package shim

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// ExecutorCommandEvidence preserves both original parent edges and independent
// cancellation, terminal, drain and Close outcomes for one fixed childless C.
type ExecutorCommandEvidence struct {
	Command               uint32                         `json:"command"`
	Nonce                 string                         `json:"nonce"`
	InputSHA256           string                         `json:"input_sha256"`
	Spec                  ExecutorCommandSpec            `json:"spec"`
	Guard                 ExecutorProcessEvidence        `json:"guard"`
	Child                 ExecutorProcessEvidence        `json:"child"`
	GuardReady            bool                           `json:"guard_ready"`
	ControlCopies         int                            `json:"control_copies"`
	ControlCopiesClosed   int                            `json:"control_copies_closed"`
	ControlEOFObserved    bool                           `json:"control_eof_observed"`
	DiagnosticEOFObserved bool                           `json:"diagnostic_eof_observed"`
	Diagnostic            string                         `json:"diagnostic_raw"`
	CancelAttempted       bool                           `json:"cancel_attempted"`
	CancelDelivered       bool                           `json:"cancel_delivered"`
	TerminalFrame         json.RawMessage                `json:"terminal_frame,omitempty"`
	FailureFrame          json.RawMessage                `json:"failure_frame,omitempty"`
	GuardTerminalFrame    json.RawMessage                `json:"guard_terminal_frame,omitempty"`
	CommandClosedFrame    json.RawMessage                `json:"command_closed_frame,omitempty"`
	GuardClosedFrame      json.RawMessage                `json:"guard_closed_frame,omitempty"`
	LastResizeFrame       json.RawMessage                `json:"last_resize_frame,omitempty"`
	FailureDiagnostic     *fixedCommandPipeDiagnostic    `json:"failure_diagnostic,omitempty"`
	Exit                  isolation.CommandAnchorExit    `json:"exit"`
	Output                executorSessionOutput          `json:"output"`
	CommandClosed         bool                           `json:"command_closed"`
	GuardClosed           bool                           `json:"guard_closed"`
	Unknown               bool                           `json:"unknown"`
	Error                 string                         `json:"error,omitempty"`
	Tree                  *ExecutorCommandTreeEvidence   `json:"tree,omitempty"`
	PassiveOutput         *ExecutorPassiveOutputEvidence `json:"passive_output,omitempty"`
	LostControlPrefix     []byte                         `json:"lost_control_prefix,omitempty"`
}

// ExecutorSessionEvidence is diagnostic only. A successful fixed session is
// not arbitrary process-tree closure, a durable handle or quota-release proof.
type ExecutorSessionEvidence struct {
	SchemaVersion           uint32                               `json:"schema_version"`
	Nonce                   string                               `json:"nonce"`
	ReadyFrame              json.RawMessage                      `json:"ready_frame,omitempty"`
	ApplicationReadyFrame   json.RawMessage                      `json:"application_ready_frame,omitempty"`
	FailureFrame            json.RawMessage                      `json:"failure_frame,omitempty"`
	FailureDiagnostic       *fixedCommandPipeDiagnostic          `json:"failure_diagnostic,omitempty"`
	Exit                    isolation.CommandAnchorExit          `json:"exit"`
	Executor                CommandAnchorBirthEvidence           `json:"executor"`
	AdmissionFrozen         bool                                 `json:"admission_frozen"`
	AdmissionFreezeFrame    json.RawMessage                      `json:"admission_freeze_frame,omitempty"`
	Commands                []ExecutorCommandEvidence            `json:"commands"`
	Closed                  bool                                 `json:"closed"`
	ProgramClosed           bool                                 `json:"program_closed"`
	ControlEOFObserved      bool                                 `json:"control_eof_observed"`
	DiagnosticEOFObserved   bool                                 `json:"diagnostic_eof_observed"`
	Diagnostic              string                               `json:"diagnostic_raw"`
	TerminalView            *isolation.RootfsViewEvidence        `json:"terminal_view,omitempty"`
	TerminalOriginalsClosed bool                                 `json:"terminal_originals_closed"`
	Unknown                 bool                                 `json:"unknown"`
	Error                   string                               `json:"error,omitempty"`
	ClosedReferenceDomain   bool                                 `json:"closed_reference_domain"`
	Termination             *ExecutorExternalTerminationEvidence `json:"termination,omitempty"`
}

// ExecutorSession is the live root PID1 controller for a persistent E and two
// fixed command guards. Its mutex serializes original ownership transitions;
// actual commands execute concurrently after their separate final gates.
type ExecutorSession struct {
	mu           sync.Mutex
	ctx          context.Context
	deadline     time.Time
	anchor       *CommandAnchorBirth
	program      executorSessionProgram
	terminal     *executorSessionTerminal
	key          executorSessionKey
	commands     map[uint32]*ExecutorSessionCommand
	evidence     ExecutorSessionEvidence
	external     *externalExecutorController
	termination  *executorExternalTermination
	startClosure *externalExecutorStartClosure
	wallTime     *WallTimeSession
}

// ExecutorSessionCommand is a live object returned only by its actual parent
// session. Serialized evidence or a command number cannot construct this owner.
type ExecutorSessionCommand struct {
	session           *ExecutorSession
	input             executorGuardInput
	key               executorSessionKey
	request           executorGuardRequest
	guard             *executorSessionOriginal
	child             *executorSessionOriginal
	controls          [3]*os.File
	diagnosticBound   bool
	files             executorOwnedFiles
	evidence          ExecutorCommandEvidence
	tree              *executorCommandTree
	externalOutputAck uint64
	passiveOutput     *executorPassiveOutput
}

// StartExecutorSession verifies original root resources and starts E once.
// Only trusted root PID1 callers may use this explicit component. Public
// RuntimeConfig/Process argv never selects it; failed owners remain unknown.
func StartExecutorSession(ctx context.Context, resource WorkloadBootstrapPayload, profile AnchorExecutionProfile, original AnchorAppArmorOriginal, terminalView *isolation.RootfsViewEvidence) (session *ExecutorSession, result error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("executor session requires live context")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	session = &ExecutorSession{ctx: ctx, deadline: time.Now().Add(60 * time.Second), commands: map[uint32]*ExecutorSessionCommand{}, evidence: ExecutorSessionEvidence{SchemaVersion: executorSessionVersion}}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(session.deadline) {
		session.deadline = deadline
	}
	defer func() {
		if result != nil {
			session.fail(result)
			if session.anchor == nil || !session.anchor.Evidence().ForkAttempted {
				result = errors.Join(result, session.program.close())
				if session.terminal != nil {
					result = errors.Join(result, session.terminal.files.closeAll())
				}
				session.evidence.ProgramClosed = session.program.closed
			}
		}
	}()
	if err := profile.validate(resource); err != nil {
		return session, err
	}
	var terminalErr error
	session.terminal, terminalErr = retainExecutorSessionTerminal(terminalView, isolation.ObservePrivateDevpts)
	if terminalErr != nil {
		return session, terminalErr
	}
	if err := session.program.open(); err != nil {
		return session, err
	}
	nonce, err := newExecutorSessionNonce()
	if err != nil {
		return session, err
	}
	session.anchor, err = startAnchorRole(ctx, resource, profile, original, false, true)
	if err != nil {
		return session, err
	}
	session.key = executorSessionKey{Session: nonce, Nonce: nonce, Digest: session.anchor.evidence.PayloadSHA256}
	session.evidence.Nonce = nonce
	begin := newExecutorSessionFrame(session.key, "begin")
	begin.Bootstrap = &session.anchor.payload
	if err := session.setDeadlines(session.anchor.finalGate, session.anchor.ready); err != nil {
		return session, err
	}
	if err := writeExecutorSessionFrame(session.anchor.finalGate, begin); err != nil {
		return session, err
	}
	reply, err := readExecutorSessionFrame(session.anchor.ready)
	if err != nil {
		return session, err
	}
	if reply.Key == session.key && reply.Action == "unknown" {
		session.evidence.FailureFrame, _ = json.Marshal(reply)
	}
	if err := executorSessionExact(reply, newExecutorSessionFrame(session.key, "ready")); err != nil {
		return session, err
	}
	session.evidence.ReadyFrame, err = json.Marshal(reply)
	if err != nil {
		return session, err
	}
	return session, session.checkLive()
}

// newExecutorSessionNonce obtains independent random binding for each session
// and each never-reused command slot; no timestamp/PID substitutes for it.
func newExecutorSessionNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// fail taints the complete session without guessing unobserved cleanup. It
// samples only already-bound original stderr pipes once, without waits, closes
// or blocking reads; those diagnostic bytes never authorize later actions.
func (session *ExecutorSession) fail(err error) {
	if err == nil {
		return
	}
	if session.evidence.FailureDiagnostic == nil && session.external == nil && session.anchor != nil && session.anchor.diagnostic != nil {
		observed := sampleFixedCommandPipe(session.anchor.diagnostic)
		session.evidence.FailureDiagnostic = &observed
	}
	for _, command := range session.commands {
		if command.diagnosticBound && command.evidence.FailureDiagnostic == nil {
			observed := sampleFixedCommandPipe(command.controls[2])
			command.evidence.FailureDiagnostic = &observed
		}
	}
	session.evidence.Unknown = true
	if session.evidence.Error == "" {
		session.evidence.Error = err.Error()
	} else {
		session.evidence.Error = errors.Join(errors.New(session.evidence.Error), err).Error()
	}
}

// checkLive brackets every action with original resource and E liveness checks.
// It never adopts a replacement or treats a lost parent as a closed command.
func (session *ExecutorSession) checkLive() error {
	if session.evidence.Unknown || session.evidence.Closed {
		return errors.New("executor session is unavailable")
	}
	if err := errors.Join(session.ctx.Err(), session.wallTime.Check()); err != nil {
		return err
	}
	if time.Now().After(session.deadline) {
		return errors.New("fixed executor session deadline expired")
	}
	if session.anchor == nil {
		return errors.New("executor session lacks original E")
	}
	if err := session.anchor.verifyOriginals(); err != nil {
		return err
	}
	_, exited, err := session.anchor.ObserveExit(session.ctx)
	if err != nil || exited {
		return errors.Join(errors.New("original persistent E is no longer live"), err)
	}
	return errors.Join(session.program.verify(), session.wallTime.Check())
}

// exchangeDeadline bounds the next pipe operation by both its per-exchange
// limit and the remaining time for the active request.
func (session *ExecutorSession) exchangeDeadline() time.Time {
	deadline := time.Now().Add(5 * time.Second)
	if session.deadline.Before(deadline) {
		return session.deadline
	}
	return deadline
}

// setDeadlines bounds a paired request and reply on the original pipes.
func (session *ExecutorSession) setDeadlines(writer, reader *os.File) error {
	deadline := session.exchangeDeadline()
	return errors.Join(writer.SetWriteDeadline(deadline), reader.SetReadDeadline(deadline))
}

// exchangeE transfers one strict request to the original E. It retains no
// partial reply as authorization; callers still verify exact response shape.
func (session *ExecutorSession) exchangeE(frame executorSessionFrame) (executorSessionFrame, error) {
	if err := session.checkLive(); err != nil {
		return executorSessionFrame{}, err
	}
	if session.external != nil {
		return session.external.exchangeParent(frame)
	}
	if err := session.setDeadlines(session.anchor.finalGate, session.anchor.ready); err != nil {
		return executorSessionFrame{}, err
	}
	if err := writeExecutorSessionFrame(session.anchor.finalGate, frame); err != nil {
		return executorSessionFrame{}, err
	}
	reply, err := readExecutorSessionFrame(session.anchor.ready)
	if err != nil {
		return reply, err
	}
	if reply.Key == session.key && reply.Action == "unknown" {
		session.evidence.FailureFrame, _ = json.Marshal(reply)
	}
	if reply.Key != session.key || reply.Action == "unknown" {
		return reply, errors.New("persistent E reply is unknown or belongs elsewhere")
	}
	return reply, session.checkLive()
}

// StartFixedCommand starts one command's A and C on a locked tracer thread.
// It returns a retained partial owner on failure. An unresolved trace prevents
// the thread from returning to the pool; the one-shot PID1 caller must exit.
func (session *ExecutorSession) StartFixedCommand(spec ExecutorCommandSpec) (*ExecutorSessionCommand, error) {
	if spec.Tree != nil || spec.Workload != nil {
		return nil, errors.New("childless entry refuses command tree or external workload input")
	}
	return session.startCommand(spec)
}

// startCommand shares original E/A/C admission; a nonnil validated tree adds
// root-owned cgroup placement before the original C's final detach.
func (session *ExecutorSession) startCommand(spec ExecutorCommandSpec) (command *ExecutorSessionCommand, result error) {
	if spec.Workload != nil {
		copied := spec.Workload.Clone()
		spec.Workload = &copied
	}
	if spec.Tree != nil {
		copied := *spec.Tree
		spec.Tree = &copied
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if (session.external != nil) != (spec.Workload != nil) {
		return nil, errors.New("external command intent and original session differ")
	}
	if session.evidence.AdmissionFrozen {
		return nil, errors.New("executor command admission is frozen")
	}
	if len(session.commands) >= int(executorSessionCommandLimit(session.external != nil)) {
		return nil, errors.New("fixed executor command lifetime budget exhausted")
	}
	if spec.IOMode == "pty" && session.terminal == nil {
		return nil, errors.New("executor PTY lacks an original private devpts view")
	}
	runtime.LockOSThread()
	defer func() {
		tracing := command != nil && (command.guard != nil && command.guard.evidence.Attached && !command.guard.evidence.Detached || command.child != nil && command.child.evidence.Attached && !command.child.evidence.Detached)
		if !tracing {
			runtime.UnlockOSThread()
		}
		if result != nil {
			session.fail(result)
			if command != nil {
				command.evidence.Unknown = true
				command.evidence.Error = result.Error()
			}
		}
	}()
	if spec.IOMode == "pty" {
		if err := session.terminal.verify(); err != nil {
			return nil, err
		}
	}
	if err := session.checkLive(); err != nil {
		return nil, err
	}
	nonce, err := newExecutorSessionNonce()
	if err != nil {
		return nil, err
	}
	id := uint32(len(session.commands) + 1)
	input := executorGuardInput{Version: executorSessionVersion, Session: session.key.Session, Command: id, Nonce: nonce, ParentPID: session.anchor.command.Process.Pid, Bootstrap: session.anchor.payload, Spec: spec}
	if session.external != nil {
		input.Version = executorExternalSessionVersion
		original := session.anchor.externalExecutor
		input.External = &externalExecutorBootstrapPayload{Version: 1, Config: original.config, Cgroup: input.Bootstrap.ResourceBinding.Cgroup, Profile: input.Bootstrap.ExecutionProfile, Namespaces: input.Bootstrap.Namespaces, Originals: original.originals}
	}
	_, digest, err := encodeExecutorGuardInput(input)
	if err != nil {
		return nil, err
	}
	command = &ExecutorSessionCommand{session: session, input: input, key: input.key(digest), request: executorGuardRequest{Command: id, Nonce: nonce, Digest: digest, Spec: spec}, evidence: ExecutorCommandEvidence{Command: id, Nonce: nonce, InputSHA256: digest, Spec: spec}}
	command.guard = &executorSessionOriginal{session: session, pidfd: -1}
	command.child = &executorSessionOriginal{session: session, parent: command.guard, pidfd: -1, command: true}
	session.commands[id] = command
	if spec.Tree != nil {
		command.tree, err = prepareExecutorCommandTree(command)
		if err != nil {
			return command, err
		}
		command.child.tree = command.tree
	}
	start := newExecutorSessionFrame(session.key, "start")
	start.Request = &command.request
	offer, err := session.exchangeE(start)
	if err != nil {
		return command, err
	}
	if err := command.acceptGuard(offer); err != nil {
		return command, err
	}
	if err := command.admit(command.guard, "pipe", command.guardControl); err != nil {
		return command, err
	}
	if err := session.setDeadlines(command.controls[0], command.controls[1]); err != nil {
		return command, err
	}
	var ready [1]byte
	if _, err := io.ReadFull(command.controls[1], ready[:]); err != nil || ready[0] != executorGuardReadyByte {
		return command, errors.Join(errors.New("guard ready differs"), err)
	}
	command.evidence.GuardReady = true
	begin := newExecutorSessionFrame(command.key, "begin")
	begin.GuardInput = &command.input
	if err := writeExecutorSessionFrame(command.controls[0], begin); err != nil {
		return command, err
	}
	offer, err = readExecutorSessionFrame(command.controls[1])
	if err != nil {
		return command, err
	}
	want := newExecutorSessionFrame(command.key, "offer")
	want.PID, want.FD, want.ForkAttempted, want.Stdio = offer.PID, offer.FD, true, offer.Stdio
	if command.key.External {
		want.Handles = offer.Handles
	}
	if err := executorSessionExact(offer, want); err != nil {
		return command, err
	}
	if err := command.child.accept(offer); err != nil {
		return command, err
	}
	if command.key.External {
		command.passiveOutput, err = retainExecutorPassiveOutput(command, offer)
		if err != nil {
			return command, err
		}
	}
	if err := command.admit(command.child, spec.IOMode, command.childControl); err != nil {
		return command, err
	}
	return command, nil
}

// acceptGuard copies A's original pidfd, then all three original control ends
// from E before ACK permits E to close or reuse those offered descriptor slots.
func (command *ExecutorSessionCommand) acceptGuard(offer executorSessionFrame) error {
	want := newExecutorSessionFrame(command.session.key, "offer")
	want.Request = &command.request
	want.PID, want.FD, want.ForkAttempted, want.Stdio, want.Handles = offer.PID, offer.FD, true, offer.Stdio, offer.Handles
	if err := executorSessionExact(offer, want); err != nil {
		return err
	}
	if len(offer.Handles) != 3 {
		return errors.New("guard lacks original control descriptors")
	}
	if err := command.guard.accept(offer); err != nil {
		return err
	}
	seen := map[int]bool{offer.FD: true}
	for i, handle := range offer.Handles {
		if handle.Purpose != []string{"control", "observations", "diagnostic"}[i] || handle.FD < 3 || seen[handle.FD] || handle.Descriptor.Number != i {
			return errors.New("guard control offer differs")
		}
		seen[handle.FD] = true
		if err := command.guard.verify(false, false, false); err != nil {
			return err
		}
		fd, err := unix.PidfdGetfd(command.session.anchor.pidfd, handle.FD, 0)
		if err != nil {
			return err
		}
		file := command.files.add(os.NewFile(uintptr(fd), "original-guard-"+handle.Purpose))
		command.controls[i] = file
		command.evidence.ControlCopies++
		actual, err := executorDescriptor(file, i)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(actual, handle.Descriptor) || !reflect.DeepEqual(actual, offer.Stdio[i]) || actual.Mode&unix.S_IFMT != unix.S_IFIFO {
			return errors.New("guard control copied object differs")
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil {
			return err
		}
		access := unix.O_RDONLY
		if i == 0 {
			access = unix.O_WRONLY
		}
		if flags&unix.O_ACCMODE != access || flags&unix.O_NONBLOCK == 0 {
			return errors.New("guard control direction/nonblocking differs")
		}
		if i == 2 {
			command.diagnosticBound = true
		}
	}
	return command.guard.verify(false, false, false)
}

// guardControl applies one action through E's exact retained A ownership edge.
func (command *ExecutorSessionCommand) guardControl(action string) error {
	request := newExecutorSessionFrame(command.session.key, action)
	request.Request = &command.request
	reply, err := command.session.exchangeE(request)
	if err != nil {
		return err
	}
	want := newExecutorSessionFrame(command.session.key, "ack")
	want.Request = &command.request
	return executorSessionExact(reply, want)
}

// childControl applies one release action through A's original private pipes.
func (command *ExecutorSessionCommand) childControl(action string) error {
	reply, err := command.exchange(newExecutorSessionFrame(command.key, action))
	if err != nil {
		return err
	}
	return executorSessionExact(reply, newExecutorSessionFrame(command.key, "ack"))
}

// admit keeps copy ACK, bootstrap gate, actual final exec, detach and parent
// wait handoff distinct. No ordinary wait is possible during root tracing.
func (command *ExecutorSessionCommand) admit(original *executorSessionOriginal, mode string, control func(string) error) error {
	return admitExecutorSessionOriginal(executorSessionAdmission{original: original, mode: mode, parentControl: control}, &original.evidence)
}

// exchange reads bounded failure evidence even when a subsequent live check
// fails. Guard verification errors record whether the frame had been sent.
func (command *ExecutorSessionCommand) exchange(frame executorSessionFrame) (executorSessionFrame, error) {
	if err := command.guard.verify(false, false, false); err != nil {
		return executorSessionFrame{}, fmt.Errorf("verify command guard before %s: %w", frame.Action, err)
	}
	if err := command.session.setDeadlines(command.controls[0], command.controls[1]); err != nil {
		return executorSessionFrame{}, err
	}
	if err := writeExecutorSessionFrame(command.controls[0], frame); err != nil {
		return executorSessionFrame{}, err
	}
	reply, readErr := readExecutorSessionFrame(command.controls[1])
	if readErr == nil && reply.Key == command.key && reply.Action == "terminal" {
		command.evidence.TerminalFrame, _ = json.Marshal(reply)
	}
	if readErr == nil && reply.Key == command.key && reply.Action == "unknown" {
		command.evidence.FailureFrame, _ = json.Marshal(reply)
	}
	if err := command.guard.verify(false, false, false); err != nil {
		return reply, errors.Join(readErr, fmt.Errorf("verify command guard after %s: %w", frame.Action, err))
	}
	if readErr != nil {
		return reply, readErr
	}
	if reply.Key != command.key || reply.Action == "unknown" {
		return reply, errors.New("guard reply unknown or belongs elsewhere")
	}
	return reply, nil
}

// execute serializes a command mutation with every other ownership transition.
func (command *ExecutorSessionCommand) execute(frame, expected executorSessionFrame) (result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	if command.evidence.CommandClosed || command.evidence.Unknown {
		return errors.New("session command is unavailable")
	}
	var observed executorSessionFrame
	result = executeExecutorSessionAction(func() (executorSessionFrame, error) {
		reply, err := command.exchange(frame)
		observed = reply
		return reply, err
	}, expected, func(err error) {
		command.evidence.Unknown = true
		command.evidence.Error = err.Error()
		session.fail(err)
	})
	if result == nil && frame.Action == "resize" {
		var raw json.RawMessage
		raw, result = retainExecutorResizeFrame(frame, observed)
		if result != nil {
			command.evidence.Unknown = true
			command.evidence.Error = result.Error()
			session.fail(result)
		} else {
			command.evidence.LastResizeFrame = raw
		}
	}
	return result
}

// WriteStdin writes a bounded fixed-program input without implicit replay.
func (command *ExecutorSessionCommand) WriteStdin(data []byte) error {
	frame := newExecutorSessionFrame(command.key, "write")
	frame.Input = append([]byte(nil), data...)
	return command.execute(frame, newExecutorSessionFrame(command.key, "ack"))
}

// CloseStdin supplies pipe EOF; PTY intentionally rejects half-close.
func (command *ExecutorSessionCommand) CloseStdin() error {
	return command.execute(newExecutorSessionFrame(command.key, "close-input"), newExecutorSessionFrame(command.key, "ack"))
}

// ResizePTY returns success only when A has read back the actual dimensions.
func (command *ExecutorSessionCommand) ResizePTY(rows, columns uint16) error {
	frame := newExecutorSessionFrame(command.key, "resize")
	frame.Rows, frame.Columns = rows, columns
	want := newExecutorSessionFrame(command.key, "ack")
	want.Rows, want.Columns = rows, columns
	return command.execute(frame, want)
}

// Cancel attempts SIGTERM only through A's original C pidfd. Repeating the same
// successful call returns the retained delivery result without sending again.
// A natural terminal observed before delivery is returned as delivered=false.
func (command *ExecutorSessionCommand) Cancel() (delivered bool, result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	defer func() {
		if result != nil {
			command.evidence.Unknown = true
			command.evidence.Error = result.Error()
			session.fail(result)
		}
	}()
	if command.evidence.Unknown || session.evidence.Unknown {
		return false, errors.New("executor cancel owner unknown")
	}
	if command.tree != nil {
		return false, errors.New("command tree requires root domain cancellation")
	}
	if command.evidence.CancelAttempted {
		return command.evidence.CancelDelivered, nil
	}
	if command.evidence.CommandClosed {
		return false, nil
	}
	command.evidence.CancelAttempted = true
	frame := newExecutorSessionFrame(command.key, "cancel")
	frame.Signal = int(unix.SIGTERM)
	reply, err := command.exchange(frame)
	if err != nil {
		return false, err
	}
	if err := command.acceptObservation(reply, true); err != nil {
		return false, err
	}
	command.evidence.CancelDelivered = reply.Action == "cancel-delivered"
	return command.evidence.CancelDelivered, nil
}

// acceptObservation enforces shape before consuming terminal/output facts.
// Only actual Code/Status are retained; signal intent never substitutes for exit.
func (command *ExecutorSessionCommand) acceptObservation(reply executorSessionFrame, cancel bool) error {
	if reply.Output == nil {
		return errors.New("session observation lacks output facts")
	}
	if command.evidence.Exit.PID != 0 && (reply.Action != "terminal" || reply.Exit == nil || *reply.Exit != command.evidence.Exit) {
		return errors.New("session terminal observation changed")
	}
	want := newExecutorSessionFrame(command.key, reply.Action)
	want.Output = reply.Output
	switch reply.Action {
	case "running":
	case "cancel-delivered":
		if !cancel {
			return errors.New("unexpected cancellation result")
		}
		want.Signal = int(unix.SIGTERM)
	case "terminal":
		if reply.Exit == nil {
			return errors.New("terminal observation lacks wait fields")
		}
		want.Exit = reply.Exit
		if !validExecutorSessionTerminal(*reply.Exit, command.child.pid, command.session.anchor.payload.ResourceBinding.Config.EffectiveSecurity.UID, command.tree != nil) {
			return errors.New("fixed session C terminal differs")
		}
		if err := command.child.verify(false, false, true); err != nil {
			return err
		}
	default:
		return errors.New("unknown session observation")
	}
	if err := executorSessionExact(reply, want); err != nil {
		return err
	}
	if command.key.External {
		if err := command.acceptExternalWindow(*reply.Output); err != nil {
			return err
		}
	} else if !bytes.HasPrefix(reply.Output.Stdout, command.evidence.Output.Stdout) || !bytes.HasPrefix(reply.Output.Stderr, command.evidence.Output.Stderr) {
		return errors.New("session output history changed")
	}
	if command.evidence.Output.StdoutEOF && !reply.Output.StdoutEOF || command.evidence.Output.StderrEOF && !reply.Output.StderrEOF {
		return errors.New("session output EOF regressed")
	}
	command.evidence.Output = *reply.Output
	if reply.Exit != nil {
		command.evidence.Exit = *reply.Exit
	}
	return nil
}

// Observe returns retained raw output and original WNOWAIT terminal, without
// consuming the child or finalizing its command lifetime.
func (command *ExecutorSessionCommand) Observe() (evidence ExecutorCommandEvidence, result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	defer func() {
		if result != nil {
			command.evidence.Unknown = true
			command.evidence.Error = result.Error()
			session.fail(result)
		}
		evidence = command.snapshot()
	}()
	if command.evidence.Unknown || session.evidence.Unknown {
		return command.snapshot(), errors.New("session command observation remains unknown")
	}
	if command.evidence.CommandClosed {
		return command.snapshot(), nil
	}
	reply, err := command.exchange(newExecutorSessionFrame(command.key, "observe"))
	if err != nil {
		return evidence, err
	}
	return evidence, command.acceptObservation(reply, false)
}

// Finish requires separately observed terminal and both output EOFs, then
// authorizes the sole C wait, closes C's copied original, ends A and directs E's
// sole A wait. The persistent E and the other command remain alive throughout.
func (command *ExecutorSessionCommand) Finish() (result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	defer func() {
		if result != nil {
			command.evidence.Unknown = true
			command.evidence.Error = result.Error()
			session.fail(result)
		}
	}()
	if command.evidence.Unknown || session.evidence.Unknown || command.tree != nil && command.tree.evidence.Unknown {
		return errors.New("session command finalization remains unknown")
	}
	if command.evidence.GuardClosed {
		if command.tree != nil && !command.tree.evidence.Closed {
			return errors.New("tree originals remain unclosed")
		}
		return nil
	}
	if command.tree != nil && !command.tree.evidence.MembersDrained {
		return errors.New("command tree members are not individually drained")
	}
	if command.evidence.Unknown || command.evidence.Exit.PID == 0 || !command.evidence.Output.StdoutEOF || !command.evidence.Output.StderrEOF {
		return errors.New("session command has no complete terminal/drain observation")
	}
	if err := command.child.verify(false, false, true); err != nil {
		return err
	}
	frame := newExecutorSessionFrame(command.key, "reap")
	frame.Exit = &command.evidence.Exit
	reply, err := command.exchange(frame)
	command.evidence.CommandClosedFrame = retainExecutorSessionFrame(reply, command.key, "closed")
	if err != nil {
		return err
	}
	want := newExecutorSessionFrame(command.key, "closed")
	want.Exit, want.Output = &command.evidence.Exit, &command.evidence.Output
	if err := executorSessionExact(reply, want); err != nil {
		return err
	}
	if err := command.child.closeAfterParentReap(); err != nil {
		return err
	}
	command.evidence.CommandClosed = true
	if err := writeExecutorSessionFrame(command.controls[0], newExecutorSessionFrame(command.key, "finish")); err != nil {
		return err
	}
	if err := command.files.close(command.controls[0]); err != nil {
		return err
	}
	command.evidence.ControlCopiesClosed++
	var terminal executorSessionFrame
	for {
		request := newExecutorSessionFrame(session.key, "observe")
		request.Request = &command.request
		terminal, err = session.exchangeE(request)
		if terminal.Action == "terminal" {
			command.evidence.GuardTerminalFrame = retainExecutorSessionFrame(terminal, session.key, "terminal")
		}
		if err != nil {
			return err
		}
		want := newExecutorSessionFrame(session.key, terminal.Action)
		want.Request = &command.request
		if terminal.Action == "terminal" {
			if terminal.Exit == nil || terminal.Exit.PID != command.guard.pid || terminal.Exit.UID != session.anchor.payload.ResourceBinding.Config.EffectiveSecurity.UID || terminal.Exit.Code != 1 || terminal.Exit.Status != 0 {
				return errors.New("guard terminal differs")
			}
			want.Exit = terminal.Exit
		} else if terminal.Action != "running" {
			return errors.New("guard observation action differs")
		}
		if err := executorSessionExact(terminal, want); err != nil {
			return err
		}
		if terminal.Action == "terminal" {
			break
		}
		time.Sleep(descendantCleanupPollInterval)
	}
	if err := command.guard.verify(false, false, true); err != nil {
		return err
	}
	if err := command.observeGuardPipeEOF(); err != nil {
		return err
	}
	frame = newExecutorSessionFrame(session.key, "reap")
	frame.Request, frame.Exit = &command.request, terminal.Exit
	reply, err = session.exchangeE(frame)
	command.evidence.GuardClosedFrame = retainExecutorSessionFrame(reply, session.key, "closed")
	if err != nil {
		return err
	}
	want = newExecutorSessionFrame(session.key, "closed")
	want.Request, want.Exit = &command.request, terminal.Exit
	if err := executorSessionExact(reply, want); err != nil {
		return err
	}
	if err := command.guard.closeAfterParentReap(); err != nil {
		return err
	}
	for _, file := range command.controls[1:] {
		if err := command.files.close(file); err != nil {
			return err
		}
		command.evidence.ControlCopiesClosed++
	}
	command.evidence.GuardClosed = true
	if command.passiveOutput != nil {
		if err := command.passiveOutput.closeNormal(command); err != nil {
			return err
		}
	}
	if command.tree != nil {
		if err := command.tree.closeAfterCommand(); err != nil {
			return err
		}
	}
	return session.checkLive()
}

// closeAfterParentReap requires the retained pidfd to report reaped before its
// single root close. Even a Close error consumes this local descriptor slot.
func (original *executorSessionOriginal) closeAfterParentReap() error {
	if original.evidence.OriginalCloseAttempted {
		return errors.New("session original close already consumed")
	}
	pid, err := readFixedPIDFD(original.pidfd)
	if err != nil || pid != -1 {
		return errors.Join(errors.New("session original does not confirm parent reap"), err)
	}
	original.evidence.ParentReportedReap, original.evidence.ParentReportedClose = true, true
	return original.closeReapedFiles()
}

// closeReapedFiles consumes the pidfd and executable descriptions exactly once
// after the calling wait owner has verified that this original was reaped.
func (original *executorSessionOriginal) closeReapedFiles() error {
	original.evidence.OriginalCloseAttempted = true
	fd := original.pidfd
	original.pidfd = -1
	if err := unix.Close(fd); err != nil {
		return err
	}
	if err := original.execFiles.closeAll(); err != nil {
		return err
	}
	original.evidence.OriginalClosed = true
	return nil
}

// FreezeAdmission obtains an actual bound E ACK that permanently prevents new
// commands while preserving known C/A owners for observations and final waits.
// A lost ACK remains unknown; it cannot be substituted by a caller boolean.
func (session *ExecutorSession) FreezeAdmission() (result error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	defer func() {
		if result != nil {
			session.fail(result)
		}
	}()
	return session.freezeAdmission()
}

// freezeAdmission performs the same irreversibly acknowledged operation while
// the caller already owns the session mutex; known command waits stay available.
func (session *ExecutorSession) freezeAdmission() error {
	if session.evidence.AdmissionFrozen {
		return session.checkLive()
	}
	reply, err := session.exchangeE(newExecutorSessionFrame(session.key, "freeze"))
	if err != nil {
		return err
	}
	if err := executorSessionExact(reply, newExecutorSessionFrame(session.key, "frozen")); err != nil {
		return err
	}
	session.evidence.AdmissionFreezeFrame, err = json.Marshal(reply)
	if err != nil {
		return err
	}
	session.evidence.AdmissionFrozen = true
	return nil
}

// Close ends only a fully completed session within its two-command budget.
// Zero/one/two born slots all require exact ownership closure. Unknown is not clean;
// callers cannot use this method as domain retirement or a process-tree kill.
func (session *ExecutorSession) Close() (result error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	defer func() {
		if result != nil {
			session.fail(result)
		}
	}()
	if session.evidence.Closed {
		return nil
	}
	if err := session.checkLive(); err != nil {
		return err
	}
	if err := session.freezeAdmission(); err != nil {
		return err
	}
	for _, command := range session.commands {
		if !command.evidence.GuardClosed || command.evidence.Unknown || command.tree != nil && (!command.tree.evidence.Closed || command.tree.evidence.Unknown) {
			return errors.New("executor session owns an unfinished command")
		}
	}
	if err := writeExecutorSessionFrame(session.anchor.finalGate, newExecutorSessionFrame(session.key, "finish")); err != nil {
		return err
	}
	if err := session.anchor.finalGate.Close(); err != nil {
		return err
	}
	for {
		if err := session.ctx.Err(); err != nil {
			return err
		}
		if time.Now().After(session.deadline) {
			return errors.New("persistent E final wait timed out")
		}
		exit, terminal, err := session.anchor.ObserveExit(session.ctx)
		if err != nil {
			return err
		}
		if terminal {
			session.evidence.Exit = exit
			if exit.Code != 1 || exit.Status != 0 {
				return errors.New("persistent E did not exit successfully")
			}
			if err := session.observeExecutorPipeEOF(); err != nil {
				return err
			}
			if err := session.anchor.ReapAfter(session.ctx, func(_ isolation.CommandAnchorIdentity, actual isolation.CommandAnchorExit) error {
				if actual != exit {
					return errors.New("persistent E final wait changed")
				}
				for _, command := range session.commands {
					if !command.evidence.GuardClosed || command.tree != nil && (!command.tree.evidence.Closed || command.tree.evidence.Unknown) {
						return errors.New("persistent E command ownership incomplete")
					}
				}
				return nil
			}); err != nil {
				return err
			}
			break
		}
		time.Sleep(descendantCleanupPollInterval)
	}
	return session.closeOriginals()
}

// closeOriginals is Close's final post-wait phase. It consumes the executable
// and any actually retained terminal FDs; a pipe-only session records no
// terminal closure. No error may publish complete session closure.
func (session *ExecutorSession) closeOriginals() error {
	if err := session.program.close(); err != nil {
		return err
	}
	session.evidence.ProgramClosed = true
	if session.terminal != nil {
		if err := session.terminal.files.closeAll(); err != nil {
			return err
		}
		session.evidence.TerminalOriginalsClosed = true
	}
	session.evidence.ProgramClosed, session.evidence.Closed = true, true
	return nil
}

// observeExecutorPipeEOF runs only after original E terminal observation. It
// keeps extra or failed diagnostic bytes as evidence before the final root wait.
func (session *ExecutorSession) observeExecutorPipeEOF() error {
	for i, file := range []*os.File{session.anchor.ready, session.anchor.diagnostic} {
		if err := file.SetReadDeadline(session.deadline); err != nil {
			return err
		}
		raw, err := readExecutorTerminalPipeEOF(file)
		if i == 1 {
			session.evidence.Diagnostic = string(raw)
		}
		if err != nil {
			return err
		}
		if i == 0 {
			session.evidence.ControlEOFObserved = true
		} else {
			session.evidence.DiagnosticEOFObserved = true
		}
	}
	return nil
}

// snapshot returns a detached command record while the session mutex is held.
func (command *ExecutorSessionCommand) snapshot() ExecutorCommandEvidence {
	value := command.evidence
	if command.passiveOutput != nil {
		passive := command.passiveOutput.evidence
		value.PassiveOutput = &passive
	}
	if command.tree != nil {
		tree := command.tree.snapshot()
		value.Tree = &tree
	}
	if command.guard != nil {
		value.Guard = command.guard.evidence
	}
	if command.child != nil {
		value.Child = command.child.evidence
	}
	raw, _ := json.Marshal(value)
	var copied ExecutorCommandEvidence
	_ = json.Unmarshal(raw, &copied)
	return copied
}

// Evidence copies all diagnostics; it does not expose pidfds or mutable owners.
func (session *ExecutorSession) Evidence() ExecutorSessionEvidence {
	session.mu.Lock()
	defer session.mu.Unlock()
	value := session.evidence
	value.ReadyFrame = append(json.RawMessage(nil), value.ReadyFrame...)
	value.ApplicationReadyFrame = append(json.RawMessage(nil), value.ApplicationReadyFrame...)
	value.FailureFrame = append(json.RawMessage(nil), value.FailureFrame...)
	if session.termination != nil {
		termination := session.termination.evidence
		termination.ControlPrefix = append([]byte(nil), termination.ControlPrefix...)
		value.Termination = &termination
	}
	if value.FailureDiagnostic != nil {
		copied := *value.FailureDiagnostic
		copied.Bytes = append([]byte(nil), copied.Bytes...)
		value.FailureDiagnostic = &copied
	}
	value.AdmissionFreezeFrame = append(json.RawMessage(nil), value.AdmissionFreezeFrame...)
	if session.anchor != nil {
		value.Executor = session.anchor.Evidence()
	}
	if session.terminal != nil {
		copied := session.terminal.evidence.Clone()
		value.TerminalView = &copied
	}
	for id := uint32(1); id <= executorSessionCommandLimit(session.external != nil); id++ {
		if command := session.commands[id]; command != nil {
			value.Commands = append(value.Commands, command.snapshot())
		}
	}
	return value
}

// controlDescriptors returns every private E/A pipe except the A currently
// being admitted; that A's own inventory is separately checked as private pipes.
func (session *ExecutorSession) controlDescriptors(except *executorSessionOriginal) []CommandAnchorDescriptor {
	var result []CommandAnchorDescriptor
	for i, st := range session.anchor.stdioInfo {
		result = append(result, CommandAnchorDescriptor{Number: i, Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid})
	}
	for _, command := range session.commands {
		if command.guard != nil && command.guard != except && !command.evidence.GuardClosed {
			result = append(result, command.guard.stdio...)
		}
	}
	return result
}

// observeGuardPipeEOF runs only after the real E parent reports A's original
// zombie. Extra protocol or diagnostic bytes cannot be discarded as a clean A.
func (command *ExecutorSessionCommand) observeGuardPipeEOF() error {
	for i := 1; i <= 2; i++ {
		if err := command.controls[i].SetReadDeadline(command.session.deadline); err != nil {
			return err
		}
		raw, err := readExecutorTerminalPipeEOF(command.controls[i])
		if i == 2 {
			command.evidence.Diagnostic = string(raw)
		}
		if err != nil {
			return err
		}
		if i == 1 {
			command.evidence.ControlEOFObserved = true
		} else {
			command.evidence.DiagnosticEOFObserved = true
		}
	}
	return nil
}

// executorSessionProgram retains the same protected fixed C executable as R4.
// Metadata/hash detect drift; trusted root must still prevent concurrent writes.
type executorSessionProgram struct {
	file           *os.File
	external       bool
	info           unix.Stat_t
	digest         [32]byte
	closeAttempted bool
	closed         bool
	closeErr       error
}

// open delegates the existing protected executable checks without constructing
// a process owner or using any of the fixed command's execution/wait methods.
func (program *executorSessionProgram) open() error {
	checked := &FixedCommandBirth{}
	err := checked.prepareProgram()
	program.file, program.info, program.digest = checked.program, checked.programInfo, checked.programSHA
	return err
}

// verify compares the held original, protected pathname and recorded metadata.
func (program *executorSessionProgram) verify() error {
	if program.file == nil || program.closeAttempted {
		return errors.New("session program original absent")
	}
	var held, named unix.Stat_t
	if err := unix.Fstat(int(program.file.Fd()), &held); err != nil {
		return err
	}
	name := fixedCommandExecutable
	if program.external {
		name = commandAnchorExecutable
	}
	if err := unix.Lstat(name, &named); err != nil {
		return err
	}
	if !sameFixedProgram(held, program.info) || !sameFixedProgram(named, program.info) {
		return fmt.Errorf("session program original drift")
	}
	return nil
}

// close consumes the single held executable descriptor, caching any failure.
func (program *executorSessionProgram) close() error {
	if program.file == nil {
		return nil
	}
	if !program.closeAttempted {
		program.closeAttempted = true
		program.closeErr = program.file.Close()
		program.closed = program.closeErr == nil
	}
	return program.closeErr
}
