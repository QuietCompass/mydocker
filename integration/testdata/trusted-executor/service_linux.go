//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// replayEntry retains the exact first response; history is never evicted into unsafe replay.
type replayEntry struct {
	fingerprint string
	response    []byte
}

// frameIndex bounds memory by retained spool bytes rather than total emitted output.
type frameIndex struct {
	offset int64
	length int
}

// inputItem is an already acknowledged queue entry, not proof the child consumed its bytes.
type inputItem struct {
	data  []byte
	close bool
}

// command owns one direct child and its pipes; all mutable facts are guarded by executor.mu.
type command struct {
	deadlineTimer *time.Timer
	runtimeID     uint64
	snapshot      commandSnapshot
	process       *exec.Cmd
	pidfd         int
	stdin         *os.File
	terminal      *os.File
	waitObserved  chan struct{}
	input         chan inputItem
	inputStop     chan struct{}
	inputDone     chan struct{}
	done          chan struct{}
	file          *os.File
	directory     string
	createdDir    bool
	createdFile   bool
	dirIdentity   os.FileInfo
	fileIdentity  os.FileInfo
	indices       []frameIndex
	digest        hash.Hash
	outputLimit   int64
}

// executor serializes mutation admission, output commits and exact replay within one incarnation.
type executor struct {
	parent              runtimeParent
	runtimeConfigSHA256 string
	mu                  sync.Mutex
	config              config
	owner               binding
	commands            map[string]*command
	replay              map[uint64]replayEntry
	next                uint64
	active              string
	spool               int64
	closed              bool
	httpSlots           chan struct{}
	sendSignal          func(int, unix.Signal) error
}

// newExecutor exclusively creates a fresh evidence root; it never reopens old commands or PID records.
func newExecutor(c config) (*executor, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	incarnation, err := randomIncarnation()
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(c.SpoolRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create fresh spool root: %w", err)
	}
	c.BaseEnvironment = append([]environmentEntry(nil), c.BaseEnvironment...)
	return &executor{config: c, owner: binding{c.SandboxID, c.AttemptID, incarnation}, commands: map[string]*command{}, replay: map[uint64]replayEntry{}, next: 1, httpSlots: make(chan struct{}, 32), sendSignal: sendPIDFDSignal}, nil
}

// sendPIDFDSignal is the only production signaling primitive; the internal seam allows deterministic ordinary fault tests.
func sendPIDFDSignal(fd int, signal unix.Signal) error {
	return unix.PidfdSendSignal(fd, signal, nil, 0)
}

// reply binds every success or error to the actual executor without echoing credentials.
func (e *executor) reply(r request, code, message string) response {
	return response{SchemaVersion: protocolVersion, Owner: e.owner, Sequence: r.Sequence, Code: code, Message: message}
}

// encodeResponse produces immutable response bytes used by both first delivery and exact retry.
func encodeResponse(r response) []byte {
	data, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return append(data, '\n')
}

// handle admits mutations independently of transport cancellation; reads alone honor caller context.
func (e *executor) handle(ctx context.Context, r request) []byte {
	if err := r.validate(e.config); err != nil {
		return encodeResponse(e.reply(r, "invalid", err.Error()))
	}
	if r.Owner != e.owner {
		return encodeResponse(e.reply(r, "incarnation_mismatch", "old handles are unknown here; do not automatically restart or resend input"))
	}
	if r.Start != nil && r.Start.DeadlineMS != nil && e.parent == nil {
		return encodeResponse(e.reply(r, "unsupported_action", "command deadline requires the original runtime parent"))
	}
	e.mu.Lock()
	if !r.mutation() {
		return e.readLocked(ctx, r)
	}
	defer e.mu.Unlock()
	key := fingerprint(r)
	if entry, ok := e.replay[r.Sequence]; ok {
		if entry.fingerprint != key {
			return encodeResponse(e.reply(r, "conflict", "mutation sequence has different content"))
		}
		// Clean alone may continue one already admitted, idempotent intent. Its
		// original acknowledgement never changes; reads expose current progress.
		if c := e.commands[r.CommandID]; !e.closed && c != nil {
			if r.Action == "clean" && c.snapshot.CleanupSequence == r.Sequence && c.snapshot.State != "cleaned" {
				e.cleanLocked(r, c)
			}
			if r.Action == "cancel" && c.snapshot.CancelSequence == r.Sequence && !c.snapshot.CancelDelivered && c.snapshot.State == "running" {
				e.cancelLocked(r, c)
			}
		}
		return append([]byte(nil), entry.response...)
	}
	if r.Sequence != e.next {
		return encodeResponse(e.reply(r, "sequence_gap", "only the next mutation sequence can be admitted"))
	}
	if e.closed {
		return encodeResponse(e.reply(r, "closed", "executor is shutting down"))
	}
	if c := e.commands[r.CommandID]; r.Action == "clean" && c != nil && c.snapshot.CleanupSequence != 0 {
		result := e.reply(r, "cleanup_replay_required", "not admitted; continue the original cleanup_sequence and observe progress with List or Wait")
		value := snapshotCopy(c)
		result.Command = &value
		return encodeResponse(result)
	}
	if c := e.commands[r.CommandID]; r.Action == "cancel" && c != nil && c.snapshot.CancelSequence != 0 {
		result := e.reply(r, "cancel_replay_required", "not admitted; retry the original cancel_sequence and observe the direct child's actual Wait result")
		value := snapshotCopy(c)
		result.Command = &value
		return encodeResponse(result)
	}
	if c := e.commands[r.CommandID]; r.Action == "cancel" && c != nil && c.deadlineRequested() {
		result := e.reply(r, "deadline_cancel_requested", "the command deadline already requested cancellation; read its acknowledgement and terminal separately")
		value := snapshotCopy(c)
		result.Command = &value
		return encodeResponse(result)
	}
	// Reserve CloseStdin when still needed and one final Clean for each retained
	// command. Rejected premature Clean cannot consume these final slots.
	reserve := 0
	for _, c := range e.commands {
		if c.snapshot.State != "cleaned" && c.snapshot.CleanupSequence == 0 {
			reserve++
		}
		if c.snapshot.State == "running" && c.snapshot.IOMode == "pipe" && !c.snapshot.InputClosed && c.snapshot.InputError == "" {
			reserve++
		}
		if c.snapshot.State == "running" && c.snapshot.CancelSequence == 0 {
			reserve++
		}
	}
	if r.Action == "start" && e.commands[r.CommandID] == nil {
		reserve += 2
		if r.Start.IOMode == "pipe" {
			reserve++
		}
	}
	if c := e.commands[r.CommandID]; r.Action == "clean" && c != nil && cleanable(c) {
		reserve--
	}
	if c := e.commands[r.CommandID]; r.Action == "close_stdin" && c != nil && c.snapshot.IOMode == "pipe" && c.snapshot.State == "running" && !c.snapshot.InputClosed && c.snapshot.InputError == "" {
		reserve--
	}
	if c := e.commands[r.CommandID]; r.Action == "cancel" && c != nil && c.snapshot.State == "running" && c.snapshot.CancelSequence == 0 {
		reserve--
	}
	if len(e.replay)+1+reserve > e.config.MaxMutations {
		return encodeResponse(e.reply(r, "capacity", "mutation not admitted; replay history is full except reserved cleanup slots"))
	}
	result := e.mutateLocked(r)
	encoded := encodeResponse(result)
	e.replay[r.Sequence] = replayEntry{key, encoded}
	e.next++
	return append([]byte(nil), encoded...)
}

// readLocked releases the shared lock while waiting and never mutates command lifecycle on disconnect.
func (e *executor) readLocked(ctx context.Context, r request) []byte {
	if r.Action == "list" {
		result := e.reply(r, "ok", "")
		ids := make([]string, 0, len(e.commands))
		for id := range e.commands {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			result.Commands = append(result.Commands, snapshotCopy(e.commands[id]))
		}
		e.mu.Unlock()
		return encodeResponse(result)
	}
	c := e.commands[r.CommandID]
	if c == nil {
		e.mu.Unlock()
		return encodeResponse(e.reply(r, "not_found", "command identity is unknown in this incarnation"))
	}
	if r.Action == "wait" && r.WaitMS > 0 {
		done := c.done
		e.mu.Unlock()
		timer := time.NewTimer(time.Duration(r.WaitMS) * time.Millisecond)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
		case <-ctx.Done():
			return encodeResponse(e.reply(r, "observation_canceled", "only this wait was canceled"))
		}
		e.mu.Lock()
	}
	defer e.mu.Unlock()
	result := e.reply(r, "ok", "")
	value := snapshotCopy(c)
	result.Command = &value
	result.Satisfied = value.State == "exited" || value.State == "start_failed" || value.State == "unknown" || value.State == "cleaned"
	if r.Action == "attach" {
		return encodeResponse(e.attachLocked(r, c, result))
	}
	return encodeResponse(result)
}

// snapshotCopy protects immutable reply values from later completion and cleanup updates.
func snapshotCopy(c *command) commandSnapshot {
	value := c.snapshot
	if value.ExitCode != nil {
		x := *value.ExitCode
		value.ExitCode = &x
	}
	return value
}

// cleanable accepts only a reaped direct child with fully drained pipes, or a proven pre-start failure.
func cleanable(c *command) bool {
	return c.snapshot.State == "exited" || c.snapshot.State == "start_failed"
}

// mutateLocked performs exactly one admitted action and caches errors as well as successful acknowledgements.
func (e *executor) mutateLocked(r request) response {
	if r.Action == "start" {
		return e.startLocked(r)
	}
	c := e.commands[r.CommandID]
	if c == nil {
		return e.reply(r, "not_found", "command identity is unknown")
	}
	result := e.reply(r, "ok", "")
	switch r.Action {
	case "write_stdin", "close_stdin":
		if r.Action == "close_stdin" && c.snapshot.IOMode == "pty" {
			return e.reply(r, "unsupported_mode", "PTY has no pipe-style input half-close; terminal control bytes are explicit input, not an EOF guarantee")
		}
		if c.snapshot.State != "running" || c.snapshot.InputClosed || c.snapshot.InputError != "" {
			return e.reply(r, "input_closed", "command stdin no longer accepts entries")
		}
		if r.Action == "write_stdin" && len(c.input) >= maxInputQueue {
			return e.reply(r, "input_backpressure", "data queue full; no bytes accepted; use a new sequence to retry")
		}
		item := inputItem{data: append([]byte(nil), r.Data...), close: r.Action == "close_stdin"}
		select {
		case c.input <- item:
			c.snapshot.InputQueuedBytes += uint64(len(item.data))
			c.snapshot.InputClosed = item.close
		default:
			return e.reply(r, "input_backpressure", "queue full; no bytes accepted; use a new sequence to retry")
		}
		result.Message = "accepted into the bounded queue; this does not prove child consumption"
	case "resize_pty":
		return e.resizeLocked(r, c)
	case "signal":
		if e.parent != nil {
			return e.reply(r, "unsupported_action", "runtime-owned command domains expose Cancel, not raw numeric signals")
		}
		if c.snapshot.State != "running" || c.pidfd < 0 {
			return e.reply(r, "not_running", "no running direct-child authority remains")
		}
		if err := e.sendSignal(c.pidfd, unix.Signal(r.Signal)); err != nil {
			return e.reply(r, "signal_failed", err.Error())
		}
		result.Message = "signal delivered to the retained direct child only; no process-group or descendant claim"
	case "cancel":
		if e.parent != nil {
			if c.snapshot.State != "running" {
				return e.reply(r, "not_running", "command has no open cancellation intent")
			}
			c.snapshot.CancelSequence = r.Sequence
			return e.cancelRuntimeLocked(r, c)
		}
		if c.snapshot.State != "running" || c.pidfd < 0 {
			return e.reply(r, "not_running", "Cancel does not guess at reaped children or unresolved descendants")
		}
		c.snapshot.CancelSequence = r.Sequence
		return e.cancelLocked(r, c)
	case "clean":
		if c.snapshot.State == "cleaned" {
			break
		}
		if !cleanable(c) {
			return e.reply(r, "not_quiescent", "clean never signals or guesses at unfinished process or pipe state")
		}
		c.snapshot.CleanupSequence = r.Sequence
		return e.cleanLocked(r, c)
	}
	value := snapshotCopy(c)
	result.Command = &value
	return result
}

// cancelLocked retries one direct-child SIGKILL intent through a retained pidfd without asserting an exit cause or tree cleanup.
func (e *executor) cancelLocked(r request, c *command) response {
	if e.parent != nil {
		return e.cancelRuntimeLocked(r, c)
	}
	result := e.reply(r, "ok", "SIGKILL delivered to the direct child; Wait reports actual exit and output facts, not descendant quiescence")
	if err := e.sendSignal(c.pidfd, unix.SIGKILL); err != nil {
		c.snapshot.CancelError = err.Error()
		result.Code, result.Message = "cancel_pending", "direct-child cancel intent retained; retry this sequence and query Wait; delivery is not proven"
	} else {
		c.snapshot.CancelDelivered, c.snapshot.CancelError = true, ""
		c.snapshot.InputClosed = true
		_ = c.stdin.Close()
	}
	value := snapshotCopy(c)
	result.Command = &value
	return result
}

// cleanLocked continues one idempotent intent, retaining partial progress and refusing changed identities.
func (e *executor) cleanLocked(r request, c *command) response {
	result := e.reply(r, "ok", "")
	fail := func(message string) response {
		c.snapshot.CleanupError = message
		value := snapshotCopy(c)
		result.Code, result.Message, result.Command = "cleanup_pending", "cleanup intent accepted; replay its original sequence to continue, and observe current state with List or Wait", &value
		return result
	}
	if c.createdDir {
		current, err := os.Lstat(c.directory)
		if err != nil || !current.IsDir() || c.dirIdentity == nil || !os.SameFile(current, c.dirIdentity) {
			return fail("command directory identity changed; no deletion attempted")
		}
	}
	if c.createdFile {
		current, err := os.Lstat(filepath.Join(c.directory, "output.jsonl"))
		if err != nil || !current.Mode().IsRegular() || c.fileIdentity == nil || !os.SameFile(current, c.fileIdentity) {
			return fail("spool file identity changed; no deletion attempted")
		}
	}
	if c.file != nil {
		if err := c.file.Close(); err != nil {
			return fail(err.Error())
		}
		c.file = nil
	}
	if c.createdFile {
		if err := os.Remove(filepath.Join(c.directory, "output.jsonl")); err != nil && !os.IsNotExist(err) {
			return fail(err.Error())
		}
		c.createdFile = false
	}
	if c.createdDir {
		if err := os.Remove(c.directory); err != nil {
			return fail(err.Error())
		}
		c.createdDir = false
	}
	e.spool -= c.snapshot.SpoolBytes
	c.snapshot.State = "cleaned"
	c.snapshot.CleanupError = ""
	c.indices = nil
	c.input, c.process, c.stdin = nil, nil, nil
	value := snapshotCopy(c)
	result.Command = &value
	return result
}

// startLocked consumes a fresh CommandID before launch and owns the only child wait path.
func (e *executor) startLocked(r request) response {
	if e.commands[r.CommandID] != nil {
		return e.reply(r, "command_conflict", "CommandID is already consumed, including cleaned and failed commands")
	}
	activeCount := 0
	for _, c := range e.commands {
		if c.snapshot.State == "unknown" {
			return e.reply(r, "busy", "unknown execution or drain state blocks new work")
		}
		if c.snapshot.State == "running" {
			activeCount++
		}
	}
	if activeCount >= e.config.MaxActive || !r.Start.Background && e.active != "" {
		return e.reply(r, "busy", "active limit reached or a foreground command is already running")
	}
	if len(e.commands) >= e.config.MaxCommands {
		return e.reply(r, "capacity", "command tombstones reached the lifetime limit")
	}
	c := &command{snapshot: commandSnapshot{CommandID: r.CommandID, State: "start_failed", IOMode: r.Start.IOMode, Background: r.Start.Background, Rows: r.Start.Rows, Columns: r.Start.Columns}, pidfd: -1,
		directory: filepath.Join(e.config.SpoolRoot, r.CommandID), done: make(chan struct{}), digest: sha256.New(), outputLimit: r.Start.OutputLimitBytes}
	e.commands[r.CommandID] = c
	fail := func(err error) response {
		c.snapshot.Error = err.Error()
		close(c.done)
		code := "start_failed"
		if c.snapshot.State == "unknown" {
			code = "start_unknown"
		}
		result := e.reply(r, code, "command was not accepted as running; this ID must not be automatically restarted")
		value := snapshotCopy(c)
		result.Command = &value
		return result
	}
	if err := os.Mkdir(c.directory, 0o700); err != nil {
		return fail(err)
	}
	c.createdDir = true
	identity, err := os.Lstat(c.directory)
	if err != nil {
		return fail(err)
	}
	c.dirIdentity = identity
	file, err := os.OpenFile(filepath.Join(c.directory, "output.jsonl"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fail(err)
	}
	c.file = file
	c.createdFile = true
	c.fileIdentity, err = file.Stat()
	if err != nil {
		return fail(err)
	}
	if e.parent != nil {
		return e.startRuntimeLocked(r, c, fail)
	}
	streams, err := openCommandIO(*r.Start)
	if err != nil {
		return fail(err)
	}
	cmd := exec.Command(r.Start.Argv[0], r.Start.Argv[1:]...)
	cmd.Dir, cmd.Env = r.Start.WorkingDirectory, commandEnvironment(e.config.BaseEnvironment, *r.Start)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = streams.child[0], streams.child[1], streams.child[2]
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &c.pidfd}
	if r.Start.IOMode == "pty" {
		cmd.SysProcAttr.Setsid, cmd.SysProcAttr.Setctty, cmd.SysProcAttr.Ctty = true, true, 0
	}
	c.process, c.stdin, c.terminal = cmd, streams.input, streams.terminal
	err = cmd.Start()
	streams.closeChild()
	if err != nil {
		streams.closeParent()
		c.terminal = nil
		if c.pidfd >= 0 {
			_ = unix.Close(c.pidfd)
			c.pidfd = -1
		}
		return fail(err)
	}
	if c.pidfd < 0 {
		// No waiter exists yet; this exclusive unreaped child is used only for
		// emergency cleanup. A missing clone-time pidfd is never accepted.
		killErr := cmd.Process.Kill()
		waitErr := cmd.Wait()
		streams.closeParent()
		c.terminal = nil
		c.snapshot.State = "unknown"
		e.active = r.CommandID
		return fail(errors.Join(errors.New("clone-time pidfd unavailable"), killErr, waitErr))
	}
	c.snapshot.State = "running"
	c.waitObserved = make(chan struct{})
	// One extra queue slot belongs exclusively to EOF, after at most sixteen
	// data entries. The single worker may also own one in-flight data entry.
	c.input, c.inputStop, c.inputDone = make(chan inputItem, maxInputQueue+1), make(chan struct{}), make(chan struct{})
	if !r.Start.Background {
		e.active = r.CommandID
	}
	go e.inputLoop(c)
	drains := make(chan struct{}, len(streams.outputs))
	for _, output := range streams.outputs {
		go e.outputLoop(c, output.stream, output.file, drains)
	}
	go e.waitChild(c, streams.outputs, drains)
	result := e.reply(r, "ok", "os/exec Start succeeded; no security readback or descendant isolation is claimed")
	value := snapshotCopy(c)
	result.Command = &value
	return result
}

// inputLoop writes outside the state lock, so a child blocked on output cannot deadlock control admission.
func (e *executor) inputLoop(c *command) {
	defer close(c.inputDone)
	for {
		select {
		case <-c.inputStop:
			e.mu.Lock()
			c.snapshot.InputLostBytes = c.snapshot.InputQueuedBytes - c.snapshot.InputWrittenBytes
			e.mu.Unlock()
			return
		case item := <-c.input:
			if item.close {
				_ = c.stdin.Close()
				return
			}
			n, err := c.stdin.Write(item.data)
			e.mu.Lock()
			c.snapshot.InputWrittenBytes += uint64(n)
			if err != nil {
				c.snapshot.InputError = err.Error()
				c.snapshot.InputClosed = true
				c.snapshot.InputLostBytes = c.snapshot.InputQueuedBytes - c.snapshot.InputWrittenBytes
			}
			e.mu.Unlock()
			if err != nil {
				return
			}
		}
	}
}

// outputLoop continuously drains bytes even when quota or storage errors prevent further retention.
func (e *executor) outputLoop(c *command, stream string, reader *os.File, done chan<- struct{}) {
	defer func() { _ = reader.Close(); done <- struct{}{} }()
	buffer := make([]byte, outputChunkBytes)
	for {
		n, err := reader.Read(buffer)
		retryPTY := false
		if stream == "pty" && errors.Is(err, unix.EIO) {
			select {
			case <-c.waitObserved:
				err = io.EOF
			default:
				// A live child may close and reopen its slave. EIO is not final
				// until the sole waiter has observed this direct child's exit.
				retryPTY = true
			}
		}
		e.mu.Lock()
		if n > 0 {
			e.appendOutputLocked(c, stream, buffer[:n])
		}
		if err == io.EOF {
			if stream == "pty" {
				c.snapshot.PTY.EOF = true
			} else if stream == "stdout" {
				c.snapshot.Stdout.EOF = true
			} else {
				c.snapshot.Stderr.EOF = true
			}
		} else if err != nil && !retryPTY && c.snapshot.OutputError == "" {
			c.snapshot.OutputError = err.Error()
		}
		e.mu.Unlock()
		if retryPTY {
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-timer.C:
			case <-c.waitObserved:
			}
			timer.Stop()
			continue
		}
		if err != nil {
			return
		}
	}
}

// waitChild is the sole Wait owner and publishes terminal facts only after bounded pipe and input completion.
func (e *executor) waitChild(c *command, outputs []commandOutput, drains <-chan struct{}) {
	err := c.process.Wait()
	close(c.waitObserved)
	_ = c.stdin.Close()
	close(c.inputStop)
	<-c.inputDone
	timer := time.NewTimer(time.Duration(e.config.DrainTimeoutMS) * time.Millisecond)
	defer timer.Stop()
	timedOut := false
	for i := 0; i < len(outputs); i++ {
		select {
		case <-drains:
		case <-timer.C:
			timedOut = true
			for _, output := range outputs {
				_ = output.file.Close()
			}
			<-drains
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c.snapshot.State = "exited"
	c.snapshot.InputClosed = true
	c.snapshot.InputLostBytes = c.snapshot.InputQueuedBytes - c.snapshot.InputWrittenBytes
	if c.process.ProcessState == nil {
		c.snapshot.State, c.snapshot.Error = "unknown", "Wait returned no process state"
	} else if status, ok := c.process.ProcessState.Sys().(syscall.WaitStatus); !ok {
		c.snapshot.State, c.snapshot.Error = "unknown", "Wait returned unsupported process state"
	} else if status.Signaled() {
		c.snapshot.Signal = int(status.Signal())
	} else if status.Exited() {
		code := status.ExitStatus()
		c.snapshot.ExitCode = &code
	} else {
		c.snapshot.State, c.snapshot.Error = "unknown", "Wait did not return an exit or signal"
	}
	var exitError *exec.ExitError
	if err != nil && !errors.As(err, &exitError) {
		c.snapshot.State, c.snapshot.Error = "unknown", err.Error()
	}
	outputEOF := c.snapshot.Stdout.EOF && c.snapshot.Stderr.EOF
	if c.snapshot.IOMode == "pty" {
		outputEOF = c.snapshot.PTY.EOF
	}
	if timedOut || !outputEOF {
		c.snapshot.State = "unknown"
		c.snapshot.OutputError = "output drain not proven; descendants or pipe errors are not treated as quiescent"
	}
	if err := c.file.Sync(); err != nil {
		c.snapshot.OutputError = err.Error()
	}
	if c.snapshot.OutputError == "" {
		c.snapshot.RawSHA256 = hex.EncodeToString(c.digest.Sum(nil))
	}
	c.snapshot.OutputComplete = c.snapshot.State == "exited" && !c.snapshot.Truncated && c.snapshot.OutputError == ""
	if c.pidfd >= 0 && c.process.ProcessState != nil {
		_ = unix.Close(c.pidfd)
		c.pidfd = -1
	}
	if c.terminal != nil {
		_ = c.terminal.Close()
		c.terminal = nil
	}
	if c.snapshot.State == "exited" && e.active == c.snapshot.CommandID {
		e.active = ""
	}
	close(c.done)
}

// close stops every retained direct child within one shared deadline and leaves all evidence on disk; descendants are not claimed.
func (e *executor) close(ctx context.Context) error {
	if e.parent != nil {
		return e.closeRuntime(ctx)
	}
	e.mu.Lock()
	e.closed = true
	var waits []<-chan struct{}
	var result error
	for _, c := range e.commands {
		if c.snapshot.State != "running" && c.snapshot.State != "unknown" {
			continue
		}
		waits = append(waits, c.done)
		if c.pidfd >= 0 {
			if err := e.sendSignal(c.pidfd, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
				result = errors.Join(result, err)
			}
		}
		if c.stdin != nil {
			_ = c.stdin.Close()
		}
	}
	e.mu.Unlock()
	for _, done := range waits {
		select {
		case <-done:
		case <-ctx.Done():
			return errors.Join(result, ctx.Err())
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.commands {
		if c.file != nil {
			result = errors.Join(result, c.file.Close())
			c.file = nil
		}
		if c.snapshot.State == "unknown" {
			result = errors.Join(result, errors.New("unknown command state retained; no descendant cleanup claim"))
		}
	}
	return result
}
