//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"mydocker/pkg/executorabi"
)

// runtimeParent is the application's private seam. Production connects the
// actual inherited ABI parent; tests cannot make this interface a public API.
type runtimeParent interface {
	Exchange(uint64, string, *executorabi.Command, []byte, uint16, uint16) (executorabi.Frame, error)
}

// connectRuntimeConfiguration consumes root's actual scope before creating
// application identity or a listener. Immutable image fixture placeholders are
// never used to authorize a runtime command and cannot override root's hello.
func connectRuntimeConfiguration(c *config) (runtimeParent, error) {
	parent, err := executorabi.ConnectParent(os.Stdin, os.Stdout)
	if err != nil {
		return nil, err
	}
	if err := applyRuntimeScope(c, parent.Scope()); err != nil {
		return nil, err
	}
	return parent, nil
}

// applyRuntimeScope shares the exact scope projection with pure tests; only
// the real connected adapter supplies it in the application's startup path.
func applyRuntimeScope(c *config, scope executorabi.Scope) error {
	if c == nil || scope.Validate() != nil {
		return errors.New("runtime application scope is invalid")
	}
	c.SandboxID, c.AttemptID = scope.SandboxID, scope.AttemptID
	return nil
}

// runtimeReady sends bounded application endpoint metadata over the control
// channel; application logs stay on stderr and cannot corrupt ABI stdout.
func (e *executor) runtimeReady(value any) error {
	metadata, err := json.Marshal(value)
	if err != nil {
		return err
	}
	raw, err := executorabi.MarshalApplicationReady(executorabi.ApplicationReady{Spool: executorabi.ApplicationSpool{Profile: "executor-application-spool-v1", ConfigSHA256: e.runtimeConfigSHA256, EncodedBytes: e.config.SpoolLimitBytes, MaxCommands: e.config.MaxCommands, MaxActive: e.config.MaxActive, MaxMutations: e.config.MaxMutations}, Metadata: metadata})
	if err != nil {
		return err
	}
	_, err = e.parent.Exchange(0, "application-ready", nil, raw, 0, 0)
	return err
}

// startRuntimeLocked reuses the existing fresh command tombstone and spool,
// then sends complete structured C intent. The adapter owns the actual E→A
// fork; root owns readback/admission and A remains the original C wait owner.
func (e *executor) startRuntimeLocked(r request, c *command, fail func(error) response) response {
	c.runtimeID = uint64(len(e.commands))
	spec := executorabi.Command{Argv: append([]string(nil), r.Start.Argv...), WorkingDirectory: r.Start.WorkingDirectory, IOMode: r.Start.IOMode, Rows: r.Start.Rows, Columns: r.Start.Columns, Environment: []executorabi.Environment{}}
	for _, item := range commandEnvironment(e.config.BaseEnvironment, *r.Start) {
		name, value, _ := strings.Cut(item, "=")
		spec.Environment = append(spec.Environment, executorabi.Environment{Name: name, Value: value})
	}
	if err := spec.Validate(); err != nil {
		return fail(err)
	}
	if _, err := e.parent.Exchange(c.runtimeID, "start", &spec, nil, 0, 0); err != nil {
		c.snapshot.State = "unknown"
		return fail(err)
	}
	c.snapshot.State = "running"
	if r.Start.DeadlineMS != nil {
		e.armRuntimeDeadlineLocked(c, *r.Start.DeadlineMS)
	}
	c.waitObserved = make(chan struct{})
	c.input = make(chan inputItem, maxInputQueue+1)
	c.inputStop = make(chan struct{})
	c.inputDone = make(chan struct{})
	if !r.Start.Background {
		e.active = r.CommandID
	}
	go e.runtimeInputLoop(c)
	go e.runtimeOutputLoop(c)
	result := e.reply(r, "ok", "runtime admitted the original command; subsequent wait and EOF remain separately observed")
	value := snapshotCopy(c)
	result.Command = &value
	return result
}

// runtimeInputLoop retains queued suffixes across actual partial writes. A
// protocol ACK never becomes fictional child-consumption or written-byte data.
func (e *executor) runtimeInputLoop(c *command) {
	defer close(c.inputDone)
	for {
		select {
		case <-c.inputStop:
			return
		case item := <-c.input:
			if item.close {
				_, err := e.parent.Exchange(c.runtimeID, "close-stdin", nil, nil, 0, 0)
				if err != nil {
					e.runtimeInputFailure(c, err)
				}
				return
			}
			remaining := item.data
			for len(remaining) > 0 {
				select {
				case <-c.inputStop:
					return
				default:
				}
				reply, err := e.parent.Exchange(c.runtimeID, "input", nil, remaining, 0, 0)
				if err != nil {
					e.runtimeInputFailure(c, err)
					return
				}
				n := int(reply.Input.Written)
				remaining = remaining[n:]
				e.mu.Lock()
				c.snapshot.InputWrittenBytes += uint64(n)
				e.mu.Unlock()
				if reply.Input.Closed {
					e.runtimeInputFailure(c, errors.New("runtime original input closed before queued suffix"))
					return
				}
				if n == 0 {
					timer := time.NewTimer(10 * time.Millisecond)
					select {
					case <-timer.C:
					case <-c.inputStop:
						timer.Stop()
						return
					}
				}
			}
		}
	}
}

// runtimeInputFailure records delivery loss without claiming process or output
// closure; the original runtime protocol independently controls that boundary.
func (e *executor) runtimeInputFailure(c *command, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c.snapshot.InputError = err.Error()
	c.snapshot.InputClosed = true
	c.snapshot.InputLostBytes = c.snapshot.InputQueuedBytes - c.snapshot.InputWrittenBytes
}

// runtimeOutputLoop stores each actual ordered delta before acknowledging it.
// Root retains backpressure until ACK; HTTP disconnection never cancels this
// loop or the command. Terminal/EOF/owner closure must all be observed.
func (e *executor) runtimeOutputLoop(c *command) {
	var terminal *executorabi.Terminal
	next := uint64(1)
	for {
		reply, err := e.parent.Exchange(c.runtimeID, "poll", nil, nil, 0, 0)
		if err != nil {
			e.completeRuntime(c, terminal, false, err)
			return
		}
		out := reply.Output
		if out == nil || out.Sequence != next {
			e.completeRuntime(c, terminal, false, errors.New("runtime output sequence differs"))
			return
		}
		if terminal != nil && (out.Terminal == nil || *out.Terminal != *terminal) {
			e.completeRuntime(c, terminal, false, errors.New("runtime terminal observation regressed"))
			return
		}
		if out.Terminal != nil {
			value := *out.Terminal
			terminal = &value
		}
		e.mu.Lock()
		if out.Terminal != nil {
			c.stopRuntimeDeadlineLocked("terminal_observed")
		}
		if c.snapshot.IOMode == "pty" {
			if len(out.Stderr) != 0 {
				err = errors.New("PTY runtime emitted a separate stderr stream")
			}
			if len(out.Stdout) > 0 {
				e.appendOutputLocked(c, "pty", out.Stdout)
			}
			if c.snapshot.PTY.EOF && (!out.StdoutEOF || len(out.Stdout) > 0) {
				err = errors.New("PTY runtime EOF regressed")
			}
			c.snapshot.PTY.EOF = out.StdoutEOF
		} else {
			if len(out.Stdout) > 0 {
				e.appendOutputLocked(c, "stdout", out.Stdout)
			}
			if len(out.Stderr) > 0 {
				e.appendOutputLocked(c, "stderr", out.Stderr)
			}
			if c.snapshot.Stdout.EOF && (!out.StdoutEOF || len(out.Stdout) > 0) || c.snapshot.Stderr.EOF && (!out.StderrEOF || len(out.Stderr) > 0) {
				err = errors.New("runtime pipe EOF regressed")
			}
			c.snapshot.Stdout.EOF, c.snapshot.Stderr.EOF = out.StdoutEOF, out.StderrEOF
		}
		e.mu.Unlock()
		if err != nil {
			e.completeRuntime(c, terminal, false, err)
			return
		}
		if _, err = e.parent.Exchange(c.runtimeID, "output-ack", nil, nil, 0, 0); err != nil {
			e.completeRuntime(c, terminal, false, err)
			return
		}
		next++
		if out.Closed {
			e.completeRuntime(c, terminal, true, nil)
			return
		}
		if len(out.Stdout)+len(out.Stderr) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// completeRuntime publishes only the runtime's actual terminal plus full EOF
// and original owner closure. Unknown never becomes a cleanable tombstone.
func (e *executor) completeRuntime(c *command, terminal *executorabi.Terminal, closed bool, err error) {
	e.mu.Lock()
	c.stopRuntimeDeadlineLocked("observation_lost")
	e.mu.Unlock()
	close(c.waitObserved)
	close(c.inputStop)
	<-c.inputDone
	e.mu.Lock()
	defer e.mu.Unlock()
	c.snapshot.InputClosed = true
	c.snapshot.InputLostBytes = c.snapshot.InputQueuedBytes - c.snapshot.InputWrittenBytes
	eof := c.snapshot.Stdout.EOF && c.snapshot.Stderr.EOF
	if c.snapshot.IOMode == "pty" {
		eof = c.snapshot.PTY.EOF
	}
	c.snapshot.State = "unknown"
	if err != nil {
		c.snapshot.Error = err.Error()
	} else if !closed || terminal == nil || !eof {
		c.snapshot.Error = "runtime command closure or output EOF unproven"
	} else {
		c.snapshot.State = "exited"
		if terminal.Code == 1 {
			code := int(terminal.Status)
			c.snapshot.ExitCode = &code
		} else {
			c.snapshot.Signal = int(terminal.Status)
		}
	}
	if err := c.file.Sync(); err != nil {
		c.snapshot.OutputError = err.Error()
	}
	if c.snapshot.OutputError == "" {
		c.snapshot.RawSHA256 = hex.EncodeToString(c.digest.Sum(nil))
	}
	c.snapshot.OutputComplete = c.snapshot.State == "exited" && !c.snapshot.Truncated && c.snapshot.OutputError == ""
	if c.snapshot.State == "exited" && e.active == c.snapshot.CommandID {
		e.active = ""
	}
	close(c.done)
}

// cancelRuntimeLocked sends one root-owned command-domain cancel request. It
// does not signal A or E and leaves actual terminal cause to the wait evidence.
func (e *executor) cancelRuntimeLocked(r request, c *command) response {
	c.stopRuntimeDeadlineLocked("command_cancel")
	result := e.reply(r, "ok", "runtime accepted command-domain cancellation; terminal cause remains separately observed")
	if reply, err := e.parent.Exchange(c.runtimeID, "cancel", nil, nil, 0, 0); err != nil {
		c.snapshot.CancelError = err.Error()
		result.Code, result.Message = "cancel_pending", "runtime cancellation outcome unknown"
	} else {
		c.snapshot.CancelDelivered = reply.Cancel.Delivered
		c.snapshot.CancelError = ""
		c.snapshot.InputClosed = true
	}
	value := snapshotCopy(c)
	result.Command = &value
	return result
}

// resizeRuntimeLocked requires the actual root-owned PTY readback ACK before
// updating application dimensions; the initial command spec stays immutable.
func (e *executor) resizeRuntimeLocked(r request, c *command) response {
	if c.snapshot.State != "running" {
		return e.reply(r, "not_running", "PTY runtime owner is not running")
	}
	reply, err := e.parent.Exchange(c.runtimeID, "resize", nil, nil, r.Rows, r.Columns)
	if err != nil {
		return e.reply(r, "resize_failed", err.Error())
	}
	if reply.Rows != r.Rows || reply.Columns != r.Columns {
		return e.reply(r, "resize_failed", "actual runtime PTY dimensions differ")
	}
	c.snapshot.Rows, c.snapshot.Columns = reply.Rows, reply.Columns
	result := e.reply(r, "ok", "original runtime PTY geometry read back")
	value := snapshotCopy(c)
	result.Command = &value
	return result
}

// closeRuntime freezes new births, cancels active command domains and waits for
// each independently observed closure before asking E's parent adapter to finish.
func (e *executor) closeRuntime(ctx context.Context) error {
	e.mu.Lock()
	e.closed = true
	for _, c := range e.commands {
		c.stopRuntimeDeadlineLocked("session_close")
	}
	e.mu.Unlock()
	if _, err := e.parent.Exchange(0, "freeze", nil, nil, 0, 0); err != nil {
		return err
	}
	e.mu.Lock()
	var waits []<-chan struct{}
	var result error
	for _, c := range e.commands {
		if c.snapshot.State == "running" {
			_, err := e.parent.Exchange(c.runtimeID, "cancel", nil, nil, 0, 0)
			result = errors.Join(result, err)
			waits = append(waits, c.done)
		} else if c.snapshot.State == "unknown" {
			result = errors.Join(result, errors.New("unknown runtime command retained"))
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
	for _, c := range e.commands {
		if c.snapshot.State == "unknown" {
			result = errors.Join(result, errors.New("runtime command closure unknown"))
		}
		if c.file != nil {
			file := c.file
			c.file = nil
			result = errors.Join(result, file.Close())
		}
	}
	e.mu.Unlock()
	if result != nil {
		return result
	}
	_, err := e.parent.Exchange(0, "finish", nil, nil, 0, 0)
	return err
}
