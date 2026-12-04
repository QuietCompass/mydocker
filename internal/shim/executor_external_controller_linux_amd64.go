//go:build linux && amd64

package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"mydocker/internal/isolation"
	"mydocker/pkg/executorabi"
)

// externalExecutorController is root's original inherited-pipe endpoint. E's
// application RPC is active while root requests the actual E-parent operations;
// no serialized application command number can construct a retained owner.
type externalExecutorController struct {
	deadlineEOF      bool
	oomEOF           bool
	oomBefore        *ExternalOOMSample
	session          *ExecutorSession
	conn             *executorabi.Conn
	binding          executorabi.Binding
	current          *executorabi.Frame
	next             uint64
	commands         map[uint64]*externalExecutorCommand
	output           io.Writer
	applicationReady bool
	applicationSpool *executorabi.ApplicationSpool
	finishing        bool
}

// externalExecutorCommand retains one public stream window until the next
// authenticated application ACK; private A windows and original waits remain
// independently checked before this application can observe Closed.
type externalExecutorCommand struct {
	command         *ExecutorSessionCommand
	next            uint64
	pending         *executorabi.Output
	privateSequence uint64
	cancelAttempted bool
	cancelDelivered bool
}

// exchangeParent translates only exact private controller requests into the
// public opaque parent ABI, then rebuilds the private reply from validated raw
// fields. The existing pidfd-copy and ptrace validators still decide admission.
func (controller *externalExecutorController) exchangeParent(frame executorSessionFrame) (executorSessionFrame, error) {
	session := controller.session
	if controller.current == nil || frame.Request == nil || controller.current.CommandID == 0 {
		return executorSessionFrame{}, errors.New("external parent action lacks active application command")
	}
	command := session.commands[frame.Request.Command]
	if command == nil || !reflect.DeepEqual(command.request, *frame.Request) {
		return executorSessionFrame{}, errors.New("external parent request differs from original command")
	}
	request := executorabi.NewFrame(controller.binding, controller.current.Sequence, controller.current.CommandID, frame.Action)
	request.Nonce, request.Digest = command.key.Nonce, command.key.Digest
	if frame.Action == "start" {
		raw, digest, err := encodeExecutorGuardInput(command.input)
		if err != nil {
			return executorSessionFrame{}, err
		}
		request.Action = "birth"
		request.Payload = &executorabi.Payload{Bytes: raw, SHA256: digest}
	}
	if frame.Exit != nil {
		request.Terminal = externalTerminal(*frame.Exit)
	}
	if frame.TreeMember != nil {
		request.Member = &executorabi.Member{PID: frame.TreeMember.PID, Start: frame.TreeMember.Start}
	}
	if err := session.setDeadlines(session.anchor.finalGate, session.anchor.ready); err != nil {
		return executorSessionFrame{}, err
	}
	if err := controller.conn.Send(request); err != nil {
		return executorSessionFrame{}, err
	}
	raw, err := controller.conn.Receive()
	if err != nil {
		return executorSessionFrame{}, err
	}
	if raw.Binding != request.Binding || raw.Sequence != request.Sequence || raw.CommandID != request.CommandID || raw.Nonce != request.Nonce || raw.Digest != request.Digest {
		return executorSessionFrame{}, errors.New("external parent reply binding differs")
	}
	if raw.Action == "unknown" {
		session.evidence.FailureFrame, _ = json.Marshal(raw)
		return executorSessionFrame{}, errors.New(raw.Error)
	}
	reply := newExecutorSessionFrame(session.key, raw.Action)
	reply.Request = &command.request
	want := executorabi.NewFrame(request.Binding, request.Sequence, request.CommandID, raw.Action)
	want.Nonce, want.Digest = request.Nonce, request.Digest
	switch request.Action {
	case "birth":
		if raw.Action != "offer" || raw.Offer == nil {
			return reply, errors.New("external parent lacks actual birth offer")
		}
		want.Offer = raw.Offer
		offer := raw.Offer
		reply.PID, reply.FD, reply.ForkAttempted = offer.PID, offer.PIDFD, offer.ForkAttempted
		for _, d := range offer.Stdio {
			reply.Stdio = append(reply.Stdio, privateExternalDescriptor(d))
		}
		for _, h := range offer.Handles {
			reply.Handles = append(reply.Handles, executorSessionHandle{Purpose: h.Purpose, FD: h.FD, Descriptor: privateExternalDescriptor(h.Descriptor)})
		}
	case "copy-ack", "bootstrap", "wait-handoff":
		if raw.Action != "ack" {
			return reply, errors.New("external parent phase ACK differs")
		}
	case "observe":
		if raw.Action != "running" && raw.Action != "terminal" {
			return reply, errors.New("external parent wait observation differs")
		}
		if raw.Action == "terminal" {
			if raw.Terminal == nil {
				return reply, errors.New("external parent terminal missing")
			}
			want.Terminal = raw.Terminal
			exit := privateExternalTerminal(*raw.Terminal)
			reply.Exit = &exit
		}
	case "reap":
		if raw.Action != "closed" || raw.Terminal == nil || request.Terminal == nil || *raw.Terminal != *request.Terminal {
			return reply, errors.New("external parent final wait differs")
		}
		want.Terminal = raw.Terminal
		exit := privateExternalTerminal(*raw.Terminal)
		reply.Exit = &exit
	default:
		return reply, errors.New("external parent operation unavailable")
	}
	if !reflect.DeepEqual(raw, want) {
		return reply, errors.New("external parent reply has extra fields")
	}
	return reply, session.checkLive()
}

// privateExternalDescriptor copies observations only; acceptGuard must still
// getfd through original E and check the copied inode/type/access mode.
func privateExternalDescriptor(d executorabi.Descriptor) CommandAnchorDescriptor {
	return CommandAnchorDescriptor{Number: d.Number, Device: d.Device, Inode: d.Inode, Mode: d.Mode, UID: d.UID, GID: d.GID}
}

// externalTerminal preserves all four kernel wait fields without deriving a
// terminal cause from a signal request or an application exit claim.
func externalTerminal(exit isolation.CommandAnchorExit) *executorabi.Terminal {
	return &executorabi.Terminal{PID: exit.PID, UID: exit.UID, Code: exit.Code, Status: exit.Status}
}

// privateExternalTerminal reconstructs only the value after strict wire shape;
// the existing original child/parent predicates still validate the observation.
func privateExternalTerminal(exit executorabi.Terminal) isolation.CommandAnchorExit {
	return isolation.CommandAnchorExit{PID: exit.PID, UID: exit.UID, Code: exit.Code, Status: exit.Status}
}

// serve runs one ordered application stream for this original E. Each request
// has a bounded active phase, while an idle long-lived application has no fixed
// sixty-second session lifetime. Any ambiguity taints all retained owners.
func (controller *externalExecutorController) serve() (result error) {
	defer func() {
		if result != nil {
			controller.session.mu.Lock()
			controller.session.fail(result)
			controller.session.mu.Unlock()
		}
	}()
	for !controller.finishing {
		if err := controller.session.anchor.ready.SetReadDeadline(time.Time{}); err != nil {
			return err
		}
		request, err := controller.conn.Receive()
		if err != nil {
			controller.oomEOF = err == io.EOF && controller.current == nil && controller.next == 3 && controller.oomBefore != nil
			controller.deadlineEOF = err == io.EOF && controller.current == nil && controller.session.wallTime.observedExpirySignal()
			return err
		}
		if request.Binding != controller.binding || request.Sequence != controller.next || request.Nonce != "" || request.Digest != "" {
			return errors.New("external application sequence or binding differs")
		}
		controller.current = &request
		controller.session.mu.Lock()
		controller.session.deadline = time.Now().Add(30 * time.Second)
		controller.session.mu.Unlock()
		if err := controller.session.wallTime.Check(); err != nil {
			return err
		}
		reply, err := controller.application(request)
		err = errors.Join(err, controller.session.wallTime.Check())
		if err != nil {
			failure := executorabi.NewFrame(controller.binding, request.Sequence, request.CommandID, "unknown")
			failure.Error = boundedExternalError(err)
			return errors.Join(err, controller.sendApplicationReply(failure))
		}
		if err := controller.sendApplicationReply(reply); err != nil {
			return err
		}
		controller.current = nil
		controller.next++
	}
	return nil
}

// sendApplicationReply starts the bounded write for the current application
// frame. An idle interval or a completed parent exchange can leave an expired
// deadline on the same pipe. A failed or partial write remains final.
func (controller *externalExecutorController) sendApplicationReply(frame executorabi.Frame) error {
	session := controller.session
	if err := session.anchor.finalGate.SetWriteDeadline(session.exchangeDeadline()); err != nil {
		return err
	}
	return controller.conn.Send(frame)
}

// boundedExternalError limits diagnostic transport without using a failed
// diagnostic encoding to hide the original control or kernel failure.
func boundedExternalError(err error) string {
	value := fmt.Sprint(err)
	if len(value) > 1024 {
		value = value[:1024]
	}
	return value
}

// application dispatches real structured command/stream operations. Global
// freeze and finish can never create a command or stand in for a missing wait.
func (controller *externalExecutorController) application(request executorabi.Frame) (executorabi.Frame, error) {
	reply := executorabi.NewFrame(controller.binding, request.Sequence, request.CommandID, "ack")
	session := controller.session
	if err := request.Validate(); err != nil {
		return reply, err
	}
	switch request.Action {
	case "application-ready":
		if controller.applicationReady {
			return reply, errors.New("external application readiness repeated")
		}
		session.mu.Lock()
		session.evidence.ApplicationReadyFrame, _ = json.Marshal(request)
		session.mu.Unlock()
		ready, err := executorabi.UnmarshalApplicationReady(request.Data)
		if err != nil {
			return reply, err
		}
		if controller.applicationSpool == nil || controller.applicationSpool.Validate() != nil || ready.Spool != *controller.applicationSpool {
			return reply, errors.New("external actual application spool differs from approved input")
		}
		n, err := controller.output.Write(append(append([]byte(nil), ready.Metadata...), '\n'))
		if err != nil || n != len(ready.Metadata)+1 {
			return reply, errors.Join(io.ErrShortWrite, err)
		}
		if session != nil && session.wallTime == nil && len(controller.commands) == 0 && controller.next == 2 {
			if sample, err := session.anchor.sampleExternalOOM(); err == nil {
				controller.oomBefore = &sample
			}
		}
		controller.applicationReady = true
		return reply, nil
	case "freeze":
		session.mu.Lock()
		defer session.mu.Unlock()
		if err := session.checkLive(); err != nil {
			return reply, err
		}
		if session.evidence.AdmissionFrozen {
			return reply, nil
		}
		session.evidence.AdmissionFrozen = true
		session.evidence.AdmissionFreezeFrame, _ = json.Marshal(request)
		return reply, nil
	case "finish":
		session.mu.Lock()
		defer session.mu.Unlock()
		if !session.evidence.AdmissionFrozen || session.evidence.Unknown {
			return reply, errors.New("external session admission is not cleanly frozen")
		}
		for _, command := range session.commands {
			if !command.evidence.GuardClosed || command.evidence.Unknown || command.tree == nil || !command.tree.evidence.Closed || command.tree.evidence.Unknown {
				return reply, errors.New("external session has unfinished original command")
			}
		}
		controller.finishing = true
		return reply, nil
	case "start":
		if !controller.applicationReady || controller.commands[request.CommandID] != nil {
			return reply, errors.New("external command is repeated or application not ready")
		}
		intent := request.Command.Clone()
		spec := ExecutorCommandSpec{IOMode: intent.IOMode, Rows: intent.Rows, Columns: intent.Columns, Tree: &ExecutorCommandTreeSpec{Version: 2, Profile: "executor-ec-v2", Scenario: "workload"}, Workload: &intent}
		command, err := session.startCommand(spec)
		if command != nil {
			controller.commands[request.CommandID] = &externalExecutorCommand{command: command, next: 1}
		}
		return reply, err
	}
	state := controller.commands[request.CommandID]
	if state == nil {
		return reply, errors.New("external command lacks original owner")
	}
	return controller.commandApplication(state, request, reply)
}

// commandApplication keeps input counts, output retention, cancellation and
// terminal closure distinct; a closed command may only expose its final window.
func (controller *externalExecutorController) commandApplication(state *externalExecutorCommand, request, reply executorabi.Frame) (executorabi.Frame, error) {
	command := state.command
	switch request.Action {
	case "poll":
		reply.Action = "output"
		if state.pending != nil {
			copy := cloneExternalOutput(*state.pending)
			reply.Output = &copy
			return reply, nil
		}
		evidence, err := command.Observe()
		if err != nil {
			return reply, err
		}
		if !evidence.GuardClosed && evidence.Exit.PID != 0 && !command.tree.externalMembersWaited {
			if err := command.DrainTree(false); err != nil {
				return reply, err
			}
			evidence = command.snapshot()
		}
		out := executorabi.Output{Sequence: state.next, Stdout: append([]byte(nil), evidence.Output.Stdout...), Stderr: append([]byte(nil), evidence.Output.Stderr...), StdoutEOF: evidence.Output.StdoutEOF, StderrEOF: evidence.Output.StderrEOF, Closed: evidence.GuardClosed}
		if evidence.Exit.PID != 0 {
			out.Terminal = externalTerminal(evidence.Exit)
		}
		if !evidence.GuardClosed {
			state.privateSequence = evidence.Output.Sequence
		} else {
			out.Stdout = nil
			out.Stderr = nil
			state.privateSequence = 0
		}
		copy := cloneExternalOutput(out)
		state.pending = &copy
		reply.Output = &out
		return reply, nil
	case "output-ack":
		if state.pending == nil {
			return reply, errors.New("external output ACK lacks retained window")
		}
		if state.privateSequence != 0 {
			if err := command.ackExternalWindow(state.privateSequence); err != nil {
				return reply, err
			}
		}
		terminal := state.pending.Terminal != nil && state.pending.StdoutEOF && state.pending.StderrEOF
		if terminal && !state.pending.Closed {
			if command.tree == nil || !command.tree.externalMembersWaited {
				return reply, errors.New("external EOF lacks original member drainage")
			}
			if err := command.completeExternalTree(); err != nil {
				return reply, err
			}
			if err := command.Finish(); err != nil {
				return reply, err
			}
		}
		state.pending = nil
		state.privateSequence = 0
		state.next++
		return reply, nil
	case "input":
		result, err := command.writeExternalInput(request.Data)
		reply.Action = "input-result"
		reply.Input = &result
		return reply, err
	case "close-stdin":
		return reply, command.CloseStdin()
	case "resize":
		err := command.ResizePTY(request.Rows, request.Columns)
		reply.Action = "resize-result"
		reply.Rows, reply.Columns = request.Rows, request.Columns
		return reply, err
	case "cancel":
		reply.Action = "cancel-result"
		if !state.cancelAttempted {
			state.cancelAttempted = true
			evidence, err := command.Observe()
			if err != nil {
				return reply, err
			}
			if !evidence.GuardClosed {
				if err := command.DrainTree(true); err != nil {
					return reply, err
				}
				for _, member := range command.tree.inventory.members {
					if member.evidence.TermAttempted {
						state.cancelDelivered = true
					}
				}
			}
		}
		reply.Cancel = &executorabi.CancelResult{Delivered: state.cancelDelivered}
		return reply, nil
	}
	return reply, errors.New("unsupported external application operation")
}

// cloneExternalOutput prevents the next stream read or caller mutation from
// changing the exact window retained until its authenticated ACK.
func cloneExternalOutput(out executorabi.Output) executorabi.Output {
	out.Stdout = append([]byte(nil), out.Stdout...)
	out.Stderr = append([]byte(nil), out.Stderr...)
	if out.Terminal != nil {
		terminal := *out.Terminal
		out.Terminal = &terminal
	}
	return out
}
