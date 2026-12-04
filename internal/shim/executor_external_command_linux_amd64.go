//go:build linux && amd64

package shim

import (
	"errors"
	"reflect"

	"mydocker/pkg/executorabi"
)

// acceptExternalWindow retains actual A bytes and refuses sequence/EOF drift.
// Repeated sampling while backpressured must return byte-identical windows.
func (command *ExecutorSessionCommand) acceptExternalWindow(output executorSessionOutput) error {
	old := command.evidence.Output
	if output.Sequence == 0 {
		return errors.New("external output sequence absent")
	}
	if output.Sequence == old.Sequence {
		if command.externalOutputAck == old.Sequence || !reflect.DeepEqual(output, old) {
			return errors.New("external retained output changed or repeated after ACK")
		}
		return nil
	}
	if output.Sequence != old.Sequence+1 || old.Sequence != 0 && command.externalOutputAck != old.Sequence {
		return errors.New("external output skipped unacknowledged window")
	}
	if old.StdoutEOF && (!output.StdoutEOF || len(output.Stdout) > 0) || old.StderrEOF && (!output.StderrEOF || len(output.Stderr) > 0) {
		return errors.New("external output appeared after original EOF")
	}
	return nil
}

// ackExternalWindow consumes exactly one actual A window only after external E
// has acknowledged storing it; errors taint the session and cannot be retried.
func (command *ExecutorSessionCommand) ackExternalWindow(sequence uint64) (result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	defer func() {
		if result != nil {
			command.evidence.Unknown = true
			session.fail(result)
		}
	}()
	if !command.key.External || command.evidence.Unknown || session.evidence.Unknown || sequence == 0 || sequence != command.evidence.Output.Sequence || sequence == command.externalOutputAck {
		return errors.New("external root output ACK phase differs")
	}
	frame := newExecutorSessionFrame(command.key, "output-ack")
	frame.OutputSequence = sequence
	reply, err := command.exchange(frame)
	if err != nil {
		return err
	}
	want := newExecutorSessionFrame(command.key, "ack")
	want.OutputSequence = sequence
	if err := executorSessionExact(reply, want); err != nil {
		return err
	}
	command.externalOutputAck = sequence
	command.evidence.Output.Stdout = nil
	command.evidence.Output.Stderr = nil
	return nil
}

// writeExternalInput returns actual written bytes rather than treating an ACK
// as full delivery. The caller retains and explicitly resubmits any suffix.
func (command *ExecutorSessionCommand) writeExternalInput(data []byte) (observed executorabi.InputResult, result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	defer func() {
		if result != nil {
			command.evidence.Unknown = true
			session.fail(result)
		}
	}()
	if !command.key.External || len(data) == 0 || len(data) > executorabi.MaxDataBytes || command.evidence.Unknown || session.evidence.Unknown {
		return observed, errors.New("external input phase differs")
	}
	if command.evidence.CommandClosed {
		return executorabi.InputResult{Closed: true}, nil
	}
	frame := newExecutorSessionFrame(command.key, "write")
	frame.Input = append([]byte(nil), data...)
	reply, err := command.exchange(frame)
	if err != nil {
		return observed, err
	}
	if reply.InputResult == nil || int(reply.InputResult.Written) > len(data) {
		return observed, errors.New("external written count exceeds submitted bytes")
	}
	want := newExecutorSessionFrame(command.key, "ack")
	want.InputResult = reply.InputResult
	if err := executorSessionExact(reply, want); err != nil {
		return observed, err
	}
	return *reply.InputResult, nil
}

// completeExternalTree adds frozen-empty evidence only after every retained
// descendant wait, main C WNOWAIT, acknowledged output and two actual EOFs.
func (command *ExecutorSessionCommand) completeExternalTree() (result error) {
	session := command.session
	session.mu.Lock()
	defer session.mu.Unlock()
	defer func() {
		if result != nil {
			command.evidence.Unknown = true
			if command.tree != nil {
				command.tree.fail(result)
			}
			session.fail(result)
		}
	}()
	tree := command.tree
	if tree == nil || !tree.externalMembersWaited || tree.evidence.Unknown || session.evidence.Unknown || command.evidence.Exit.PID == 0 || !command.evidence.Output.StdoutEOF || !command.evidence.Output.StderrEOF || command.externalOutputAck != command.evidence.Output.Sequence {
		return errors.New("external tree drain lacks original waits or acknowledged EOF")
	}
	if err := tree.empty(); err != nil {
		return err
	}
	tree.evidence.MembersDrained = true
	return nil
}
