//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"mydocker/internal/isolation"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
	"mydocker/internal/strictjson"
	"os"
	"reflect"
	"time"
)

const quotaFixedFrameLimit = 512 << 10

// quotaFixedFrame is an internal controller/PID1 protocol. Only the original
// typed factory owns its pipe endpoints; receipt bytes cannot construct owners.
type quotaFixedFrame struct {
	Version  uint32                                `json:"version"`
	Binding  string                                `json:"binding"`
	Action   string                                `json:"action"`
	Metadata *snapshot.QuotaNamespaceRuntimeRootfs `json:"metadata,omitempty"`
	Session  *shim.ExecutorSessionEvidence         `json:"session,omitempty"`
	Failure  string                                `json:"failure,omitempty"`
}

// writeQuotaFixedFrame emits one bounded canonical frame without shell parsing
// or passing a path, descriptor, argv or arbitrary cleanup function to PID1.
func writeQuotaFixedFrame(writer io.Writer, frame quotaFixedFrame) error {
	raw, err := json.Marshal(frame)
	if err != nil || len(raw) == 0 || len(raw) > quotaFixedFrameLimit {
		return errors.Join(errors.New("quota fixed frame exceeds bound"), err)
	}
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(raw)))
	for _, part := range [][]byte{header[:], raw} {
		n, err := writer.Write(part)
		if err != nil || n != len(part) {
			return errors.Join(io.ErrShortWrite, err)
		}
	}
	return nil
}

// writeQuotaFixedFailure preserves a bounded original session snapshot on the
// existing PID1 pipe before error exit. The failed action never authorizes a
// lifecycle transition, even when its diagnostic snapshot looks complete.
func writeQuotaFixedFailure(writer io.Writer, binding string, facts shim.ExecutorSessionEvidence, cause error) error {
	if cause == nil {
		return errors.New("fixed PID1 failure snapshot requires an error")
	}
	message := cause.Error()
	if len(message) > 4096 {
		message = message[:4096]
	}
	return writeQuotaFixedFrame(writer, quotaFixedFrame{Version: 1, Binding: binding, Action: "failed", Session: &facts, Failure: message})
}

// readQuotaFixedFrame rejects oversized, partial, duplicate and noncanonical
// frames. A returned frame is evidence only; the live owner checks its binding.
func readQuotaFixedFrame(reader io.Reader) (quotaFixedFrame, error) {
	var out quotaFixedFrame
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return out, err
	}
	size := binary.LittleEndian.Uint32(header[:])
	if size == 0 || size > quotaFixedFrameLimit {
		return out, errors.New("quota fixed frame length invalid")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(reader, raw); err != nil {
		return out, err
	}
	if err := strictjson.Decode(raw, &out); err != nil {
		return out, err
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(canonical, raw) {
		return out, errors.New("quota fixed frame is incomplete or noncanonical")
	}
	return out, nil
}

// quotaFixedCommandProcess retains the actual cloned PID1 and only its fixed
// session pipes. The native factory alone binds this object to a known program,
// original pidfd, sealed input and one consuming wait owner; no reopen exists.
type quotaFixedCommandProcess struct {
	anchor                   quotaChildlessAnchor
	pidfd                    int
	process                  *os.Process
	input, output, stderr    *os.File
	binding                  string
	ready, last              quotaFixedFrame
	started, frozen, stopped bool
	uncertain                error
	terminal                 isolation.CommandAnchorExit
	diagnostic               []byte
	diagnosticEOF            bool
	diagnosticError          string
	failureFrame             json.RawMessage
	close                    func(*os.File) error
	releaseProcess           func(*os.Process) error
}

// verifyLive checks the original PID1 before every command or effect. It never
// adopts a received PID or converts a terminal process into fresh authority.
func (child *quotaFixedCommandProcess) verifyLive(ctx context.Context) error {
	if child == nil || child.anchor == nil || child.process == nil || child.pidfd < 0 || child.input == nil || child.output == nil || child.close == nil || child.stopped || child.uncertain != nil || ctx == nil || ctx.Err() != nil {
		return errors.New("fixed PID1 original unavailable")
	}
	_, ended, err := child.anchor.ObserveExit(ctx)
	if err != nil || ended {
		return errors.Join(errors.New("fixed PID1 is no longer live"), err)
	}
	return nil
}

// retainFailure copies only a canonical diagnostic received over this child's
// original pipe and binding. Its session fields remain untrusted observations;
// the caller must still reject the response and taint the live owner.
func (child *quotaFixedCommandProcess) retainFailure(frame quotaFixedFrame) error {
	if frame.Version != 1 || frame.Binding != child.binding || frame.Action != "failed" || frame.Metadata != nil || frame.Session == nil || frame.Failure == "" || len(frame.Failure) > 4096 {
		return nil
	}
	raw, err := json.Marshal(frame)
	if err == nil && child.failureFrame == nil {
		child.failureFrame = raw
	}
	return errors.Join(errors.New("fixed PID1 reported failure: "+frame.Failure), err)
}

// exchange checks both original liveness and exact pipe protocol. Any error
// after the known owner exists permanently closes its effect admission.
func (child *quotaFixedCommandProcess) exchange(ctx context.Context, action, reply string, metadata *snapshot.QuotaNamespaceRuntimeRootfs) (out quotaFixedFrame, resultErr error) {
	defer func() {
		if resultErr != nil {
			child.uncertain = errors.Join(child.uncertain, resultErr)
		}
	}()
	if err := child.verifyLive(ctx); err != nil {
		return out, err
	}
	deadline := time.Now().Add(10 * time.Second)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	if err := errors.Join(child.input.SetWriteDeadline(deadline), child.output.SetReadDeadline(deadline)); err != nil {
		return out, err
	}
	if err := writeQuotaFixedFrame(child.input, quotaFixedFrame{Version: 1, Binding: child.binding, Action: action, Metadata: metadata}); err != nil {
		return out, err
	}
	out, err := readQuotaFixedFrame(child.output)
	if err != nil {
		return out, err
	}
	if err := child.retainFailure(out); err != nil {
		return out, err
	}
	if out.Version != 1 || out.Binding != child.binding || out.Action != reply || out.Metadata != nil || out.Session == nil || out.Failure != "" {
		return out, errors.New("fixed PID1 response binding differs")
	}
	if err := validateQuotaFixedSession(child.ready.Session, out.Session, reply); err != nil {
		return out, err
	}
	child.last = out
	return out, nil
}

// validateQuotaFixedSession binds E's immutable birth across the fixed single C
// and checks the actual session's role-specific final, wait, drain and Close
// facts. These values are accepted only over the original fixed PID1 pipes.
func validateQuotaFixedSession(original, actual *shim.ExecutorSessionEvidence, phase string) error {
	if phase != "ready" && phase != "written" && phase != "frozen" && phase != "closed" {
		return errors.New("unknown fixed quota session phase")
	}
	// ExecutorSession.Close marks terminal originals only when it actually owns
	// a terminal. This fixed pipe caller never acquires that optional owner.
	if actual != nil && (actual.TerminalView != nil || actual.TerminalOriginalsClosed) {
		return errors.New("fixed pipe session cannot own terminal originals")
	}
	if actual == nil || len(actual.ReadyFrame) == 0 || actual.TerminalView != nil || actual.SchemaVersion != 2 || actual.Unknown || actual.FailureDiagnostic != nil || actual.Error != "" || actual.ClosedReferenceDomain || actual.Executor.Identity == nil || !actual.Executor.Forked || !actual.Executor.FinalReadbackPassed || !actual.Executor.Adopted || !actual.Executor.Ready {
		return errors.New("fixed executor original birth incomplete")
	}
	if original != nil && (actual.Nonce != original.Nonce || !reflect.DeepEqual(actual.Executor.Identity, original.Executor.Identity) || actual.Executor.PayloadSHA256 != original.Executor.PayloadSHA256 || !bytes.Equal(actual.ReadyFrame, original.ReadyFrame)) {
		return errors.New("fixed executor incarnation changed")
	}
	if phase == "ready" {
		if len(actual.Commands) != 0 || actual.Closed || actual.AdmissionFrozen {
			return errors.New("fixed E is not command-free live original")
		}
		return nil
	}
	if len(actual.Commands) != 1 {
		return errors.New("fixed quota session command count differs")
	}
	command := actual.Commands[0]
	if command.FailureDiagnostic != nil || command.CancelAttempted || command.CancelDelivered || command.Unknown || command.Error != "" || command.Command != 1 || command.Spec.IOMode != "pipe" || !command.GuardReady || !command.Guard.Bound || !command.Child.Bound || !command.Guard.CopyAcknowledged || !command.Child.CopyAcknowledged || !command.Guard.FinalVerified || !command.Child.FinalVerified || !command.Guard.Detached || !command.Child.Detached || command.Guard.ParentPID != actual.Executor.Identity.PID || command.Child.ParentPID != command.Guard.PID || command.ControlCopies != 3 {
		return errors.New("fixed quota E/A/C ownership differs")
	}
	if phase == "written" || phase == "frozen" {
		if actual.Closed || command.Exit.PID != 0 || command.CommandClosed || command.GuardClosed {
			return errors.New("fixed C did not remain live after its write")
		}
		if !bytes.Contains(command.Output.Stdout, []byte("quota-write-read-close:4096\n")) {
			return errors.New("fixed C did not confirm bounded write/read/close")
		}
	}
	if (phase == "frozen" || phase == "closed") && (!actual.AdmissionFrozen || len(actual.AdmissionFreezeFrame) == 0) {
		return errors.New("fixed executor admission was not irreversibly frozen")
	}
	if phase == "closed" {
		if !actual.ControlEOFObserved || !actual.DiagnosticEOFObserved || !actual.Closed || !actual.ProgramClosed || !actual.Executor.Closed || !actual.Executor.Reaped || !command.CommandClosed || !command.GuardClosed || !command.Child.OriginalClosed || !command.Guard.OriginalClosed || !command.Child.ParentReportedReap || !command.Guard.ParentReportedReap || !command.Child.ParentReportedClose || !command.Guard.ParentReportedClose || !command.Output.StdoutEOF || !command.Output.StderrEOF || command.ControlCopiesClosed != 3 || !command.ControlEOFObserved || !command.DiagnosticEOFObserved || command.Exit.PID != command.Child.PID || command.Exit.UID != 65532 || command.Exit.Code != 1 || command.Exit.Status != 0 || actual.Exit.PID != actual.Executor.Identity.PID || actual.Exit.UID != 65532 || actual.Exit.Code != 1 || actual.Exit.Status != 0 {
			return errors.New("fixed executor complete normal closure missing")
		}
		if err := validateQuotaFixedRetirementFrames(actual); err != nil {
			return err
		}
	}
	return nil
}

// run starts only the known one-slot command after the owner durably prepares
// the new root metadata. A lost write/response never permits a second command.
func (child *quotaFixedCommandProcess) run(ctx context.Context, metadata snapshot.QuotaNamespaceRuntimeRootfs) error {
	if child.started || child.frozen {
		return errors.New("fixed command lifetime already consumed")
	}
	child.started = true
	_, err := child.exchange(ctx, "run", "written", &metadata)
	return err
}

// freeze obtains the actual persistent E ACK while C is still known and live.
// Local admission is consumed before the exchange so response loss cannot retry.
func (child *quotaFixedCommandProcess) freeze(ctx context.Context) error {
	if !child.started || child.frozen {
		return errors.New("fixed command freeze is unavailable")
	}
	child.frozen = true
	_, err := child.exchange(ctx, "freeze", "frozen", nil)
	return err
}

// stop completes the fixed session before normal EOF terminates PID1, then
// retains its original zombie until the sole consuming wait and all pipe/handle
// Close operations finish. This sequence does not depend on quota retirement.
func (child *quotaFixedCommandProcess) stop(ctx context.Context) (resultErr error) {
	if child == nil || !child.started || !child.frozen || child.stopped {
		return errors.New("fixed PID1 stop predecessor differs")
	}
	defer func() {
		if resultErr != nil {
			child.uncertain = errors.Join(child.uncertain, resultErr)
		}
	}()
	if _, err := child.exchange(ctx, "finish", "closed", nil); err != nil {
		return err
	}
	child.stopped = true
	input := child.input
	child.input = nil
	if err := child.close(input); err != nil {
		return err
	}
	var extra [1]byte
	n, err := child.output.Read(extra[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		return errors.Join(errors.New("fixed PID1 stdout not drained to EOF"), err)
	}
	if err := child.readDiagnostic(ctx); err != nil {
		return err
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		exit, terminal, err := child.anchor.ObserveExit(ctx)
		if err != nil {
			return err
		}
		if terminal {
			if exit.PID != child.anchor.Identity().PID || exit.UID != 0 || exit.Code != 1 || exit.Status != 0 {
				return errors.New("fixed PID1 abnormal exit")
			}
			child.terminal = exit
			original := child.anchor.Identity()
			if err := child.anchor.ReapAfter(ctx, func(id isolation.CommandAnchorIdentity, actual isolation.CommandAnchorExit) error {
				if id != original || actual != exit || validateQuotaFixedSession(child.ready.Session, child.last.Session, "closed") != nil {
					return errors.New("fixed PID1 terminal owner changed")
				}
				return nil
			}); err != nil {
				return err
			}
			if !child.anchor.Released() {
				return errors.New("fixed PID1 pidfd close unconfirmed")
			}
			child.pidfd = -1
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errors.New("fixed PID1 normal exit timed out")
		case <-tick.C:
		}
	}
	for _, slot := range []**os.File{&child.output, &child.stderr} {
		if *slot != nil {
			f := *slot
			*slot = nil
			resultErr = errors.Join(resultErr, child.close(f))
		}
	}
	if child.process != nil {
		p := child.process
		child.process = nil
		if child.releaseProcess == nil {
			resultErr = errors.Join(resultErr, errors.New("fixed PID1 process handle closer unavailable"))
		} else {
			resultErr = errors.Join(resultErr, child.releaseProcess(p))
		}
	}
	return resultErr
}

// readDiagnostic consumes a bounded prefix and requires actual EOF on the
// original PID1 stderr pipe. Unexpected bytes and read errors remain evidence;
// a successful Close alone can never publish diagnostic-drained ownership.
func (child *quotaFixedCommandProcess) readDiagnostic(ctx context.Context) error {
	if child.stderr == nil || child.diagnosticEOF || child.diagnosticError != "" {
		return errors.New("PID1 diagnostic original unavailable or already consumed")
	}
	deadline := time.Now().Add(10 * time.Second)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	if err := child.stderr.SetReadDeadline(deadline); err != nil {
		child.diagnosticError = err.Error()
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(child.stderr, (64<<10)+1))
	child.diagnostic = append([]byte(nil), raw...)
	if len(raw) > 64<<10 {
		child.diagnostic = child.diagnostic[:64<<10]
		err = errors.Join(err, errors.New("PID1 diagnostic exceeded bounded prefix"))
	}
	child.diagnosticEOF = err == nil
	if err == nil && len(raw) != 0 {
		err = errors.New("fixed PID1 wrote unexpected diagnostic bytes")
	}
	if err != nil {
		child.diagnosticError = err.Error()
	}
	return err
}

// quotaFixedRetirementFrame admits only the known terminal/closed protocol
// shape. Extra action fields cannot hide inside diagnostic raw JSON.
type quotaFixedRetirementFrame struct {
	Version uint32 `json:"version"`
	Key     struct {
		Session string `json:"session"`
		Command uint32 `json:"command"`
		Nonce   string `json:"nonce"`
		Digest  string `json:"digest"`
	} `json:"key"`
	Action  string                       `json:"action"`
	Request json.RawMessage              `json:"request,omitempty"`
	Exit    *isolation.CommandAnchorExit `json:"exit,omitempty"`
	Output  json.RawMessage              `json:"output,omitempty"`
}

// validateQuotaFixedRetirementFrames requires the actual A terminal/close and
// C close frames to agree with this session's immutable envelope and observations.
func validateQuotaFixedRetirementFrames(session *shim.ExecutorSessionEvidence) error {
	command := session.Commands[0]
	request, err := json.Marshal(struct {
		Command uint32                   `json:"command"`
		Nonce   string                   `json:"nonce"`
		Digest  string                   `json:"digest"`
		Spec    shim.ExecutorCommandSpec `json:"spec"`
	}{command.Command, command.Nonce, command.InputSHA256, command.Spec})
	if err != nil {
		return err
	}
	output, err := json.Marshal(command.Output)
	if err != nil {
		return err
	}
	for _, item := range []struct {
		raw     json.RawMessage
		action  string
		command bool
	}{{command.GuardTerminalFrame, "terminal", false}, {command.GuardClosedFrame, "closed", false}, {command.CommandClosedFrame, "closed", true}} {
		var actual quotaFixedRetirementFrame
		if len(item.raw) == 0 || strictjson.Decode(item.raw, &actual) != nil {
			return errors.New("fixed command retirement frame incomplete")
		}
		want := quotaFixedRetirementFrame{Version: 2, Action: item.action}
		want.Key.Session = session.Nonce
		if item.command {
			want.Key.Command = command.Command
			want.Key.Nonce = command.Nonce
			want.Key.Digest = command.InputSHA256
			exit := command.Exit
			want.Exit = &exit
			want.Output = output
		} else {
			want.Key.Nonce = session.Nonce
			want.Key.Digest = session.Executor.PayloadSHA256
			want.Request = request
			want.Exit = &isolation.CommandAnchorExit{PID: command.Guard.PID, UID: 65532, Code: 1, Status: 0}
		}
		expected, err := json.Marshal(want)
		if err != nil || !bytes.Equal(expected, item.raw) {
			return errors.Join(errors.New("fixed command retirement frame differs from originals"), err)
		}
	}
	return nil
}
