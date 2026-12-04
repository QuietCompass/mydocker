//go:build mydocker_rootful && linux && amd64

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/shim"
	"strings"
)

// executorSessionCaseReleased requires concrete complete direct-child owners
// and the private devpts baseline, not a top-level boolean or empty cgroup.
func executorSessionCaseReleased(record anchorCaseRecord) bool {
	child := record.Result
	facts, terminal := child.ExecutorSession, child.SessionDevpts
	if facts == nil || terminal == nil || !record.PID1Reaped || !record.PIDFDClosed || !child.Passed || child.Case != "release" || record.Case != "release" || !child.ProcMounted || !child.ProcUnmounted || child.OwnedFiles == 0 || child.OwnedFiles != child.ClosedFiles {
		return false
	}
	if !facts.Closed || !facts.ControlEOFObserved || !facts.DiagnosticEOFObserved || facts.Diagnostic != "" || len(facts.FailureFrame) != 0 || facts.Unknown || facts.Error != "" || facts.ClosedReferenceDomain || len(facts.ReadyFrame) == 0 || !facts.AdmissionFrozen || len(facts.AdmissionFreezeFrame) == 0 || !facts.ProgramClosed || !facts.TerminalOriginalsClosed || facts.TerminalView == nil || !facts.Executor.Reaped || !facts.Executor.Closed || len(facts.Commands) != 2 {
		return false
	}
	if facts.SchemaVersion != 2 || !facts.Executor.ForkAttempted || !facts.Executor.Forked || !facts.Executor.FinalExecObserved || !facts.Executor.FinalReadbackPassed || !facts.Executor.Adopted || !facts.Executor.Ready || facts.Executor.Failure != "" || facts.Executor.Identity == nil || facts.Executor.FinalSnapshot == nil {
		return false
	}
	if !executorSessionACKMatches(facts.ReadyFrame, facts.Nonce, facts.Executor.PayloadSHA256, "ready") || !executorSessionACKMatches(facts.AdmissionFreezeFrame, facts.Nonce, facts.Executor.PayloadSHA256, "frozen") {
		return false
	}
	if facts.FailureDiagnostic != nil || facts.Exit != (isolation.CommandAnchorExit{PID: facts.Executor.Identity.PID, UID: 65532, Code: 1}) {
		return false
	}
	if !terminal.DevMounted || !terminal.DevptsMounted || !terminal.DevptsUnmounted || !terminal.DevUnmounted || !terminal.BaselineRestored || !terminal.OriginalClosed || terminal.Error != "" || terminal.BeforeMountinfo != terminal.AfterMountinfo {
		return false
	}
	tree := terminal.OriginalTree
	if tree == nil || !tree.Moved || !tree.Restored || !tree.StageRemoved || !tree.HandlesClosed || tree.OwnedHandles < 5 || tree.OwnedHandles != tree.ClosedHandles || tree.Error != "" || tree.MovedMountinfo == "" || tree.RestoreCheckMountinfo != tree.MovedMountinfo || tree.RestoredMountinfo != terminal.BeforeMountinfo || terminal.PreparedMountinfo == "" || len(terminal.ObservedObjects) != 3 || terminal.Prepared == nil {
		return false
	}
	if terminal.ObservedObjects["/dev"] != terminal.Prepared.Dev || terminal.ObservedObjects["/dev/pts"] != terminal.Prepared.Devpts || terminal.ObservedObjects["/dev/pts/ptmx"] != terminal.Prepared.PTMX {
		return false
	}
	for i, command := range facts.Commands {
		if command.FailureDiagnostic != nil || !bytes.Equal(command.TerminalFrame, executorSessionWitnessFrame("terminal", facts.Nonce, facts.Executor.PayloadSHA256, command, false)) || !bytes.Equal(command.GuardTerminalFrame, executorSessionWitnessFrame("terminal", facts.Nonce, facts.Executor.PayloadSHA256, command, true)) || !bytes.Equal(command.GuardClosedFrame, executorSessionWitnessFrame("closed", facts.Nonce, facts.Executor.PayloadSHA256, command, true)) || !bytes.Equal(command.CommandClosedFrame, executorSessionWitnessFrame("closed", facts.Nonce, facts.Executor.PayloadSHA256, command, false)) {
			return false
		}
		if command.Command != uint32(i+1) || len(command.FailureFrame) != 0 || command.Unknown || command.Guard.Unknown || command.Child.Unknown || command.Error != "" || !command.GuardReady || command.ControlCopies != 3 || command.ControlCopiesClosed != 3 || !command.ControlEOFObserved || !command.DiagnosticEOFObserved || command.Diagnostic != "" || !command.CommandClosed || !command.GuardClosed || !command.Output.StdoutEOF || !command.Output.StderrEOF || command.Guard.Snapshot == nil || command.Child.Snapshot == nil {
			return false
		}
		if !executorSessionSnapshotPresent(command.Guard.Snapshot, false) || !executorSessionSnapshotPresent(command.Child.Snapshot, true) {
			return false
		}
		for _, original := range []struct{ copied, bound, attached, ack, bootstrap, exec, verified, detached, handed, reaped, closed, closeAttempted, originalClosed bool }{
			{command.Guard.Copied, command.Guard.Bound, command.Guard.Attached, command.Guard.CopyAcknowledged, command.Guard.BootstrapReleased, command.Guard.FinalExecObserved, command.Guard.FinalVerified, command.Guard.Detached, command.Guard.WaitHandedToParent, command.Guard.ParentReportedReap, command.Guard.ParentReportedClose, command.Guard.OriginalCloseAttempted, command.Guard.OriginalClosed},
			{command.Child.Copied, command.Child.Bound, command.Child.Attached, command.Child.CopyAcknowledged, command.Child.BootstrapReleased, command.Child.FinalExecObserved, command.Child.FinalVerified, command.Child.Detached, command.Child.WaitHandedToParent, command.Child.ParentReportedReap, command.Child.ParentReportedClose, command.Child.OriginalCloseAttempted, command.Child.OriginalClosed},
		} {
			if !original.copied || !original.bound || !original.attached || !original.ack || !original.bootstrap || !original.exec || !original.verified || !original.detached || !original.handed || !original.reaped || !original.closed || !original.closeAttempted || !original.originalClosed {
				return false
			}
		}
		if command.Guard.PID <= 1 || command.Child.PID <= 1 || command.Guard.ParentPID != facts.Executor.Identity.PID || command.Child.ParentPID != command.Guard.PID || command.Guard.PID == command.Child.PID || command.Guard.TerminalStat == "" || command.Child.TerminalStat == "" || command.Exit.PID != command.Child.PID || command.Exit.UID != 65532 {
			return false
		}
	}
	first, second := facts.Commands[0], facts.Commands[1]
	if len(first.LastResizeFrame) != 0 || second.Spec.Rows != 24 || second.Spec.Columns != 80 || !bytes.Equal(second.LastResizeFrame, executorSessionResizeFrame(facts.Nonce, second, 40, 100)) {
		return false
	}
	return first.Spec.IOMode == "pipe" && second.Spec.IOMode == "pty" && first.Guard.PID != second.Guard.PID && first.Child.PID != second.Child.PID && first.Guard.ParentPID == second.Guard.ParentPID && first.CancelAttempted && first.CancelDelivered && !second.CancelAttempted && !second.CancelDelivered && first.Exit.Code == 2 && first.Exit.Status == int32(unix.SIGTERM) && second.Exit.Code == 1 && second.Exit.Status == 0
}

// executorSessionResizeFrame constructs only expected comparison bytes for the
// actual ACK. The initial PTY spec stays separate from the observed resize.
func executorSessionResizeFrame(nonce string, command shim.ExecutorCommandEvidence, rows, columns uint16) []byte {
	key := struct {
		Session string `json:"session"`
		Command uint32 `json:"command"`
		Nonce   string `json:"nonce"`
		Digest  string `json:"digest"`
	}{nonce, command.Command, command.Nonce, command.InputSHA256}
	frame := struct {
		Version uint32 `json:"version"`
		Key     any    `json:"key"`
		Action  string `json:"action"`
		Rows    uint16 `json:"rows"`
		Columns uint16 `json:"columns"`
	}{2, key, "ack", rows, columns}
	raw, _ := json.Marshal(frame)
	return raw
}

// executorSessionWitnessFrame independently reconstructs the only final frames
// allowed for the retained E/A/C topology; these expected bytes are comparison
// values, never emitted as measured evidence or used to authorize native actions.
func executorSessionWitnessFrame(action, nonce, digest string, command shim.ExecutorCommandEvidence, parent bool) []byte {
	key := struct {
		Session string `json:"session"`
		Command uint32 `json:"command"`
		Nonce   string `json:"nonce"`
		Digest  string `json:"digest"`
	}{nonce, command.Command, command.Nonce, command.InputSHA256}
	exit := command.Exit
	var request, output any
	if parent {
		key.Command, key.Nonce, key.Digest = 0, nonce, digest
		exit = isolation.CommandAnchorExit{PID: command.Guard.PID, UID: 65532, Code: 1}
		request = struct {
			Command uint32                   `json:"command"`
			Nonce   string                   `json:"nonce"`
			Digest  string                   `json:"digest"`
			Spec    shim.ExecutorCommandSpec `json:"spec"`
		}{command.Command, command.Nonce, command.InputSHA256, command.Spec}
	} else {
		output = command.Output
	}
	frame := struct {
		Version uint32                      `json:"version"`
		Key     any                         `json:"key"`
		Action  string                      `json:"action"`
		Request any                         `json:"request,omitempty"`
		Exit    isolation.CommandAnchorExit `json:"exit"`
		Output  any                         `json:"output,omitempty"`
	}{2, key, action, request, exit, output}
	raw, _ := json.Marshal(frame)
	return raw
}

// executorSessionSnapshotPresent refuses missing raw evidence. Exact bytes,
// labels and namespaces are independently checked by the root admission and
// external frozen verifier; this predicate cannot promote an empty snapshot.
func executorSessionSnapshotPresent(snapshot *shim.FixedCommandSnapshot, command bool) bool {
	if snapshot == nil || snapshot.Stat == "" || snapshot.Status == "" || snapshot.Label == "" || snapshot.Cgroup == "" || len(snapshot.Namespaces) != 5 || len(snapshot.Descriptors) != 3 {
		return false
	}
	for _, name := range []string{"pid", "mnt", "uts", "ipc", "net"} {
		if snapshot.Namespaces[name] == 0 {
			return false
		}
	}
	count := 1
	if command {
		count = 2
		if len(snapshot.ProgramSHA256) != 64 {
			return false
		}
	}
	if len(snapshot.Filters) != count || !snapshot.Filters[count-1].NextIndexAbsent {
		return false
	}
	for _, filter := range snapshot.Filters {
		if filter.Error != "" || filter.Source == "" || len(filter.SHA256) != 64 || len(filter.Instructions) == 0 {
			return false
		}
	}
	return true
}

// executorSessionACKMatches independently reconstructs the exact public JSON
// facts for a session acknowledgement; a merely nonempty raw frame is insufficient.
func executorSessionACKMatches(raw []byte, nonce, digest, action string) bool {
	for _, value := range []string{nonce, digest} {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != 32 || strings.ToLower(value) != value {
			return false
		}
	}
	key := struct {
		Session string `json:"session"`
		Command uint32 `json:"command"`
		Nonce   string `json:"nonce"`
		Digest  string `json:"digest"`
	}{nonce, 0, nonce, digest}
	want := struct {
		Version uint32 `json:"version"`
		Key     any    `json:"key"`
		Action  string `json:"action"`
	}{2, key, action}
	encoded, err := json.Marshal(want)
	return err == nil && bytes.Equal(raw, encoded)
}
