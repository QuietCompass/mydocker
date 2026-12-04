//go:build mydocker_rootful && linux && amd64

package main

import (
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
	"mydocker/internal/shim"
	"strings"
	"testing"
)

// executorSessionReleasedFixture supplies synthetic facts only for testing the
// final predicate. It never starts a process, installs a policy or mounts devpts.
func executorSessionReleasedFixture() anchorCaseRecord {
	nonce, digest := strings.Repeat("a", 64), strings.Repeat("b", 64)
	ack := func(action string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"version":2,"key":{"session":%q,"command":0,"nonce":%q,"digest":%q},"action":%q}`, nonce, nonce, digest, action))
	}
	facts := &shim.ExecutorSessionEvidence{SchemaVersion: 2, Nonce: nonce, ReadyFrame: ack("ready"), AdmissionFrozen: true, AdmissionFreezeFrame: ack("frozen"), Closed: true, ProgramClosed: true, ControlEOFObserved: true, DiagnosticEOFObserved: true, TerminalView: &isolation.RootfsViewEvidence{}, TerminalOriginalsClosed: true, Executor: shim.CommandAnchorBirthEvidence{PayloadSHA256: digest, ForkAttempted: true, Forked: true, FinalExecObserved: true, FinalReadbackPassed: true, Adopted: true, Ready: true, Reaped: true, Closed: true, Identity: &isolation.CommandAnchorIdentity{PID: 10}, FinalSnapshot: &shim.CommandAnchorExecSnapshot{}}}
	for i := 0; i < 2; i++ {
		original := shim.ExecutorProcessEvidence{Copied: true, Bound: true, Attached: true, CopyAcknowledged: true, BootstrapReleased: true, FinalExecObserved: true, FinalVerified: true, Detached: true, WaitHandedToParent: true, ParentReportedReap: true, ParentReportedClose: true, OriginalCloseAttempted: true, OriginalClosed: true, TerminalStat: "retained stat", Snapshot: &shim.FixedCommandSnapshot{}}
		command := shim.ExecutorCommandEvidence{Command: uint32(i + 1), Guard: original, Child: original, GuardReady: true, ControlCopies: 3, ControlCopiesClosed: 3, ControlEOFObserved: true, DiagnosticEOFObserved: true, CommandClosed: true, GuardClosed: true, Exit: isolation.CommandAnchorExit{PID: 30 + i, UID: 65532, Code: 1}}
		command.Guard.PID, command.Guard.ParentPID = 20+i, 10
		command.Child.PID, command.Child.ParentPID = 30+i, 20+i
		filter := security.ExecutorFilterDiagnostic{Source: "synthetic pure fixture", SHA256: digest, NextIndexAbsent: true, Instructions: []security.Instruction{{Code: 1}}}
		command.Guard.Snapshot = &shim.FixedCommandSnapshot{Stat: "stat", Status: "status", Label: "label", Cgroup: "cgroup", Namespaces: map[string]uint64{"pid": 1, "mnt": 2, "uts": 3, "ipc": 4, "net": 5}, Descriptors: make([]shim.CommandAnchorDescriptor, 3), Filters: []security.ExecutorFilterDiagnostic{filter}}
		copied := *command.Guard.Snapshot
		copied.Filters = []security.ExecutorFilterDiagnostic{filter, filter}
		copied.ProgramSHA256 = digest
		command.Child.Snapshot = &copied
		command.Output.StdoutEOF, command.Output.StderrEOF = true, true
		command.Spec = shim.ExecutorCommandSpec{IOMode: "pty", Rows: 24, Columns: 80}
		if i == 0 {
			command.Spec = shim.ExecutorCommandSpec{IOMode: "pipe"}
			command.CancelAttempted, command.CancelDelivered = true, true
			command.Exit.Code, command.Exit.Status = 2, int32(unix.SIGTERM)
		}
		command.Nonce = strings.Repeat("c", 64)
		command.InputSHA256 = strings.Repeat("d", 64)
		command.TerminalFrame = executorSessionWitnessFrame("terminal", nonce, digest, command, false)
		command.GuardTerminalFrame = executorSessionWitnessFrame("terminal", nonce, digest, command, true)
		command.GuardClosedFrame = executorSessionWitnessFrame("closed", nonce, digest, command, true)
		command.CommandClosedFrame = executorSessionWitnessFrame("closed", nonce, digest, command, false)
		if i == 1 {
			command.LastResizeFrame = executorSessionResizeFrame(nonce, command, 40, 100)
		}
		facts.Commands = append(facts.Commands, command)
	}
	facts.Exit = isolation.CommandAnchorExit{PID: 10, UID: 65532, Code: 1}
	return anchorCaseRecord{Case: "release", PID1Reaped: true, PIDFDClosed: true, Result: shim.NativeAnchorRecord{Case: "release", Passed: true, ProcMounted: true, ProcUnmounted: true, OwnedFiles: 30, ClosedFiles: 30, ExecutorSession: facts, SessionDevpts: &shim.NativeSessionDevptsRecord{OriginalTree: &shim.NativeSessionDevTreeRecord{Moved: true, Restored: true, StageRemoved: true, HandlesClosed: true, OwnedHandles: 5, ClosedHandles: 5, MovedMountinfo: "moved", RestoreCheckMountinfo: "moved", RestoredMountinfo: "original"}, Prepared: &isolation.RootfsViewEvidence{}, PreparedMountinfo: "prepared", ObservedObjects: map[string]isolation.RootfsViewObjectIdentity{"/dev": {}, "/dev/pts": {}, "/dev/pts/ptmx": {}}, BeforeMountinfo: "original", AfterMountinfo: "original", DevMounted: true, DevptsMounted: true, DevptsUnmounted: true, DevUnmounted: true, BaselineRestored: true, OriginalClosed: true}}}
}

// TestExecutorSessionCaseRequiresEveryOriginal rejects lost ACK, namespace and
// descriptor cleanup, wrong parent topology, unknown trace and guessed terminals.
func TestExecutorSessionCaseRequiresEveryOriginal(t *testing.T) {
	if !executorSessionCaseReleased(executorSessionReleasedFixture()) {
		t.Fatal("complete synthetic facts rejected")
	}
	for name, mutate := range map[string]func(*anchorCaseRecord){
		"resize missing": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[1].LastResizeFrame = nil },
		"resize planned value": func(v *anchorCaseRecord) {
			facts := v.Result.ExecutorSession
			facts.Commands[1].LastResizeFrame = executorSessionResizeFrame(facts.Nonce, facts.Commands[1], 24, 80)
		},
		"resize overwrote initial spec": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[1].Spec.Rows = 40 },
		"E wrong terminal":              func(v *anchorCaseRecord) { v.Result.ExecutorSession.Exit.Status = 1 },
		"A terminal missing":            func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].GuardTerminalFrame = nil },
		"C closed frame wrong": func(v *anchorCaseRecord) {
			v.Result.ExecutorSession.Commands[0].CommandClosedFrame = json.RawMessage(`{}`)
		},
		"A closed frame missing": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].GuardClosedFrame = nil },
		"PID1 wait":              func(v *anchorCaseRecord) { v.PID1Reaped = false }, "PIDFD close": func(v *anchorCaseRecord) { v.PIDFDClosed = false },
		"proc reference": func(v *anchorCaseRecord) { v.Result.ProcUnmounted = false }, "owned FD": func(v *anchorCaseRecord) { v.Result.ClosedFiles-- },
		"unread E control": func(v *anchorCaseRecord) { v.Result.ExecutorSession.ControlEOFObserved = false }, "E diagnostic bytes": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Diagnostic = "unexpected" }, "unknown session": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Unknown = true }, "reference claim": func(v *anchorCaseRecord) { v.Result.ExecutorSession.ClosedReferenceDomain = true },
		"new schema": func(v *anchorCaseRecord) { v.Result.ExecutorSession.SchemaVersion++ }, "ready missing": func(v *anchorCaseRecord) { v.Result.ExecutorSession.ReadyFrame = nil },
		"freeze garbage": func(v *anchorCaseRecord) { v.Result.ExecutorSession.AdmissionFreezeFrame = json.RawMessage(`{}`) },
		"foreign ready": func(v *anchorCaseRecord) {
			v.Result.ExecutorSession.ReadyFrame = append(v.Result.ExecutorSession.ReadyFrame, ' ')
		},
		"no E readback": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Executor.FinalReadbackPassed = false },
		"guard unknown": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Guard.Unknown = true }, "C unknown": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[1].Child.Unknown = true },
		"shared A": func(v *anchorCaseRecord) {
			v.Result.ExecutorSession.Commands[1].Guard.PID = v.Result.ExecutorSession.Commands[0].Guard.PID
		},
		"foreign E": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[1].Guard.ParentPID++ }, "lost detach": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Child.Detached = false },
		"missing wait": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Child.ParentReportedReap = false }, "unclosed original": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Guard.OriginalClosed = false },
		"live stdout": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Output.StdoutEOF = false }, "foreign signal": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Exit.Status = int32(unix.SIGKILL) },
		"second cancelled":     func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[1].CancelDelivered = true },
		"missing raw snapshot": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Child.Snapshot.Status = "" }, "missing filter bytes": func(v *anchorCaseRecord) {
			v.Result.ExecutorSession.Commands[0].Child.Snapshot.Filters[1].Instructions = nil
		},
		"original tree not moved":       func(v *anchorCaseRecord) { v.Result.SessionDevpts.OriginalTree.Moved = false },
		"original tree not restored":    func(v *anchorCaseRecord) { v.Result.SessionDevpts.OriginalTree.Restored = false },
		"stage retained":                func(v *anchorCaseRecord) { v.Result.SessionDevpts.OriginalTree.StageRemoved = false },
		"tree descriptor close failed":  func(v *anchorCaseRecord) { v.Result.SessionDevpts.OriginalTree.HandlesClosed = false },
		"tree descriptor count differs": func(v *anchorCaseRecord) { v.Result.SessionDevpts.OriginalTree.ClosedHandles-- },
		"prepared observation absent":   func(v *anchorCaseRecord) { v.Result.SessionDevpts.Prepared = nil },
		"original object differs": func(v *anchorCaseRecord) {
			o := v.Result.SessionDevpts.ObservedObjects["/dev"]
			o.Inode++
			v.Result.SessionDevpts.ObservedObjects["/dev"] = o
		},
		"prepared raw absent": func(v *anchorCaseRecord) { v.Result.SessionDevpts.PreparedMountinfo = "" },
		"object raw absent":   func(v *anchorCaseRecord) { delete(v.Result.SessionDevpts.ObservedObjects, "/dev") },
		"devpts leak":         func(v *anchorCaseRecord) { v.Result.SessionDevpts.DevptsUnmounted = false }, "mount drift": func(v *anchorCaseRecord) { v.Result.SessionDevpts.AfterMountinfo += "foreign" }, "namespace original close": func(v *anchorCaseRecord) { v.Result.SessionDevpts.OriginalClosed = false },
	} {
		t.Run(name, func(t *testing.T) {
			record := executorSessionReleasedFixture()
			mutate(&record)
			if executorSessionCaseReleased(record) {
				t.Fatal("incomplete ownership accepted")
			}
		})
	}
}
