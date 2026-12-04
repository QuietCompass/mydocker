//go:build mydocker_rootful && linux && amd64

package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
	"mydocker/internal/shim"
)

// executorTreeCaseReleased independently requires positive real tree ownership
// and every actual wait/FD/freezer fact. The guard-loss case is never release.
func executorTreeCaseReleased(record anchorCaseRecord) bool {
	child := record.Result
	facts := child.ExecutorSession
	tree := child.ExecutorTree
	if facts == nil || tree == nil || !record.PID1Reaped || !record.PIDFDClosed || !child.Passed || child.Case != "release" || record.Case != "release" || !child.ProcMounted || !child.ProcUnmounted || child.SessionDevpts != nil || child.OwnedFiles == 0 || child.OwnedFiles != child.ClosedFiles {
		return false
	}
	if tree.GuardDeathAttempted || tree.ExecutorDeathAttempted || tree.GuardLossRefused || tree.LoopbackBefore&unix.IFF_UP != 0 || tree.LoopbackAfter&unix.IFF_UP == 0 || tree.LoopbackRestored != tree.LoopbackBefore || !tree.LoopbackSocketClosed || len(tree.TransferProbes) != 2 {
		return false
	}
	for _, probe := range tree.TransferProbes {
		if probe.SendmsgErrno != 1 || probe.RecvmsgErrno != 1 || probe.SendmmsgErrno != 1 || probe.RecvmmsgErrno != 1 || probe.PipeWrite != 1 || probe.PipeRead != 1 || probe.TCPWrite != 1 || probe.TCPRead != 1 || probe.Owned != 7 || probe.Closed != 7 {
			return false
		}
	}

	if !facts.Closed || facts.Unknown || facts.Error != "" || facts.ClosedReferenceDomain || len(facts.Commands) != 2 || facts.TerminalView != nil || !facts.ProgramClosed || !facts.Executor.Reaped || !facts.Executor.Closed || facts.Executor.Identity == nil || facts.Executor.FinalSnapshot == nil || !facts.AdmissionFrozen || !facts.ControlEOFObserved || !facts.DiagnosticEOFObserved || facts.Diagnostic != "" || len(facts.FailureFrame) != 0 || facts.FailureDiagnostic != nil {
		return false
	}
	if facts.SchemaVersion != 2 || facts.Exit != (isolation.CommandAnchorExit{PID: facts.Executor.Identity.PID, UID: 65532, Code: 1}) || !facts.Executor.FinalReadbackPassed || !facts.Executor.FinalExecObserved || !facts.Executor.Adopted || !facts.Executor.Ready || facts.Executor.Failure != "" {
		return false
	}
	if !executorSessionACKMatches(facts.ReadyFrame, facts.Nonce, facts.Executor.PayloadSHA256, "ready") || !executorSessionACKMatches(facts.AdmissionFreezeFrame, facts.Nonce, facts.Executor.PayloadSHA256, "frozen") {
		return false
	}
	policy, err := security.ResolveExecutorFilters(security.ExecutorECV2)
	if err != nil {
		return false
	}
	if !reflect.DeepEqual(facts.Executor.FinalSnapshot.Filter.Instructions, policy.Executor.Instructions) || facts.Executor.FinalSnapshot.Filter.SHA256 != policy.Executor.SHA256 || !facts.Executor.FinalSnapshot.Filter.NextIndexAbsent {
		return false
	}
	for index, command := range facts.Commands {
		if command.Tree == nil || command.Spec.Tree == nil || command.Spec.Tree.Profile != security.ExecutorECV2 || command.Spec.Tree.Version != 1 || command.Spec.IOMode != "pipe" || command.Unknown || command.Error != "" || command.Guard.Unknown || command.Child.Unknown || command.FailureDiagnostic != nil || len(command.FailureFrame) != 0 || !command.GuardReady || !command.CommandClosed || !command.GuardClosed || !command.Output.StdoutEOF || !command.Output.StderrEOF || len(command.Output.Stderr) != 0 || command.ControlCopies != 3 || command.ControlCopiesClosed != 3 || !command.ControlEOFObserved || !command.DiagnosticEOFObserved || command.Diagnostic != "" {
			return false
		}
		if command.Command != uint32(index+1) || command.Guard.ParentPID != facts.Executor.Identity.PID || command.Child.ParentPID != command.Guard.PID || command.Exit.PID != command.Child.PID || command.Exit.UID != 65532 {
			return false
		}
		for _, original := range []shim.ExecutorProcessEvidence{command.Guard, command.Child} {
			if !original.Copied || !original.Bound || !original.Attached || !original.CopyAcknowledged || !original.BootstrapReleased || !original.FinalExecObserved || !original.FinalVerified || !original.Detached || !original.WaitHandedToParent || !original.ParentReportedClose || !original.OriginalCloseAttempted {
				return false
			}
		}
		if !executorSessionSnapshotPresent(command.Guard.Snapshot, false) || !executorSessionSnapshotPresent(command.Child.Snapshot, true) || !command.Guard.OriginalClosed || !command.Child.OriginalClosed || !command.Guard.ParentReportedReap || !command.Child.ParentReportedReap || command.Guard.TerminalStat == "" || command.Child.TerminalStat == "" {
			return false
		}
		if !bytes.Equal(command.TerminalFrame, executorSessionWitnessFrame("terminal", facts.Nonce, facts.Executor.PayloadSHA256, command, false)) || !bytes.Equal(command.CommandClosedFrame, executorSessionWitnessFrame("closed", facts.Nonce, facts.Executor.PayloadSHA256, command, false)) || !bytes.Equal(command.GuardTerminalFrame, executorSessionWitnessFrame("terminal", facts.Nonce, facts.Executor.PayloadSHA256, command, true)) || !bytes.Equal(command.GuardClosedFrame, executorSessionWitnessFrame("closed", facts.Nonce, facts.Executor.PayloadSHA256, command, true)) {
			return false
		}
		if !reflect.DeepEqual(command.Guard.Snapshot.Filters[0].Instructions, policy.Executor.Instructions) || !reflect.DeepEqual(command.Child.Snapshot.Filters[0].Instructions, policy.Executor.Instructions) || !reflect.DeepEqual(command.Child.Snapshot.Filters[1].Instructions, policy.Command.Instructions) {
			return false
		}
		t := command.Tree
		g := t.Group
		if g.Path != strings.TrimSuffix(strings.TrimPrefix(command.Guard.Snapshot.Cgroup, "0::"), "\n")+"/command-"+command.Nonce {
			return false
		}
		if t.Version != 1 || t.Profile != security.ExecutorECV2 || t.Unknown || t.Error != "" || t.GuardLost || !t.GraceCompleted || !t.MembersDrained || !t.Closed || !t.ProcCloseAttempted || !t.ProcClosed || !t.Core.Verified || len(t.Core.Limits) != 3 || t.Core.PatternRaw == "" || strings.HasPrefix(t.Core.PatternRaw, "|") || t.Core.BootIDRaw == "" {
			return false
		}
		for role, limit := range t.Core.Limits {
			pid := command.Child.PID
			if role == "executor" {
				pid = facts.Executor.Identity.PID
			} else if role == "guard" {
				pid = command.Guard.PID
			} else if role != "command" {
				return false
			}
			if limit.PID != pid || limit.Soft != 0 || limit.Hard != 0 {
				return false
			}
		}
		if !g.Created || !g.PlacementAttempted || !g.Placed || !g.Removed || !g.CloseAttempted || !g.Closed || g.Unknown || g.Error != "" || g.Original.Mode != unix.S_IFDIR|0700 || g.Original.UID != 0 || g.Original.GID != 0 || g.Original.Inode == 0 || g.Original.MountID == 0 || command.Child.Snapshot.Cgroup != "0::"+g.Path+"\n" || command.Guard.Snapshot.Cgroup == command.Child.Snapshot.Cgroup || len(g.FreezerObservations) != 3 {
			return false
		}
		for i, row := range g.FreezerObservations {
			if row.Requested != (i != 1) || !row.Observed || row.EventsRaw == "" || row.FreezeRaw != []string{"1\n", "0\n", "1\n"}[i] {
				return false
			}
		}
		if len(t.Members) < 2 {
			return false
		}
		adopted := 0
		for _, member := range t.Members {
			if member.Identity.Version != 1 || member.Identity.PID <= 1 || member.Identity.PID == command.Guard.PID || member.Identity.PID == facts.Executor.Identity.PID || member.Identity.Start == 0 || member.StatRaw == "" || member.StatusRaw == "" || member.CgroupRaw != "0::"+g.Path+"\n" || !member.KernelReaped || !member.CloseAttempted || !member.Closed || member.Unknown || member.Error != "" || member.ExecutorAdopted || member.RootAdopted || member.RootWaitAttempted || member.RootReaped {
				return false
			}
			if member.Identity.PID != command.Child.PID && !member.ReapedByOriginalParent {
				return false
			}
			if member.ReapedByOriginalParent {
				adopted++
				if member.TerminalStat == "" || !executorTreeMemberFrame(member.ParentWaitFrame, facts.Nonce, command, member, "tree-terminal") || !executorTreeMemberFrame(member.ParentReapFrame, facts.Nonce, command, member, "tree-reaped") {
					return false
				}
			}
		}
		if adopted < 1 {
			return false
		}
		if index == 0 {
			if command.Spec.Tree.Scenario != "stubborn" || !t.CancelRequested {
				return false
			}
		} else {
			if command.Spec.Tree.Scenario != "orphan" || t.CancelRequested || command.Exit.Code != 1 || command.Exit.Status != 0 {
				return false
			}
		}
	}
	return facts.Commands[0].Nonce != facts.Commands[1].Nonce && facts.Commands[0].InputSHA256 != facts.Commands[1].InputSHA256 && facts.Commands[0].Guard.PID != facts.Commands[1].Guard.PID && facts.Commands[0].Child.PID != facts.Commands[1].Child.PID
}

// executorTreeMemberFrame compares the complete actual parent wire frame to
// the retained original identity/terminal; booleans alone cannot satisfy it.
func executorTreeMemberFrame(raw []byte, nonce string, command shim.ExecutorCommandEvidence, member shim.ExecutorTreeMemberEvidence, action string) bool {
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
		Exit    any    `json:"exit"`
		Member  any    `json:"tree_member"`
	}{2, key, action, member.Exit, member.Identity}
	expected, err := json.Marshal(frame)
	return err == nil && bytes.Equal(raw, expected)
}
