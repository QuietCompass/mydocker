//go:build mydocker_rootful && linux && amd64

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
	"mydocker/internal/shim"
)

// executorTreeReleasedFixture builds synthetic predicate-only facts with real
// fixed policy bytes. No process, namespace, cgroup or network action runs here.
func executorTreeReleasedFixture(t *testing.T) anchorCaseRecord {
	t.Helper()
	record := executorSessionReleasedFixture()
	record.Result.SessionDevpts = nil
	facts := record.Result.ExecutorSession
	facts.TerminalView = nil
	policy, err := security.ResolveExecutorFilters(security.ExecutorECV2)
	if err != nil {
		t.Fatal(err)
	}
	e := security.ExecutorFilterDiagnostic{Source: "pure expected bytes", Instructions: policy.Executor.Instructions, SHA256: policy.Executor.SHA256, NextIndexAbsent: true}
	c := security.ExecutorFilterDiagnostic{Source: "pure expected bytes", Instructions: policy.Command.Instructions, SHA256: policy.Command.SHA256, NextIndexAbsent: true}
	facts.Executor.FinalSnapshot.Filter = e
	raw := []byte(`{"loopback_flags_before":8,"loopback_flags_after":9,"loopback_flags_restored":8,"loopback_socket_closed":true,"transfer_probes":[{"sendmsg_errno":1,"recvmsg_errno":1,"sendmmsg_errno":1,"recvmmsg_errno":1,"pipe_write":1,"pipe_read":1,"tcp_write":1,"tcp_read":1,"owned":7,"closed":7},{"sendmsg_errno":1,"recvmsg_errno":1,"sendmmsg_errno":1,"recvmmsg_errno":1,"pipe_write":1,"pipe_read":1,"tcp_write":1,"tcp_read":1,"owned":7,"closed":7}]}`)
	record.Result.ExecutorTree = &shim.NativeExecutorTreeRecord{}
	if err := json.Unmarshal(raw, record.Result.ExecutorTree); err != nil {
		t.Fatal(err)
	}
	for i := range facts.Commands {
		command := &facts.Commands[i]
		scenario := "orphan"
		if i == 0 {
			scenario = "stubborn"
		}
		command.Spec = shim.ExecutorCommandSpec{IOMode: "pipe", Tree: &shim.ExecutorCommandTreeSpec{Version: 1, Profile: security.ExecutorECV2, Scenario: scenario}}
		if i == 1 {
			command.Nonce = strings.Repeat("e", 64)
			command.InputSHA256 = strings.Repeat("f", 64)
		}
		command.LastResizeFrame = nil
		command.Guard.Snapshot.Filters = []security.ExecutorFilterDiagnostic{e}
		command.Child.Snapshot.Filters = []security.ExecutorFilterDiagnostic{e, c}
		command.Guard.Snapshot.Cgroup = "0::/attempt\n"
		path := "/attempt/command-" + command.Nonce
		command.Child.Snapshot.Cgroup = "0::" + path + "\n"
		value := map[string]any{"version": 1, "profile": security.ExecutorECV2, "cancel_requested": i == 0, "grace_completed": true, "members_drained": true, "proc_close_attempted": true, "proc_closed": true, "closed": true, "core_environment": map[string]any{"boot_id_raw": "11111111-2222-3333-4444-555555555555\n", "core_pattern_raw": "core\n", "verified": true, "limits": map[string]any{"executor": map[string]any{"pid": 10}, "guard": map[string]any{"pid": command.Guard.PID}, "command": map[string]any{"pid": command.Child.PID}}}, "group": map[string]any{"path": path, "original": map[string]any{"mode": unix.S_IFDIR | 0700, "inode": i + 40, "mount_id": 3}, "created": true, "placement_attempted": true, "placed": true, "removed": true, "close_attempted": true, "closed": true, "freezer_observations": []any{map[string]any{"requested": true, "observed": true, "freeze_raw": "1\n", "events_raw": "populated 1\nfrozen 1\n"}, map[string]any{"requested": false, "observed": true, "freeze_raw": "0\n", "events_raw": "populated 1\nfrozen 0\n"}, map[string]any{"requested": true, "observed": true, "freeze_raw": "1\n", "events_raw": "populated 0\nfrozen 1\n"}}}}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		command.Tree = &shim.ExecutorCommandTreeEvidence{}
		if err := json.Unmarshal(raw, command.Tree); err != nil {
			t.Fatal(err)
		}
		for k := 0; k < 2; k++ {
			pid := command.Child.PID
			if k == 1 {
				pid = 100 + i
			}
			member := shim.ExecutorTreeMemberEvidence{Identity: shim.ExecutorTreeMemberIdentity{Version: 1, PID: pid, Start: uint64(90 + k)}, StatRaw: "stat", StatusRaw: "status", CgroupRaw: "0::" + path + "\n", KernelReaped: true, CloseAttempted: true, Closed: true}
			if k == 1 {
				member.ReapedByOriginalParent = true
				member.TerminalStat = "terminal"
				member.Exit.PID = pid
				member.Exit.UID = 65532
				member.Exit.Code = 2
				member.Exit.Status = 15
				key := map[string]any{"session": facts.Nonce, "command": command.Command, "nonce": command.Nonce, "digest": command.InputSHA256}
				// Marshal a struct to preserve the production canonical field order.
				frame := struct {
					Version uint32 `json:"version"`
					Key     any    `json:"key"`
					Action  string `json:"action"`
					Exit    any    `json:"exit"`
					Member  any    `json:"tree_member"`
				}{2, key, "tree-terminal", member.Exit, member.Identity}
				keyRaw := fmt.Sprintf(`{"session":%q,"command":%d,"nonce":%q,"digest":%q}`, facts.Nonce, command.Command, command.Nonce, command.InputSHA256)
				frame.Key = json.RawMessage(keyRaw)
				member.ParentWaitFrame, _ = json.Marshal(frame)
				frame.Action = "tree-reaped"
				member.ParentReapFrame, _ = json.Marshal(frame)
			}
			command.Tree.Members = append(command.Tree.Members, member)
		}
		command.TerminalFrame = executorSessionWitnessFrame("terminal", facts.Nonce, facts.Executor.PayloadSHA256, *command, false)
		command.CommandClosedFrame = executorSessionWitnessFrame("closed", facts.Nonce, facts.Executor.PayloadSHA256, *command, false)
		command.GuardTerminalFrame = executorSessionWitnessFrame("terminal", facts.Nonce, facts.Executor.PayloadSHA256, *command, true)
		command.GuardClosedFrame = executorSessionWitnessFrame("closed", facts.Nonce, facts.Executor.PayloadSHA256, *command, true)
	}
	return record
}

// TestExecutorTreeNativePredicateRequiresOriginals rejects plausible partial
// booleans when actual policy, parent frames, freezer/core or FD facts disagree.
func TestExecutorTreeNativePredicateRequiresOriginals(t *testing.T) {
	if !executorTreeCaseReleased(executorTreeReleasedFixture(t)) {
		t.Fatal("complete synthetic tree rejected")
	}
	cases := map[string]func(*anchorCaseRecord){
		"core pipe": func(v *anchorCaseRecord) {
			v.Result.ExecutorSession.Commands[0].Tree.Core.PatternRaw = "|/usr/helper\n"
		},
		"core limit": func(v *anchorCaseRecord) {
			c := v.Result.ExecutorSession.Commands[0].Tree.Core.Limits["command"]
			c.Hard = 1
			v.Result.ExecutorSession.Commands[0].Tree.Core.Limits["command"] = c
		},
		"tree unknown":    func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.Unknown = true },
		"guard lost":      func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.GuardLost = true },
		"proc unclosed":   func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.ProcClosed = false },
		"cgroup retained": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.Group.Removed = false },
		"freezer incomplete": func(v *anchorCaseRecord) {
			v.Result.ExecutorSession.Commands[0].Tree.Group.FreezerObservations[2].Observed = false
		},
		"A in domain": func(v *anchorCaseRecord) {
			v.Result.ExecutorSession.Commands[0].Tree.Members[0].Identity.PID = v.Result.ExecutorSession.Commands[0].Guard.PID
		},
		"lost consuming frame": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.Members[1].ParentReapFrame = nil },
		"replayed frame": func(v *anchorCaseRecord) {
			v.Result.ExecutorSession.Commands[0].Tree.Members[1].ParentReapFrame = v.Result.ExecutorSession.Commands[1].Tree.Members[1].ParentReapFrame
		},
		"root wait invented":  func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.Members[1].RootReaped = true },
		"E adopted invented":  func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.Members[1].ExecutorAdopted = true },
		"descriptor unknown":  func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.Members[1].Unknown = true },
		"descriptor unclosed": func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Tree.Members[1].Closed = false },
		"C old policy": func(v *anchorCaseRecord) {
			p, _ := security.ResolveExecutorFilters(security.ExecutorECV1)
			v.Result.ExecutorSession.Commands[0].Child.Snapshot.Filters[1].Instructions = p.Command.Instructions
		},
		"TCP not observed":      func(v *anchorCaseRecord) { v.Result.ExecutorTree.TransferProbes[0].TCPRead = 0 },
		"SCM accepted":          func(v *anchorCaseRecord) { v.Result.ExecutorTree.TransferProbes[0].SendmsgErrno = 0 },
		"probe close failed":    func(v *anchorCaseRecord) { v.Result.ExecutorTree.TransferProbes[0].Closed-- },
		"loopback not restored": func(v *anchorCaseRecord) { v.Result.ExecutorTree.LoopbackRestored |= unix.IFF_UP },
		"PID1 not waited":       func(v *anchorCaseRecord) { v.PID1Reaped = false },
		"session unknown":       func(v *anchorCaseRecord) { v.Result.ExecutorSession.Unknown = true },
		"empty domain no EOF":   func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Output.StdoutEOF = false },
		"wrong parent":          func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Child.ParentPID++ },
		"no exec gate":          func(v *anchorCaseRecord) { v.Result.ExecutorSession.Commands[0].Child.FinalVerified = false },
		"E terminal wrong":      func(v *anchorCaseRecord) { v.Result.ExecutorSession.Exit.Status = 9 },
	}
	for name, mutate := range cases {
		t.Run(strings.ReplaceAll(name, " ", "-"), func(t *testing.T) {
			record := executorTreeReleasedFixture(t)
			mutate(&record)
			if executorTreeCaseReleased(record) {
				t.Fatal("partial tree accepted")
			}
		})
	}
}
