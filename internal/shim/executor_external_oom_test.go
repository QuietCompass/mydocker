//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/pkg/executorabi"
)

// externalOOMLiveChild constructs the original live-owner relationships normally
// established by the sole waiter. It does not create processes or cgroups.
func externalOOMLiveChild(t *testing.T) *externalExecutorChild {
	t.Helper()
	id := isolation.CommandAnchorIdentity{SchemaVersion: 1, BootID: "12345678-1234-1234-1234-123456789012", PIDNamespace: 21, ParentPID: 1, ParentStart: 32, PID: 8, Start: 64, PGID: 8, SID: 8, ExecutableDev: 9, ExecutableIno: 32}
	wait := isolation.CommandAnchorExit{PID: 8, UID: 26000, Code: 2, Status: 9}
	raw, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	birth := &CommandAnchorBirth{externalExecutor: &externalExecutorBirth{config: RuntimeConfig{Executor: &domain.ExecutorBinding{UID: 26000}}},
		evidence: CommandAnchorBirthEvidence{FinalExecObserved: true, FinalReadbackPassed: true, Adopted: true, Ready: true, Reaped: true, Closed: true, Identity: &id}}
	s := &ExecutorSession{anchor: birth, evidence: ExecutorSessionEvidence{Closed: true, ProgramClosed: true, Exit: wait}}
	s.termination = &executorExternalTermination{session: s, evidence: ExecutorExternalTerminationEvidence{Attempted: true, ExecutorTerminal: wait, AdmissionClosedByTerminal: true, NoChildren: true, ControlEOF: true, DiagnosticEOF: true, KernelClosed: true, OutputGap: true, ProtocolFailure: "EOF"}}
	before := ExternalOOMSample{Group: ExternalOOMGroup{BootID: id.BootID, Device: 1, Inode: 2, MountID: 3, UniqueMountID: 4}, MemoryMax: "134217728\n", Members: "1\n8\n", Events: "low 0\noom 0\noom_kill 0\noom_group_kill 0\n"}
	after := before
	after.Members = "1\n"
	after.Events = "low 0\noom 2\noom_kill 1\noom_group_kill 0\n"
	c := &externalExecutorController{session: s, applicationReady: true, oomBefore: &before, oomEOF: true, next: 3}
	s.external = c
	return &externalExecutorChild{session: s, controller: c, identity: ChildIdentity{Handle: "external-executor-test", EvidenceSHA256: bytesDigest(raw)}, oomAfter: &after}
}

// TestExternalOOMRequiresOriginalSingleChild distinguishes exact wait and group
// attribution from protocol loss, natural exits, resource changes and active commands.
func TestExternalOOMRequiresOriginalSingleChild(t *testing.T) {
	if externalOOMLiveChild(t).closedExternalOOM(io.EOF) == nil {
		t.Fatal("complete original closure rejected")
	}
	if externalOOMLiveChild(t).closedExternalOOM(io.ErrUnexpectedEOF) != nil {
		t.Fatal("partial frame accepted")
	}
	cases := []struct {
		name   string
		change func(*externalExecutorChild)
	}{
		{"ordinary-eof", func(c *externalExecutorChild) { c.controller.oomEOF = false }},
		{"no-before", func(c *externalExecutorChild) { c.controller.oomBefore = nil }},
		{"unready", func(c *externalExecutorChild) { c.controller.applicationReady = false }},
		{"request-pending", func(c *externalExecutorChild) { c.controller.current = &executorabi.Frame{} }},
		{"earlier-action", func(c *externalExecutorChild) { c.controller.next++ }},
		{"live-command", func(c *externalExecutorChild) { c.controller.commands = map[uint64]*externalExecutorCommand{1: {}} }},
		{"retained-command", func(c *externalExecutorChild) { c.session.commands = map[uint32]*ExecutorSessionCommand{1: {}} }},
		{"explicit-signal-attempt", func(c *externalExecutorChild) { c.signalAttempted.Store(true) }},
		{"wall-timer", func(c *externalExecutorChild) { c.session.wallTime = &WallTimeSession{} }},
		{"no-after", func(c *externalExecutorChild) { c.oomAfter = nil }},
		{"ordinary-exit-137", func(c *externalExecutorChild) {
			c.session.evidence.Exit.Code = 1
			c.session.evidence.Exit.Status = 137
			c.session.termination.evidence.ExecutorTerminal = c.session.evidence.Exit
		}},
		{"other-signal", func(c *externalExecutorChild) {
			c.session.evidence.Exit.Status = 15
			c.session.termination.evidence.ExecutorTerminal = c.session.evidence.Exit
		}},
		{"other-e", func(c *externalExecutorChild) { c.session.anchor.evidence.Identity.PID++ }},
		{"other-victim-uid", func(c *externalExecutorChild) { c.session.anchor.externalExecutor.config.Executor.UID++ }},
		{"wrong-consumed-wait", func(c *externalExecutorChild) { c.session.evidence.Exit.UID++ }},
		{"unchecked-birth", func(c *externalExecutorChild) { c.session.anchor.evidence.FinalReadbackPassed = false }},
		{"missing-consumption", func(c *externalExecutorChild) { c.session.anchor.evidence.Reaped = false }},
		{"unknown-descendant", func(c *externalExecutorChild) { c.session.termination.evidence.NoChildren = false }},
		{"unclosed-origin", func(c *externalExecutorChild) { c.session.termination.evidence.KernelClosed = false }},
		{"control-remaining", func(c *externalExecutorChild) { c.session.termination.evidence.ControlPrefix = []byte("x") }},
		{"diagnostic-open", func(c *externalExecutorChild) { c.session.termination.evidence.DiagnosticEOF = false }},
		{"output-complete", func(c *externalExecutorChild) { c.session.termination.evidence.OutputGap = false }},
		{"wrong-boot", func(c *externalExecutorChild) { c.oomAfter.Group.BootID = "87654321-1234-1234-1234-123456789012" }},
		{"different-directory", func(c *externalExecutorChild) { c.oomAfter.Group.Inode++ }},
		{"different-mount", func(c *externalExecutorChild) { c.oomAfter.Group.MountID++ }},
		{"different-unique-mount", func(c *externalExecutorChild) { c.oomAfter.Group.UniqueMountID++ }},
		{"changed-limit", func(c *externalExecutorChild) { c.oomAfter.MemoryMax = "1024\n" }},
		{"unlimited", func(c *externalExecutorChild) {
			c.oomAfter.MemoryMax = "max\n"
			c.controller.oomBefore.MemoryMax = "max\n"
		}},
		{"extra-member", func(c *externalExecutorChild) { c.controller.oomBefore.Members += "9\n" }},
		{"no-member-read", func(c *externalExecutorChild) { c.oomAfter.Members = "" }},
		{"no-kill", func(c *externalExecutorChild) { c.oomAfter.Events = c.controller.oomBefore.Events }},
		{"only-kill", func(c *externalExecutorChild) { c.oomAfter.Events = "oom 0\noom_kill 1\noom_group_kill 0\n" }},
		{"multiple-kills", func(c *externalExecutorChild) { c.oomAfter.Events = "oom 2\noom_kill 2\noom_group_kill 0\n" }},
		{"missing-group-counter", func(c *externalExecutorChild) { c.oomAfter.Events = "oom 1\noom_kill 1\n" }},
		{"group-kill", func(c *externalExecutorChild) { c.oomAfter.Events = "oom 2\noom_kill 1\noom_group_kill 1\n" }},
		{"repeated-counter", func(c *externalExecutorChild) { c.oomAfter.Events += "oom_kill 1\n" }},
		{"counter-regression", func(c *externalExecutorChild) {
			c.controller.oomBefore.Events = "oom 3\noom_kill 0\noom_group_kill 0\n"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := externalOOMLiveChild(t)
			tc.change(c)
			if c.closedExternalOOM(io.EOF) != nil {
				t.Fatal("incomplete original proof accepted")
			}
		})
	}
}

// TestExternalOOMTerminalReopens verifies the immutable v4 checksum and
// decoded proof, including strict rejection in all historical vocabularies.
func TestExternalOOMTerminalReopens(t *testing.T) {
	c := externalOOMLiveChild(t)
	now := time.Unix(10, 0).UTC()
	exit := ChildExitEvidence{Identity: c.identity, OOM: domain.EvidenceUnknown, StartedAt: now, FinishedAt: now}
	if !c.recordExternalOOM(io.EOF, &exit) || c.outputCompletionDiagnostic() != externalOOMOutputGap || exit.OOM != domain.EvidenceUnknown || exit.Signal != "SIGKILL" {
		t.Fatal("wait, local attribution or independent output gap changed")
	}
	spec := testInitSpec(t, "op-oom", "container", "attempt")
	rec, err := NewTerminalRecord(spec, TerminalChildExit, exit.DomainOutcome(), &exit, externalOOMOutputGap, now)
	if err != nil || rec.SchemaVersion != ExternalOOMTerminalVersion || rec.Outcome.OOM != domain.EvidenceUnknown {
		t.Fatal(rec, err)
	}
	path := filepath.Join(privateTempDir(t), "terminal.json")
	store, err := NewFileTerminalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(rec); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileTerminalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := reopened.Load()
	if err != nil || !found || !reflect.DeepEqual(got, rec) {
		t.Fatal("reopened v4 changed", err)
	}
	if err := reopened.Commit(rec); err != nil {
		t.Fatal("exact retry changed", err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"1", "2", "3"} {
		bad := bytes.Replace(raw, []byte(`"schema_version":4`), []byte(`"schema_version":`+v), 1)
		var r TerminalRecord
		if json.Unmarshal(bad, &r) == nil {
			t.Fatal("older version accepted new facts", v)
		}
	}
	text := string(raw)
	for _, bad := range []string{strings.Replace(text, `"children_reaped":true,`, "", 1), strings.Replace(text, `"output_gap":true`, `"output_gap":null`, 1)} {
		var r TerminalRecord
		if json.Unmarshal([]byte(bad), &r) == nil {
			t.Fatal("incomplete new evidence accepted")
		}
	}
	c.oomAfter.Events = "invalid"
	if err := rec.Validate(); err != nil {
		t.Fatal("record aliases original child", err)
	}
}
