//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
	clientapi "mydocker/pkg/client"
)

const runningBootScope = "m5-running-prepared-cross-boot-v1"

type runningBootProof struct {
	Wrapper       shim.Observation         `json:"wrapper"`
	Identity      map[string]string        `json:"identity"`
	State         bootFile                 `json:"state"`
	OriginalFiles map[string]bootFile      `json:"original_files"`
	Live          []rootfulM5ReconnectLive `json:"live"`
	Wait          v1.WaitContainerResponse `json:"wait"`
	Operation     v1.OperationResponse     `json:"operation"`
}

// runningBootFiles binds both immutable launch/config pairs to their physical
// originals and refuses an unknown owner or a path derived from unvalidated input.
func runningBootFiles(t *testing.T, runtimeRoot string, live []rootfulM5ReconnectLive) map[string]bootFile {
	t.Helper()
	root := filepath.Join(runtimeRoot, "owners")
	list, err := os.ReadDir(root)
	if err != nil || len(list) != 2 || len(live) != 2 {
		t.Fatalf("expected exactly two retained owners: %v %v", list, err)
	}
	files := make(map[string]bootFile)
	for _, owner := range live {
		if err := owner.Owner.Validate(); err != nil {
			t.Fatal(err)
		}
		for name, digest := range map[string]string{"shim.json": owner.ConfigSHA256, "launch.json": owner.LaunchSHA256} {
			key := filepath.Join(owner.Owner.Token, name)
			f := bootFileOriginal(t, filepath.Join(root, key))
			if f.SHA256 != digest {
				t.Fatalf("original %s changed", key)
			}
			files[key] = f
		}
	}
	if len(files) != 4 {
		t.Fatal("duplicated owner")
	}
	return files
}

// runningBootWrapper reads the original init control endpoint while holding its
// verified pidfd; its child identity later authenticates a late terminal record.
func runningBootWrapper(t *testing.T, ctx context.Context, runtimeRoot string, init rootfulM5ReconnectLive) shim.Observation {
	t.Helper()
	handle, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), init.Process)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := handle.Close(); err != nil {
			t.Error(err)
		}
	}()
	req := shim.ControlRequest{SchemaVersion: shim.SchemaVersion, RequestID: "m5-runningboot-original-child", Action: shim.ActionInspect, Owner: init.Owner}
	res, peer, err := shim.DoControlWithExpectedPeer(ctx, filepath.Join(runtimeRoot, "owners", init.Owner.Token, "control.sock"), init.Process.PID, req)
	if err != nil || peer != init.Process.PID || res.Validate() != nil || res.RequestID != req.RequestID || res.Observation == nil {
		t.Fatalf("original init observation failed: %v %+v", err, res.Error)
	}
	o := res.Observation
	if o.Owner != init.Owner || o.WrapperEvidence != init.ConfigEvidence || o.State != shim.StateRunning || o.Child == nil || o.Terminal != nil {
		t.Fatal("original shim cannot attest the pending child")
	}
	if err := handle.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	return *o
}

// runningBootBefore starts one fixed non-root sleep, closes the daemon while
// it is still pending, then returns and saves the live keeper, init and exact executable.
func runningBootBefore(t *testing.T, env rootfulTestEnvironment, root string, identity map[string]string) runningBootProof {
	t.Helper()
	for _, p := range []string{root, filepath.Join(root, "state"), filepath.Join(root, "socket"), filepath.Join(env.WorkRoot, "r5x")} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	h := rootfulHarnessForDirectories(env, root, filepath.Join(env.WorkRoot, "r5x"))
	h.requestTimeout = rootfulM5RequestTimeout
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	s := &rootfulM5Scenario{ctx: ctx, harness: h, ops: rootfulScenarioOperations("m5-live"), sandbox: "sandbox-m5-live", container: "container-m5-live", attempt: "attempt-m5-live"}
	// A failed first boot is cleaned only through the original public daemon.
	defer func() {
		if t.Failed() {
			cleanupRootfulScenario(h, s.sandbox, s.container, s.ops, &s.cleaned)
		}
	}()
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Client().CreateSandbox(ctx, s.ops.createSandbox, v1.CreateSandboxRequest{SandboxID: s.sandbox, Spec: v1.SandboxSpec{Hostname: "m5-live", Network: v1.NetworkIntent{Mode: "none"}}}); err != nil {
		t.Fatal(err)
	}
	s.create(t, []string{"/bin/sleep", "7200"}, true)
	start, err := startM5Container(ctx, h.Client().StartContainer, s.ops.startContainer, s.container, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	wait := requireRootfulM5ReconnectRunning(t, s, root, "first-wait", start.Container)
	op, err := h.Client().GetOperation(ctx, s.ops.startContainer)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	live := captureRootfulM5LiveExecutable(t, s, env, "/bin/sleep")
	if len(live) != 2 || live[1].Child == nil || live[1].Process.BootID != identity["boot_id"] || live[0].Process.BootID != identity["boot_id"] || live[1].Child.BootID != identity["boot_id"] {
		t.Fatal("original live boot identities differ")
	}
	terminal := filepath.Join(h.config.runtimeRoot, "owners", live[1].Owner.Token, "terminal.json")
	if _, err := os.Lstat(terminal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("terminal record already exists or is unreadable: %v", err)
	}
	retained := runningBootProof{Wrapper: runningBootWrapper(t, ctx, h.config.runtimeRoot, live[1]), Identity: identity, State: bootFileOriginal(t, h.config.statePath), OriginalFiles: runningBootFiles(t, h.config.runtimeRoot, live), Live: live, Wait: wait, Operation: op}
	retainRootfulM5ReconnectState(t, h, root, "state-before")
	writeRootfulM5OutputEvidence(t, root, "running-before", retained)
	return retained
}

// runningBootTerminalBeforeOpen preserves the bytes found on the second boot before
// the daemon can observe them, then validates a late result against the actual prior child.
func runningBootTerminalBeforeOpen(t *testing.T, root, runtimeRoot string, old runningBootProof) *shim.TerminalRecord {
	t.Helper()
	parent := old.Live[1]
	path := filepath.Join(runtimeRoot, "owners", parent.Owner.Token, "terminal.json")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		writeRootfulM5OutputEvidence(t, root, "preopen-terminal", map[string]any{"present": false})
		return nil
	} else if err != nil {
		t.Fatal(err)
	}
	raw, info, err := readRootfulM5HistoryFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5ReconnectRaw(t, filepath.Join(root, "preopen-terminal.raw.json"), raw)
	writeRootfulM5OutputEvidence(t, root, "preopen-terminal", map[string]any{"present": true, "bytes": info.Size(), "sha256": fmt.Sprintf("%x", sha256.Sum256(raw))})
	var terminal shim.TerminalRecord
	if err := strictjson.Decode(raw, &terminal); err != nil {
		t.Fatal(err)
	}
	if err := terminal.Validate(); err != nil {
		t.Fatal(err)
	}
	if old.Wrapper.Validate() != nil || old.Wrapper.State != shim.StateRunning || old.Wrapper.Owner != parent.Owner ||
		old.Wrapper.WrapperEvidence != parent.ConfigEvidence || old.Wrapper.Child == nil || terminal.ChildExit == nil ||
		terminal.ChildExit.Identity != *old.Wrapper.Child || terminal.Owner != parent.Owner || terminal.WrapperEvidence != parent.ConfigEvidence ||
		string(terminal.ContainerID) != old.Wait.Container.ID || string(terminal.AttemptID) != old.Wait.Container.AttemptID || terminal.WallTime != nil {
		t.Fatal("late terminal is not bound to the first-boot init and child")
	}
	return &terminal
}

// runningBootMatchesTerminal checks the public stopped projection against the
// independently validated child record, including optional exit, timing and OOM fields.
func runningBootMatchesTerminal(wait v1.WaitContainerResponse, terminal shim.TerminalRecord) bool {
	current := wait.Container
	d := terminal.Outcome
	want := v1.Outcome{Presence: string(d.Presence), ExitCode: d.ExitCode, Signal: d.Signal, OOM: string(d.OOM), StartedAt: d.StartedAt, FinishedAt: d.FinishedAt}
	if d.RunningDuration != nil {
		n := int64(*d.RunningDuration)
		want.RunningDurationNanoseconds = &n
	}
	return wait.Satisfied && current.Status.Phase == "stopped" && current.ID == string(terminal.ContainerID) && current.AttemptID == string(terminal.AttemptID) && reflect.DeepEqual(current.Status.Outcome, want)
}

// runningBootAfter requires the untouched FileStore, rejects every old pidfd
// and checks the public active reservation without sending any process a signal.
func runningBootAfter(t *testing.T, env rootfulTestEnvironment, root string, identity map[string]string) {
	t.Helper()
	data, _, err := readRootfulM5HistoryFile(filepath.Join(root, "running-before.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != os.Getenv("MYDOCKER_RUNNINGBOOT_BEFORE_SHA256") {
		t.Fatal("outside-guest pre-reboot digest differs")
	}
	var old runningBootProof
	if err := strictjson.Decode(data, &old); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"scope", "commit", "run_id", "vm_uuid", "actual_uuid"} {
		if old.Identity[key] != identity[key] {
			t.Fatalf("changed %s", key)
		}
	}
	if !validRootfulM5ReconnectVMUUID(old.Identity["boot_id"]) || old.Identity["boot_id"] == identity["boot_id"] {
		t.Fatal("new boot was not observed")
	}
	h := rootfulHarnessForDirectories(env, root, filepath.Join(env.WorkRoot, "r5x"))
	h.requestTimeout = rootfulM5RequestTimeout
	if bootFileOriginal(t, h.config.statePath) != old.State || !reflect.DeepEqual(runningBootFiles(t, h.config.runtimeRoot, old.Live), old.OriginalFiles) {
		t.Fatal("pre-open state or launch files differ")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if len(old.Live) != 2 || old.Live[1].Child == nil {
		t.Fatal("no original workload evidence")
	}
	rejected := map[int]string{}
	for _, original := range []isolation.ProcessEvidence{old.Live[0].Process, old.Live[1].Process, *old.Live[1].Child} {
		if original.BootID != old.Identity["boot_id"] || original.Validate() != nil {
			t.Fatal("old process identity is invalid")
		}
		sys := isolation.NewSystemOps()
		present, err := isolation.ProcessEvidencePresent(ctx, sys, original)
		if err != nil || present {
			t.Fatalf("old identity returned present or ambiguous: %v %v", present, err)
		}
		handle, err := isolation.RestoreProcessHandle(ctx, sys, original)
		if handle != nil {
			_ = handle.Close()
			t.Fatal("new boot provided a pidfd for old identity")
		}
		if err == nil {
			t.Fatal("old pidfd rejection lacked an error")
		}
		rejected[original.PID] = err.Error()
	}
	if len(rejected) != 3 {
		t.Fatal("old process identities were not distinct")
	}
	late := runningBootTerminalBeforeOpen(t, root, h.config.runtimeRoot, old)
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stop, cancelStop := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancelStop()
		if err := h.Stop(stop); err != nil {
			t.Error(err)
		}
	}()
	c := h.Client()
	prev := old.Wait.Container
	wait, err := c.WaitContainer(ctx, prev.ID, prev.AttemptID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if late != nil {
		matches := runningBootMatchesTerminal(wait, *late)
		writeRootfulM5OutputEvidence(t, root, "shutdown-terminal-recovery", map[string]any{"wait": wait, "terminal": late, "old_pidfd_rejections": rejected, "public_matches_original": matches})
		t.Fatalf("the guest shutdown recorded an owner-verified late terminal (%s); public result matches original=%t; missing-terminal scenario was not exercised", late.Reason, matches)
	}
	current := wait.Container
	if wait.Satisfied || current.ID != prev.ID || current.SandboxID != prev.SandboxID || current.AttemptID != prev.AttemptID || !reflect.DeepEqual(current.Spec, prev.Spec) || current.Status.Phase != "running" || !reflect.DeepEqual(current.Status.Outcome, prev.Status.Outcome) || current.Status.Outcome.ExitCode != nil || current.Status.Outcome.FinishedAt != nil {
		t.Fatalf("unproved terminal outcome or changed target: %+v", wait)
	}
	unknown := false
	for _, condition := range current.Status.Conditions {
		if condition.Type == domain.ConditionProcessIdentityUnknown && condition.Reason != "" {
			unknown = true
		}
	}
	if !unknown {
		t.Fatalf("missing lost identity condition: %+v", current.Status.Conditions)
	}
	sb, err := c.GetSandbox(ctx, prev.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	if sb.Sandbox.Status.CurrentContainerID == nil || *sb.Sandbox.Status.CurrentContainerID != prev.ID || sb.Sandbox.Status.CurrentAttemptID == nil || *sb.Sandbox.Status.CurrentAttemptID != prev.AttemptID {
		t.Fatal("original reservation lost")
	}
	op, err := c.GetOperation(ctx, rootfulScenarioOperations("m5-live").startContainer)
	if err != nil || !reflect.DeepEqual(op, old.Operation) {
		t.Fatalf("original Start operation differs: %v", err)
	}
	_, err = c.DeleteContainer(ctx, "op-m5-live-delete-unproved", prev.ID)
	code := clientapi.CodeOf(err)
	if code != v1.CodeFailedPrecondition {
		t.Fatalf("unproved running delete: %v", err)
	}
	readback, err := c.GetContainer(ctx, prev.ID)
	if err != nil || !reflect.DeepEqual(readback.Container, current) {
		t.Fatalf("refused deletion changed Container: %v", err)
	}
	files := runningBootFiles(t, h.config.runtimeRoot, old.Live)
	if !reflect.DeepEqual(files, old.OriginalFiles) {
		t.Fatal("retained ownership records changed")
	}
	retainRootfulM5ReconnectState(t, h, root, "state-after")
	writeRootfulM5OutputEvidence(t, root, "running-after", map[string]any{"identity": identity, "wait": wait, "sandbox": sb, "operation": op, "delete_code": code, "pidfd_rejections": rejected, "original_files": files, "retained_container": readback.Container})
}

// TestRootfulM5RunningBootAcceptance allows only one of two explicitly selected
// phases inside the same authenticated Q35 guest and preserves the original Store.
func TestRootfulM5RunningBootAcceptance(t *testing.T) {
	enabled := os.Getenv("MYDOCKER_ROOTFUL_M5_RUNNINGBOOT")
	if enabled == "" {
		t.Skip("requires the dedicated Running cross-boot guest")
	}
	phase := os.Getenv("MYDOCKER_RUNNINGBOOT_PHASE")
	if enabled != "1" || (phase != "before" && phase != "after") {
		t.Fatal("invalid running boot selection")
	}
	id := preflightRootfulM5GuestIdentity(t, runningBootScope, "MYDOCKER_RUNNINGBOOT_")
	if phase == "before" {
		env, _ := inspectRootfulM5Environment(t)
		runningBootBefore(t, env, filepath.Join(env.WorkRoot, "m5runboot"), id)
		return
	}
	env, _ := preflightRootfulM5(t)
	runningBootAfter(t, env, filepath.Join(env.WorkRoot, "m5runboot"), id)
}

// TestRunningBootLateTerminalProjection proves a Wait may be attributed to a
// checked prior terminal only when its target, phase and complete outcome agree.
func TestRunningBootLateTerminalProjection(t *testing.T) {
	start := time.Unix(30, 0).UTC()
	end := start.Add(time.Second)
	duration := time.Second
	record := shim.TerminalRecord{ContainerID: "container-m5-live", AttemptID: "attempt-m5-live", Outcome: domain.Outcome{
		Presence: domain.OutcomeCaptured, Signal: "SIGTERM", OOM: domain.EvidenceUnknown, StartedAt: &start, FinishedAt: &end, RunningDuration: &duration,
	}}
	nanos := int64(duration)
	wait := v1.WaitContainerResponse{Satisfied: true, Container: v1.Container{ID: string(record.ContainerID), AttemptID: string(record.AttemptID), Status: v1.ContainerStatus{
		Phase: "stopped", Outcome: v1.Outcome{Presence: "captured", Signal: "SIGTERM", OOM: "unknown", StartedAt: &start, FinishedAt: &end, RunningDurationNanoseconds: &nanos},
	}}}
	if !runningBootMatchesTerminal(wait, record) {
		t.Fatal("matching shutdown projection rejected")
	}
	for _, change := range []func(*v1.WaitContainerResponse){
		func(v *v1.WaitContainerResponse) { v.Satisfied = false },
		func(v *v1.WaitContainerResponse) { v.Container.AttemptID = "attempt-other" },
		func(v *v1.WaitContainerResponse) { v.Container.Status.Outcome.Signal = "SIGKILL" },
		func(v *v1.WaitContainerResponse) { v.Container.Status.Outcome.OOM = "true" },
		func(v *v1.WaitContainerResponse) { v.Container.Status.Outcome.RunningDurationNanoseconds = nil },
	} {
		altered := wait
		change(&altered)
		if runningBootMatchesTerminal(altered, record) {
			t.Fatal("accepted mismatched late public projection")
		}
	}
}
