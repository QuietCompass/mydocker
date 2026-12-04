//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	clientapi "mydocker/pkg/client"
)

// pendingAfterSupervisorLoss checks the exact prior Attempt and preserves its
// pending outcome. Recovery must also mark the lost process authority explicitly.
func pendingAfterSupervisorLoss(before v1.Container, wait v1.WaitContainerResponse, afterRecovery bool) bool {
	current := wait.Container
	if wait.Satisfied || current.ID != before.ID || current.AttemptID != before.AttemptID || current.SandboxID != before.SandboxID ||
		!reflect.DeepEqual(current.Spec, before.Spec) || current.Status.Phase != "running" ||
		!reflect.DeepEqual(current.Status.Outcome, before.Status.Outcome) || current.Status.Outcome.Presence != "pending" ||
		current.Status.Outcome.ExitCode != nil || current.Status.Outcome.Signal != "" || current.Status.Outcome.FinishedAt != nil {
		return false
	}
	if !afterRecovery {
		return true
	}
	for _, condition := range current.Status.Conditions {
		if condition.Type == domain.ConditionProcessIdentityUnknown && condition.Reason == "DaemonRecoveryEvidenceMissing" {
			return true
		}
	}
	return false
}

// heldSupervisorFixtureProcess obtains one live pidfd from the verified launch
// or child record and keeps it open through the fault, including failure paths.
func heldSupervisorFixtureProcess(t *testing.T, ctx context.Context, original isolation.ProcessEvidence) *isolation.ProcessHandle {
	t.Helper()
	handle, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := handle.Close(); err != nil {
			t.Error(err)
		}
	})
	return handle
}

// verifyFixturePID1 brackets the installed shim inode and its kernel namespace PID
// with a held original pidfd. The target must be PID 1 in a nested PID namespace.
func verifyFixturePID1(t *testing.T, ctx context.Context, shimFile string, pid int, original *isolation.ProcessHandle) []string {
	t.Helper()
	if err := original.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	installed, err := os.Stat(shimFile)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Stat(filepath.Join(dir, "exe"))
	if err != nil || !os.SameFile(installed, exe) {
		t.Fatalf("original supervisor executable changed: %v", err)
	}
	data, err := readRootfulM5ReconnectBounded(filepath.Join(dir, "status"), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "NSpid:" {
			if ids != nil {
				t.Fatal("duplicate kernel namespace PID row")
			}
			ids = fields[1:]
		}
	}
	if len(ids) < 2 || ids[0] != strconv.Itoa(pid) || ids[len(ids)-1] != "1" {
		t.Fatalf("original shim is not namespace PID 1: %v", ids)
	}
	if err := original.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	return ids
}

// requireSupervisorFixtureReceipts binds every prepared resource in this fixture
// to its adopted original owner, before any pidfd signal can be issued.
func requireSupervisorFixtureReceipts(t *testing.T, resources []ownership.Receipt, owner ownership.OwnerKey, kinds ...ownership.Kind) {
	t.Helper()
	if len(resources) != len(kinds) {
		t.Fatalf("unexpected number of resources for %s: %d", owner.Token, len(resources))
	}
	remaining := make(map[ownership.Kind]bool, len(kinds))
	for _, kind := range kinds {
		remaining[kind] = true
	}
	for _, r := range resources {
		if err := r.Validate(); err != nil || !r.Adopted || r.Owner != owner || !remaining[r.Kind] {
			t.Fatalf("invalid original receipt %s: %v", r.Kind, err)
		}
		delete(remaining, r.Kind)
	}
}

// TestRootfulM5SupervisorLossAcceptance injects one signal into the original
// prepared Attempt PID1 while the daemon is serving. A held keeper, retained
// receipts and an unsatisfied public Wait must survive a subsequent daemon reopen.
func TestRootfulM5SupervisorLossAcceptance(t *testing.T) {
	const scope = "m5-running-prepared-supervisor-loss-v1"
	switch os.Getenv("MYDOCKER_ROOTFUL_M5_SUPERVISOR_LOSS") {
	case "":
		t.Skip("requires the dedicated prepared supervisor loss guest")
	case "1":
	default:
		t.Fatal("invalid supervisor loss gate")
	}
	id := preflightRootfulM5GuestIdentity(t, scope, "MYDOCKER_SUPERVISOR_LOSS_")
	env, manager := inspectRootfulM5Environment(t)
	root := filepath.Join(env.WorkRoot, "m5super")
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("supervisor loss requires an unused evidence directory: %v", err)
	}
	stage := "start-fixture"
	t.Cleanup(func() {
		if st, err := os.Lstat(root); err == nil && st.IsDir() {
			writeRootfulM5OutputEvidence(t, root, "result", map[string]any{"scope": scope, "identity": id, "passed": !t.Failed() && stage == "complete", "last_stage": stage})
		}
	})
	old := runningBootBefore(t, env, root, id)
	stage = "verify-serving-originals"
	before := old.Wait.Container
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h := rootfulHarnessForDirectories(env, root, filepath.Join(env.WorkRoot, "r5x"))
	h.requestTimeout = rootfulM5RequestTimeout
	defer func() {
		shutdown, done := context.WithTimeout(context.Background(), 15*time.Second)
		defer done()
		if err := h.Stop(shutdown); err != nil {
			t.Error(err)
		}
	}()
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	s := &rootfulM5Scenario{ctx: ctx, harness: h, ops: rootfulScenarioOperations("m5-live"), sandbox: before.SandboxID, container: before.ID, attempt: before.AttemptID, process: before.Spec.Process}
	requireRootfulM5ReconnectRunning(t, s, root, "serving-before-fault", before)
	live := captureRootfulM5LiveExecutable(t, s, env, "/bin/sleep")
	if !reflect.DeepEqual(live, old.Live) || len(live) != 2 || live[1].Child == nil {
		t.Fatal("pre-fault owner or original process changed")
	}
	wrapper := runningBootWrapper(t, ctx, h.config.runtimeRoot, live[1])
	if !reflect.DeepEqual(wrapper.Child, old.Wrapper.Child) || wrapper.WrapperEvidence != old.Wrapper.WrapperEvidence {
		t.Fatal("pre-fault child or wrapper changed")
	}
	keeper := heldSupervisorFixtureProcess(t, ctx, live[0].Process)
	child := heldSupervisorFixtureProcess(t, ctx, *live[1].Child)
	supervisor := heldSupervisorFixtureProcess(t, ctx, live[1].Process)
	namespacePIDs := verifyFixturePID1(t, ctx, env.Shim, live[1].Process.PID, supervisor)
	original := captureRootfulM5WorkspaceState(t, h, root, "before-fault")
	attemptPath, err := manager.AttemptPath(domain.SandboxID(before.SandboxID), domain.AttemptID(before.AttemptID))
	if err != nil {
		t.Fatal(err)
	}
	group, err := os.Stat(attemptPath)
	if err != nil || !group.IsDir() || filepath.Join("/sys/fs/cgroup", live[1].Process.CgroupPath) != attemptPath {
		t.Fatalf("unbound Attempt cgroup %v", err)
	}
	if len(original.Pairs) != 1 || len(original.Sandboxes) != 1 || len(original.Pairs[0].HostResources) == 0 || len(original.Sandboxes[0].HostResources) == 0 {
		t.Fatal("original receipt inventory is empty or ambiguous")
	}
	requireSupervisorFixtureReceipts(t, original.Sandboxes[0].HostResources, live[0].Owner, ownership.KindSandboxCgroup, ownership.KindKeeperCgroup, ownership.KindKeeperProcess, ownership.KindUTSNamespace, ownership.KindIPCNamespace, ownership.KindNetworkNamespace)
	requireSupervisorFixtureReceipts(t, original.Pairs[0].HostResources, live[1].Owner, ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindInitProcess, ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindRootfsMount)
	m := supervisorLossMetrics{ObserverPID: os.Getpid(), Clock: "go-monotonic-since-signal-request", Identity: id, Sandbox: before.SandboxID, Attempt: before.AttemptID}
	t.Cleanup(func() { writeRootfulM5OutputEvidence(t, root, "supervisor-measurements", m) })
	m.sample(t, ctx, "before-fault", "sandbox-keeper", keeper)
	m.sample(t, ctx, "before-fault", "attempt-pid1", supervisor)
	stage = "inject-original-pid1"
	if err := errors.Join(keeper.Verify(ctx), child.Verify(ctx)); err != nil {
		t.Fatal(err)
	}
	m.mark("signal-request")
	if err := supervisor.Signal(ctx, int(unix.SIGKILL)); err != nil {
		t.Fatal(err)
	}
	m.mark("signal-returned")
	writeRootfulM5OutputEvidence(t, root, "fault-sent", map[string]any{"identity": id, "signal": "SIGKILL", "original_supervisor": live[1], "running_wrapper": wrapper, "namespace_pids": namespacePIDs, "cgroup_device": uint64(group.Sys().(*syscall.Stat_t).Dev), "cgroup_inode": group.Sys().(*syscall.Stat_t).Ino})
	stage = "observe-original-process-loss"
	// The test owns no consuming wait for the workload. These exact pidfd
	// disappearance checks cannot yield its exit code or signal.
	if err := supervisor.WaitForExit(ctx, 25*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	m.mark("supervisor-exit-observed")
	if err := child.WaitForExit(ctx, 25*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := keeper.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	m.mark("child-gone-keeper-verified")
	writeRootfulM5OutputEvidence(t, root, "observed-loss", map[string]any{"original_supervisor_gone": true, "original_child_gone": true, "original_keeper_live": live[0].Process})
	poll := func(label string, recovered bool) v1.WaitContainerResponse {
		wait, err := h.Client().WaitContainer(ctx, before.ID, before.AttemptID, 0)
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5OutputEvidence(t, root, label, wait)
		if !pendingAfterSupervisorLoss(before, wait, recovered) {
			t.Fatalf("unexpected %s Wait: %+v", label, wait)
		}
		return wait
	}
	terminal := filepath.Join(h.config.runtimeRoot, "owners", live[1].Owner.Token, "terminal.json")
	checkMissing := func(label string) {
		_, err := os.Lstat(terminal)
		if !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				raw, _, readErr := readRootfulM5HistoryFile(terminal)
				if readErr != nil {
					t.Fatal(readErr)
				}
				writeRootfulM5ReconnectRaw(t, filepath.Join(root, label+"-terminal.raw.json"), raw)
			}
			t.Fatalf("missing-terminal scenario not observed at %s: %v", label, err)
		}
		writeRootfulM5OutputEvidence(t, root, label+"-terminal", map[string]any{"present": false, "owner": live[1].Owner})
	}
	stage = "wait-before-reopen"
	checkMissing("before-reopen")
	poll("serving-after-fault", false)
	m.mark("serving-wait-validated")
	stage = "reopen-and-read"
	m.mark("daemon-stop-request")
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	m.mark("daemon-stop-returned")
	m.mark("daemon-start-request")
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	m.mark("public-list-ready")
	wait := poll("recovered-wait", true)
	m.mark("recovered-wait-validated")
	sb, err := h.Client().GetSandbox(ctx, before.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	sbs := sb.Sandbox.Status
	if sbs.CurrentContainerID == nil || *sbs.CurrentContainerID != before.ID || sbs.CurrentAttemptID == nil || *sbs.CurrentAttemptID != before.AttemptID {
		t.Fatal("lost original active reservation")
	}
	op, err := h.Client().GetOperation(ctx, s.ops.startContainer)
	if err != nil || !reflect.DeepEqual(op, old.Operation) {
		t.Fatalf("original Start changed: %v", err)
	}
	stage = "reject-delete-and-retain"
	_, err = h.Client().DeleteContainer(ctx, "op-m5-supervisor-loss-delete", before.ID)
	code := clientapi.CodeOf(err)
	if code != v1.CodeFailedPrecondition {
		t.Fatalf("expected refused Delete: %v", err)
	}
	readback, err := h.Client().GetContainer(ctx, before.ID)
	if err != nil || !reflect.DeepEqual(readback.Container, wait.Container) {
		t.Fatalf("refused Delete changed Container: %v", err)
	}
	after := captureRootfulM5WorkspaceState(t, h, root, "after-refused-delete")
	if len(after.Pairs) != 1 || len(after.Sandboxes) != 1 ||
		!reflect.DeepEqual(original.Pairs[0].HostResources, after.Pairs[0].HostResources) || !reflect.DeepEqual(original.Sandboxes[0].HostResources, after.Sandboxes[0].HostResources) {
		t.Fatal("receipt inventory changed")
	}
	files := runningBootFiles(t, h.config.runtimeRoot, live)
	if !reflect.DeepEqual(files, old.OriginalFiles) {
		t.Fatal("immutable owner originals changed")
	}
	now, err := os.Stat(attemptPath)
	if err != nil || !os.SameFile(group, now) {
		t.Fatalf("original reserved cgroup missing: %v", err)
	}
	members, err := os.ReadFile(filepath.Join(attemptPath, "cgroup.procs"))
	if err != nil || len(members) != 0 {
		t.Fatalf("unexpected remaining cgroup members: %q %v", members, err)
	}
	if err := keeper.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	if actual := preflightRootfulM5GuestIdentity(t, scope, "MYDOCKER_SUPERVISOR_LOSS_"); !reflect.DeepEqual(actual, id) {
		t.Fatal("guest identity changed")
	}
	checkMissing("after-refused-delete")
	writeRootfulM5OutputEvidence(t, root, "retained", map[string]any{"delete_code": code, "sandbox": sb, "operation": op, "retained_container": readback.Container, "owner_files": files, "attempt_receipts": len(after.Pairs[0].HostResources), "sandbox_receipts": len(after.Sandboxes[0].HostResources), "attempt_cgroup": attemptPath, "cgroup_members": string(members), "cgroup_device": uint64(now.Sys().(*syscall.Stat_t).Dev), "cgroup_inode": now.Sys().(*syscall.Stat_t).Ino})
	m.mark("retention-verified")
	m.Verified = true
	m.sample(t, ctx, "retained", "sandbox-keeper", keeper)
	stage = "complete"
}

// TestSupervisorLossPublicWaitContract rejects fabricated exits, a dropped
// identity condition, a retryable transport outage and a replacement Attempt.
func TestSupervisorLossPublicWaitContract(t *testing.T) {
	before := v1.Container{ID: "container-a", SandboxID: "sandbox-a", AttemptID: "attempt-a", Status: v1.ContainerStatus{Phase: "running", Outcome: v1.Outcome{Presence: "pending", OOM: "unknown"}}}
	exited := int32(0)
	for _, tc := range []struct {
		name   string
		change func(*v1.WaitContainerResponse)
		want   bool
	}{
		{"retained", func(w *v1.WaitContainerResponse) {}, true},
		{"satisfied", func(w *v1.WaitContainerResponse) { w.Satisfied = true }, false},
		{"exit", func(w *v1.WaitContainerResponse) { w.Container.Status.Outcome.ExitCode = &exited }, false},
		{"signal", func(w *v1.WaitContainerResponse) { w.Container.Status.Outcome.Signal = "SIGKILL" }, false},
		{"identity", func(w *v1.WaitContainerResponse) { w.Container.Status.Conditions = nil }, false},
		{"temporary", func(w *v1.WaitContainerResponse) {
			w.Container.Status.Conditions[0].Reason = "SupervisorObservationUnavailable"
		}, false},
		{"replacement", func(w *v1.WaitContainerResponse) { w.Container.AttemptID = "attempt-b" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wait := v1.WaitContainerResponse{Container: before}
			wait.Container.Status.Conditions = []v1.Condition{{Type: domain.ConditionProcessIdentityUnknown, Reason: "DaemonRecoveryEvidenceMissing"}}
			tc.change(&wait)
			if got := pendingAfterSupervisorLoss(before, wait, true); got != tc.want {
				t.Fatalf("accepted=%t, want %t", got, tc.want)
			}
		})
	}
}
