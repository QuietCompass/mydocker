//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/provider"
)

type rootfulM5StressProfile struct {
	scope, optIn, name, runtime string
	attempts                    int
	deadline                    time.Duration
}

// checkpoint keeps the historical four/eight cadence and samples the last deletion before reopening.
func (p rootfulM5StressProfile) checkpoint(completed int) bool {
	return completed == 4 || completed%8 == 0 || completed == p.attempts
}

// rootfulM5StressSample separates intentional retained history from live
// process observations. RSS/FD/goroutine values describe the test process which
// contains the daemon, and are diagnostic trends rather than performance data.
type rootfulM5StressSample struct {
	CompletedAttempts int      `json:"completed_attempts"`
	RetainedOwners    int      `json:"retained_owners"`
	OwnerBytes        int64    `json:"retained_owner_bytes"`
	OwnerFiles        int      `json:"retained_owner_files"`
	ProcessFDs        int      `json:"test_process_fds"`
	Goroutines        int      `json:"test_process_goroutines"`
	ProcessStatus     string   `json:"test_process_status_raw"`
	SandboxChildren   []string `json:"sandbox_cgroup_children"`
}

// TestRootfulM5LifecycleStressAcceptance verifies 32 sequential restricted
// Attempts in one stable Sandbox, exact replay, periodic daemon reopen, and
// owner-verified teardown after every Attempt. It is a bounded stress scenario;
// it does not claim long-duration, storage quota, network, or Executor coverage.
func TestRootfulM5LifecycleStressAcceptance(t *testing.T) {
	runRootfulM5SequentialStress(t, rootfulM5StressProfile{
		scope: "M5-bounded-sequential-lifecycle-stress-v1", optIn: "MYDOCKER_ROOTFUL_M5_STRESS",
		name: "m5stress", runtime: "r5z", attempts: 32, deadline: 15 * time.Minute,
	})
}

// TestRootfulM5LifecycleStress100Acceptance runs the independent hundred-Attempt gate in a fresh VM.
func TestRootfulM5LifecycleStress100Acceptance(t *testing.T) {
	runRootfulM5SequentialStress(t, rootfulM5StressProfile{
		scope: "lifecycle-stress-100", optIn: "MYDOCKER_ROOTFUL_M5_STRESS_100",
		name: "m5stress100", runtime: "r5h", attempts: 100, deadline: 60 * time.Minute,
	})
}

// runRootfulM5SequentialStress verifies each exact replay, original resource release and retained history.
func runRootfulM5SequentialStress(t *testing.T, profile rootfulM5StressProfile) {
	t.Helper()
	if value := os.Getenv(profile.optIn); value == "" {
		t.Skip("bounded stress requires its independent disposable-VM opt-in")
	} else if value != "1" {
		t.Fatalf("%s must equal 1", profile.optIn)
	}
	environment, manager := preflightRootfulM5(t)
	identity := preflightRootfulM5Stress(t, profile.scope)
	runRoot, runtimeRoot := filepath.Join(environment.WorkRoot, profile.name), filepath.Join(environment.WorkRoot, profile.runtime)
	if err := validateRootfulM5StressSocketPaths(runRoot, runtimeRoot); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{runRoot, runtimeRoot} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stress root must be absent before mutation: %s: %v", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), profile.deadline)
	defer cancel()
	before, err := readRootfulM5ReconnectProcesses(ctx, "/proc")
	if err := errors.Join(err, validateRootfulM5ReconnectProcesses(before)); err != nil {
		t.Fatal(err)
	}
	mountsBefore, namespaceBefore, err := readRootfulM5ReconnectHostMountInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRootfulM5ReconnectMounts(parseRootfulM5WorkspaceMountInfo(t, string(mountsBefore)), environment, nil); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{runRoot, runtimeRoot, filepath.Join(runRoot, "state"), filepath.Join(runRoot, "socket")} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeRootfulM5OutputEvidence(t, runRoot, "environment", identity)
	writeRootfulM5OutputEvidence(t, runRoot, "preflight-processes", before)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "preflight-mountinfo.txt"), mountsBefore)
	config := daemonConfig{statePath: filepath.Join(runRoot, "state", "state.json"), runtimeRoot: runtimeRoot,
		socketPath: filepath.Join(runRoot, "socket", "api.sock"), cgroupRoot: environment.CgroupRoot,
		shimPath: environment.Shim, shutdown: 10 * time.Second,
		preparedRootFS: map[provider.OpaqueID]isolation.RootfsConfig{rootfulSourceID: {AllowedRoot: filepath.Dir(environment.Rootfs), Rootfs: environment.Rootfs}}}
	harness := &rootfulDaemonHarness{config: config, requestTimeout: rootfulM5RequestTimeout, args: []string{
		"--state", config.statePath, "--runtime-root", config.runtimeRoot, "--socket", config.socketPath,
		"--cgroup-root", config.cgroupRoot, "--shim", config.shimPath,
		"--prepared-rootfs", string(rootfulSourceID) + "=" + environment.Rootfs, "--shutdown-timeout", config.shutdown.String()}}
	shared := rootfulScenarioOperations(profile.name)
	scenario := &rootfulM5Scenario{harness: harness, ctx: ctx, sandbox: "sandbox-" + profile.name, ops: shared}
	cleaned := false
	t.Cleanup(func() { cleanupRootfulM5Stress(t, scenario, runRoot, cleaned) })
	if err := harness.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.Client().CreateSandbox(ctx, shared.createSandbox, v1.CreateSandboxRequest{
		SandboxID: scenario.sandbox, Spec: v1.SandboxSpec{Network: v1.NetworkIntent{Mode: "none"}},
	}); err != nil {
		t.Fatal(err)
	}
	sandboxPath, err := manager.SandboxPath(domain.SandboxID(scenario.sandbox))
	if err != nil {
		t.Fatal(err)
	}
	var history []rootfulM5OwnerHistory
	var samples []rootfulM5StressSample
	var operations []string
	for index := 0; index < profile.attempts; index++ {
		name := fmt.Sprintf("%s-%02d", profile.name, index)
		scenario.container, scenario.attempt = "container-"+name, "attempt-"+name
		scenario.ops = rootfulScenarioOperations(name)
		scenario.ops.createSandbox, scenario.ops.stopSandbox, scenario.ops.deleteSandbox = shared.createSandbox, shared.stopSandbox, shared.deleteSandbox
		scenario.create(t, []string{"/bin/sh", "-c", `printf 'M5_STRESS_%s\n' "$1"; exit 23`, "stress", strconv.Itoa(index)}, true)
		initialStart, err := startM5Container(ctx, harness.Client().StartContainer, scenario.ops.startContainer, scenario.container, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		terminal := waitRootfulContainerPhase(t, harness.Client(), scenario.container, "stopped", rootfulM5RequestTimeout)
		if terminal.Status.Outcome.Presence != "captured" || terminal.Status.Outcome.ExitCode == nil || *terminal.Status.Outcome.ExitCode != 23 || terminal.Status.Outcome.Signal != "" || len(terminal.Status.Conditions) != 0 {
			t.Fatalf("iteration %d did not naturally exit 23: %s", index, mustRootfulM5JSON(t, terminal.Status))
		}
		output := collectRootfulLogs(t, harness.Client(), scenario.container, scenario.attempt)
		if !bytes.Equal(output, []byte(fmt.Sprintf("M5_STRESS_%d\n", index))) {
			t.Fatalf("iteration %d raw output differs: %q", index, output)
		}
		first, err := harness.Client().GetOperation(ctx, scenario.ops.startContainer)
		if err != nil {
			t.Fatal(err)
		}
		replayResult, err := startM5Container(ctx, harness.Client().StartContainer, scenario.ops.startContainer, scenario.container, t.Logf)
		if err != nil || !reflect.DeepEqual(initialStart, replayResult) {
			t.Fatalf("completed Start transport replay changed response: %v", err)
		}
		if after := collectRootfulLogs(t, harness.Client(), scenario.container, scenario.attempt); !bytes.Equal(after, output) {
			t.Fatal("Start replay duplicated or changed output")
		}
		replayed, err := harness.Client().GetOperation(ctx, scenario.ops.startContainer)
		if err != nil || !reflect.DeepEqual(first, replayed) {
			t.Fatalf("replay changed original operation: %v", err)
		}
		owners := captureRootfulM5History(t, scenario, false)
		if index == 0 {
			history = append(history, owners[0])
		} else if !reflect.DeepEqual(history[0].process, owners[0].process) || !reflect.DeepEqual(history[0].digests, owners[0].digests) {
			t.Fatal("sequential Attempt or daemon reopen replaced stable keeper")
		}
		history = append(history, owners[1])
		if _, err := harness.Client().DeleteContainer(ctx, scenario.ops.deleteContainer, scenario.container); err != nil {
			t.Fatal(err)
		}
		if err := validateRootfulM5HistoryDirectory(owners[1]); err != nil {
			t.Fatal(err)
		}
		if err := requireRootfulM5ProcessAbsent("/proc", owners[1].process); err != nil {
			t.Fatal(err)
		}
		if err := requireRootfulM5NamespacesUnreferenced(ctx, "/proc", owners[1].namespaces); err != nil {
			t.Fatal(err)
		}
		attemptPath, err := manager.AttemptPath(domain.SandboxID(scenario.sandbox), domain.AttemptID(scenario.attempt))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(attemptPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("iteration %d left its cgroup: %v", index, err)
		}
		releasedMounts, releasedMountNamespace, err := readRootfulM5ReconnectHostMountInfo(ctx)
		if err != nil || releasedMountNamespace != namespaceBefore {
			t.Fatalf("iteration %d release mount observation: %v", index, err)
		}
		if err := validateRootfulM5ReconnectMounts(parseRootfulM5WorkspaceMountInfo(t, string(releasedMounts)), environment, owners[1].namespaces); err != nil {
			t.Fatalf("iteration %d namespace mount pin remains: %v", index, err)
		}
		writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, fmt.Sprintf("attempt-%02d-release-mountinfo.txt", index)), releasedMounts)
		if t.Failed() {
			t.Fatal("iteration assertions failed before cleanup evidence")
		}
		writeRootfulM5OutputEvidence(t, runRoot, fmt.Sprintf("attempt-%02d", index), map[string]any{
			"attempt_id": scenario.attempt, "terminal": terminal, "original_start": initialStart, "replayed_start": replayResult,
			"start_operation": first, "process": owners[1].process, "released_namespaces": owners[1].namespaces,
			"stdout_stderr": output, "owner_history_unchanged": true, "process_absent": true,
			"namespace_references_absent_before_next_create": true, "namespace_mount_pins_absent_before_next_create": true, "cgroup_absent": true,
		})
		operations = append(operations, scenario.ops.createContainer, scenario.ops.startContainer, scenario.ops.deleteContainer)
		if completed := index + 1; profile.checkpoint(completed) {
			samples = append(samples, captureRootfulM5StressSample(t, runtimeRoot, sandboxPath, completed))
			writeRootfulM5OutputEvidence(t, runRoot, fmt.Sprintf("checkpoint-%02d", completed), samples[len(samples)-1])
			if err := harness.Stop(ctx); err != nil {
				t.Fatal(err)
			}
			if err := harness.Start(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := harness.Client().StopSandbox(ctx, shared.stopSandbox, scenario.sandbox); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.Client().DeleteSandbox(ctx, shared.deleteSandbox, scenario.sandbox); err != nil {
		t.Fatal(err)
	}
	assertRootfulOperationEvents(t, harness.Client(), append(operations, shared.createSandbox, shared.stopSandbox, shared.deleteSandbox))
	if err := harness.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	// Each Attempt namespace was proven unreferenced before its successor.
	// Its released nsfs inode can now legitimately belong to a different namespace.
	finalHistory := rootfulM5StressFinalHistory(history)
	assertRootfulM5RetiredHistory(t, scenario, finalHistory)
	assertRootfulCgroupsAbsent(t, manager, scenario.sandbox, scenario.attempt)
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	after, err := readRootfulM5ReconnectProcesses(ctx, "/proc")
	if err := errors.Join(err, validateRootfulM5ReconnectProcesses(after)); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, runRoot, "cleanup-processes", after)
	mountsAfter, namespaceAfter, err := readRootfulM5ReconnectHostMountInfo(ctx)
	if err != nil || namespaceAfter != namespaceBefore {
		t.Fatalf("host mount namespace drift: %v", err)
	}
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "cleanup-mountinfo.txt"), mountsAfter)
	var namespaces []isolation.NamespaceEvidence
	for _, owner := range finalHistory {
		namespaces = append(namespaces, owner.namespaces...)
	}
	if err := validateRootfulM5ReconnectMounts(parseRootfulM5WorkspaceMountInfo(t, string(mountsAfter)), environment, namespaces); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(config.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stress API socket residue: %v", err)
	}
	if t.Failed() {
		t.Fatal("stress assertions failed before publishing successful cleanup")
	}
	retainRootfulM5ReconnectState(t, harness, runRoot, "final-state")
	writeRootfulM5OutputEvidence(t, runRoot, "cleanup", map[string]any{"scope": profile.scope,
		"attempt_count": profile.attempts, "retained_history_owners": len(history), "samples": samples,
		"active_owned_resources_absent": true, "m5_complete": false, "performance_claim": false,
		"long_duration_stress_verified": false})
	cleaned = true
	t.Logf("M5_STRESS_COMPLETE scope=%s attempts=%d evidence=%s", profile.scope, profile.attempts, runRoot)
}

// preflightRootfulM5Stress reads exact Q35 identity and frozen-candidate
// declarations before the first test mutation; the shared gate checks kernels,
// ownership paths, cgroup controllers, pidfds, and the disposable attestation.
func preflightRootfulM5Stress(t *testing.T, scope string) map[string]string {
	t.Helper()
	return preflightRootfulM5GuestIdentity(t, scope, "MYDOCKER_ROOTFUL_M5_STRESS_")
}

// preflightRootfulM5GuestIdentity binds one selected gate to the candidate, run and actual Q35 boot.
func preflightRootfulM5GuestIdentity(t *testing.T, scope, prefix string) map[string]string {
	t.Helper()
	values := map[string]string{"scope": scope}
	for suffix, pattern := range map[string]string{
		"COMMIT": `^[0-9a-f]{40}$`, "RUN_ID": `^[a-z0-9][a-z0-9-]{0,47}$`,
		"VM_UUID": `^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`,
	} {
		value := os.Getenv(prefix + suffix)
		if !regexp.MustCompile(pattern).MatchString(value) {
			t.Fatalf("invalid guest declaration %s", suffix)
		}
		values[strings.ToLower(suffix)] = value
	}
	for key, path := range map[string]string{"vendor": "/sys/class/dmi/id/sys_vendor", "product": "/sys/class/dmi/id/product_name", "actual_uuid": "/sys/class/dmi/id/product_uuid", "boot_id": "/proc/sys/kernel/random/boot_id"} {
		payload, err := readRootfulM5ReconnectBounded(path, 4096)
		if err != nil {
			t.Fatal(err)
		}
		values[key] = strings.TrimSpace(string(payload))
	}
	if values["vendor"] != "QEMU" || !strings.Contains(strings.ToLower(values["product"]), "q35") ||
		!validRootfulM5ReconnectVMUUID(values["vm_uuid"]) || !strings.EqualFold(values["vm_uuid"], values["actual_uuid"]) ||
		!validRootfulM5ReconnectVMUUID(values["boot_id"]) {
		t.Fatal("acceptance requires exact fresh QEMU Q35 VM/boot identity")
	}
	return values
}

// captureRootfulM5StressSample rejects unexpected active cgroups and owner
// counts while retaining raw process trends. Increasing immutable history is
// expected; process-memory trends alone neither prove nor disprove a leak.
func captureRootfulM5StressSample(t *testing.T, runtimeRoot, sandboxPath string, completed int) rootfulM5StressSample {
	t.Helper()
	sample := rootfulM5StressSample{CompletedAttempts: completed, Goroutines: runtime.NumGoroutine()}
	owners, err := os.ReadDir(filepath.Join(runtimeRoot, "owners"))
	if err != nil || len(owners) != completed+1 {
		t.Fatalf("unexpected retained owner count at %d: %d: %v", completed, len(owners), err)
	}
	sample.RetainedOwners = len(owners)
	for _, owner := range owners {
		entries, err := os.ReadDir(filepath.Join(runtimeRoot, "owners", owner.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().IsRegular() {
				sample.OwnerFiles++
				sample.OwnerBytes += info.Size()
			}
		}
	}
	children, err := os.ReadDir(sandboxPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, child := range children {
		if child.IsDir() {
			sample.SandboxChildren = append(sample.SandboxChildren, child.Name())
		}
	}
	if !reflect.DeepEqual(sample.SandboxChildren, []string{"keeper"}) {
		t.Fatalf("unexpected active cgroups after Attempt deletion: %v", sample.SandboxChildren)
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	sample.ProcessFDs = len(fds)
	status, err := readRootfulM5ReconnectBounded("/proc/self/status", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	sample.ProcessStatus = string(status)
	return sample
}
