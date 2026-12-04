//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/provider"
	clientapi "mydocker/pkg/client"
)

const rootfulM5OSCrashScope = "M5-same-boot-os-daemon-sigkill-reacceptance-v1"

// TestRootfulM5OSCrashAcceptance runs two serial Attempts in one Sandbox.
// Only a verified separate-process daemon SIGKILL/restart releases the fixture's
// exit handshake; no second Start or successful-path Kill is issued.
func TestRootfulM5OSCrashAcceptance(t *testing.T) {
	if value := os.Getenv("MYDOCKER_ROOTFUL_M5_OSCRASH"); value == "" {
		t.Skip("reconnect acceptance requires its explicit disposable-VM opt-in")
	} else if value != "1" {
		t.Fatal("MYDOCKER_ROOTFUL_M5_OSCRASH must equal 1")
	}
	environment, manager := preflightRootfulM5(t)
	identity := preflightRootfulM5OSCrash(t, environment)
	runRoot := filepath.Join(environment.WorkRoot, "m5r-"+identity.RunID)
	runtimeRoot := filepath.Join(environment.WorkRoot, "r5r")
	preflightContext, cancelPreflight := context.WithTimeout(context.Background(), 30*time.Second)
	processInventory, inventoryErr := readRootfulM5ReconnectProcesses(preflightContext, "/proc")
	mountInfo, hostNamespace, mountErr := readRootfulM5ReconnectHostMountInfo(preflightContext)
	cancelPreflight()
	if err := errors.Join(inventoryErr, mountErr, validateRootfulM5ReconnectProcesses(processInventory)); err != nil {
		t.Fatalf("reconnect read-only residue preflight: %v", err)
	}
	if err := validateRootfulM5ReconnectMounts(parseRootfulM5WorkspaceMountInfo(t, string(mountInfo)), environment, nil); err != nil {
		t.Fatalf("reconnect mount preflight: %v", err)
	}
	for _, path := range []string{runRoot, runtimeRoot, filepath.Join(runRoot, "state"), filepath.Join(runRoot, "socket")} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeRootfulM5OutputEvidence(t, runRoot, "environment", identity)
	writeRootfulM5OutputEvidence(t, runRoot, "preflight-process-inventory", processInventory)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "preflight-host-mountinfo.txt"), mountInfo)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "preflight-host-mountns.txt"), []byte(hostNamespace+"\n"))
	prepareRootfulM5ReconnectProbe(t, environment, runRoot)
	config := daemonConfig{statePath: filepath.Join(runRoot, "state", "state.json"), runtimeRoot: runtimeRoot,
		socketPath: filepath.Join(runRoot, "socket", "api.sock"), cgroupRoot: environment.CgroupRoot, shimPath: environment.Shim, shutdown: 10 * time.Second,
		preparedRootFS: map[provider.OpaqueID]isolation.RootfsConfig{rootfulSourceID: {AllowedRoot: filepath.Dir(environment.Rootfs), Rootfs: environment.Rootfs}}}
	harness := &rootfulDaemonHarness{config: config, requestTimeout: rootfulM5RequestTimeout, args: []string{
		"--state", config.statePath, "--runtime-root", config.runtimeRoot, "--socket", config.socketPath, "--cgroup-root", config.cgroupRoot,
		"--shim", config.shimPath, "--prepared-rootfs", string(rootfulSourceID) + "=" + environment.Rootfs, "--shutdown-timeout", config.shutdown.String()}}
	daemon := &rootfulM5OSDaemon{harness: harness, binary: os.Getenv("MYDOCKER_ROOTFUL_M5_OSCRASH_DAEMON"), root: runRoot}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	shared := rootfulScenarioOperations("m5r")
	current := &rootfulM5Scenario{harness: harness, ctx: ctx, ops: shared, sandbox: "sandbox-m5r", container: "container-m5r-a"}
	cleaned := false
	// This runs before exact fixture removal, and retains post-cleanup raw state
	// even on a failed assertion. Failure cleanup cannot make the suite pass.
	t.Cleanup(func() {
		cleanupRootfulM5OSCrash(t, daemon, current, cleaned)
		if payload, err := os.ReadFile(config.statePath); err == nil {
			if err := os.WriteFile(filepath.Join(runRoot, "cleanup-state.raw.json"), payload, 0600); err != nil {
				t.Error(err)
			}
		} else {
			t.Errorf("retain cleanup state: %v", err)
		}
	})
	if err := daemon.Start(ctx); err != nil {
		t.Fatal(err)
	}
	capabilities, err := harness.Client().Capabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, runRoot, "capabilities", capabilities)
	if _, err := harness.Client().CreateSandbox(ctx, shared.createSandbox, v1.CreateSandboxRequest{SandboxID: current.sandbox,
		Spec: v1.SandboxSpec{Hostname: "m5r", Network: v1.NetworkIntent{Mode: "none"}}}); err != nil {
		t.Fatal(err)
	}
	var history []rootfulM5OwnerHistory
	var required []string
	for index, name := range []string{"first_attempt_natural_exit_after_os_sigkill", "next_attempt_natural_exit_after_os_sigkill"} {
		letter := string(rune('a' + index))
		ops := rootfulScenarioOperations("m5r-" + letter)
		ops.createSandbox, ops.stopSandbox, ops.deleteSandbox = shared.createSandbox, shared.stopSandbox, shared.deleteSandbox
		current = &rootfulM5Scenario{harness: harness, ctx: ctx, ops: ops, sandbox: "sandbox-m5r", container: "container-m5r-" + letter, attempt: "attempt-m5r-" + letter}
		if !t.Run(name, func(t *testing.T) {
			owners := runRootfulM5OSCrashAttempt(t, current, environment, manager, runRoot, letter, identity, daemon)
			if index == 0 {
				history = append(history, owners...)
			} else {
				if !reflect.DeepEqual(history[0].process, owners[0].process) || !reflect.DeepEqual(history[0].digests, owners[0].digests) {
					t.Fatal("next Attempt replaced the shared keeper")
				}
				history = append(history, owners[1])
			}
		}) {
			return
		}
		required = append(required, ops.createContainer, ops.startContainer, ops.deleteContainer)
	}
	if _, err := harness.Client().StopSandbox(ctx, shared.stopSandbox, current.sandbox); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.Client().DeleteSandbox(ctx, shared.deleteSandbox, current.sandbox); err != nil {
		t.Fatal(err)
	}
	assertRootfulOperationEvents(t, harness.Client(), append(required, shared.createSandbox, shared.stopSandbox, shared.deleteSandbox))
	if err := daemon.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	retainRootfulM5ReconnectState(t, harness, runRoot, "final-state")
	var ownedNamespaces []isolation.NamespaceEvidence
	for _, owner := range history {
		ownedNamespaces = append(ownedNamespaces, owner.namespaces...)
	}
	writeRootfulM5OutputEvidence(t, runRoot, "cleanup-owned-namespaces", ownedNamespaces)
	finalInventory, inventoryErr := readRootfulM5ReconnectProcesses(ctx, "/proc")
	writeRootfulM5OutputEvidence(t, runRoot, "cleanup-process-inventory", finalInventory)
	finalMounts, finalNamespace, mountErr := readRootfulM5ReconnectHostMountInfo(ctx)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "cleanup-host-mountinfo.txt"), finalMounts)
	writeRootfulM5ReconnectRaw(t, filepath.Join(runRoot, "cleanup-host-mountns.txt"), []byte(finalNamespace+"\n"))
	if err := errors.Join(inventoryErr, mountErr, validateRootfulM5ReconnectProcesses(finalInventory)); err != nil {
		t.Fatalf("reconnect final residue inventory: %v", err)
	}
	if finalNamespace != hostNamespace {
		t.Fatal("final mountinfo was not read in the original host mount namespace")
	}
	if err := validateRootfulM5ReconnectMounts(parseRootfulM5WorkspaceMountInfo(t, string(finalMounts)), environment, ownedNamespaces); err != nil {
		t.Fatal(err)
	}
	assertRootfulM5RetiredHistory(t, current, history)
	for _, letter := range []string{"a", "b"} {
		assertRootfulCgroupsAbsent(t, manager, current.sandbox, "attempt-m5r-"+letter)
	}
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(config.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("API socket residue: %v", err)
	}
	if t.Failed() {
		t.Fatal("OS crash assertions failed before publishing successful cleanup")
	}
	writeRootfulM5OutputEvidence(t, runRoot, "cleanup", map[string]any{"scope": rootfulM5OSCrashScope, "attempt_count": 2, "owner_count": 3,
		"public_delete_complete": true, "strong_process_absent": true, "namespace_references_absent": true, "cgroups_absent": true,
		"exact_probe_argv0_absent": true, "owned_host_mounts_absent": true, "owned_nsfs_mounts_absent": true, "host_mount_namespace_unchanged": true,
		"control_sockets_absent": true, "daemon_stopped": true, "m5_complete": false, "hostile_workload_ready": false, "performance_claim": false})
	cleaned = true
	t.Logf("M5_OSCRASH_COMPLETE scope=%s evidence=%s runtime=%s", rootfulM5OSCrashScope, runRoot, runtimeRoot)
}

// runRootfulM5OSCrashAttempt proves a retained Running workload survives a
// SIGKILL of the separate daemon, then exits naturally after an explicit host handshake.
func runRootfulM5OSCrashAttempt(t *testing.T, scenario *rootfulM5Scenario, environment rootfulTestEnvironment, manager *cgroupv2.Manager, root, letter string, identity rootfulM5ReconnectEnvironment, daemon *rootfulM5OSDaemon) []rootfulM5OwnerHistory {
	t.Helper()
	nonce := fmt.Sprintf("%x", sha256.Sum256([]byte(identity.Candidate+":"+identity.RunID+":"+letter)))
	scenario.create(t, []string{rootfulM5ReconnectProbePath, letter, nonce}, true)
	created, err := scenario.harness.Client().GetContainer(scenario.ctx, scenario.container)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-created", created)
	start, err := startM5Container(scenario.ctx, scenario.harness.Client().StartContainer, scenario.ops.startContainer, scenario.container, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-start", start)
	waitRootfulM5ReconnectPrefix(t, scenario, letter, nonce)
	before := readRootfulM5Output(t, scenario, root, letter+"-before", false)
	wantOut, wantErr := rootfulM5ReconnectBytes(letter, nonce, false)
	if !bytes.Equal(before.Stdout, wantOut) || !bytes.Equal(before.Stderr, wantErr) {
		t.Fatal("initial binary prefix differs")
	}
	live := captureRootfulM5ReconnectLive(t, scenario, environment)
	if live[1].Process.BootID != strings.TrimSpace(identity.Raw["boot_id"]) || live[1].Child.BootID != live[1].Process.BootID {
		t.Fatal("workload boot differs from declared VM")
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-live-before", live)
	pending := requireRootfulM5ReconnectRunning(t, scenario, root, letter+"-pending-before", start.Container)
	initialOp, err := scenario.harness.Client().GetOperation(scenario.ctx, scenario.ops.startContainer)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-start-operation", initialOp)
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-before")
	if err := daemon.Crash(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-daemon-stopped")
	if err := daemon.Start(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	_ = requireRootfulM5ReconnectRunning(t, scenario, root, letter+"-pending-reopened", pending.Container)
	afterLive := captureRootfulM5ReconnectLive(t, scenario, environment)
	writeRootfulM5OutputEvidence(t, root, letter+"-live-reopened", afterLive)
	if !reflect.DeepEqual(live, afterLive) {
		t.Fatal("daemon reopen replaced the original workload, keeper, init or namespace")
	}
	after := readRootfulM5Output(t, scenario, root, letter+"-reopened-unsealed", false)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("daemon reopen changed pending raw output")
	}
	reopenedOp, err := scenario.harness.Client().GetOperation(scenario.ctx, scenario.ops.startContainer)
	if err != nil || !reflect.DeepEqual(initialOp, reopenedOp) {
		t.Fatalf("original Start operation changed: %v", err)
	}
	writeRootfulM5OutputEvidence(t, root, letter+"-reopened-start-operation", reopenedOp)
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-reopened")
	// The non-root workload cannot create or change its release file. It has
	// emitted the complete prefix and remains alive until this post-reopen step.
	publishRootfulM5ReconnectRelease(t, filepath.Join(environment.Rootfs, rootfulM5ReconnectControl), letter, []byte(nonce+"\n"))
	writeRootfulM5OutputEvidence(t, root, letter+"-release", map[string]string{"attempt_id": scenario.attempt, "nonce": nonce, "content_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(nonce+"\n")))})
	wait := waitRootfulM5Output(t, scenario, root, letter+"-natural")
	if wait.Container.Status.Outcome.Presence != "captured" || wait.Container.Status.Outcome.ExitCode == nil || *wait.Container.Status.Outcome.ExitCode != 23 || len(wait.Container.Status.Conditions) != 0 {
		t.Fatalf("reconnected natural exit is not exact captured 23: %s", mustRootfulM5JSON(t, wait))
	}
	complete := readRootfulM5Output(t, scenario, root, letter+"-complete", true)
	wantOut, wantErr = rootfulM5ReconnectBytes(letter, nonce, true)
	if !bytes.Equal(complete.Stdout, wantOut) || !bytes.Equal(complete.Stderr, wantErr) || complete.Completion.Completion.StdoutSequence < 2 || complete.Completion.Completion.StderrSequence < 2 {
		t.Fatal("reconnected binary stream loss, transcode or incomplete framing")
	}
	owners := captureRootfulM5History(t, scenario, false)
	if owners[1].process != live[1].Process {
		t.Fatal("terminal history replaced init identity")
	}
	if err := requireRootfulM5ProcessAbsent("/proc", *live[1].Child); err != nil {
		t.Fatal(err)
	}
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-terminal")
	if _, err := scenario.harness.Client().DeleteContainer(scenario.ctx, scenario.ops.deleteContainer, scenario.container); err != nil {
		t.Fatal(err)
	}
	if err := validateRootfulM5HistoryDirectory(owners[1]); err != nil {
		t.Fatal(err)
	}
	if err := requireRootfulM5ProcessAbsent("/proc", owners[1].process); err != nil {
		t.Fatal(err)
	}
	if err := requireRootfulM5NamespacesUnreferenced(scenario.ctx, "/proc", owners[1].namespaces); err != nil {
		t.Fatal(err)
	}
	path, err := manager.AttemptPath(domain.SandboxID(scenario.sandbox), domain.AttemptID(scenario.attempt))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired Attempt cgroup remains: %v", err)
	}
	retainRootfulM5ReconnectState(t, scenario.harness, root, letter+"-state-deleted")
	t.Logf("M5_OSCRASH_ATTEMPT_COMPLETE attempt=%s exit=23 daemon_sigkill=true original_workload=true", scenario.attempt)
	return owners
}

// preflightRootfulM5OSCrash requires declared fresh KVM identity and absent
// fixture roots before the first mkdir, Go build, mount or lifecycle mutation.
func preflightRootfulM5OSCrash(t *testing.T, environment rootfulTestEnvironment) rootfulM5ReconnectEnvironment {
	t.Helper()
	result := rootfulM5ReconnectEnvironment{Scope: rootfulM5OSCrashScope, Paths: environment, Raw: map[string]string{}}
	for _, entry := range []struct {
		suffix  string
		target  *string
		pattern string
	}{
		{"COMMIT", &result.Candidate, `^[0-9a-f]{40}$`}, {"RUN_ID", &result.RunID, `^[a-z0-9][a-z0-9-]{0,47}$`},
		{"ENVIRONMENT_ID", &result.EnvironmentID, `^[a-z0-9][a-z0-9-]{0,95}$`},
		{"VM_UUID", &result.VMUUID, `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`},
	} {
		*entry.target = os.Getenv("MYDOCKER_ROOTFUL_M5_OSCRASH_" + entry.suffix)
		if !regexp.MustCompile(entry.pattern).MatchString(*entry.target) {
			t.Fatalf("invalid reconnect declaration %s", entry.suffix)
		}
	}
	if !validRootfulM5ReconnectVMUUID(result.VMUUID) {
		t.Fatal("reconnect VM UUID must be canonical and nonzero")
	}
	for name, path := range map[string]string{"sys_vendor": "/sys/class/dmi/id/sys_vendor", "product_name": "/sys/class/dmi/id/product_name", "product_uuid": "/sys/class/dmi/id/product_uuid", "boot_id": "/proc/sys/kernel/random/boot_id"} {
		payload, err := os.ReadFile(path)
		if err != nil || len(payload) == 0 || len(payload) > 4096 {
			t.Fatalf("read VM %s: %v", name, err)
		}
		result.Raw[name] = string(payload)
	}
	if strings.TrimSpace(result.Raw["sys_vendor"]) != "QEMU" || !strings.Contains(strings.ToLower(result.Raw["product_name"]), "q35") ||
		!strings.EqualFold(strings.TrimSpace(result.Raw["product_uuid"]), result.VMUUID) ||
		!regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(strings.TrimSpace(result.Raw["boot_id"])) {
		t.Fatal("reconnect requires the declared fresh QEMU Q35 VM and a valid boot identity")
	}
	runRoot := filepath.Join(environment.WorkRoot, "m5r-"+result.RunID)
	runtimeRoot := filepath.Join(environment.WorkRoot, "r5r")
	for _, path := range []string{runRoot, runtimeRoot, filepath.Join(environment.Rootfs, rootfulM5ReconnectControl), filepath.Join(environment.Rootfs, rootfulM5ReconnectProbePath)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reconnect fixture path must be absent: %s: %v", path, err)
		}
	}
	for _, path := range []string{filepath.Join(runRoot, "socket", "api.sock"), filepath.Join(runtimeRoot, "owners", strings.Repeat("a", 64), "control.sock")} {
		if len(path) >= 108 {
			t.Fatalf("reconnect socket exceeds Linux bound: %s", path)
		}
	}
	binary := os.Getenv("MYDOCKER_ROOTFUL_M5_OSCRASH_DAEMON")
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		t.Fatal("OS crash requires an absolute production daemon path")
	}
	if err := errors.Join(requireNoSymlinkTraversal(binary, "OS crash daemon"), requireRootOwnedRegular(binary, true), requireOSCrashBinary(binary)); err != nil {
		t.Fatal(err)
	}
	return result
}

// rootfulM5OSDaemon keeps process ownership outside the in-process fixture. The
// embedded harness is used solely for public clients and immutable path intent.
type rootfulM5OSDaemon struct {
	harness  *rootfulDaemonHarness
	binary   string
	root     string
	sequence int
	process  *osCrashProcess
}

// Start execs the actual mydockerd executable and probes its public UDS before
// exposing the client. Logs and strong process identity are retained per launch.
func (d *rootfulM5OSDaemon) Start(ctx context.Context) error {
	if d.process != nil || d.harness.client != nil {
		return errors.New("OS daemon is already owned")
	}
	d.sequence++
	stdout, err := os.OpenFile(filepath.Join(d.root, fmt.Sprintf("daemon-%d.stdout", d.sequence)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	stderr, err := os.OpenFile(filepath.Join(d.root, fmt.Sprintf("daemon-%d.stderr", d.sequence)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.Join(err, stdout.Close())
	}
	cmd := exec.Command(d.binary, append([]string(nil), d.harness.args...)...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	process, startErr := startOSCrashProcess(cmd)
	closeErr := errors.Join(stdout.Close(), stderr.Close())
	if process != nil {
		d.process = process
	}
	if err := errors.Join(startErr, closeErr); err != nil {
		return err
	}
	client, err := clientapi.New(clientapi.Config{SocketPath: d.harness.config.socketPath, Timeout: rootfulM5RequestTimeout, DialTimeout: 250 * time.Millisecond, TransportRetries: 0, MaxResponseBytes: 32 << 20})
	if err != nil {
		return err
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		_, probeErr := client.ListSandboxes(probeCtx)
		cancel()
		if probeErr == nil {
			d.harness.client = client
			duplicate, err := unix.FcntlInt(uintptr(process.pidfd), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return err
			}
			handle, err := isolation.CaptureProcessHandleFromPIDFDExecutable(ctx, isolation.NewSystemOps(), process.cmd.Process.Pid, duplicate, d.binary)
			if err != nil {
				return err
			}
			evidence, evidenceErr := handle.Evidence()
			if err := errors.Join(evidenceErr, handle.Close()); err != nil {
				return err
			}
			binary, err := os.ReadFile(d.binary)
			if err != nil {
				return err
			}
			return d.writeEvidence(fmt.Sprintf("daemon-%d-start", d.sequence), map[string]any{"process": evidence, "clone_time_pidfd": true, "binary_sha256": fmt.Sprintf("%x", sha256.Sum256(binary)), "argv": cmd.Args})
		}
		select {
		case <-process.done:
			waitErr := process.await(ctx)
			evidenceErr := d.writeEvidence(fmt.Sprintf("daemon-%d-early-wait", d.sequence), process.evidence())
			client.CloseIdleConnections()
			return errors.Join(errors.New("production daemon exited before UDS readiness"), waitErr, evidenceErr)
		case <-ctx.Done():
			client.CloseIdleConnections()
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// writeEvidence retains structured process evidence without truncating earlier
// launches; raw process stdout/stderr remain separate uninterpreted files.
func (d *rootfulM5OSDaemon) writeEvidence(name string, value any) error {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(d.root, name+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, writeErr := file.Write(append(payload, '\n'))
	if n != len(payload)+1 {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	return errors.Join(writeErr, file.Sync(), file.Close())
}

// finish closes public connections before issuing one pidfd signal and verifies
// the actual Wait result. An incomplete Wait retains ownership for failure cleanup.
func (d *rootfulM5OSDaemon) finish(ctx context.Context, crash bool) error {
	if d.process == nil {
		return nil
	}
	if d.harness.client != nil {
		d.harness.client.CloseIdleConnections()
		d.harness.client = nil
	}
	signal := unix.SIGTERM
	if crash {
		signal = unix.SIGKILL
	}
	p := d.process
	waitErr := p.terminate(ctx, signal)
	// done can close concurrently with an expired context selected by await.
	// Retain ownership unless this await also released the pidfd.
	if !p.closed || !p.evidence().WaitConfirmed {
		return waitErr
	}
	d.process = nil
	evidenceErr := d.writeEvidence(fmt.Sprintf("daemon-%d-wait", d.sequence), p.evidence())
	return errors.Join(verifyOSCrashWait(p, waitErr, crash), evidenceErr)
}

// Crash kills only the direct production daemon; detached keeper, init, and
// workload identities must survive and are independently checked by the scenario.
func (d *rootfulM5OSDaemon) Crash(ctx context.Context) error { return d.finish(ctx, true) }

// Stop requests graceful daemon shutdown only when no earlier crash request
// exists. A previous KILL timeout is completed with KILL, never replaced by TERM.
func (d *rootfulM5OSDaemon) Stop(ctx context.Context) error {
	return d.finish(ctx, d.process != nil && d.process.requested == unix.SIGKILL)
}

// cleanupRootfulM5OSCrash reaps an outstanding crash before obtaining a fresh
// deadline and daemon for public cleanup. Every failure is retained as a test
// error; neither raw PID signals nor recursive resource deletion are fallbacks.
func cleanupRootfulM5OSCrash(t *testing.T, d *rootfulM5OSDaemon, scenario *rootfulM5Scenario, cleaned bool) {
	t.Helper()
	if cleaned {
		return
	}
	// Register before restart: even failed readiness or evidence collection may
	// already own a live daemon and must not bypass its final Wait.
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer stopCancel()
		if err := d.Stop(stopCtx); err != nil {
			t.Errorf("cleanup daemon Stop: %v", err)
		}
	}()
	if d.process != nil && (d.process.requested != 0 || d.harness.client == nil) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := d.Stop(ctx)
		cancel()
		if err != nil {
			t.Errorf("complete owned daemon termination: %v", err)
		}
		if d.process != nil {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if d.harness.client == nil {
		if err := d.Start(ctx); err != nil {
			t.Errorf("restart daemon for cleanup: %v", err)
			return
		}
	}
	client := d.harness.Client()
	if item, err := client.GetContainer(ctx, scenario.container); err == nil {
		if item.Container.Status.Phase == "running" {
			_, err = killM5Container(ctx, client.KillContainer, client.WaitContainer, scenario.ops.killContainer, scenario.container, scenario.attempt, v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}, t.Logf)
			if err != nil {
				t.Errorf("cleanup terminate Attempt: %v", err)
			}
		}
		if _, err := client.DeleteContainer(ctx, scenario.ops.deleteContainer, scenario.container); err != nil {
			t.Errorf("cleanup DeleteContainer: %v", err)
		}
	} else if clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Errorf("cleanup GetContainer: %v", err)
	}
	if _, err := client.GetSandbox(ctx, scenario.sandbox); err == nil {
		if _, err := client.StopSandbox(ctx, scenario.ops.stopSandbox, scenario.sandbox); err != nil {
			t.Errorf("cleanup StopSandbox: %v", err)
		}
		if _, err := client.DeleteSandbox(ctx, scenario.ops.deleteSandbox, scenario.sandbox); err != nil {
			t.Errorf("cleanup DeleteSandbox: %v", err)
		}
	} else if clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Errorf("cleanup GetSandbox: %v", err)
	}
}
