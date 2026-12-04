//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	clientapi "mydocker/pkg/client"
)

const rootfulM5OutputProbePath = "/bin/mydocker-m5-output-probe"
const rootfulM5OutputMissingPath = "/bin/mydocker-m5-output-absent"

// TestRootfulM5LogCompletionAcceptance gates every build, artifact and lifecycle
// mutation behind the disposable VM preflight. This is raw Attempt output
// correctness, not an Executor, PTY, benchmark or complete M5 acceptance claim.
func TestRootfulM5LogCompletionAcceptance(t *testing.T) {
	environment, manager := preflightRootfulM5(t)
	runtimeRoot := filepath.Join(environment.WorkRoot, "r5o")
	if _, err := os.Lstat(runtimeRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("output runtime root must be absent: %v", err)
	}
	for _, target := range []string{rootfulM5OutputProbePath, rootfulM5OutputMissingPath} {
		if _, err := os.Lstat(filepath.Join(environment.Rootfs, strings.TrimPrefix(target, "/"))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("output probe fixture must be absent: %s: %v", target, err)
		}
	}
	// Owner control sockets include a 64-byte token; reject excessive paths
	// during the read-only preflight rather than after creating private roots.
	if len(filepath.Join(runtimeRoot, "b", "owners", strings.Repeat("a", 64), "control.sock")) >= 108 {
		t.Fatal("output runtime root exceeds the UNIX socket path bound")
	}
	runRoot, err := os.MkdirTemp(environment.WorkRoot, "m5o-run-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(runtimeRoot, 0700); err != nil {
		t.Fatal(err)
	}
	t.Logf("M5 output evidence roots (retained): %s %s", runRoot, runtimeRoot)
	prepareRootfulM5OutputProbe(t, environment, runRoot)
	for _, scenario := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"binary_multiframe_exit_and_reopen", func(t *testing.T) { runRootfulM5OutputBinary(t, environment, runRoot, manager) }},
		{"zero_output_complete", func(t *testing.T) { runRootfulM5OutputZero(t, environment, runRoot, manager) }},
		{"signal_descendant_drain", func(t *testing.T) { runRootfulM5OutputSignal(t, environment, runRoot, manager) }},
		{"created_cancel_and_unknown_unsealed", func(t *testing.T) { runRootfulM5OutputUnsealed(t, environment, runRoot, manager) }},
	} {
		if !t.Run(scenario.name, scenario.run) {
			return
		}
	}
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatal(err)
	}
}

// prepareRootfulM5OutputProbe builds fixed inert source only after VM preflight,
// verifies installed bytes and removes only that exact inode during test cleanup.
func prepareRootfulM5OutputProbe(t *testing.T, environment rootfulTestEnvironment, runRoot string) {
	t.Helper()
	source, binary := filepath.Join(runRoot, "m5-output-probe.go"), filepath.Join(runRoot, "m5-output-probe")
	if err := os.WriteFile(source, []byte(rootfulM5OutputProbeSource), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", binary, source)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "CGO_ENABLED=") && !strings.HasPrefix(value, "GOTOOLCHAIN=") {
			command.Env = append(command.Env, value)
		}
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build output probe: %v: %s", err, output)
	}
	if err := requireRootOwnedRegular(binary, true); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(environment.Rootfs, strings.TrimPrefix(rootfulM5OutputProbePath, "/"))
	if err := requireNoSymlinkTraversal(filepath.Dir(path), "output probe directory"); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, current) {
			t.Errorf("output probe replacement; no cleanup: %v", err)
			return
		}
		if err := os.Remove(path); err != nil {
			t.Errorf("remove exact output probe: %v", err)
		}
	})
	n, writeErr := file.Write(payload)
	if n != len(payload) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Chmod(0755), file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(installed) != sha256.Sum256(payload) {
		t.Fatalf("installed output probe differs: %v", err)
	}
	writeRootfulM5OutputEvidence(t, runRoot, "probe-hashes", map[string]string{"source_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(rootfulM5OutputProbeSource))), "binary_sha256": fmt.Sprintf("%x", sha256.Sum256(payload))})
}

// newRootfulM5OutputScenario gives every Attempt separate state and retained
// history below r5o, while reusing the production daemon and public-only cleanup.
func newRootfulM5OutputScenario(t *testing.T, environment rootfulTestEnvironment, runRoot, name string) *rootfulM5Scenario {
	t.Helper()
	if name != "b" && name != "z" && name != "s" && name != "c" && name != "u" {
		t.Fatal("unknown output scenario")
	}
	scenarioRoot := filepath.Join(runRoot, name)
	for _, path := range []string{scenarioRoot, filepath.Join(scenarioRoot, "state"), filepath.Join(scenarioRoot, "socket"), filepath.Join(environment.WorkRoot, "r5o", name)} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	config := daemonConfig{statePath: filepath.Join(scenarioRoot, "state", "state.json"), runtimeRoot: filepath.Join(environment.WorkRoot, "r5o", name),
		socketPath: filepath.Join(scenarioRoot, "socket", "api.sock"), cgroupRoot: environment.CgroupRoot, shimPath: environment.Shim, shutdown: 10 * time.Second,
		preparedRootFS: map[provider.OpaqueID]isolation.RootfsConfig{rootfulSourceID: {AllowedRoot: filepath.Dir(environment.Rootfs), Rootfs: environment.Rootfs}}}
	harness := &rootfulDaemonHarness{config: config, requestTimeout: rootfulM5RequestTimeout, args: []string{
		"--state", config.statePath, "--runtime-root", config.runtimeRoot, "--socket", config.socketPath, "--cgroup-root", config.cgroupRoot,
		"--shim", config.shimPath, "--prepared-rootfs", string(rootfulSourceID) + "=" + environment.Rootfs, "--shutdown-timeout", config.shutdown.String()}}
	prefix := "m5o-" + name
	ctx, cancel := context.WithTimeout(context.Background(), rootfulM5ScenarioTimeout)
	scenario := &rootfulM5Scenario{harness: harness, ctx: ctx, ops: rootfulScenarioOperations(prefix), sandbox: "sandbox-" + prefix, container: "container-" + prefix, attempt: "attempt-" + prefix}
	t.Cleanup(cancel)
	t.Cleanup(func() {
		cleanupRootfulM5OutputScenario(t, scenario)
	})
	if err := harness.Start(ctx); err != nil {
		t.Fatal(err)
	}
	capabilities, err := harness.Client().Capabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, capability := range capabilities.Capabilities {
		if capability.Name == v1.CapabilityLogsCompletion && capability.Revision == 1 {
			found = true
		}
	}
	if !found {
		t.Fatal("production daemon does not advertise logs.completion revision 1")
	}
	writeRootfulM5OutputEvidence(t, runRoot, name+"-capabilities", capabilities)
	if _, err := harness.Client().CreateSandbox(ctx, scenario.ops.createSandbox, v1.CreateSandboxRequest{SandboxID: scenario.sandbox,
		Spec: v1.SandboxSpec{Hostname: prefix, Network: v1.NetworkIntent{Mode: "none"}}}); err != nil {
		t.Fatal(err)
	}
	return scenario
}

// cleanupRootfulM5OutputScenario reports every public cleanup/shutdown failure.
// A separate 30s cleanup budget may finish an already issued Start, but cannot
// change a failed native assertion or grant it another acceptance deadline.
func cleanupRootfulM5OutputScenario(t *testing.T, scenario *rootfulM5Scenario) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	harness := scenario.harness
	defer func() {
		if err := harness.Stop(ctx); err != nil {
			t.Errorf("M5 output cleanup daemon Stop: %v", err)
		}
	}()
	if scenario.cleaned {
		return
	}
	if harness.Client() == nil {
		if err := harness.Start(ctx); err != nil {
			t.Errorf("M5 output cleanup daemon Start: %v", err)
			return
		}
	}
	client := harness.Client()
	t.Logf("M5_OUTPUT_FAILURE_CLEANUP container=%s start_operation=%s", scenario.container, scenario.ops.startContainer)
	if err := cleanupM5OutputContainer(ctx, client, scenario.container, scenario.attempt, scenario.ops.startContainer, scenario.ops.killContainer, scenario.ops.deleteContainer, t.Logf, pauseM5Start); err != nil {
		t.Errorf("M5 output Container cleanup: %v", err)
		return
	}
	if _, err := client.GetSandbox(ctx, scenario.sandbox); clientapi.CodeOf(err) != v1.CodeNotFound {
		if err != nil {
			t.Errorf("M5 output cleanup GetSandbox: %v", err)
			return
		}
		if _, err := client.StopSandbox(ctx, scenario.ops.stopSandbox, scenario.sandbox); err != nil {
			t.Errorf("M5 output cleanup StopSandbox: %v", err)
			return
		}
		if _, err := client.DeleteSandbox(ctx, scenario.ops.deleteSandbox, scenario.sandbox); err != nil {
			t.Errorf("M5 output cleanup DeleteSandbox: %v", err)
		}
	}
}

// rootfulM5OutputObservation retains the exact public proof and every original
// page, keeping raw stream bytes separately without merging their ordering.
type rootfulM5OutputObservation struct {
	Completion v1.LogCompletionResponse `json:"completion"`
	Pages      []v1.LogListResponse     `json:"pages"`
	Stdout     []byte                   `json:"stdout"`
	Stderr     []byte                   `json:"stderr"`
}

// readRootfulM5Output observes completion independently of Wait, paginates with
// a deliberately small page and cross-checks binary bytes, sequences and cursor.
func readRootfulM5Output(t *testing.T, scenario *rootfulM5Scenario, runRoot, name string, sealed bool) rootfulM5OutputObservation {
	t.Helper()
	result := rootfulM5OutputObservation{}
	var err error
	result.Completion, err = scenario.harness.Client().GetLogCompletion(scenario.ctx, scenario.container, scenario.attempt)
	if err != nil {
		t.Fatal(err)
	}
	if sealed != (result.Completion.State == v1.LogCompletionComplete) || (!sealed && result.Completion.State != v1.LogCompletionUnsealed) {
		t.Fatalf("unexpected output completion: %s", mustRootfulM5JSON(t, result.Completion))
	}
	var cursor v1.LogCursor
	for pageNumber := 0; ; pageNumber++ {
		if pageNumber > 4096 {
			t.Fatal("output pagination exceeded bounded fixture")
		}
		page, err := scenario.harness.Client().Logs(scenario.ctx, scenario.container, scenario.attempt, cursor, 3)
		if err != nil {
			t.Fatal(err)
		}
		result.Pages = append(result.Pages, page)
		for _, frame := range page.Frames {
			if frame.Stream == "stdout" {
				result.Stdout = append(result.Stdout, frame.Payload...)
			} else {
				result.Stderr = append(result.Stderr, frame.Payload...)
			}
		}
		if !page.HasMore {
			break
		}
		if page.NextCursor == cursor {
			t.Fatal("output pagination made no progress")
		}
		cursor = page.NextCursor
	}
	if err := validateRootfulM5OutputPages(result); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, runRoot, name, result)
	for stream, payload := range map[string][]byte{"stdout": result.Stdout, "stderr": result.Stderr} {
		if err := os.WriteFile(filepath.Join(runRoot, name+"."+stream+".raw"), payload, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("M5_OUTPUT_FACTS %s %s", name, mustRootfulM5JSON(t, result.Completion))
	return result
}

// validateRootfulM5OutputPages compares public raw frames with the independent
// final proof, rejecting gaps, changed identity, payload damage and wrong counts.
func validateRootfulM5OutputPages(observation rootfulM5OutputObservation) error {
	if err := observation.Completion.Validate(); err != nil {
		return err
	}
	var cursor, stdoutSequence, stderrSequence uint64
	var stdout, stderr []byte
	for pageIndex, page := range observation.Pages {
		if page.HasMore != (pageIndex < len(observation.Pages)-1) {
			return errors.New("inconsistent retained page continuation")
		}
		for _, frame := range page.Frames {
			cursor++
			if frame.ContainerID != observation.Completion.ContainerID || frame.AttemptID != observation.Completion.AttemptID || frame.Cursor != cursor || len(frame.Payload) == 0 {
				return errors.New("output frame identity/cursor/payload mismatch")
			}
			digest := sha256.Sum256(frame.Payload)
			if hex.EncodeToString(digest[:]) != frame.PayloadSHA256 {
				return errors.New("output payload SHA256 mismatch")
			}
			switch frame.Stream {
			case "stdout":
				stdoutSequence++
				if frame.Sequence != stdoutSequence {
					return errors.New("stdout sequence gap")
				}
				stdout = append(stdout, frame.Payload...)
			case "stderr":
				stderrSequence++
				if frame.Sequence != stderrSequence {
					return errors.New("stderr sequence gap")
				}
				stderr = append(stderr, frame.Payload...)
			default:
				return errors.New("unknown output stream")
			}
		}
		next, err := v1.ParseLogCursor(page.NextCursor, observation.Completion.ContainerID, observation.Completion.AttemptID)
		if err != nil || next != cursor {
			return errors.New("page cursor differs from emitted frames")
		}
	}
	if len(observation.Pages) == 0 || !bytes.Equal(stdout, observation.Stdout) || !bytes.Equal(stderr, observation.Stderr) {
		return errors.New("output pages differ from merged raw streams")
	}
	if observation.Completion.State == v1.LogCompletionComplete {
		summary := observation.Completion.Completion
		final, err := v1.ParseLogCursor(summary.FinalCursor, observation.Completion.ContainerID, observation.Completion.AttemptID)
		if err != nil || final != cursor || summary.StdoutSequence != stdoutSequence || summary.StderrSequence != stderrSequence || summary.StdoutBytes != uint64(len(stdout)) || summary.StderrBytes != uint64(len(stderr)) {
			return errors.New("output frames disagree with completion counters")
		}
	}
	return nil
}

// waitRootfulM5Output polls only the exact-Attempt Wait API, retaining its
// terminal response without using output completeness to infer lifecycle state.
func waitRootfulM5Output(t *testing.T, scenario *rootfulM5Scenario, runRoot, name string) v1.WaitContainerResponse {
	t.Helper()
	for {
		response, err := scenario.harness.Client().WaitContainer(scenario.ctx, scenario.container, scenario.attempt, 10000)
		if err != nil {
			t.Fatal(err)
		}
		if response.Satisfied {
			writeRootfulM5OutputEvidence(t, runRoot, name+"-wait", response)
			return response
		}
		if err := scenario.ctx.Err(); err != nil {
			t.Fatal(err)
		}
	}
}

// writeRootfulM5OutputEvidence retains structured, candidate-local observations
// under unique names; existing evidence can never be silently overwritten.
func writeRootfulM5OutputEvidence(t *testing.T, root, name string, value any) {
	t.Helper()
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(root, name+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := file.Write(append(payload, '\n'))
	if n != len(payload)+1 {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
}

// rootfulM5OutputBytes defines binary output including NUL and non-UTF8 octets;
// the fixed VM probe independently generates the same length-index pattern.
func rootfulM5OutputBytes(length, seed int) []byte {
	payload := make([]byte, length)
	for index := range payload {
		payload[index] = byte(index*31 + seed)
	}
	return payload
}

// runRootfulM5OutputBinary verifies multiple real pipe-drain frames per stream,
// a nonzero exit and identical output proof after restarting only the daemon.
func runRootfulM5OutputBinary(t *testing.T, environment rootfulTestEnvironment, root string, manager *cgroupv2.Manager) {
	scenario := newRootfulM5OutputScenario(t, environment, root, "b")
	scenario.create(t, []string{rootfulM5OutputProbePath, "binary"}, true)
	if _, err := startM5Container(scenario.ctx, scenario.harness.Client().StartContainer, scenario.ops.startContainer, scenario.container, t.Logf); err != nil {
		t.Fatal(err)
	}
	wait := waitRootfulM5Output(t, scenario, root, "b")
	if wait.Container.Status.Outcome.ExitCode == nil || *wait.Container.Status.Outcome.ExitCode != 23 || wait.Container.Status.Outcome.Presence != "captured" {
		t.Fatalf("binary exit: %s", mustRootfulM5JSON(t, wait))
	}
	before := readRootfulM5Output(t, scenario, root, "b-before", true)
	if !bytes.Equal(before.Stdout, rootfulM5OutputBytes(3*65536+17, 7)) || !bytes.Equal(before.Stderr, rootfulM5OutputBytes(2*65536+9, 199)) || before.Completion.Completion.StdoutSequence < 2 || before.Completion.Completion.StderrSequence < 2 {
		t.Fatal("binary stream loss, transcode or insufficient real framing")
	}
	if err := scenario.harness.Stop(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	if err := scenario.harness.Start(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	after := readRootfulM5Output(t, scenario, root, "b-reopened", true)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("daemon reopen changed final output bytes, frames or proof")
	}
	scenario.finish(t, manager, false, false)
}

// runRootfulM5OutputZero requires an actual durable footer for empty output;
// an empty log or Stopped phase alone cannot satisfy the completion assertion.
func runRootfulM5OutputZero(t *testing.T, environment rootfulTestEnvironment, root string, manager *cgroupv2.Manager) {
	scenario := newRootfulM5OutputScenario(t, environment, root, "z")
	scenario.create(t, []string{rootfulM5OutputProbePath, "zero"}, true)
	if _, err := startM5Container(scenario.ctx, scenario.harness.Client().StartContainer, scenario.ops.startContainer, scenario.container, t.Logf); err != nil {
		t.Fatal(err)
	}
	wait := waitRootfulM5Output(t, scenario, root, "z")
	if wait.Container.Status.Outcome.ExitCode == nil || *wait.Container.Status.Outcome.ExitCode != 0 || wait.Container.Status.Outcome.Presence != "captured" {
		t.Fatalf("zero exit: %s", mustRootfulM5JSON(t, wait))
	}
	observed := readRootfulM5Output(t, scenario, root, "z-complete", true)
	if *observed.Completion.Completion != (v1.LogCompletionSummary{}) || len(observed.Stdout)+len(observed.Stderr) != 0 {
		t.Fatal("zero output did not retain explicit empty cursor and four zero counters")
	}
	scenario.finish(t, manager, false, false)
}

// runRootfulM5OutputSignal keeps inherited pipes open through a grandchild,
// proves Wait and completion remain pending, then verifies signal/reap/drain.
func runRootfulM5OutputSignal(t *testing.T, environment rootfulTestEnvironment, root string, manager *cgroupv2.Manager) {
	scenario := newRootfulM5OutputScenario(t, environment, root, "s")
	scenario.create(t, []string{rootfulM5OutputProbePath, "hold"}, true)
	if _, err := startM5Container(scenario.ctx, scenario.harness.Client().StartContainer, scenario.ops.startContainer, scenario.container, t.Logf); err != nil {
		t.Fatal(err)
	}
	waitRootfulLogMarker(t, scenario.harness.Client(), scenario.container, scenario.attempt, "M5_OUTPUT_GRANDCHILD_READY", rootfulM5RequestTimeout)
	pending, err := scenario.harness.Client().WaitContainer(scenario.ctx, scenario.container, scenario.attempt, 0)
	if err != nil || pending.Satisfied || pending.Container.Status.Phase != "running" {
		t.Fatalf("live descendant Wait: %+v %v", pending, err)
	}
	writeRootfulM5OutputEvidence(t, root, "s-pending-wait", pending)
	_ = readRootfulM5Output(t, scenario, root, "s-unsealed", false)
	assertRootfulCgroupPopulated(t, manager, scenario.sandbox, scenario.attempt)
	if err := scenario.harness.Stop(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	if err := scenario.harness.Start(scenario.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := killM5Container(scenario.ctx, scenario.harness.Client().KillContainer, scenario.harness.Client().WaitContainer, scenario.ops.killContainer, scenario.container, scenario.attempt,
		v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}, t.Logf); err != nil {
		t.Fatal(err)
	}
	wait := waitRootfulM5Output(t, scenario, root, "s")
	if wait.Container.Status.Outcome.Presence != "captured" || wait.Container.Status.Outcome.Signal != "SIGTERM" || wait.Container.Status.Outcome.ExitCode != nil {
		t.Fatalf("signal exit: %s", mustRootfulM5JSON(t, wait))
	}
	observed := readRootfulM5Output(t, scenario, root, "s-complete", true)
	if !bytes.Equal(observed.Stdout, []byte("M5_OUTPUT_PARENT_READY\nM5_OUTPUT_CHILD_READY\nM5_OUTPUT_GRANDCHILD_READY\n")) || !bytes.Equal(observed.Stderr, rootfulM5OutputBytes(8193, 91)) {
		t.Fatal("inherited stdout/stderr were not drained exactly")
	}
	scenario.finish(t, manager, true, false)
}

// runRootfulM5OutputUnsealed separates cancellation before Start and an unknown
// final exec from normal completion; neither path may synthesize an empty seal.
func runRootfulM5OutputUnsealed(t *testing.T, environment rootfulTestEnvironment, root string, manager *cgroupv2.Manager) {
	created := newRootfulM5OutputScenario(t, environment, root, "c")
	created.create(t, []string{rootfulM5OutputProbePath, "zero"}, true)
	pending, err := created.harness.Client().WaitContainer(created.ctx, created.container, created.attempt, 0)
	if err != nil || pending.Satisfied || pending.Container.Status.Phase != "created" {
		t.Fatalf("Created Wait: %+v %v", pending, err)
	}
	writeRootfulM5OutputEvidence(t, root, "c-pending-wait", pending)
	_ = readRootfulM5Output(t, created, root, "c-unsealed", false)
	finishRootfulM5OutputCreated(t, created, manager)
	unknown := newRootfulM5OutputScenario(t, environment, root, "u")
	unknown.create(t, []string{rootfulM5OutputMissingPath}, true)
	_, startErr := unknown.harness.Client().StartContainer(unknown.ctx, unknown.ops.startContainer, unknown.container)
	first, err := rootfulM5RemoteFailure(startErr, http.StatusInternalServerError, v1.CodeInternal, unknown.ops.startContainer)
	if err != nil {
		t.Fatal(err)
	}
	wait := waitRootfulM5Output(t, unknown, root, "u")
	if wait.Container.Status.Outcome.Presence != "unknown" || wait.Container.Status.Outcome.ExitCode != nil || wait.Container.Status.Outcome.Signal != "" {
		t.Fatalf("unknown exec invented outcome: %s", mustRootfulM5JSON(t, wait))
	}
	before := readRootfulM5Output(t, unknown, root, "u-unsealed", false)
	assertRootfulM5FailedStartEvents(t, unknown)
	if err := unknown.harness.Stop(unknown.ctx); err != nil {
		t.Fatal(err)
	}
	if err := unknown.harness.Start(unknown.ctx); err != nil {
		t.Fatal(err)
	}
	_, replayErr := unknown.harness.Client().StartContainer(unknown.ctx, unknown.ops.startContainer, unknown.container)
	replay, err := rootfulM5RemoteFailure(replayErr, http.StatusInternalServerError, v1.CodeInternal, unknown.ops.startContainer)
	// Request IDs name individual HTTP calls; only the durable operation and
	// error detail are invariant across an exact transport-level replay.
	if err != nil || first.Error != replay.Error || first.OperationID != replay.OperationID {
		t.Fatalf("unknown exact replay changed failure: %v", err)
	}
	after := readRootfulM5Output(t, unknown, root, "u-reopened-unsealed", false)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("unknown replay/reopen changed raw output or invented proof")
	}
	unknown.finish(t, manager, false, true)
}

// finishRootfulM5OutputCreated captures only the two ready owners and the empty
// unstarted log, then uses public Delete and checks exact retained history and
// independent process/namespace/cgroup absence. It never removes private resources.
func finishRootfulM5OutputCreated(t *testing.T, scenario *rootfulM5Scenario, manager *cgroupv2.Manager) {
	t.Helper()
	var history []rootfulM5OwnerHistory
	for _, role := range []struct {
		mode          shim.Mode
		operation, id string
		kind          operation.TargetKind
		namespaces    []isolation.NamespaceType
	}{
		{shim.ModeKeeper, scenario.ops.createSandbox, scenario.sandbox, operation.TargetSandbox, []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork}},
		{shim.ModeInit, scenario.ops.createContainer, scenario.container, operation.TargetContainer, []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount}},
	} {
		owner, err := ownership.NewOwnerKey(operation.OperationID(role.operation), operation.Target{Kind: role.kind, ID: role.id}, domain.InitialGeneration)
		if err != nil {
			t.Fatal(err)
		}
		directory := filepath.Join(scenario.harness.config.runtimeRoot, "owners", owner.Token)
		paths := slim.ArtifactPaths{OwnerRoot: directory, Config: filepath.Join(directory, "shim.json"), LaunchJournal: filepath.Join(directory, "launch.json"), ControlSocket: filepath.Join(directory, "control.sock"), Terminal: filepath.Join(directory, "terminal.json"), Log: filepath.Join(directory, "workload.log")}
		if err := paths.ValidateFor(scenario.harness.config.runtimeRoot, owner); err != nil {
			t.Fatal(err)
		}
		config, err := shim.LoadRuntimeConfig(paths.Config)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := shim.RuntimeConfigEvidence(config)
		if err != nil || config.Owner != owner || config.Mode != role.mode || config.WrapperEvidence != digest || string(config.SandboxID) != scenario.sandbox || config.ControlSocket != paths.ControlSocket {
			t.Fatalf("Created history config binding: %v", err)
		}
		files := []string{paths.Config, paths.LaunchJournal}
		if role.mode == shim.ModeInit {
			if config.SchemaVersion != shim.RestrictedRuntimeConfigVersion || string(config.ContainerID) != scenario.container || string(config.AttemptID) != scenario.attempt || config.TerminalPath != paths.Terminal || config.LogPath != paths.Log ||
				!reflect.DeepEqual(config.Process.Argv, scenario.process.Argv) || config.Process.WorkingDirectory != scenario.process.WorkingDirectory || !reflect.DeepEqual(config.Process.Security, rootfulM5DomainSecurity(scenario.process.Security)) {
				t.Fatal("Created init history identity mismatch")
			}
			if _, err := os.Lstat(paths.Terminal); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unstarted Attempt has terminal: %v", err)
			}
			files = append(files, paths.Log)
		} else if config.SchemaVersion != shim.SchemaVersion {
			t.Fatal("Created keeper history must remain config v1")
		}
		item := rootfulM5OwnerHistory{paths: paths, files: make(map[string]os.FileInfo), digests: make(map[string][sha256.Size]byte)}
		for _, path := range files {
			payload, info, err := readRootfulM5HistoryFile(path)
			if err != nil {
				t.Fatal(err)
			}
			item.files[path], item.digests[path] = info, sha256.Sum256(payload)
			if path == paths.LaunchJournal {
				journal, err := decodeRootfulM5Launch(payload, config)
				if err != nil {
					t.Fatal(err)
				}
				item.process = *journal.ProcessEvidence
			}
			if path == paths.Log && len(payload) != 0 {
				t.Fatal("Created Attempt has output or footer before Start")
			}
		}
		item.namespaces, err = captureRootfulM5Namespaces(scenario.ctx, item.process, role.namespaces)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, item)
	}
	client := scenario.harness.Client()
	if _, err := client.DeleteContainer(scenario.ctx, scenario.ops.deleteContainer, scenario.container); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetLogCompletion(scenario.ctx, scenario.container, scenario.attempt); err == nil {
		t.Fatal("deleted Created Attempt returned completion")
	} else if _, contractErr := rootfulM5RemoteFailure(err, http.StatusNotFound, v1.CodeNotFound, ""); contractErr != nil {
		t.Fatal(contractErr)
	}
	if _, err := client.WaitContainer(scenario.ctx, scenario.container, scenario.attempt, 0); err == nil {
		t.Fatal("deleted Created Attempt returned Wait result")
	} else if _, contractErr := rootfulM5RemoteFailure(err, http.StatusNotFound, v1.CodeNotFound, ""); contractErr != nil {
		t.Fatal(contractErr)
	}
	if _, err := client.StopSandbox(scenario.ctx, scenario.ops.stopSandbox, scenario.sandbox); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DeleteSandbox(scenario.ctx, scenario.ops.deleteSandbox, scenario.sandbox); err != nil {
		t.Fatal(err)
	}
	operations := scenario.ops.required(false)
	var required []string
	for _, id := range operations {
		if id != scenario.ops.startContainer {
			required = append(required, id)
		}
	}
	assertRootfulOperationEvents(t, client, required)
	assertRootfulCgroupsAbsent(t, manager, scenario.sandbox, scenario.attempt)
	assertRootfulM5RetiredHistory(t, scenario, history)
	scenario.cleaned = true
	if err := scenario.harness.Stop(scenario.ctx); err != nil {
		t.Fatal(err)
	}
}

// rootfulM5OutputProbeSource is inert until explicitly built and executed in a
// preflighted disposable VM. The descendants inherit stdio without extra pipes.
const rootfulM5OutputProbeSource = `package main
import("fmt";"io";"os";"os/exec";"time")
// fail emits a fixture diagnostic and cannot masquerade as the expected exit.
func fail(err error) { fmt.Fprintln(os.Stderr,"M5_OUTPUT_PROBE_FAILURE",err); os.Exit(91) }
// payload generates arbitrary binary bytes independently of the test collector.
func payload(n,seed int) []byte { b:=make([]byte,n); for i:=range b { b[i]=byte(i*31+seed) }; return b }
// write sends all bytes to an inherited stream or terminates with a diagnostic.
func write(f *os.File,b []byte) { for len(b)>0 { n,e:=f.Write(b); if e!=nil { fail(e) }; if n==0 { fail(io.ErrShortWrite) }; b=b[n:] } }
// spawn uses fixed structured argv and inherits only normal stdio.
func spawn(mode string) { c:=exec.Command("/bin/mydocker-m5-output-probe",mode); c.Stdin,c.Stdout,c.Stderr=os.Stdin,os.Stdout,os.Stderr; if e:=c.Start(); e!=nil { fail(e) } }
// main covers finite output, empty output and a three-generation inherited pipe.
func main() {
 if len(os.Args)!=2 { fail(fmt.Errorf("mode required")) }
 switch os.Args[1] {
 case "zero": return
 case "binary": write(os.Stdout,payload(3*65536+17,7)); write(os.Stderr,payload(2*65536+9,199)); os.Exit(23)
 case "hold": write(os.Stdout,[]byte("M5_OUTPUT_PARENT_READY\n")); spawn("child")
 case "child": write(os.Stdout,[]byte("M5_OUTPUT_CHILD_READY\n")); spawn("grandchild")
 case "grandchild": write(os.Stderr,payload(8193,91)); write(os.Stdout,[]byte("M5_OUTPUT_GRANDCHILD_READY\n"))
 default: fail(fmt.Errorf("unknown mode"))
 }
 for { time.Sleep(time.Second) }
}
`

// rootfulM5OutputHistoryFixture writes production frame/footer encodings to a
// private temporary directory; no process, security filter or mount is created.
func rootfulM5OutputHistoryFixture(t *testing.T, sealed, empty, unknown, restricted bool) (shim.RuntimeConfig, shim.TerminalRecord, []byte, uint64) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := ownership.NewOwnerKey("op-output-fixture", operation.Target{Kind: operation.TargetContainer, ID: "container-output-fixture"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	config := shim.RuntimeConfig{SchemaVersion: shim.SchemaVersion, Mode: shim.ModeInit, Owner: owner,
		SandboxID: "sandbox-output-fixture", ContainerID: "container-output-fixture", AttemptID: "attempt-output-fixture",
		Process: domain.ProcessSpec{Argv: []string{"/bin/fixture"}, WorkingDirectory: "/"}, ControlSocket: filepath.Join(directory, "control.sock"),
		TerminalPath: filepath.Join(directory, "terminal.json"), LogPath: filepath.Join(directory, "workload.log")}
	if restricted {
		config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
		config, err = shim.BindRuntimeSecurity(config)
		if err != nil {
			t.Fatal(err)
		}
	}
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	code := int32(23)
	exit := shim.ChildExitEvidence{Identity: shim.ChildIdentity{Handle: "fixture-child", EvidenceSHA256: strings.Repeat("b", 64)}, ExitCode: &code,
		OOM: domain.EvidenceUnknown, StartedAt: time.Unix(30, 0).UTC(), FinishedAt: time.Unix(31, 0).UTC(), RunningDuration: time.Second}
	terminal, err := shim.NewTerminalRecord(config.InitSpec(), shim.TerminalChildExit, exit.DomainOutcome(), &exit, "", exit.FinishedAt)
	if unknown {
		terminal, err = shim.NewTerminalRecord(config.InitSpec(), shim.TerminalStartUnknown, domain.UnknownOutcome(domain.EvidenceUnknown), nil, "fixture unknown exec", exit.FinishedAt)
	}
	if err != nil {
		t.Fatal(err)
	}
	identity := logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID}
	writer, err := logstore.Open(config.LogPath, identity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	if !empty {
		for _, chunk := range []struct {
			stream logstore.Stream
			data   []byte
		}{{logstore.StreamStdout, []byte{'a', 0, 255}}, {logstore.StreamStderr, []byte("error")}, {logstore.StreamStdout, []byte("end")}} {
			if _, err := writer.Append(chunk.stream, chunk.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	var dataBytes uint64
	if sealed {
		seal, err := writer.Seal(logstore.SealRequest{Owner: config.Owner, Identity: identity, WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: terminal.ChecksumSHA256})
		if err != nil {
			t.Fatal(err)
		}
		dataBytes = seal.DataBytes
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(config.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	return config, terminal, payload, dataBytes
}

// TestRootfulM5OutputHistoryFooterFixtures pins legacy behavior and actual
// sealed bytes, including empty output and both legacy/restricted runtime config.
func TestRootfulM5OutputHistoryFooterFixtures(t *testing.T) {
	for _, item := range []struct {
		name                               string
		sealed, empty, unknown, restricted bool
	}{
		{"legacy_frames", false, false, false, false}, {"legacy_empty", false, true, false, false},
		{"legacy_config_footer", true, false, false, false}, {"restricted_footer", true, false, false, true},
		{"empty_footer", true, true, false, true}, {"unknown_unsealed", false, false, true, true},
	} {
		t.Run(item.name, func(t *testing.T) {
			config, terminal, payload, _ := rootfulM5OutputHistoryFixture(t, item.sealed, item.empty, item.unknown, item.restricted)
			seal, err := validateRootfulM5HistoryLog(context.Background(), config.LogPath, config, terminal, int64(len(payload)))
			if err != nil || (seal != nil) != item.sealed {
				t.Fatalf("actual history fixture: seal=%+v error=%v", seal, err)
			}
			if seal != nil && item.empty && (seal.FinalCursor != 0 || seal.DataBytes != 0 || seal.StdoutSequence != 0 || seal.StderrSequence != 0 || seal.StdoutBytes != 0 || seal.StderrBytes != 0) {
				t.Fatal("empty actual footer has nonzero data inventory")
			}
			after, err := os.ReadFile(config.LogPath)
			if err != nil || !bytes.Equal(payload, after) {
				t.Fatalf("read-only validation changed history: %v", err)
			}
		})
	}
}

// TestRootfulM5OutputHistoryRejectsFalseCompletion uses real encoders before
// damaging evidence, so decoder, owner and EOF failures cannot pass as legacy.
func TestRootfulM5OutputHistoryRejectsFalseCompletion(t *testing.T) {
	for _, name := range []string{"data_damage", "truncated_footer", "duplicate_footer", "trailing_bytes", "wrong_terminal", "wrong_owner", "wrong_config_digest", "wrong_size", "cancelled", "unknown_with_footer", "legacy_partial_tail"} {
		t.Run(name, func(t *testing.T) {
			config, terminal, payload, dataBytes := rootfulM5OutputHistoryFixture(t, name != "legacy_partial_tail", false, name == "unknown_with_footer", true)
			ctx := context.Background()
			size := int64(len(payload))
			switch name {
			case "data_damage":
				payload[60] ^= 1
			case "truncated_footer":
				payload = payload[:len(payload)-1]
			case "duplicate_footer":
				payload = append(payload, append([]byte(nil), payload[dataBytes:]...)...)
			case "trailing_bytes", "legacy_partial_tail":
				payload = append(payload, 1, 2, 3)
			case "wrong_terminal":
				exit := terminal.ChildExit.Clone()
				code := int32(24)
				exit.ExitCode = &code
				var err error
				terminal, err = shim.NewTerminalRecord(config.InitSpec(), shim.TerminalChildExit, exit.DomainOutcome(), &exit, "", exit.FinishedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "wrong_owner":
				owner, err := ownership.NewOwnerKey("op-foreign-owner", config.Owner.Target, domain.InitialGeneration)
				if err != nil {
					t.Fatal(err)
				}
				config.Owner = owner
				config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
				if err != nil {
					t.Fatal(err)
				}
			case "wrong_config_digest":
				config.WrapperEvidence = strings.Repeat("c", 64)
			case "wrong_size":
				size++
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if name != "wrong_size" {
				size = int64(len(payload))
			}
			if err := os.WriteFile(config.LogPath, payload, 0600); err != nil {
				t.Fatal(err)
			}
			if seal, err := validateRootfulM5HistoryLog(ctx, config.LogPath, config, terminal, size); err == nil || seal != nil {
				t.Fatalf("invalid history returned proof: %+v %v", seal, err)
			}
		})
	}
}

// rootfulM5OutputPageFixture uses known binary frame hashes and public cursor
// encoders; it has no daemon or host resource side effects.
func rootfulM5OutputPageFixture(t *testing.T) rootfulM5OutputObservation {
	t.Helper()
	const container, attempt = "container-output-pages", "attempt-output-pages"
	one, err := v1.NewLogCursor(container, attempt, 1)
	if err != nil {
		t.Fatal(err)
	}
	two, err := v1.NewLogCursor(container, attempt, 2)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := []byte{0, 255, 1}, []byte{'e', 0, 'r'}
	return rootfulM5OutputObservation{Completion: v1.LogCompletionResponse{SchemaVersion: 1, ContainerID: container, AttemptID: attempt, State: v1.LogCompletionComplete,
		Completion: &v1.LogCompletionSummary{FinalCursor: two, StdoutSequence: 1, StderrSequence: 1, StdoutBytes: 3, StderrBytes: 3}}, Stdout: stdout, Stderr: stderr,
		Pages: []v1.LogListResponse{{Frames: []v1.LogFrame{{ContainerID: container, AttemptID: attempt, Stream: "stdout", Cursor: 1, Sequence: 1, Payload: stdout, PayloadSHA256: fmt.Sprintf("%x", sha256.Sum256(stdout))}}, NextCursor: one, HasMore: true},
			{Frames: []v1.LogFrame{{ContainerID: container, AttemptID: attempt, Stream: "stderr", Cursor: 2, Sequence: 1, Payload: stderr, PayloadSHA256: fmt.Sprintf("%x", sha256.Sum256(stderr))}}, NextCursor: two}}}
}

// TestRootfulM5OutputPageFixtures checks the actual public evidence validator
// against binary paging and explicit zero-output completion, without HTTP or exec.
func TestRootfulM5OutputPageFixtures(t *testing.T) {
	for _, name := range []string{"valid_binary", "frame_identity", "global_cursor", "stream_sequence", "payload_hash", "completion_bytes", "completion_cursor", "missing_page", "wrong_next_cursor", "wrong_raw_bytes"} {
		t.Run(name, func(t *testing.T) {
			value := rootfulM5OutputPageFixture(t)
			switch name {
			case "frame_identity":
				value.Pages[1].Frames[0].AttemptID = "attempt-other"
			case "global_cursor":
				value.Pages[1].Frames[0].Cursor++
			case "stream_sequence":
				value.Pages[1].Frames[0].Sequence++
			case "payload_hash":
				value.Pages[1].Frames[0].PayloadSHA256 = strings.Repeat("a", 64)
			case "completion_bytes":
				value.Completion.Completion.StderrBytes++
			case "completion_cursor":
				value.Completion.Completion.FinalCursor = value.Pages[0].NextCursor
			case "missing_page":
				value.Pages = value.Pages[:1]
			case "wrong_next_cursor":
				value.Pages[1].NextCursor = value.Pages[0].NextCursor
			case "wrong_raw_bytes":
				value.Stdout = []byte("different")
			}
			err := validateRootfulM5OutputPages(value)
			if (err == nil) != (name == "valid_binary") {
				t.Fatalf("public page fixture error=%v", err)
			}
		})
	}
	empty := rootfulM5OutputObservation{Completion: v1.LogCompletionResponse{SchemaVersion: 1, ContainerID: "container-empty", AttemptID: "attempt-empty", State: v1.LogCompletionComplete, Completion: &v1.LogCompletionSummary{}}, Pages: []v1.LogListResponse{{}}}
	if err := validateRootfulM5OutputPages(empty); err != nil {
		t.Fatalf("explicit empty completion: %v", err)
	}
}
