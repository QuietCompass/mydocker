//go:build linux && mydocker_rootful

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/bundle"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	imagepkg "mydocker/internal/image"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/slim"
	clientapi "mydocker/pkg/client"
)

const (
	rootfulM4BLayoutID       = imagepkg.LayoutID("rootful-m4b-layout")
	rootfulM4BReference      = "example.test/mydocker/m4b:rootful"
	rootfulM4BRuntimeName    = "rb"
	rootfulM4BImageName      = "ib"
	rootfulM4BProbePath      = "/bin/mydocker-m4b-probe"
	rootfulM4BUpperMarker    = "m4b-upper-marker"
	rootfulM4BReadyMarker    = "MYDOCKER_M4B_READY"
	rootfulM4BEnvironmentKey = "MYDOCKER_M4B_IMAGE_ENV"
	rootfulM4BEnvironmentVal = "from-image-config"

	rootfulM4BFailureLayoutID    = imagepkg.LayoutID("rootful-m4b-user-layout")
	rootfulM4BFailureReference   = "example.test/mydocker/m4b:user-failure"
	rootfulM4BFailureRuntimeName = "rbf"
	rootfulM4BFailureImageName   = "ibf"
	rootfulM4BFailureUser        = "1000:1000"
)

// rootfulM4BLayout records the operator-controlled OCI layout and immutable
// identities generated only after every disposable-host preflight has passed.
type rootfulM4BLayout struct {
	Root           string
	ManifestDigest string
	DiffID         string
}

// TestRootfulM4BProductionImageLifecycle exercises the public image and
// lifecycle APIs through the real production composition, then independently
// proves the snapshot, OverlayFS mount, realized bundle, writable upper layer,
// and dependency-ordered cleanup on a disposable rootful VM.
func TestRootfulM4BProductionImageLifecycle(t *testing.T) {
	environment, manager := preflightRootfulM4B(t)
	t.Cleanup(func() {
		if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
			t.Errorf("M4B rootful suite left cgroup residue: %v", err)
		}
	})

	runRoot, err := os.MkdirTemp(environment.WorkRoot, "m4b-run-")
	if err != nil {
		t.Fatalf("create isolated M4B evidence root after preflight: %v", err)
	}
	if err := os.Chmod(runRoot, 0o700); err != nil {
		t.Fatalf("restrict isolated M4B evidence root: %v", err)
	}
	t.Logf("M4B rootful evidence root (retained for inspection): %s", runRoot)

	probe := buildRootfulM4BProbe(t, runRoot)
	layout := writeRootfulM4BLayout(t, runRoot, probe)
	harness := newRootfulM4BDaemonHarness(t, environment, runRoot, layout.Root)
	operations := rootfulScenarioOperations("m4b-image")
	cleaned := false
	t.Cleanup(func() {
		cleanupRootfulScenario(harness, "sandbox-rootful-m4b", "container-rootful-m4b", operations, &cleaned)
	})

	startContext, cancelStart := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelStart()
	if err := harness.Start(startContext); err != nil {
		t.Fatalf("start M4B production daemon: %v", err)
	}
	client := harness.Client()

	imported, err := client.ImportImage(context.Background(), "op-rootful-m4b-import", v1.ImportImageRequest{
		LayoutID: string(rootfulM4BLayoutID), Reference: rootfulM4BReference,
	})
	if err != nil {
		t.Fatalf("ImportImage(M4B OCI layout): %v", err)
	}
	if imported.Image.Digest != layout.ManifestDigest || imported.Image.ChainID != layout.DiffID ||
		imported.Image.Availability != "available" {
		t.Fatalf("imported Image identity = %+v", imported.Image)
	}
	resolved, err := client.GetImage(context.Background(), v1.GetImageRequest{Reference: rootfulM4BReference})
	if err != nil || resolved.Image.Digest != layout.ManifestDigest {
		t.Fatalf("GetImage(reference) = %+v, error=%v", resolved.Image, err)
	}
	ensured, err := client.EnsureImage(context.Background(), layout.ManifestDigest)
	if err != nil || ensured.Image.ChainID != layout.DiffID || ensured.Inventory == nil ||
		ensured.Inventory.ContentLogicalBytes == 0 || ensured.Inventory.UnpackedInodes == 0 {
		t.Fatalf("EnsureImage(digest) = %+v inventory=%+v, error=%v", ensured.Image, ensured.Inventory, err)
	}

	if _, err := client.CreateSandbox(context.Background(), operations.createSandbox, v1.CreateSandboxRequest{
		SandboxID: "sandbox-rootful-m4b",
		Spec: v1.SandboxSpec{
			Hostname: "rootful-m4b", Network: v1.NetworkIntent{Mode: "none"},
			Resources: v1.Resources{Requests: v1.ResourceRequests{}, Limits: v1.ResourceLimits{}},
		},
	}); err != nil {
		t.Fatalf("CreateSandbox(M4B): %v", err)
	}
	policy := v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}
	created, err := client.CreateContainer(context.Background(), operations.createContainer, "sandbox-rootful-m4b", v1.CreateContainerRequest{
		ContainerID: "container-rootful-m4b", AttemptID: "attempt-rootful-m4b", ImageDigest: layout.ManifestDigest,
		Process: v1.ProcessSpec{Termination: policy},
	})
	if err != nil {
		t.Fatalf("CreateContainer(image-backed): %v", err)
	}
	if created.Container.Spec.ImageDigest != layout.ManifestDigest || created.Container.Spec.RootFS != "" || created.Container.Spec.Process.Argv != nil {
		t.Fatalf("image-backed immutable API spec = %+v", created.Container.Spec)
	}
	createdUsage, err := client.GetContainerFilesystemUsage(context.Background(), "container-rootful-m4b", "attempt-rootful-m4b")
	if err != nil {
		t.Fatalf("GetContainerFilesystemUsage(Created): %v", err)
	}
	assertRootfulM4BFilesystemUsageProfile(t, createdUsage, "created", layout.ManifestDigest)

	started, err := client.StartContainer(context.Background(), operations.startContainer, "container-rootful-m4b")
	if err != nil {
		t.Fatalf("StartContainer(image-backed): %v", err)
	}
	if started.Container.Status.Phase != "running" {
		t.Fatalf("image-backed start phase = %q, want running", started.Container.Status.Phase)
	}
	waitRootfulLogMarker(t, client, "container-rootful-m4b", "attempt-rootful-m4b", rootfulM4BReadyMarker, 20*time.Second)
	observed, err := client.GetContainer(context.Background(), "container-rootful-m4b")
	if err != nil || observed.Container.Status.Phase != "running" || observed.Container.Spec.ImageDigest != layout.ManifestDigest {
		t.Fatalf("GetContainer(image-backed) = %+v, error=%v", observed.Container, err)
	}
	mountTarget, snapshotDirectory, bundleDirectory := assertRootfulM4BCreateEvidence(t, harness.config.runtimeRoot, harness.config.imageRoot, layout)

	terminal, err := client.KillContainer(context.Background(), operations.killContainer, "container-rootful-m4b", policy)
	if err != nil {
		t.Fatalf("KillContainer(image-backed): %v", err)
	}
	if terminal.Container.Status.Outcome.Presence != "captured" || terminal.Container.Status.Outcome.Signal != "SIGTERM" || terminal.Container.Status.Outcome.ExitCode != nil {
		t.Fatalf("image-backed terminal outcome = %+v, want captured SIGTERM", terminal.Container.Status.Outcome)
	}
	stoppedUsage, err := client.GetContainerFilesystemUsage(context.Background(), "container-rootful-m4b", "attempt-rootful-m4b")
	if err != nil {
		t.Fatalf("GetContainerFilesystemUsage(Stopped): %v", err)
	}
	assertRootfulM4BFilesystemUsageProfile(t, stoppedUsage, "stopped", layout.ManifestDigest)
	if stoppedUsage.FilesystemInstanceID != createdUsage.FilesystemInstanceID {
		t.Fatalf("filesystem instance changed across execution: Created=%q Stopped=%q", createdUsage.FilesystemInstanceID, stoppedUsage.FilesystemInstanceID)
	}
	if stoppedUsage.Usage.ApparentBytes <= createdUsage.Usage.ApparentBytes || stoppedUsage.Usage.Inodes <= createdUsage.Usage.Inodes {
		t.Fatalf("writable marker did not grow upper usage: Created=%+v Stopped=%+v", createdUsage.Usage, stoppedUsage.Usage)
	}
	logs := collectRootfulLogs(t, client, "container-rootful-m4b", "attempt-rootful-m4b")
	if !bytes.Contains(logs, []byte(rootfulM4BReadyMarker)) ||
		!bytes.Contains(logs, []byte("MYDOCKER_M4B_PID1=1")) ||
		!bytes.Contains(logs, []byte(rootfulM4BEnvironmentKey+"="+rootfulM4BEnvironmentVal)) {
		t.Fatalf("image-backed workload logs lack config/proc markers: %q", logs)
	}

	if _, err := client.DeleteContainer(context.Background(), operations.deleteContainer, "container-rootful-m4b"); err != nil {
		t.Fatalf("DeleteContainer(image-backed): %v", err)
	}
	assertRootfulM4BCleanupEvidence(t, harness.config.runtimeRoot, harness.config.imageRoot, mountTarget, snapshotDirectory, bundleDirectory)
	if ensuredAfterDelete, ensureErr := client.EnsureImage(context.Background(), layout.ManifestDigest); ensureErr != nil || ensuredAfterDelete.Image.Digest != layout.ManifestDigest {
		t.Fatalf("EnsureImage after Attempt cleanup = %+v, error=%v", ensuredAfterDelete.Image, ensureErr)
	}
	if _, err := client.StopSandbox(context.Background(), operations.stopSandbox, "sandbox-rootful-m4b"); err != nil {
		t.Fatalf("StopSandbox(M4B): %v", err)
	}
	if _, err := client.DeleteSandbox(context.Background(), operations.deleteSandbox, "sandbox-rootful-m4b"); err != nil {
		t.Fatalf("DeleteSandbox(M4B): %v", err)
	}
	assertRootfulOperationEvents(t, client, append([]string{"op-rootful-m4b-import"}, operations.required(true)...))
	assertRootfulCgroupsAbsent(t, manager, "sandbox-rootful-m4b", "attempt-rootful-m4b")
	cleaned = true

	stopContext, cancelStop := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStop()
	if err := harness.Stop(stopContext); err != nil {
		t.Fatalf("stop M4B production daemon: %v", err)
	}
}

// assertRootfulM4BFilesystemUsageProfile verifies the public read exposes only
// the fixed path-free OverlayFS shape and includes the writable upper root inode.
func assertRootfulM4BFilesystemUsageProfile(t *testing.T, response v1.ContainerFilesystemUsageResponse, phase, imageDigest string) {
	t.Helper()
	if response.ContainerID != "container-rootful-m4b" || response.AttemptID != "attempt-rootful-m4b" ||
		response.ImageDigest != imageDigest || response.ContainerPhase != phase || response.Usage.Inodes < 1 {
		t.Fatalf("filesystem usage identity/phase/root inode = %+v", response)
	}
	profile := response.MountProfile
	if profile.Filesystem != v1.FilesystemMountProfileOverlay || !profile.ReadbackVerified || profile.LowerdirCount < 1 ||
		strings.Join(profile.OptionNames, ",") != "lowerdir,upperdir,workdir" {
		t.Fatalf("filesystem usage mount profile is not verified and path-free: %+v", profile)
	}
}

// TestRootfulM4BResolveProcessFailureRollsBack proves through the production
// daemon and public API that an otherwise valid Image with an unsupported OCI
// User fails only after snapshot and OverlayFS acquisition, then returns after
// every Attempt-owned host effect has been independently observed absent.
func TestRootfulM4BResolveProcessFailureRollsBack(t *testing.T) {
	environment, manager := preflightRootfulM4BFailure(t)
	t.Cleanup(func() {
		if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
			t.Errorf("M4B failure suite left cgroup residue: %v", err)
		}
	})

	runRoot, err := os.MkdirTemp(environment.WorkRoot, "m4b-failure-run-")
	if err != nil {
		t.Fatalf("create isolated M4B failure evidence root after preflight: %v", err)
	}
	if err := os.Chmod(runRoot, 0o700); err != nil {
		t.Fatalf("restrict isolated M4B failure evidence root: %v", err)
	}
	t.Logf("M4B failure evidence root (retained for inspection): %s", runRoot)

	probe := buildRootfulM4BProbe(t, runRoot)
	layout := writeRootfulM4BUnsupportedUserLayout(t, runRoot, probe)
	harness := newRootfulM4BFailureDaemonHarness(t, environment, runRoot, layout.Root)
	operations := rootfulScenarioOperations("m4b-user-failure")
	const (
		sandboxID   = "sandbox-rootful-m4b-user-failure"
		containerID = "container-rootful-m4b-user-failure"
		attemptID   = "attempt-rootful-m4b-user-failure"
		importID    = "op-rootful-m4b-user-failure-import"
	)
	cleaned := false
	t.Cleanup(func() {
		cleanupRootfulScenario(harness, sandboxID, containerID, operations, &cleaned)
	})

	startContext, cancelStart := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelStart()
	if err := harness.Start(startContext); err != nil {
		t.Fatalf("start M4B failure production daemon: %v", err)
	}
	client := harness.Client()
	imported, err := client.ImportImage(context.Background(), importID, v1.ImportImageRequest{
		LayoutID: string(rootfulM4BFailureLayoutID), Reference: rootfulM4BFailureReference,
	})
	if err != nil {
		t.Fatalf("ImportImage(M4B unsupported-User layout): %v", err)
	}
	if imported.Image.Digest != layout.ManifestDigest || imported.Image.ChainID != layout.DiffID || imported.Image.Availability != "available" {
		t.Fatalf("unsupported-User Image identity = %+v", imported.Image)
	}
	ensuredBefore, err := client.EnsureImage(context.Background(), layout.ManifestDigest)
	if err != nil || ensuredBefore.Image.Digest != layout.ManifestDigest || ensuredBefore.Inventory == nil ||
		ensuredBefore.Inventory.ContentLogicalBytes == 0 || ensuredBefore.Inventory.UnpackedInodes == 0 {
		t.Fatalf("EnsureImage before failing Attempt = %+v inventory=%+v, error=%v", ensuredBefore.Image, ensuredBefore.Inventory, err)
	}

	if _, err := client.CreateSandbox(context.Background(), operations.createSandbox, v1.CreateSandboxRequest{
		SandboxID: sandboxID,
		Spec: v1.SandboxSpec{
			Hostname: "rootful-m4b-user-failure", Network: v1.NetworkIntent{Mode: "none"},
			Resources: v1.Resources{Requests: v1.ResourceRequests{}, Limits: v1.ResourceLimits{}},
		},
	}); err != nil {
		t.Fatalf("CreateSandbox(M4B failure): %v", err)
	}
	policy := v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}
	request := v1.CreateContainerRequest{
		ContainerID: containerID, AttemptID: attemptID, ImageDigest: layout.ManifestDigest,
		Process: v1.ProcessSpec{Termination: policy},
	}
	_, createErr := client.CreateContainer(context.Background(), operations.createContainer, sandboxID, request)
	if clientapi.CodeOf(createErr) != v1.CodeInternal {
		t.Fatalf("CreateContainer(unsupported Image User) error = %v code=%q, want durable internal failure", createErr, clientapi.CodeOf(createErr))
	}
	firstFailure := createErr.Error()
	_, replayErr := client.CreateContainer(context.Background(), operations.createContainer, sandboxID, request)
	if clientapi.CodeOf(replayErr) != v1.CodeInternal || replayErr.Error() != firstFailure {
		t.Fatalf("CreateContainer(exact replay) error = %v code=%q, want deterministic %q", replayErr, clientapi.CodeOf(replayErr), firstFailure)
	}

	assertRootfulM4BFailureOperation(t, client, operations.createContainer, containerID)
	assertRootfulM4BFailureProjection(t, client, sandboxID, containerID, attemptID, layout.ManifestDigest)
	assertRootfulM4BFailureCleanupEvidence(t, manager, harness.config.runtimeRoot, harness.config.imageRoot, operations.createContainer, sandboxID, containerID, attemptID)
	ensuredAfter, err := client.EnsureImage(context.Background(), layout.ManifestDigest)
	if err != nil || ensuredAfter.Image.Digest != layout.ManifestDigest || ensuredAfter.Image.ChainID != layout.DiffID {
		t.Fatalf("EnsureImage after failed Attempt rollback = %+v, error=%v", ensuredAfter.Image, err)
	}
	restartStopContext, cancelRestartStop := context.WithTimeout(context.Background(), 20*time.Second)
	if err := harness.Stop(restartStopContext); err != nil {
		cancelRestartStop()
		t.Fatalf("stop M4B failure daemon before proof reopen: %v", err)
	}
	cancelRestartStop()
	restartContext, cancelRestart := context.WithTimeout(context.Background(), 30*time.Second)
	if err := harness.Start(restartContext); err != nil {
		cancelRestart()
		t.Fatalf("restart M4B failure daemon over exact rollback proof: %v", err)
	}
	cancelRestart()
	client = harness.Client()
	assertRootfulM4BFailureOperation(t, client, operations.createContainer, containerID)
	assertRootfulM4BFailureProjection(t, client, sandboxID, containerID, attemptID, layout.ManifestDigest)

	if _, err := client.DeleteContainer(context.Background(), operations.deleteContainer, containerID); err != nil {
		t.Fatalf("DeleteContainer(fully rolled-back failed history after daemon restart): %v", err)
	}
	sandboxAfterDelete, err := client.GetSandbox(context.Background(), sandboxID)
	if err != nil || sandboxAfterDelete.Sandbox.Status.Phase != "ready" ||
		sandboxAfterDelete.Sandbox.Status.CurrentContainerID != nil || sandboxAfterDelete.Sandbox.Status.CurrentAttemptID != nil {
		t.Fatalf("Sandbox after deleting failed M4B history = %+v, error=%v", sandboxAfterDelete.Sandbox, err)
	}
	if _, err := client.StopSandbox(context.Background(), operations.stopSandbox, sandboxID); err != nil {
		t.Fatalf("StopSandbox(M4B failure): %v", err)
	}
	if _, err := client.DeleteSandbox(context.Background(), operations.deleteSandbox, sandboxID); err != nil {
		t.Fatalf("DeleteSandbox(M4B failure): %v", err)
	}
	assertRootfulOperationEvents(t, client, []string{
		importID,
		operations.createSandbox,
		operations.deleteContainer,
		operations.stopSandbox,
		operations.deleteSandbox,
	})
	assertRootfulCgroupsAbsent(t, manager, sandboxID, attemptID)
	cleaned = true

	stopContext, cancelStop := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStop()
	if err := harness.Stop(stopContext); err != nil {
		t.Fatalf("stop M4B failure production daemon: %v", err)
	}
}

// preflightRootfulM4B repeats the complete M3 disposable-host gate and adds
// read-only absence checks for the two fixed M4B storage roots before returning
// dependencies that may later be used by the test to create host resources.
func preflightRootfulM4B(t *testing.T) (rootfulTestEnvironment, *cgroupv2.Manager) {
	return preflightRootfulM4BStorage(t, rootfulM4BRuntimeName, rootfulM4BImageName)
}

// preflightRootfulM4BFailure applies the same complete disposable-host gate to
// storage roots reserved exclusively for the deterministic rollback scenario.
func preflightRootfulM4BFailure(t *testing.T) (rootfulTestEnvironment, *cgroupv2.Manager) {
	return preflightRootfulM4BStorage(t, rootfulM4BFailureRuntimeName, rootfulM4BFailureImageName)
}

// preflightRootfulM4BStorage performs every read-only rootful capability check
// before confirming that the exact scenario storage authorities are absent.
func preflightRootfulM4BStorage(t *testing.T, runtimeName, imageName string) (rootfulTestEnvironment, *cgroupv2.Manager) {
	t.Helper()
	environment, enabled, err := loadRootfulTestEnvironment(os.LookupEnv)
	if err != nil {
		t.Fatalf("M4B rootful safety gate rejected invocation before mutation: %v", err)
	}
	if !enabled {
		t.Skipf("set %s=1 only inside the documented disposable rootful VM workflow", rootfulEnableEnvironment)
	}
	preflightConfig := isolation.DefaultPreflightConfig()
	preflightConfig.CgroupRoot = environment.CgroupRoot
	preflightConfig.ForPrivilegedTest = true
	preflightConfig.AllowPrivilegedTest = true
	preflightConfig.DisposableEnvironment = true
	if err := isolation.ValidatePrivilegedTest(preflightConfig); err != nil {
		t.Fatalf("validate M4B privileged-test policy before mutation: %v", err)
	}
	report, err := isolation.PreflightSystem(context.Background(), preflightConfig)
	if err != nil {
		t.Fatalf("read-only M4B privileged host preflight failed before mutation: %v", err)
	}
	if !report.PrivilegedTestAllowed || !report.Rootful || !report.CgroupV2 || !report.Pidfd {
		t.Fatalf("read-only M4B privileged host preflight report is incomplete: %+v", report)
	}
	if err := validateRootfulTestPaths(environment); err != nil {
		t.Fatalf("validate dedicated M4B rootful paths before mutation: %v", err)
	}
	for _, name := range []string{runtimeName, imageName} {
		if _, err := os.Lstat(filepath.Join(environment.WorkRoot, name)); err == nil {
			t.Fatalf("reserved M4B path %q already exists", name)
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("inspect reserved M4B path %q: %v", name, err)
		}
	}
	manager, err := cgroupv2.NewManager(cgroupv2.Config{Root: environment.CgroupRoot}, cgroupv2.OSFileSystem{}, cgroupv2.LinuxHostProbe{})
	if err != nil {
		t.Fatalf("construct read-only M4B cgroup verifier before mutation: %v", err)
	}
	if err := manager.Preflight(context.Background()); err != nil {
		t.Fatalf("verify delegated M4B cgroup controllers before mutation: %v", err)
	}
	if err := (slim.OSProcessFactory{}).Preflight(context.Background()); err != nil {
		t.Fatalf("verify M4B clone3 cgroup/pidfd support before mutation: %v", err)
	}
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatalf("dedicated M4B cgroup root is not initially empty: %v", err)
	}
	return environment, manager
}

// buildRootfulM4BProbe compiles one static, test-only process after preflight;
// it proves image-config environment delivery, fresh proc visibility, and
// writable OverlayFS behavior before waiting for the public Kill operation.
func buildRootfulM4BProbe(t *testing.T, runRoot string) string {
	t.Helper()
	sourcePath := filepath.Join(runRoot, "m4b-probe.go")
	source := `package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// main emits rootfs and process evidence, then remains alive for public signal delivery.
func main() {
	stat, err := os.ReadFile("/proc/1/stat")
	if err != nil {
		fmt.Fprintf(os.Stderr, "read pid1 stat: %v\n", err)
		os.Exit(31)
	}
	fields := strings.Fields(string(stat))
	if len(fields) == 0 {
		fmt.Fprintln(os.Stderr, "pid1 stat is empty")
		os.Exit(32)
	}
	if err := os.WriteFile("/m4b-upper-marker", []byte("written-through-overlay\n"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write overlay marker: %v\n", err)
		os.Exit(33)
	}
	fmt.Printf("MYDOCKER_M4B_PID1=%s\n", fields[0])
	fmt.Printf("MYDOCKER_M4B_IMAGE_ENV=%s\n", os.Getenv("MYDOCKER_M4B_IMAGE_ENV"))
	fmt.Println("MYDOCKER_M4B_READY")
	time.Sleep(300 * time.Second)
}
`
	if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
		t.Fatalf("write fixed M4B probe source: %v", err)
	}
	binaryPath := filepath.Join(runRoot, "m4b-probe")
	buildContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(buildContext, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", binaryPath, sourcePath)
	command.Env = make([]string, 0, len(os.Environ())+3)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "CGO_ENABLED=") || strings.HasPrefix(entry, "GOTOOLCHAIN=") || strings.HasPrefix(entry, "GOCACHE=") {
			continue
		}
		command.Env = append(command.Env, entry)
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOCACHE="+filepath.Join(runRoot, "go-cache"))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build fixed M4B probe: %v: %s", err, output)
	}
	if err := os.Chmod(binaryPath, 0o755); err != nil {
		t.Fatalf("set M4B probe mode: %v", err)
	}
	if err := requireRootOwnedRegular(binaryPath, true); err != nil {
		t.Fatalf("validate M4B probe: %v", err)
	}
	return binaryPath
}

// writeRootfulM4BLayout creates one deterministic single-layer OCI Image
// Layout whose config supplies every executable and environment default used
// by the image-backed Container request.
func writeRootfulM4BLayout(t *testing.T, runRoot, probePath string) rootfulM4BLayout {
	return writeRootfulM4BLayoutWithUser(t, runRoot, "oci-layout", probePath, "")
}

// writeRootfulM4BUnsupportedUserLayout creates a valid digest-addressed Image
// whose only intentionally unsupported launch property is a non-empty OCI User.
func writeRootfulM4BUnsupportedUserLayout(t *testing.T, runRoot, probePath string) rootfulM4BLayout {
	return writeRootfulM4BLayoutWithUser(t, runRoot, "oci-layout-user-failure", probePath, rootfulM4BFailureUser)
}

// writeRootfulM4BLayoutWithUser creates one deterministic single-layer OCI
// Image Layout while allowing the failure acceptance case to select config.User.
func writeRootfulM4BLayoutWithUser(t *testing.T, runRoot, layoutName, probePath, user string) rootfulM4BLayout {
	t.Helper()
	layoutRoot := filepath.Join(runRoot, layoutName)
	blobRoot := filepath.Join(layoutRoot, "blobs", "sha256")
	if err := os.MkdirAll(blobRoot, 0o700); err != nil {
		t.Fatalf("create M4B OCI layout: %v", err)
	}
	for _, directory := range []string{layoutRoot, filepath.Join(layoutRoot, "blobs"), blobRoot} {
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatalf("restrict M4B OCI layout directory: %v", err)
		}
	}
	layerPayload := rootfulM4BLayer(t, probePath)
	diffID := rootfulM4BDigest(layerPayload)
	layer := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeLayerTar, layerPayload)
	configPayload, err := json.Marshal(imagepkg.Config{
		Architecture: runtime.GOARCH,
		OS:           "linux",
		RootFS:       imagepkg.ConfigRootFS{Type: "layers", DiffIDs: []string{diffID}},
		Process: imagepkg.ConfigProcess{
			Env:        []string{rootfulM4BEnvironmentKey + "=" + rootfulM4BEnvironmentVal},
			Entrypoint: []string{rootfulM4BProbePath}, WorkingDir: "/", User: user,
		},
	})
	if err != nil {
		t.Fatalf("marshal M4B OCI config: %v", err)
	}
	config := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeImageConfig, configPayload)
	manifestPayload, err := json.Marshal(imagepkg.Manifest{
		SchemaVersion: 2, MediaType: imagepkg.MediaTypeImageManifest,
		Config: config, Layers: []imagepkg.Descriptor{layer},
	})
	if err != nil {
		t.Fatalf("marshal M4B OCI manifest: %v", err)
	}
	manifest := writeRootfulM4BBlob(t, blobRoot, imagepkg.MediaTypeImageManifest, manifestPayload)
	indexPayload, err := json.Marshal(imagepkg.Index{SchemaVersion: 2, Manifests: []imagepkg.Descriptor{manifest}})
	if err != nil {
		t.Fatalf("marshal M4B OCI index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(layoutRoot, "index.json"), indexPayload, 0o600); err != nil {
		t.Fatalf("write M4B OCI index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(layoutRoot, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
		t.Fatalf("write M4B OCI marker: %v", err)
	}
	return rootfulM4BLayout{Root: layoutRoot, ManifestDigest: manifest.Digest, DiffID: diffID}
}

// rootfulM4BLayer writes the minimal rootfs needed by the statically linked
// probe and rootfs preparation, preserving deterministic metadata and order.
func rootfulM4BLayer(t *testing.T, probePath string) []byte {
	t.Helper()
	probe, err := os.ReadFile(probePath)
	if err != nil {
		t.Fatalf("read M4B probe: %v", err)
	}
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	entries := []struct {
		name     string
		mode     int64
		typeflag byte
		body     []byte
	}{
		{name: "bin", mode: 0o755, typeflag: tar.TypeDir},
		{name: "etc", mode: 0o755, typeflag: tar.TypeDir},
		{name: "bin/mydocker-m4b-probe", mode: 0o755, typeflag: tar.TypeReg, body: probe},
		{name: "etc/resolv.conf", mode: 0o644, typeflag: tar.TypeReg, body: []byte("# managed by rootful M4B fixture\n")},
	}
	for _, entry := range entries {
		header := &tar.Header{
			Name: entry.name, Mode: entry.mode, Typeflag: entry.typeflag,
			Uid: 0, Gid: 0, ModTime: time.Unix(1, 0).UTC(),
		}
		if entry.typeflag == tar.TypeReg {
			header.Size = int64(len(entry.body))
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatalf("write M4B layer header %q: %v", entry.name, err)
		}
		if len(entry.body) > 0 {
			if _, err := writer.Write(entry.body); err != nil {
				t.Fatalf("write M4B layer body %q: %v", entry.name, err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close M4B layer: %v", err)
	}
	return output.Bytes()
}

// writeRootfulM4BBlob publishes one descriptor-addressed OCI blob using the
// exact bytes later verified by the production content store.
func writeRootfulM4BBlob(t *testing.T, blobRoot, mediaType string, payload []byte) imagepkg.Descriptor {
	t.Helper()
	digest := rootfulM4BDigest(payload)
	if err := os.WriteFile(filepath.Join(blobRoot, strings.TrimPrefix(digest, "sha256:")), payload, 0o600); err != nil {
		t.Fatalf("write M4B OCI blob: %v", err)
	}
	return imagepkg.Descriptor{MediaType: mediaType, Digest: digest, Size: int64(len(payload))}
}

// rootfulM4BDigest returns the canonical SHA-256 content identity used by the
// OCI descriptors, unpack diff ID, and acceptance assertions.
func rootfulM4BDigest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// newRootfulM4BDaemonHarness configures production with an image root and one
// opaque OCI layout ID only; it intentionally supplies no prepared-rootfs
// mapping, so the scenario cannot silently fall back to the M3 data path.
func newRootfulM4BDaemonHarness(t *testing.T, environment rootfulTestEnvironment, runRoot, layoutRoot string) *rootfulDaemonHarness {
	return newRootfulM4BDaemonHarnessFor(
		t, environment, runRoot, layoutRoot, rootfulM4BLayoutID,
		rootfulM4BRuntimeName, rootfulM4BImageName, "image-lifecycle",
	)
}

// newRootfulM4BFailureDaemonHarness reserves independent storage authorities
// and exposes only the unsupported-User OCI layout to the production daemon.
func newRootfulM4BFailureDaemonHarness(t *testing.T, environment rootfulTestEnvironment, runRoot, layoutRoot string) *rootfulDaemonHarness {
	return newRootfulM4BDaemonHarnessFor(
		t, environment, runRoot, layoutRoot, rootfulM4BFailureLayoutID,
		rootfulM4BFailureRuntimeName, rootfulM4BFailureImageName, "image-user-failure",
	)
}

// newRootfulM4BDaemonHarnessFor creates one production daemon configuration
// from fixed scenario identities without supplying a prepared-rootfs fallback.
func newRootfulM4BDaemonHarnessFor(
	t *testing.T,
	environment rootfulTestEnvironment,
	runRoot, layoutRoot string,
	layoutID imagepkg.LayoutID,
	runtimeName, imageName, scenarioName string,
) *rootfulDaemonHarness {
	t.Helper()
	scenarioRoot := filepath.Join(runRoot, scenarioName)
	stateRoot := filepath.Join(scenarioRoot, "state")
	socketRoot := filepath.Join(scenarioRoot, "socket")
	if err := os.Mkdir(scenarioRoot, 0o700); err != nil {
		t.Fatalf("create private M4B scenario root: %v", err)
	}
	for description, path := range map[string]string{"state": stateRoot, "socket": socketRoot} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatalf("create private M4B %s root: %v", description, err)
		}
	}
	runtimeRoot := filepath.Join(environment.WorkRoot, runtimeName)
	imageRoot := filepath.Join(environment.WorkRoot, imageName)
	for description, path := range map[string]string{"runtime": runtimeRoot, "image": imageRoot} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatalf("create private M4B %s authority: %v", description, err)
		}
	}
	config := daemonConfig{
		statePath: filepath.Join(stateRoot, "state.json"), runtimeRoot: runtimeRoot, imageRoot: imageRoot,
		socketPath: filepath.Join(socketRoot, "api.sock"), cgroupRoot: environment.CgroupRoot,
		shimPath: environment.Shim, ociLayouts: map[imagepkg.LayoutID]string{layoutID: layoutRoot},
		shutdown: 10 * time.Second,
	}
	args := []string{
		"--state", config.statePath, "--runtime-root", config.runtimeRoot, "--image-root", config.imageRoot,
		"--socket", config.socketPath, "--cgroup-root", config.cgroupRoot, "--shim", config.shimPath,
		"--oci-layout", string(layoutID) + "=" + layoutRoot,
		"--shutdown-timeout", config.shutdown.String(),
	}
	return &rootfulDaemonHarness{config: config, args: args}
}

// assertRootfulM4BCreateEvidence validates the independently observable
// snapshot, live overlay, realized bundle, immutable lower, and writable upper
// facts while the image-backed workload remains running.
func assertRootfulM4BCreateEvidence(t *testing.T, runtimeRoot, imageRoot string, layout rootfulM4BLayout) (string, string, string) {
	t.Helper()
	snapshotDirectory := singleRootfulM4BChild(t, filepath.Join(imageRoot, "snapshots"), true)
	upper := filepath.Join(snapshotDirectory, "upper")
	work := filepath.Join(snapshotDirectory, "work")
	for description, path := range map[string]string{"snapshot upper": upper, "snapshot work": work} {
		if info, err := os.Lstat(path); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("%s is not a real directory: info=%v error=%v", description, info, err)
		}
	}
	markerBody, err := os.ReadFile(filepath.Join(upper, rootfulM4BUpperMarker))
	if err != nil || string(markerBody) != "written-through-overlay\n" {
		t.Fatalf("snapshot upper marker = %q, error=%v", markerBody, err)
	}
	lowerRoot := filepath.Join(imageRoot, "unpacked", "chains", strings.TrimPrefix(layout.DiffID, "sha256:"), "rootfs")
	if _, err := os.Lstat(filepath.Join(lowerRoot, rootfulM4BUpperMarker)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("immutable lower unexpectedly contains writable marker: %v", err)
	}
	if err := requireRootOwnedRegular(filepath.Join(lowerRoot, strings.TrimPrefix(rootfulM4BProbePath, "/")), true); err != nil {
		t.Fatalf("verified lower does not contain the imported probe: %v", err)
	}

	mountTarget := singleRootfulM4BChild(t, filepath.Join(runtimeRoot, "mounts", "targets"), true)
	filesystem, present, err := rootfulM4BMountFilesystem(mountTarget)
	if err != nil || !present || filesystem != "overlay" {
		t.Fatalf("live M4B mount target %q filesystem=%q present=%t error=%v", mountTarget, filesystem, present, err)
	}
	if marker, err := os.ReadFile(filepath.Join(mountTarget, rootfulM4BUpperMarker)); err != nil || string(marker) != "written-through-overlay\n" {
		t.Fatalf("live overlay marker = %q, error=%v", marker, err)
	}
	intent := singleRootfulM4BChild(t, filepath.Join(runtimeRoot, "mounts", "intents"), false)
	if info, err := os.Lstat(intent); err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("M4B mount intent is not a real regular file: info=%v error=%v", info, err)
	}

	bundleDirectory := singleRootfulM4BChild(t, filepath.Join(runtimeRoot, "bundles", "published"), true)
	payload, err := os.ReadFile(filepath.Join(bundleDirectory, "bundle.json"))
	if err != nil {
		t.Fatalf("read realized M4B bundle: %v", err)
	}
	var realized bundle.Bundle
	if err := json.Unmarshal(payload, &realized); err != nil {
		t.Fatalf("decode realized M4B bundle: %v", err)
	}
	if err := bundle.Validate(realized); err != nil {
		t.Fatalf("validate realized M4B bundle: %v", err)
	}
	if realized.Owner.AttemptID != "attempt-rootful-m4b" || realized.ImageDigest != layout.ManifestDigest ||
		realized.ChainID != layout.DiffID || realized.RootFS.Path != mountTarget ||
		len(realized.Process.Argv) != 1 || realized.Process.Argv[0] != rootfulM4BProbePath ||
		realized.Process.WorkingDirectory != "/" || !rootfulM4BHasEnvironment(realized, rootfulM4BEnvironmentKey, rootfulM4BEnvironmentVal) {
		t.Fatalf("realized M4B bundle differs from image/Attempt intent: %+v", realized)
	}
	for _, path := range []string{
		filepath.Join(imageRoot, ".staging"), filepath.Join(imageRoot, "unpacked", ".staging"),
		filepath.Join(runtimeRoot, "bundles", "staging"),
	} {
		if err := requireRootfulM4BDirectoryEmpty(path); err != nil {
			t.Fatalf("M4B staging is not empty at %q: %v", path, err)
		}
	}
	return mountTarget, snapshotDirectory, bundleDirectory
}

// assertRootfulM4BCleanupEvidence proves dependency teardown removed the live
// mount and every per-Attempt snapshot, mount intent/target, and bundle while
// leaving the independently managed imported Image available.
func assertRootfulM4BCleanupEvidence(t *testing.T, runtimeRoot, imageRoot, mountTarget, snapshotDirectory, bundleDirectory string) {
	t.Helper()
	filesystem, present, err := rootfulM4BMountFilesystem(mountTarget)
	if err != nil || present {
		t.Fatalf("deleted M4B mount target filesystem=%q present=%t error=%v", filesystem, present, err)
	}
	for description, path := range map[string]string{"snapshot": snapshotDirectory, "bundle": bundleDirectory, "mount target": mountTarget} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("deleted M4B %s remains at %q: %v", description, path, err)
		}
	}
	for _, path := range []string{
		filepath.Join(imageRoot, "snapshots"), filepath.Join(imageRoot, ".staging"),
		filepath.Join(runtimeRoot, "mounts", "targets"), filepath.Join(runtimeRoot, "mounts", "intents"),
		filepath.Join(runtimeRoot, "bundles", "published"), filepath.Join(runtimeRoot, "bundles", "staging"),
	} {
		if err := requireRootfulM4BDirectoryEmpty(path); err != nil {
			t.Fatalf("M4B cleanup directory %q: %v", path, err)
		}
	}
}

// assertRootfulM4BFailureOperation requires public durable evidence that the
// failed create crossed snapshot and OverlayFS checkpoints, entered rollback,
// never reached process or bundle creation, and completed with one stable reason.
func assertRootfulM4BFailureOperation(t *testing.T, client *clientapi.Client, operationID, containerID string) {
	t.Helper()
	response, err := client.GetOperation(context.Background(), operationID)
	if err != nil {
		t.Fatalf("GetOperation(failed M4B create): %v", err)
	}
	value := response.Operation
	if value.ID != operationID || value.Type != "create" || value.Target.Kind != "container" || value.Target.ID != containerID ||
		value.State != "failed" || value.Stage != "complete" || value.Result != "failed" || value.Reason != "internal" || value.Response != nil {
		t.Fatalf("failed M4B operation projection = %+v", value)
	}

	wantStages := []string{
		string(operation.StagePrepareCgroup), string(operation.StagePrepareStartGate), string(operation.StagePrepareStreams),
		string(operation.StageSnapshotPrepare), string(operation.StageOverlayMount), string(operation.StageRollback), string(operation.StageComplete),
	}
	nextStage := 0
	matchingEvents := 0
	var after v1.ResumeToken
	for {
		page, pageErr := client.Events(context.Background(), after, 500)
		if pageErr != nil {
			t.Fatalf("Events(failed M4B create): %v", pageErr)
		}
		for _, event := range page.Events {
			if event.OperationID != operationID {
				continue
			}
			matchingEvents++
			if event.Target.Kind != "container" || event.Target.ID != containerID {
				t.Fatalf("failed M4B event target = %+v", event.Target)
			}
			if event.Stage == string(operation.StageCreateProcess) || event.Stage == string(operation.StageBundlePrepare) {
				t.Fatalf("failed M4B create unexpectedly reached stage %q", event.Stage)
			}
			if nextStage < len(wantStages) && event.Stage == wantStages[nextStage] {
				nextStage++
			}
			if event.Stage == string(operation.StageComplete) && (event.Result != "failed" || event.Reason != "internal") {
				t.Fatalf("failed M4B complete event = %+v", event)
			}
		}
		after = page.NextResumeToken
		if !page.HasMore {
			break
		}
	}
	if matchingEvents == 0 || nextStage != len(wantStages) {
		t.Fatalf("failed M4B event stage prefix matched %d/%d across %d events; want ordered %v", nextStage, len(wantStages), matchingEvents, wantStages)
	}
}

// assertRootfulM4BFailureProjection verifies the failed Attempt remains only
// as stopped history, exposes no process or stream identity, and remains the
// Sandbox current pair until explicit lifecycle deletion clears that history.
func assertRootfulM4BFailureProjection(t *testing.T, client *clientapi.Client, sandboxID, containerID, attemptID, imageDigest string) {
	t.Helper()
	observed, err := client.GetContainer(context.Background(), containerID)
	if err != nil {
		t.Fatalf("GetContainer(failed M4B create): %v", err)
	}
	container := observed.Container
	if container.ID != containerID || container.SandboxID != sandboxID || container.AttemptID != attemptID ||
		container.Spec.ImageDigest != imageDigest || container.Status.Phase != "stopped" ||
		container.Status.Outcome.Presence != "not_applicable" || container.Status.Outcome.OOM != "unknown" ||
		container.Status.ProcessIdentity != nil || container.Status.Streams != (v1.StreamReferences{}) ||
		container.Status.LastObservation.OperationID == "" || container.Status.LastObservation.Reason != "internal" {
		t.Fatalf("failed M4B Container projection = %+v", container)
	}
	failureCondition := false
	for _, condition := range container.Status.Conditions {
		if condition.Type == "Failure" && condition.Reason == "internal" {
			failureCondition = true
		}
	}
	if !failureCondition {
		t.Fatalf("failed M4B Container conditions = %+v, want Failure/internal", container.Status.Conditions)
	}
	if _, logErr := client.Logs(context.Background(), containerID, attemptID, "", 100); clientapi.CodeOf(logErr) != v1.CodeNotFound {
		t.Fatalf("Logs(failed M4B Attempt) error = %v code=%q, want no registered stream source", logErr, clientapi.CodeOf(logErr))
	}
	sandbox, err := client.GetSandbox(context.Background(), sandboxID)
	if err != nil || sandbox.Sandbox.Status.Phase != "ready" ||
		sandbox.Sandbox.Status.CurrentContainerID == nil || *sandbox.Sandbox.Status.CurrentContainerID != containerID ||
		sandbox.Sandbox.Status.CurrentAttemptID == nil || *sandbox.Sandbox.Status.CurrentAttemptID != attemptID {
		t.Fatalf("Sandbox after failed M4B create = %+v, error=%v", sandbox.Sandbox, err)
	}
}

// assertRootfulM4BFailureCleanupEvidence derives every exact owner path from
// public operation identities and proves rollback removed the live mount,
// snapshot, mount metadata, bundle state, stream artifacts, and Attempt cgroup.
func assertRootfulM4BFailureCleanupEvidence(
	t *testing.T,
	manager *cgroupv2.Manager,
	runtimeRoot, imageRoot, operationID, sandboxID, containerID, attemptID string,
) {
	t.Helper()
	owner, err := ownership.NewOwnerKey(
		operation.OperationID(operationID),
		operation.Target{Kind: operation.TargetContainer, ID: containerID},
		domain.InitialGeneration,
	)
	if err != nil {
		t.Fatalf("derive failed M4B owner: %v", err)
	}
	mountTarget := filepath.Join(runtimeRoot, "mounts", "targets", owner.Token)
	filesystem, present, err := rootfulM4BMountFilesystem(mountTarget)
	if err != nil || present {
		t.Fatalf("rolled-back M4B mount target filesystem=%q present=%t error=%v", filesystem, present, err)
	}
	snapshotDirectory := filepath.Join(imageRoot, "snapshots", rootfulM4BOpaquePathKey(owner.Token))
	bundleDirectory := filepath.Join(runtimeRoot, "bundles", "published", rootfulM4BOpaquePathKey(attemptID))
	attemptCgroup, err := manager.AttemptPath(domain.SandboxID(sandboxID), domain.AttemptID(attemptID))
	if err != nil {
		t.Fatalf("derive failed M4B Attempt cgroup: %v", err)
	}
	for description, path := range map[string]string{
		"snapshot":          snapshotDirectory,
		"mount target":      mountTarget,
		"mount intent":      filepath.Join(runtimeRoot, "mounts", "intents", owner.Token+".json"),
		"published bundle":  bundleDirectory,
		"stream owner root": filepath.Join(runtimeRoot, "owners", owner.Token),
		"Attempt cgroup":    attemptCgroup,
	} {
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("rolled-back M4B %s remains at %q: %v", description, path, statErr)
		}
	}
	for _, path := range []string{
		filepath.Join(imageRoot, "snapshots"), filepath.Join(imageRoot, ".staging"),
		filepath.Join(runtimeRoot, "mounts", "targets"), filepath.Join(runtimeRoot, "mounts", "intents"),
		filepath.Join(runtimeRoot, "bundles", "published"), filepath.Join(runtimeRoot, "bundles", "staging"),
	} {
		if err := requireRootfulM4BDirectoryEmpty(path); err != nil {
			t.Fatalf("M4B failure rollback directory %q: %v", path, err)
		}
	}
}

// rootfulM4BOpaquePathKey mirrors the components' documented SHA-256 pathname
// derivation so acceptance checks never discover an owner through directory order.
func rootfulM4BOpaquePathKey(value string) string {
	return strings.TrimPrefix(rootfulM4BDigest([]byte(value)), "sha256:")
}

// singleRootfulM4BChild returns the sole real entry beneath a managed
// directory and optionally requires that entry itself to be a directory.
func singleRootfulM4BChild(t *testing.T, root string, requireDirectory bool) string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read M4B managed directory %q: %v", root, err)
	}
	if len(entries) != 1 {
		t.Fatalf("M4B managed directory %q has %d entries, want exactly one", root, len(entries))
	}
	if requireDirectory && !entries[0].IsDir() {
		t.Fatalf("M4B managed entry %q is not a directory", entries[0].Name())
	}
	return filepath.Join(root, entries[0].Name())
}

// requireRootfulM4BDirectoryEmpty returns a diagnostic error unless one
// expected managed directory exists and has no retained entries.
func requireRootfulM4BDirectoryEmpty(root string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for index, entry := range entries {
			names[index] = entry.Name()
		}
		return fmt.Errorf("contains %v", names)
	}
	return nil
}

// rootfulM4BMountFilesystem reads one coherent mountinfo snapshot and returns
// the filesystem type only for the exact managed target, without accepting a
// prefix or an underlying-filesystem stat as mount evidence.
func rootfulM4BMountFilesystem(target string) (string, bool, error) {
	payload, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", false, err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(payload)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[4] != target {
			continue
		}
		separator := -1
		for index := 6; index < len(fields); index++ {
			if fields[index] == "-" {
				separator = index
				break
			}
		}
		if separator < 0 || separator+1 >= len(fields) {
			return "", false, errors.New("managed mountinfo entry has no filesystem separator")
		}
		return fields[separator+1], true, nil
	}
	return "", false, nil
}

// rootfulM4BHasEnvironment checks the structured realized bundle without
// flattening environment entries into a shell string.
func rootfulM4BHasEnvironment(realized bundle.Bundle, name, value string) bool {
	for _, variable := range realized.Process.Environment {
		if variable.Name == name && variable.Value == value {
			return true
		}
	}
	return false
}
