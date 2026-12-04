//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/executor"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	"mydocker/internal/storagequota"
)

// writeExecutorPrivateJSON atomically creates the new fixture's exact canonical
// operator file. The daemon and original actor both check these same bytes.
func writeExecutorPrivateJSON(t *testing.T, path string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := file.Write(raw)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil || n != len(raw) {
		t.Fatal("write private fixture", path, err)
	}
	return publicIOHash(raw)
}

// newPublicExecutorHarness constructs the same production daemon configuration
// for first-time storage initialization and the later original-actor consumer.
func newPublicExecutorHarness(env rootfulTestEnvironment, actorDigest string) *rootfulDaemonHarness {
	config := daemonConfig{statePath: "/m5e/state/state.json", socketPath: "/m5e/socket/api.sock", runtimeRoot: "/m5e/run", imageRoot: "/m5e/image", shimPath: env.Shim, cgroupRoot: env.CgroupRoot}
	args := []string{"--state", config.statePath, "--socket", config.socketPath, "--runtime-root", config.runtimeRoot, "--image-root", config.imageRoot, "--shim", env.Shim, "--cgroup-root", env.CgroupRoot, "--oci-layout", "smoke=/m5e/layout", "--executor-config", "/m5e/catalog.json", "--shutdown-timeout", "10s"}
	if actorDigest != "" {
		args = append(args, "--executor-actor-config", "/m5e/actor.json", "--executor-actor-config-sha256", actorDigest)
	}
	return &rootfulDaemonHarness{config: config, requestTimeout: 35 * time.Second, args: args}
}

// startExecutorNativeStorage opens the same guest-only role with an optional
// fresh stable Workspace directory on the quota disk after node initialization. The
// reboot role hands the fixed actor launch to the longer-lived disposable guest supervisor.
func startExecutorNativeStorage(t *testing.T, ctx context.Context, g publicExecutorGuest, env rootfulTestEnvironment, workspaceRoot, pinRoot string) (slim.StorageActorConfig, string, *slim.StorageActorClient) {
	t.Helper()
	for _, p := range []string{"/m5e/controller", "/m5e/controller/journal", "/m5e/controller/pins", "/m5e/run", "/m5e/bundles", "/m5e/compiler", "/m5e/image", "/m5e/state", "/m5e/socket"} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	actor := slim.StorageActorConfig{SchemaVersion: 1, ControllerRoot: "/m5e/controller", RuntimeRoot: "/m5e/run", CgroupRoot: env.CgroupRoot, QuotaRoot: "/m5q", SnapshotRoot: "/m5q/snapshots", BundleRoot: "/m5e/bundles", ContentRoot: "/m5e/image/content", UnpackRoot: "/m5e/image/unpacked", StaticShimPath: env.Shim, StaticShimSHA256: g.ShimSHA256, QuotaManager: storagequota.ManagerConfig{ManagerID: publicIOHash([]byte("public-executor-quota-manager/" + g.BootID)), FirstProjectID: 50010, LastProjectID: 50025}, AppArmorCompiler: g.compiler()}
	actor.WorkspaceRoot, actor.WorkspacePinRoot = workspaceRoot, pinRoot
	if err := actor.Validate(); err != nil {
		t.Fatal(err)
	}
	configPath := "/m5e/actor.json"
	digest := writeExecutorPrivateJSON(t, configPath, actor)
	initialize := exec.CommandContext(ctx, env.Shim, "initialize-storage-node", configPath, digest)
	initialize.Stdout, initialize.Stderr = os.Stdout, os.Stderr
	if err := initialize.Run(); err != nil {
		t.Fatal("initialize fresh actor quota node", err)
	}
	if err := os.Mkdir(actor.SnapshotRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if workspaceRoot != "" {
		if err := os.Mkdir(workspaceRoot, 0700); err != nil {
			t.Fatal("create original Workspace quota root", err)
		}
	}
	// Fresh node initialization required an empty runtime root. The supported
	// catalog-only daemon now creates the whole image and runtime layout;
	// storage-actor subsequently opens the same stores in existing-only mode.
	first := newPublicExecutorHarness(env, "")
	if err := first.Start(ctx); err != nil {
		t.Fatal("initialize daemon image/runtime layout", err)
	}
	if err := first.Stop(ctx); err != nil {
		t.Fatal("close original layout initializer", err)
	}
	for _, path := range storageLayoutPaths(first.config) {
		if err := requireRootOwnedDirectory(path, false); err != nil {
			t.Fatal("missing initialized daemon storage component", path, err)
		}
	}
	if publicExecutorCrossBootMode(os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO")) {
		// The guest supervisor is the sole parent and waiter of the actor through the reboot request.
		return waitPublicCrossBootActor(t, ctx, actor, digest)
	}
	out, err := os.OpenFile(executorEvidence+"/actor.log", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	process := exec.Command(env.Shim, "storage-actor", configPath, digest)
	process.Stdout, process.Stderr = out, out
	if err := process.Start(); err != nil {
		t.Fatal(errors.Join(err, out.Close()))
	}
	done := make(chan struct{})
	var result error
	go func() { result = process.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = process.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = process.Process.Kill()
				<-done
			}
		}
		if err := out.Close(); err != nil {
			t.Error(err)
		}
	})
	deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			t.Fatal("original actor exited before handshake", result)
		case <-deadline.Done():
			t.Fatal("original actor handshake", deadline.Err())
		case <-tick.C:
			// The endpoint becomes named before the final serving setup finishes.
			if _, err := os.Lstat(filepath.Join(actor.ControllerRoot, "actor.sock")); err == nil {
				client, err := slim.OpenStorageActorClient(deadline, actor.ControllerRoot)
				if err != nil {
					t.Fatal("authenticate original actor", err)
				}
				return actor, digest, client
			}
		}
	}
}

// inspectExecutorNativeReceipts checks every original from the committed
// record with the authenticated actor, including its current kernel/disc
// observations. Any uncertain presence fails the real native gate.
func inspectExecutorNativeReceipts(t *testing.T, ctx context.Context, client *slim.StorageActorClient, receipts []ownership.Receipt, expected provider.Presence) {
	t.Helper()
	inspectExecutorNativeReceiptsAt(t, ctx, client, receipts, expected, string(expected))
}

// inspectExecutorNativeReceiptsAt preserves each phase's independent observations without replacing earlier evidence.
func inspectExecutorNativeReceiptsAt(t *testing.T, ctx context.Context, client *slim.StorageActorClient, receipts []ownership.Receipt, expected provider.Presence, label string) {
	t.Helper()
	seen := make(map[ownership.Kind]bool)
	facts := make(map[ownership.Kind]provider.ResourceObservation)
	defer func() { writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+".json", facts) }()
	for _, r := range receipts {
		if !r.Adopted || seen[r.Kind] {
			t.Fatal("wrong adoption or duplicate receipt", r.Kind)
		}
		seen[r.Kind] = true
		got, err := client.InspectResource(ctx, provider.OwnedReceiptRequest{Owner: r.Owner, Receipt: r})
		facts[r.Kind] = got
		if err != nil || !got.Verified || got.Presence != expected || expected == provider.PresencePresent && got.EvidenceSHA256 != r.EvidenceSHA256 {
			t.Fatalf("original %s expected %s, got %+v: %v", r.Kind, expected, got, err)
		}
	}
	for _, k := range []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindInitProcess, ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindMountNamespacePin, ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindBundle, ownership.KindRootfsMount} {
		if !seen[k] {
			t.Fatal("required original missing", k)
		}
	}
}

// TestNativePublicExecutorLifecycle runs one benign external E from a fresh
// OCI image through the public daemon UDS and checks every adopted original
// before Start and after Delete while the same actor remains alive.
func TestNativePublicExecutorLifecycle(t *testing.T) {
	if mode := os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO"); mode != "" && mode != "graceful" {
		t.Skip("plain lifecycle requires the graceful guest scenario")
	}
	runNativePublicExecutor(t, nil, "")
}

// TestNativePublicExecutorDeadline leaves a benign external E running until the
// original PID1 reports expiration and reaps it. Each mode requires a fresh VM.
func TestNativePublicExecutorDeadline(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "deadline" {
		t.Skip("dedicated deadline guest scenario disabled")
	}
	limit := int64(30000)
	runNativePublicExecutor(t, &limit, "")
}

// runNativePublicExecutor drives the selected fresh guest lifecycle. Only the explicit
// first phase of the reboot gate leaves its verified Attempt with the guest supervisor.
func runNativePublicExecutor(t *testing.T, limit *int64, scenarioMode string) {
	t.Helper()
	g, env, manager, e := publicExecutorPreflight(t)
	gate := "public-executor-lifecycle-v1"
	portCycles := scenarioMode == "port-workspace-cycles"
	if portCycles {
		gate = "public-port-workspace-cycles-v1"
	}
	if scenarioMode == "bridge-control" {
		gate = "public-executor-bridge-control-v1"
	}
	memoryCase := scenarioMode == "oom"
	if memoryCase {
		gate = "public-executor-oom-v1"
	}
	if scenarioMode == "delete-retry" {
		gate = "public-executor-delete-retry-v1"
	}
	if scenarioMode == "setup-retained" {
		gate = "public-executor-setup-retained-v1"
	}
	if publicExecutorCrossBootMode(scenarioMode) {
		gate = "public-executor-crossboot-before-v1"
	}
	if limit != nil {
		gate = "public-executor-deadline-v1"
	}
	if err := os.Mkdir(executorEvidence, 0700); err != nil {
		t.Fatal(err)
	}
	stage := "preflight"
	t.Cleanup(func() {
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/result.json", map[string]any{"schema": 1, "gate": gate, "candidate": g.Candidate, "boot_id": g.BootID, "vm_uuid": g.VMUUID, "last_stage": stage, "passed": stage == "complete" && !t.Failed()})
	})
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/environment.json", g)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var ioCase *publicExecutorIOGuest
	workspaceBoot := scenarioMode == "workspace-crossboot-before"
	attached := scenarioMode == "workspace-io" || workspaceBoot || portCycles
	if workspaceBoot {
		gate = "public-executor-workspace-crossboot-before-v1"
	}
	if scenarioMode == "oscrash" {
		gate = "public-executor-oscrash-v1"
	}
	if scenarioMode == "command-deadline" {
		gate = "public-executor-command-deadline-v1"
	}
	if scenarioMode == "interactive" {
		gate = "public-executor-interactive-v1"
	}
	if scenarioMode == "stream-stress" {
		gate = "public-executor-stream-stress-v1"
	}
	if scenarioMode == "stream" {
		gate = "public-executor-stream-v1"
	}
	if scenarioMode == "reconnect" {
		gate = "public-executor-running-reconnect-v1"
	}
	if scenarioMode == "io" || scenarioMode == "workspace-io" {
		gate = "public-executor-io-v1"
		stage = "io-disk-preflight"
		ioCase = preparePublicExecutorIO(t, ctx, g, &env)
		if attached {
			gate = "public-executor-workspace-io-v1"
			ioCase.attached = true
		}
	}
	networkIntent := v1.NetworkIntent{Mode: "loopback"}
	var bridge *publicBridgeControl
	if scenarioMode == "bridge-control" || portCycles {
		stage = "bridge-preflight"
		bridge = preparePublicBridgeControl(t)
		networkIntent = publicBridgeIntent()
	}
	stage = "oci-layout"
	layout, artifact, appToken := publicExecutorLayout(t, e, scenarioMode)
	catalog := executor.Config{SchemaVersion: 1, Profile: "executor-dedicated-node-v1", IdentityPool: executor.IdentityPool{UIDMin: 26000, UIDMax: 26000, GIDMin: 26000, GIDMax: 26000}, Artifacts: []executor.Artifact{artifact}}
	if _, err := executor.NewCatalog(catalog); err != nil {
		t.Fatal("catalog", err)
	}
	writeExecutorPrivateJSON(t, "/m5e/catalog.json", catalog)
	stage = "actor-start"
	var source, pins string
	var workspaceMounts []rootfulM5WorkspaceMount
	if attached {
		source, pins = publicExecutorWorkspaceRoot, publicExecutorWorkspacePins
		workspaceMounts = setupPublicExecutorWorkspacePins(t, workspaceBoot)
	}
	_, digest, client := startExecutorNativeStorage(t, ctx, g, env, source, pins)
	h := newPublicExecutorHarness(env, digest)
	if bridge != nil {
		h.args = append(h.args, "--network-config", publicBridgeConfigPath)
		h.open = bridge.openRuntime
	}
	var deleteRetry *nativeDeleteRetryActor
	if scenarioMode == "delete-retry" {
		deleteRetry = &nativeDeleteRetryActor{}
		h.open = deleteRetry.openRuntime
	}
	if attached {
		h.args = append(h.args, "--workspace-root", publicExecutorLegacyRoot, "--workspace-pin-root", publicExecutorLegacyPins)
	}
	stage = "daemon-start"
	launch, shutdown := h.Start, h.Stop
	var daemon *rootfulM5OSDaemon
	if scenarioMode == "oscrash" || publicExecutorCrossBootMode(scenarioMode) {
		daemon = newPublicExecutorOSDaemon(t, h, g)
		launch, shutdown = daemon.Start, daemon.Stop
	}
	defer func() {
		stop, done := context.WithTimeout(context.Background(), 15*time.Second)
		defer done()
		if err := shutdown(stop); err != nil {
			t.Error(err)
		}
	}()
	defer capturePublicExecutorFailure(t, h)
	if err := launch(ctx); err != nil {
		t.Fatal(err)
	}
	api := h.Client()
	if portCycles {
		runPublicPortWorkspaceCycles(t, ctx, h, client, bridge, func(label string) { stage = label })
		stage = "complete"
		return
	}
	stage = "image-import"
	image, err := api.ImportImage(ctx, "op-smoke-import", v1.ImportImageRequest{LayoutID: "smoke", Reference: "example.test/mydocker/executor:smoke"})
	if err != nil || image.Image.Digest != layout.ManifestDigest {
		t.Fatal("import original OCI", err)
	}
	stage = "sandbox-create"
	outputBytes := int64(1 << 20)
	var policy *v1.IOPolicy
	if ioCase != nil {
		policy = ioCase.policy()
	}
	var workspaceLimit *v1.StorageLimits
	if attached {
		workspaceLimit = &v1.StorageLimits{AllocatedBytes: 32 << 20, Inodes: 1024}
	}
	var memoryLimit, pidsLimit *int64
	if memoryCase {
		memory, pids := int64(128<<20), int64(64)
		memoryLimit, pidsLimit = &memory, &pids
	}
	sbox, err := api.CreateSandbox(ctx, "op-smoke-sandbox", v1.CreateSandboxRequest{SandboxID: "smoke-sandbox", Spec: v1.SandboxSpec{Hostname: "smoke", Network: networkIntent, Resources: v1.Resources{Limits: v1.ResourceLimits{MemoryLimitBytes: memoryLimit, PidsLimit: pidsLimit, IO: policy, WorkspaceStorage: workspaceLimit, Storage: &v1.StorageLimits{AllocatedBytes: 32 << 20, Inodes: 1024}, OutputSpoolLimitBytes: &outputBytes, WallTimeLimitMilliseconds: limit}}}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/sandbox.json", sbox)
	stage = "container-create"
	req := v1.CreateContainerRequest{ContainerID: "smoke-container", AttemptID: "smoke-attempt", ImageDigest: layout.ManifestDigest, Process: v1.ProcessSpec{Argv: artifact.Argv, WorkingDirectory: "/", Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 26000, GID: 26000}, Executor: &v1.ExecutorSpec{ArtifactID: artifact.ID}}, RootfsView: &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}}
	if attached {
		stage = "workspace-create"
		if _, err := api.CreateWorkspace(ctx, "op-smoke-workspace", "smoke-sandbox", v1.CreateWorkspaceRequest{WorkspaceID: publicExecutorWorkspaceID, Spec: v1.WorkspaceSpec{UID: 26000, GID: 26000}}); err != nil {
			t.Fatal(err)
		}
		req.Workspace = &v1.WorkspaceAttachmentSpec{WorkspaceID: publicExecutorWorkspaceID, Mode: "rw"}
		stage = "container-create"
	}
	if scenarioMode == "setup-retained" {
		verifyPublicSetupRetained(t, ctx, h, manager, req, g, func(next string) { stage = next })
		stage = "complete"
		return
	}
	created, err := api.CreateContainer(ctx, "op-smoke-create", "smoke-sandbox", req)
	if err != nil || created.Container.Status.Phase != "created" {
		t.Fatal("public Create", err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/created.json", created)
	stage = "created-inspect"
	snap := captureRootfulM5WorkspaceState(t, h, executorEvidence, "created")
	if len(snap.Pairs) != 1 || snap.Pairs[0].ExecutorBinding == nil || snap.Pairs[0].ExecutorBinding.ExecutableSHA256 != g.ExecutorSHA256 {
		t.Fatal("original publication lacks the external E binding")
	}
	receipts := snap.Pairs[0].HostResources
	baseReceipts := receipts
	if ioCase != nil {
		stage = "created-io"
		ioCase.checkIntent(t, ctx, manager, client, snap, g, "created")
		baseReceipts = receipts[:len(receipts)-1]
	}
	inspectExecutorNativeReceipts(t, ctx, client, baseReceipts, provider.PresencePresent)
	var memoryBefore cgroupv2.OOMSnapshot
	var memoryGroup *os.File
	if memoryCase {
		stage = "oom-baseline"
		assertRootfulCgroupLimits(t, manager, "smoke-sandbox", "smoke-attempt", "max 100000", "134217728", "64")
		memoryGroup = openPublicOOMGroup(t, manager)
		defer func() {
			if memoryGroup != nil {
				defer func() {
					if err := memoryGroup.Close(); err != nil {
						t.Error(err)
					}
				}()
				if t.Failed() {
					capturePublicOOM(t, manager, memoryGroup, "failure")
				}
			}
		}()
		memoryBefore = capturePublicOOM(t, manager, memoryGroup, "before")
	}
	stage = "container-start"
	started, err := api.StartContainer(ctx, "op-smoke-start", "smoke-container")
	if memoryCase {
		if startErr := retainPublicOOMStart(t, ctx, h, api, created.Container, started, err); startErr != nil {
			capturePublicExecutorStartFailure(t, client, baseReceipts)
			t.Fatal("original OOM Start", startErr)
		}
	} else {
		if err != nil || started.Container.Status.Phase != "running" {
			capturePublicExecutorStartFailure(t, client, baseReceipts)
			t.Fatal("public Start", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/started.json", started)
	}
	stage = "application-readiness"
	if bridge == nil {
		waitPublicExecutorApplication(t, ctx, api)
	} else {
		stage = "bridge-discovery"
		bridge.discover(t, ctx, h, sbox.Sandbox, snap.Sandboxes, appToken)
	}
	if publicExecutorCrossBootMode(scenarioMode) {
		stage = "crossboot-originals"
		raw, err := publicIORead(executorEvidence+"/application-ready.json", 16<<10)
		var ready publicExecutorReady
		if err != nil || verifyPublicExecutorReady(raw) != nil || json.Unmarshal(raw, &ready) != nil {
			t.Fatal("missing authenticated application readiness", err)
		}
		snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, appToken, g.BootID, "crossboot-live", 1, nil)
		if workspaceBoot {
			captureActiveWorkspaceBoot(t, ctx, h, client)
		}
		scenario := &rootfulM5Scenario{ctx: ctx, harness: h, container: "smoke-container", attempt: "smoke-attempt"}
		requireRootfulM5ReconnectRunning(t, scenario, executorEvidence, "crossboot-pending", started.Container)
		original, err := api.GetOperation(ctx, "op-smoke-start")
		if err != nil || started.Operation == nil || !reflect.DeepEqual(*started.Operation, original.Operation) {
			t.Fatal("original Start operation changed", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/crossboot-start-operation.json", original)
		group, err := manager.AttemptPath("smoke-sandbox", "smoke-attempt")
		if err != nil {
			t.Fatal(err)
		}
		if err := shutdown(ctx); err != nil {
			t.Fatal("first production daemon exit", err)
		}
		if _, err := os.Lstat(h.config.socketPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("first public listener did not retire", err)
		}
		if err := client.VerifyConfiguration(ctx, digest); err != nil {
			t.Fatal("live actor after daemon exit", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/crossboot-handoff.json", map[string]string{"candidate": g.Candidate, "vm_uuid": g.VMUUID, "boot_id": g.BootID, "actor_config_sha256": digest, "attempt_cgroup": group})
		stage = "complete"
		return
	}
	if scenarioMode == "command-deadline" {
		stage = "command-deadline"
		verifyPublicCommandDeadline(t, ctx, h, client, baseReceipts, appToken, g.BootID)
	}
	if scenarioMode == "interactive" {
		stage = "command-interaction"
		verifyPublicInteractive(t, ctx, h, client, baseReceipts, appToken, g.BootID)
	}
	if scenarioMode == "stream-stress" {
		stage = "command-stream-stress"
		verifyPublicStreamStress(t, ctx, h, client, manager, baseReceipts, appToken, g)
	}
	if scenarioMode == "stream" {
		stage = "command-stream"
		verifyPublicCommandStream(t, ctx, h, client, baseReceipts, appToken, g.BootID)
	}
	if daemon != nil {
		verifyPublicExecutorOSCrash(t, ctx, daemon, client, baseReceipts, started.Operation, appToken, digest, g, func(name string) { stage = name })
		api = h.Client()
	}
	if scenarioMode == "reconnect" {
		stage = "running-application-reconnect"
		verifyPublicExecutorRunningReconnect(t, ctx, h, client, baseReceipts, appToken, g.BootID)
		api = h.Client()
	}
	if ioCase != nil {
		stage = "running-io-reopen"
		ioCase.checkIntent(t, ctx, manager, client, captureRootfulM5WorkspaceState(t, h, executorEvidence, "running"), g, "running")
		reopenPublicExecutorIO(t, ctx, h)
		api = h.Client()
		ioCase.checkIntent(t, ctx, manager, client, captureRootfulM5WorkspaceState(t, h, executorEvidence, "running-reopened"), g, "running-reopened")
	}
	if limit == nil && !memoryCase {
		stage = "container-stop"
		stop := v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(5 * time.Second), EscalationSignal: "SIGKILL"}
		signalled, err := api.KillContainer(ctx, "op-smoke-stop", "smoke-container", stop)
		if err != nil {
			inspectPublicExecutorAfterStopError(t, ctx, client, baseReceipts)
			t.Fatal("public graceful stop", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/stop.json", signalled)
	}
	stage = "container-wait"
	scenario := &rootfulM5Scenario{harness: h, ctx: ctx, container: "smoke-container", attempt: "smoke-attempt"}
	terminal := waitRootfulM5Output(t, scenario, executorEvidence, "public")
	outcome := terminal.Container.Status.Outcome
	var deadlineObservation shim.Observation
	if limit != nil {
		deadlineObservation = observePublicExecutorDeadline(t, ctx, client, receipts)
	}
	var oomOrigin *shim.ExternalOOMEvidence
	if memoryCase {
		oomOrigin = capturePublicOOMTerminal(t, ctx, api, client, baseReceipts, g.BootID, memoryGroup)
		if err := verifyPublicOOMWait(started.Container, terminal); err != nil {
			t.Fatal(err)
		}
	}
	if outcome.Presence != "captured" || terminal.Container.Status.Phase != "stopped" {
		t.Fatal("missing captured public outcome", outcome)
	}
	if memoryCase {
		stage = "oom-attribution"
		after := capturePublicOOM(t, manager, memoryGroup, "after")
		err := memoryGroup.Close()
		memoryGroup = nil
		if err != nil {
			t.Fatal(err)
		}
		beforeLocal, bErr := cgroupv2.ParseLocalOOM([]byte(oomOrigin.Before.Events))
		afterLocal, aErr := cgroupv2.ParseLocalOOM([]byte(oomOrigin.After.Events))
		if bErr != nil || aErr != nil || beforeLocal != memoryBefore || afterLocal != after {
			t.Fatal("independent original cgroup counter samples differ", bErr, aErr)
		}
		delta, err := after.Delta(memoryBefore)
		if err != nil || delta.OOM == 0 || !delta.Killed() || outcome.OOM != "true" || outcome.Signal != "SIGKILL" || outcome.ExitCode != nil || outcome.WallTime != nil {
			t.Fatal("expected original Attempt OOM kill", outcome, delta, err)
		}
	} else if limit == nil {
		if outcome.ExitCode == nil || *outcome.ExitCode != 0 || outcome.Signal != "" || outcome.WallTime != nil {
			t.Fatal("graceful external E shutdown", outcome)
		}
	} else {
		stage = "deadline-evidence"
		verifyPublicExecutorDeadline(t, deadlineObservation, *limit, outcome)
		page, err := api.QuotaLogs(ctx, "smoke-container", "smoke-attempt", "", 32)
		if err != nil || page.Status.State != v1.QuotaLogUnsealed {
			t.Fatal("deadline with an interrupted application protocol must retain unsealed output", page.Status.State, err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/deadline-output.json", page.Status)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/terminal.json", terminal)
	if scenarioMode == "interactive" {
		stage = "session-shutdown"
		verifyPublicInteractiveShutdown(t, ctx, client, baseReceipts, outcome)
	}
	stage = "container-delete"
	var deleted v1.OperationResponse
	if deleteRetry != nil {
		deleted = verifyNativePublicDeleteRetry(t, ctx, h, client, deleteRetry, baseReceipts, func(name string) { stage = name })
	} else {
		deleted, err = api.DeleteContainer(ctx, "op-smoke-delete", "smoke-container")
		if err != nil {
			t.Fatal(err)
		}
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/deleted.json", deleted)
	stage = "deleted-inspect"
	inspectExecutorNativeReceipts(t, ctx, client, baseReceipts, provider.PresenceAbsent)
	if ioCase != nil {
		ioCase.checkAbsent(t, ctx, client, baseReceipts[0], "deleted")
	}
	path, err := manager.AttemptPath("smoke-sandbox", "smoke-attempt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Attempt cgroup remains", err)
	}
	if attached {
		stage = "workspace-release"
		ioCase.retireWorkspace(t, ctx, h, client)
	}
	stage = "sandbox-delete"
	if _, err := api.StopSandbox(ctx, "op-smoke-stop-sandbox", "smoke-sandbox"); err != nil {
		t.Fatal(err)
	}
	if _, err := api.DeleteSandbox(ctx, "op-smoke-delete-sandbox", "smoke-sandbox"); err != nil {
		t.Fatal(err)
	}
	if bridge != nil {
		stage = "bridge-retirement"
		bridge.verifyRetired(t, ctx, h)
	}
	if deleteRetry != nil {
		final := captureRootfulM5WorkspaceState(t, h, executorEvidence, "delete-final")
		if len(final.Sandboxes) != 0 || len(final.Pairs) != 0 {
			t.Fatal("completed retry retained the Sandbox or Attempt")
		}
	}
	if ioCase != nil {
		stage = "deleted-io-reopen"
		reopenPublicExecutorIO(t, ctx, h)
		current := captureRootfulM5WorkspaceState(t, h, executorEvidence, "removed-reopened")
		all, err := h.Client().ListSandboxes(ctx)
		if err != nil || len(all.Sandboxes) != 0 || len(current.Sandboxes) != 0 || len(current.Pairs) != 0 || len(current.Workspaces) != 0 || !ioCase.releasedWorkspaceMatches(current.Leases) {
			t.Fatal("retired Executor resources remain across reopen", err)
		}
		ioCase.checkAbsent(t, ctx, client, baseReceipts[0], "removed-reopened")
	}
	if err := requireEmptyRootfulCgroupRoot(env.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(publicExecutorOperatorSubmounts(t), workspaceMounts) {
		t.Fatal("unexpected guest submounts after Delete")
	}
	if daemon != nil {
		stage = "oscrash-final-daemon-wait"
		if err := shutdown(ctx); err != nil {
			t.Fatal("replacement daemon exit", err)
		}
	}
	stage = "complete"
}

// inspectPublicExecutorAfterStopError saves a second, read-only observation from
// the original actor before guest teardown. It preserves the failed public Kill
// result even if the supervisor has published a terminal in the meantime.
func inspectPublicExecutorAfterStopError(t *testing.T, ctx context.Context, client *slim.StorageActorClient, receipts []ownership.Receipt) {
	t.Helper()
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for _, receipt := range receipts {
		if receipt.Kind != ownership.KindInitProcess {
			continue
		}
		obs, err := client.ObserveAttempt(probe, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
		if err != nil {
			t.Logf("original supervisor observation after failed Stop: %v", err)
		} else {
			writeRootfulM5WorkspaceJSON(t, executorEvidence+"/stop-followup-observation.json", obs)
		}
		return
	}
	t.Log("failed Stop has no original init receipt available for inspection")
}

// observePublicExecutorDeadline saves the original actor's current evidence on
// both success and failure, even when public Wait lacks a captured child outcome.
func observePublicExecutorDeadline(t *testing.T, ctx context.Context, client *slim.StorageActorClient, receipts []ownership.Receipt) shim.Observation {
	t.Helper()
	for _, receipt := range receipts {
		if receipt.Kind != ownership.KindInitProcess {
			continue
		}
		obs, err := client.ObserveAttempt(ctx, provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt})
		if err != nil {
			t.Fatal("read original timed init", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/deadline-at-wait.json", obs)
		if obs.Validate() != nil || obs.Owner != receipt.Owner || obs.State != shim.StateTerminal || obs.Terminal == nil || obs.Terminal.WallTime == nil {
			t.Fatal("incomplete original timed init")
		}
		return obs
	}
	t.Fatal("original init receipt absent")
	return shim.Observation{}
}

// verifyPublicExecutorDeadline joins the public result to the original
// supervisor's independent consuming wait and the completed BOOTTIME evidence.
func verifyPublicExecutorDeadline(t *testing.T, obs shim.Observation, limit int64, outcome v1.Outcome) {
	t.Helper()
	if outcome.WallTime == nil || outcome.WallTime.State != v1.WallTimeReached || outcome.WallTime.LimitMilliseconds != limit || outcome.Signal != "SIGKILL" || outcome.ExitCode != nil {
		t.Fatal("external deadline or original exit cause differs", outcome)
	}
	term := obs.Terminal
	if term.Reason != shim.TerminalChildExit || term.ChildExit == nil || term.ChildExit.ExitCode != nil || term.ChildExit.Signal != outcome.Signal || term.ChildExit.WaitError != "" || term.Diagnostic == "" {
		t.Fatal("missing original wait status or interrupted-output diagnostic")
	}
	proof := term.WallTime
	if !proof.Expired || !proof.ChildrenReaped || proof.Failure != "" || proof.Anchor == nil || proof.EndBoottimeNS == nil || *proof.EndBoottimeNS < proof.Anchor.DeadlineBoottimeNS || proof.Binding.Policy.LimitMilliseconds != limit {
		t.Fatal("incomplete original timer or sole-wait evidence")
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/deadline.json", obs)
}

// TestNativePublicExecutorCrossBootBefore publishes one live OCI Attempt to its original
// guest-owned actor, ready for an authenticated host reboot after this test returns.
func TestNativePublicExecutorCrossBootBefore(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "crossboot-before" {
		t.Skip("dedicated public Executor cross-boot guest disabled")
	}
	runNativePublicExecutor(t, nil, "crossboot-before")
}

// waitPublicCrossBootActor asks the fixed guest supervisor to launch exactly one actor,
// then authenticates that peer without taking ownership of its process or Wait.
func waitPublicCrossBootActor(t *testing.T, ctx context.Context, config slim.StorageActorConfig, digest string) (slim.StorageActorConfig, string, *slim.StorageActorClient) {
	t.Helper()
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/crossboot-actor-request.json", map[string]string{"configuration_sha256": digest})
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("supervised actor handshake", ctx.Err())
		case <-tick.C:
			if _, err := os.Lstat(filepath.Join(config.ControllerRoot, "actor.sock")); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				t.Fatal(err)
			}
			client, err := slim.OpenStorageActorClient(ctx, config.ControllerRoot)
			if err != nil {
				t.Fatal("authenticate guest-owned actor", err)
			}
			if err := client.VerifyConfiguration(ctx, digest); err != nil {
				t.Fatal(err)
			}
			return config, digest, client
		}
	}
}
