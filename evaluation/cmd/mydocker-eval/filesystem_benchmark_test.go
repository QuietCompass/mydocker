package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/evaluation/fsbench"
)

type filesystemFakeClient struct {
	storage            v1.StorageInfoResponse
	fixture            fsbench.FixtureIdentity
	events             []v1.Event
	calls              []string
	containers         []v1.CreateContainerRequest
	sandboxes          []string
	currentSandbox     string
	currentContainer   v1.Container
	workloadResult     fsbench.WorkloadResult
	failCreateResponse bool
	failStart          bool
	failedStartEvent   bool
	failDeleteSandbox  bool
	omitStage          string
}

// StorageInfo returns the path-free fake storage provenance used by the public-only runner test.
func (fake *filesystemFakeClient) StorageInfo(context.Context) (v1.StorageInfoResponse, error) {
	fake.calls = append(fake.calls, "storage.info")
	return fake.storage.Clone(), nil
}

// EnsureImage returns descriptors bound to the verified fixture without host-path access.
func (fake *filesystemFakeClient) EnsureImage(context.Context, string) (v1.ImageResponse, error) {
	fake.calls = append(fake.calls, "image.ensure")
	diffIDs := []string{fake.fixture.DiffID}
	return v1.ImageResponse{Image: v1.Image{
		Digest:   fake.fixture.ManifestDigest,
		Manifest: v1.ImageDescriptor{Digest: fake.fixture.ManifestDigest},
		Config:   v1.ImageDescriptor{Digest: fake.fixture.ConfigDigest},
		Layers:   []v1.ImageDescriptor{{Digest: fake.fixture.LayerDigest}}, DiffIDs: diffIDs,
	}}, nil
}

// CreateSandbox records one public mutation and publishes its terminal fake event.
func (fake *filesystemFakeClient) CreateSandbox(_ context.Context, operationID string, request v1.CreateSandboxRequest) (v1.SandboxResponse, error) {
	fake.calls = append(fake.calls, "sandbox.create")
	fake.currentSandbox = request.SandboxID
	fake.sandboxes = append(fake.sandboxes, request.SandboxID)
	operation := fake.completeOperation(operationID, "create", "sandbox", request.SandboxID, nil)
	return v1.SandboxResponse{Sandbox: v1.Sandbox{ID: request.SandboxID, Status: v1.SandboxStatus{Phase: "ready"}}, Operation: &operation}, nil
}

// StopSandbox records cleanup through the public stop boundary.
func (fake *filesystemFakeClient) StopSandbox(_ context.Context, operationID, sandboxID string) (v1.SandboxResponse, error) {
	fake.calls = append(fake.calls, "sandbox.stop")
	operation := fake.completeOperation(operationID, "stop", "sandbox", sandboxID, nil)
	return v1.SandboxResponse{Sandbox: v1.Sandbox{ID: sandboxID, Status: v1.SandboxStatus{Phase: "stopped"}}, Operation: &operation}, nil
}

// DeleteSandbox records cleanup through the public delete boundary.
func (fake *filesystemFakeClient) DeleteSandbox(_ context.Context, operationID, sandboxID string) (v1.OperationResponse, error) {
	fake.calls = append(fake.calls, "sandbox.delete")
	if fake.failDeleteSandbox {
		fake.appendEvent(v1.Event{
			OperationID: operationID, Type: "delete", Target: v1.ResourceRef{Kind: "sandbox", ID: sandboxID},
			Resources: []v1.ResourceRef{{Kind: "sandbox", ID: sandboxID}}, Stage: "complete", Result: "failed", Reason: "internal",
		})
		return v1.OperationResponse{}, v1.NewError(v1.CodeUnavailable, "sandbox.delete", "injected failure")
	}
	return v1.OperationResponse{Operation: fake.completeOperation(operationID, "delete", "sandbox", sandboxID, nil)}, nil
}

// CreateContainer publishes the exact three M4B provider stages and one terminal event.
func (fake *filesystemFakeClient) CreateContainer(_ context.Context, operationID, sandboxID string, request v1.CreateContainerRequest) (v1.ContainerResponse, error) {
	fake.calls = append(fake.calls, "container.create")
	fake.containers = append(fake.containers, request)
	fake.currentContainer = v1.Container{
		ID: request.ContainerID, SandboxID: sandboxID, AttemptID: request.AttemptID,
		Spec:   v1.ContainerSpec{Process: request.Process, ImageDigest: request.ImageDigest},
		Status: v1.ContainerStatus{Phase: "created"},
	}
	resources := []v1.ResourceRef{{Kind: "container", ID: request.ContainerID}, {Kind: "attempt", ID: request.AttemptID}}
	for _, stage := range imageLifecycleEventStages {
		if fake.omitStage == stage {
			continue
		}
		duration := int64(time.Millisecond)
		fake.appendEvent(v1.Event{
			OperationID: operationID, Type: "create", Target: resources[0], Resources: resources,
			Stage: stage, Result: "pending", Reason: "none", DurationNanoseconds: &duration,
		})
	}
	operation := fake.completeOperation(operationID, "create", "container", request.ContainerID, resources)
	if fake.failCreateResponse {
		return v1.ContainerResponse{}, v1.NewError(v1.CodeUnavailable, "container.create", "injected response loss")
	}
	return v1.ContainerResponse{Container: fake.currentContainer, Operation: &operation}, nil
}

// StartContainer either exposes an injected response failure or starts the fake workload.
func (fake *filesystemFakeClient) StartContainer(_ context.Context, operationID, containerID string) (v1.ContainerResponse, error) {
	fake.calls = append(fake.calls, "container.start")
	if fake.failStart {
		if fake.failedStartEvent {
			fake.appendEvent(v1.Event{
				OperationID: operationID, Type: "start", Target: v1.ResourceRef{Kind: "container", ID: containerID},
				Resources: []v1.ResourceRef{{Kind: "container", ID: containerID}}, Stage: "complete", Result: "failed", Reason: "internal",
			})
		}
		return v1.ContainerResponse{}, v1.NewError(v1.CodeUnavailable, "container.start", "injected failure")
	}
	operation := fake.completeOperation(operationID, "start", "container", containerID, nil)
	fake.currentContainer.Status.Phase = "running"
	return v1.ContainerResponse{Container: fake.currentContainer, Operation: &operation}, nil
}

// GetContainer naturally transitions the fake Running workload to Stopped without Kill.
func (fake *filesystemFakeClient) GetContainer(context.Context, string) (v1.ContainerResponse, error) {
	fake.calls = append(fake.calls, "container.get")
	if fake.currentContainer.Status.Phase == "running" {
		started := time.Unix(1, 0).UTC()
		finished := started.Add(time.Millisecond)
		duration := int64(time.Millisecond)
		exitCode := int32(0)
		fake.currentContainer.Status.Phase = "stopped"
		fake.currentContainer.Status.Outcome = v1.Outcome{
			Presence: "captured", ExitCode: &exitCode, OOM: "false", StartedAt: &started,
			FinishedAt: &finished, RunningDurationNanoseconds: &duration,
		}
	}
	return v1.ContainerResponse{Container: fake.currentContainer}, nil
}

// GetContainerFilesystemUsage returns phase-bound public writable-upper evidence.
func (fake *filesystemFakeClient) GetContainerFilesystemUsage(_ context.Context, containerID, attemptID string) (v1.ContainerFilesystemUsageResponse, error) {
	fake.calls = append(fake.calls, "container.filesystem-usage")
	return v1.ContainerFilesystemUsageResponse{
		ContainerID: containerID, AttemptID: attemptID, ImageDigest: fake.fixture.ManifestDigest,
		FilesystemInstanceID: "sha256:" + strings.Repeat("f", 64), ContainerPhase: fake.currentContainer.Status.Phase,
		Usage: v1.ContainerFilesystemUsage{
			Method: v1.FilesystemUsageMethodUniqueInodeLstatV1, Scope: v1.FilesystemUsageScopeOverlayWritableUpper,
			ApparentBytes: 32, AllocatedBytes: 4096, Inodes: 2,
		},
		MountProfile: v1.ContainerFilesystemMountProfile{
			Filesystem: v1.FilesystemMountProfileOverlay, ReadbackVerified: true, LowerdirCount: 1,
			OptionNames: []string{"lowerdir", "upperdir", "workdir"},
		},
	}, nil
}

// Logs returns one canonical stdout frame and no stderr frame.
func (fake *filesystemFakeClient) Logs(_ context.Context, containerID, attemptID string, _ v1.LogCursor, _ int) (v1.LogListResponse, error) {
	fake.calls = append(fake.calls, "container.logs")
	payload, err := json.Marshal(fake.workloadResult)
	if err != nil {
		return v1.LogListResponse{}, err
	}
	payload = append(payload, '\n')
	digest := sha256.Sum256(payload)
	cursor, err := v1.NewLogCursor(containerID, attemptID, 1)
	if err != nil {
		return v1.LogListResponse{}, err
	}
	return v1.LogListResponse{Frames: []v1.LogFrame{{
		ContainerID: containerID, AttemptID: attemptID, Stream: "stdout", Cursor: 1, Sequence: 1,
		Payload: payload, PayloadSHA256: hex.EncodeToString(digest[:]),
	}}, NextCursor: cursor}, nil
}

// KillContainer records failure-only recovery and never acts as normal completion.
func (fake *filesystemFakeClient) KillContainer(_ context.Context, operationID, containerID string, _ v1.TerminationPolicy) (v1.ContainerResponse, error) {
	fake.calls = append(fake.calls, "container.kill")
	operation := fake.completeOperation(operationID, "kill", "container", containerID, nil)
	fake.currentContainer.Status.Phase = "stopped"
	return v1.ContainerResponse{Container: fake.currentContainer, Operation: &operation}, nil
}

// DeleteContainer records verified teardown through the public delete boundary.
func (fake *filesystemFakeClient) DeleteContainer(_ context.Context, operationID, containerID string) (v1.OperationResponse, error) {
	fake.calls = append(fake.calls, "container.delete")
	return v1.OperationResponse{Operation: fake.completeOperation(operationID, "delete", "container", containerID, nil)}, nil
}

// Events returns the ordered fake daemon stream after the supplied public token.
func (fake *filesystemFakeClient) Events(_ context.Context, after v1.ResumeToken, _ int) (v1.EventListResponse, error) {
	fake.calls = append(fake.calls, "events")
	sequence, err := v1.ParseResumeToken(after)
	if err != nil {
		return v1.EventListResponse{}, err
	}
	var events []v1.Event
	for _, event := range fake.events {
		if event.Sequence > sequence {
			events = append(events, event)
		}
	}
	next := v1.ResumeToken("")
	if len(fake.events) > 0 {
		next = v1.NewResumeToken(fake.events[len(fake.events)-1].Sequence)
	}
	return v1.EventListResponse{Events: events, NextResumeToken: next}, nil
}

// completeOperation creates one schema-valid operation and its matching terminal event.
func (fake *filesystemFakeClient) completeOperation(operationID, operationType, targetKind, targetID string, resources []v1.ResourceRef) v1.Operation {
	target := v1.ResourceRef{Kind: targetKind, ID: targetID}
	if len(resources) == 0 {
		resources = []v1.ResourceRef{target}
	}
	fake.appendEvent(v1.Event{
		OperationID: operationID, Type: operationType, Target: target, Resources: resources,
		Stage: "complete", Result: "succeeded", Reason: "none",
	})
	return v1.Operation{
		ID: operationID, Type: operationType, Target: target,
		Fingerprint: v1.RequestFingerprint{Version: 1, SHA256: strings.Repeat("a", 64)},
		State:       "succeeded", Stage: "complete", Result: "succeeded", Reason: "none",
	}
}

// appendEvent assigns deterministic sequence/time facts before publishing one fake event.
func (fake *filesystemFakeClient) appendEvent(event v1.Event) {
	event.Sequence = uint64(len(fake.events) + 1)
	event.OccurredAt = time.Unix(1700000000, int64(event.Sequence)).UTC()
	fake.events = append(fake.events, event)
}

// filesystemTestFixture builds a real deterministic fixture from the current test executable and returns its private roots.
func filesystemTestFixture(t *testing.T) (string, string, fsbench.FixtureIdentity, v1.ManagedStorageLocationIdentity) {
	t.Helper()
	parent := filepath.Join(t.TempDir(), "owned-parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatalf("Mkdir(owned parent): %v", err)
	}
	executable, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatalf("ReadFile(test executable): %v", err)
	}
	fixturePath := filepath.Join(parent, "private-fixture")
	identity, err := fsbench.PrepareFixture(fixturePath, executable, runtime.GOARCH)
	if err != nil {
		t.Fatalf("PrepareFixture(): %v", err)
	}
	storage, err := fsbench.InspectStorage(filepath.Join(fixturePath, fsbench.RootFSDirectoryName))
	if err != nil {
		t.Fatalf("InspectStorage(): %v", err)
	}
	return fixturePath, filepath.Join(parent, "private-scratch"), identity, storage
}

// filesystemTestScenario constructs one valid closed overlay scenario and result contract.
func filesystemTestScenario(identity fsbench.FixtureIdentity, classification string) (scenario, fsbench.WorkloadResult) {
	spec := fsbench.WorkloadSpec{SchemaVersion: fsbench.WorkloadSpecSchemaVersion, Kind: fsbench.WorkloadNoop, SyncPolicy: fsbench.SyncNone}
	digest, _ := spec.DigestSHA256()
	result := fsbench.WorkloadResult{
		SchemaVersion: fsbench.WorkloadResultSchemaVersion, Kind: fsbench.WorkloadNoop, SpecDigest: digest,
		SelfBinarySHA256: identity.BinaryDigest, SyncPolicy: fsbench.SyncNone,
		ChecksumSHA256: "sha256:" + strings.Repeat("0", 64), DurationNS: 1,
	}
	warmups := 0
	pageCache := filesystemPageCacheCold
	warmup := filesystemWarmupNone
	if classification == "warm" {
		warmups, pageCache, warmup = 1, filesystemPageCacheWarm, filesystemWarmupOne
	}
	sandbox := &v1.SandboxSpec{Network: v1.NetworkIntent{Mode: "loopback"}, Resources: v1.Resources{}}
	return scenario{
		SchemaVersion: filesystemScenarioVersion, Kind: filesystemBenchmarkKind, Name: "filesystem-overlay", Version: "v1",
		Classification: classification, Samples: 1, WarmupAttempts: warmups, Concurrency: 1,
		Filesystem: &filesystemBenchmarkScenario{
			Arm: filesystemArmOverlay, Fixture: identity, Workload: spec, Sandbox: sandbox,
			Environment: filesystemScenarioEnvironment{ID: "vm-clean", PageCacheDeclaration: pageCache, BackgroundNoise: "none", Warmup: warmup},
		},
	}, result
}

// filesystemTestDaemonInfo returns one valid clean daemon build identity.
func filesystemTestDaemonInfo() v1.InfoResponse {
	clean := false
	return v1.InfoResponse{DaemonBuild: v1.DaemonBuildIdentity{
		Source: v1.DaemonBuildIdentitySource, GoVersion: "go-test", VCSRevision: "revision-one", VCSModified: &clean,
	}}
}

// filesystemTestRawRecords strictly decodes every emitted JSONL line for assertions.
func filesystemTestRawRecords(t *testing.T, payload []byte) []filesystemRawRecord {
	t.Helper()
	lines := bytes.Split(bytes.TrimSpace(payload), []byte{'\n'})
	records := make([]filesystemRawRecord, 0, len(lines))
	for _, line := range lines {
		var record filesystemRawRecord
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&record); err != nil {
			t.Fatalf("Decode(raw-v7): %v\n%s", err, line)
		}
		records = append(records, record)
	}
	return records
}

// assertFilesystemJSONKeys compares one decoded object with an exact sorted
// key inventory, serving as a compact closed-schema golden assertion.
func assertFilesystemJSONKeys(t *testing.T, object map[string]json.RawMessage, want []string) {
	t.Helper()
	got := make([]string, 0, len(object))
	for key := range object {
		got = append(got, key)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("JSON keys = %v, want %v", got, want)
	}
}

// runFilesystemTestNativeWorkload executes the production library workload in
// the copied target so orchestration tests avoid a second Go toolchain build.
func runFilesystemTestNativeWorkload(ctx context.Context, copiedRoot string, spec fsbench.WorkloadSpec) (filesystemNativeExecution, error) {
	select {
	case <-ctx.Done():
		return filesystemNativeExecution{}, ctx.Err()
	default:
	}
	binary, err := os.ReadFile(filepath.Join(copiedRoot, "bin", "mydocker-fs-workload"))
	if err != nil {
		return filesystemNativeExecution{}, err
	}
	digest := sha256.Sum256(binary)
	result, err := fsbench.RunWorkload(spec, filepath.Join(copiedRoot, "benchmark", "work"), "sha256:"+hex.EncodeToString(digest[:]))
	return filesystemNativeExecution{Result: result, NaturalExit: err == nil}, err
}

// TestFilesystemReferenceArmsKeepCopyAndNativeSemanticsSeparate verifies both
// reference arms copy a fresh tree while only native executes the shared workload.
func TestFilesystemReferenceArmsKeepCopyAndNativeSemanticsSeparate(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "owned-parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatalf("Mkdir(parent): %v", err)
	}
	fixturePath := filepath.Join(parent, "fixture")
	identity, err := fsbench.PrepareFixture(fixturePath, []byte("test-fixture-binary"), runtime.GOARCH)
	if err != nil {
		t.Fatalf("PrepareFixture(): %v", err)
	}
	tests := []struct {
		name           string
		arm            string
		spec           fsbench.WorkloadSpec
		wantWorkload   bool
		classification string
	}{
		{name: "byte copy", arm: filesystemArmByteCopy, spec: fsbench.WorkloadSpec{SchemaVersion: 1, Kind: fsbench.WorkloadNoop, SyncPolicy: fsbench.SyncNone}, classification: "cold"},
		{name: "native sequential", arm: filesystemArmNative, spec: fsbench.WorkloadSpec{SchemaVersion: 1, Kind: fsbench.WorkloadSequentialWrite, TotalBytes: 4096, BlockBytes: 512, SyncPolicy: fsbench.SyncData}, wantWorkload: true, classification: "warm"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scratchPath := filepath.Join(parent, "scratch-"+strings.ReplaceAll(test.name, " ", "-"))
			ownership, err := createFilesystemScratch(scratchPath)
			if err != nil {
				t.Fatalf("createFilesystemScratch(): %v", err)
			}
			var output bytes.Buffer
			input := scenario{
				SchemaVersion: filesystemScenarioVersion, Kind: filesystemBenchmarkKind, Name: "filesystem-reference", Version: "v1",
				Classification: test.classification, Samples: 1, Concurrency: 1,
				Filesystem: &filesystemBenchmarkScenario{Arm: test.arm, Fixture: identity, Workload: test.spec},
			}
			runner := &filesystemBenchmarkRunner{
				clock: &fakeClock{now: time.Unix(1, 0)}, ids: (&sequentialIDs{}).Next, encoder: json.NewEncoder(&output),
				experimentID: "experiment-reference", scenario: input, scenarioDigest: strings.Repeat("b", 64),
				fixture: identity, fixturePath: fixturePath, scratchPath: scratchPath, scratch: ownership,
				resourceIDs: make(map[string]struct{}), operationIDs: make(map[string]struct{}),
				expectations: make(map[string]*filesystemOperationExpectation), allEventsComplete: true,
				nativeExecutor: runFilesystemTestNativeWorkload,
			}
			if err := runner.runSample(context.Background(), sampleContext{Classification: test.classification, Index: 0}, true); err != nil {
				t.Fatalf("runSample(): %v", err)
			}
			records := filesystemTestRawRecords(t, output.Bytes())
			if len(records) != 1 || records[0].CopyResult == nil || records[0].BeforeUsage == nil || records[0].AfterUsage == nil || records[0].Cleanup.Complete == false || (records[0].WorkloadResult != nil) != test.wantWorkload {
				t.Fatalf("reference evidence = %#v", records)
			}
			if err := ownership.Remove(); err != nil {
				t.Fatalf("Remove(scratch): %v", err)
			}
		})
	}
}

// TestFilesystemNativeFailurePreservesExitFacts verifies cleanup does not
// relabel a context-forced native process as a natural workload exit.
func TestFilesystemNativeFailurePreservesExitFacts(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "owned-parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatalf("Mkdir(parent): %v", err)
	}
	fixturePath := filepath.Join(parent, "fixture")
	identity, err := fsbench.PrepareFixture(fixturePath, []byte("test-fixture-binary"), runtime.GOARCH)
	if err != nil {
		t.Fatalf("PrepareFixture(): %v", err)
	}
	scratchPath := filepath.Join(parent, "scratch")
	ownership, err := createFilesystemScratch(scratchPath)
	if err != nil {
		t.Fatalf("createFilesystemScratch(): %v", err)
	}
	spec := fsbench.WorkloadSpec{SchemaVersion: 1, Kind: fsbench.WorkloadSequentialWrite, TotalBytes: 4096, BlockBytes: 512, SyncPolicy: fsbench.SyncData}
	input := scenario{
		SchemaVersion: filesystemScenarioVersion, Kind: filesystemBenchmarkKind, Name: "filesystem-native-failure", Version: "v1",
		Classification: "warm", Samples: 1, WarmupAttempts: 1, Concurrency: 1,
		Filesystem: &filesystemBenchmarkScenario{Arm: filesystemArmNative, Fixture: identity, Workload: spec},
	}
	var output bytes.Buffer
	runner := &filesystemBenchmarkRunner{
		clock: &fakeClock{now: time.Unix(1, 0)}, ids: (&sequentialIDs{}).Next, encoder: json.NewEncoder(&output),
		experimentID: "experiment-native-failure", scenario: input, scenarioDigest: strings.Repeat("7", 64),
		fixture: identity, fixturePath: fixturePath, scratchPath: scratchPath, scratch: ownership,
		resourceIDs: make(map[string]struct{}), operationIDs: make(map[string]struct{}), expectations: make(map[string]*filesystemOperationExpectation),
		allEventsComplete: true, allCleanupComplete: true, allNaturalExit: true,
		nativeExecutor: func(context.Context, string, fsbench.WorkloadSpec) (filesystemNativeExecution, error) {
			return filesystemNativeExecution{ForcedTermination: true}, context.DeadlineExceeded
		},
	}
	if err := runner.runSample(context.Background(), sampleContext{Classification: "warmup", Index: 0}, false); err == nil {
		t.Fatal("forced native execution unexpectedly succeeded")
	}
	records := filesystemTestRawRecords(t, output.Bytes())
	if len(records) != 1 || records[0].Cleanup.NaturalExit || !records[0].Cleanup.ForcedTermination || !records[0].Cleanup.Complete || !records[0].EventEvidenceComplete {
		t.Fatalf("native failure cleanup evidence = %#v", records)
	}
	if err := ownership.Remove(); err != nil {
		t.Fatalf("Remove(scratch): %v", err)
	}
}

// TestRunNativeFilesystemWorkloadDistinguishesExitAndForcedKill verifies the
// real CommandContext wait status, not cleanup success, owns exit provenance.
func TestRunNativeFilesystemWorkloadDistinguishesExitAndForcedKill(t *testing.T) {
	spec := fsbench.WorkloadSpec{SchemaVersion: fsbench.WorkloadSpecSchemaVersion, Kind: fsbench.WorkloadNoop, SyncPolicy: fsbench.SyncNone}
	prepare := func(t *testing.T, script string) string {
		t.Helper()
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "bin"), 0o700); err != nil {
			t.Fatalf("MkdirAll(bin): %v", err)
		}
		if err := os.MkdirAll(filepath.Join(root, "benchmark", "work"), 0o700); err != nil {
			t.Fatalf("MkdirAll(work): %v", err)
		}
		if err := os.WriteFile(filepath.Join(root, "bin", "mydocker-fs-workload"), []byte(script), 0o700); err != nil {
			t.Fatalf("WriteFile(workload): %v", err)
		}
		return root
	}

	exited, err := runNativeFilesystemWorkload(context.Background(), prepare(t, "#!/bin/sh\nexit 7\n"), spec)
	if err == nil || !exited.NaturalExit || exited.ForcedTermination {
		t.Fatalf("ordinary nonzero exit facts = %#v, error=%v", exited, err)
	}

	timeoutContext, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	forced, err := runNativeFilesystemWorkload(timeoutContext, prepare(t, "#!/bin/sh\nexec /bin/sleep 30\n"), spec)
	if err == nil || forced.NaturalExit || !forced.ForcedTermination {
		t.Fatalf("context-forced exit facts = %#v, error=%v", forced, err)
	}
}

// TestFilesystemOverlayUsesPublicAPIAndNaturalExit verifies warmup/final IDs,
// usage/log access, stage completeness, and the absence of success-path Kill.
func TestFilesystemOverlayUsesPublicAPIAndNaturalExit(t *testing.T) {
	fixturePath, scratchPath, identity, storage := filesystemTestFixture(t)
	input, result := filesystemTestScenario(identity, "warm")
	storageInfo := v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
		Source: v1.ManagedStorageIdentitySource, ImageRoot: &storage,
		OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: identity.LayoutID, Storage: storage}},
	}}
	fake := &filesystemFakeClient{storage: storageInfo, fixture: identity, workloadResult: result}
	ids := &sequentialIDs{}
	var output bytes.Buffer
	var stderr bytes.Buffer
	options := commandOptions{filesystemFixturePath: fixturePath, filesystemScratchPath: scratchPath, outputPath: "-", experimentID: "experiment-one"}
	status := runFilesystemBenchmark(context.Background(), options, input, strings.Repeat("d", 64), filesystemTestDaemonInfo(), fake, &output, &stderr, ids.Next, &fakeClock{now: time.Unix(10, 0)})
	if status != 0 || stderr.Len() != 0 {
		t.Fatalf("runFilesystemBenchmark() status=%d stderr=%q", status, stderr.String())
	}
	if len(fake.containers) != 2 || fake.containers[0].ContainerID == fake.containers[1].ContainerID || fake.containers[0].AttemptID == fake.containers[1].AttemptID || fake.sandboxes[0] == fake.sandboxes[1] {
		t.Fatalf("warmup/formal identities were not fresh: sandboxes=%v containers=%#v", fake.sandboxes, fake.containers)
	}
	if strings.Contains(strings.Join(fake.calls, ","), "container.kill") {
		t.Fatalf("natural workload used Kill: calls=%v", fake.calls)
	}
	for _, required := range []string{"storage.info", "image.ensure", "container.get", "container.filesystem-usage", "container.logs"} {
		if !strings.Contains(strings.Join(fake.calls, ","), required) {
			t.Fatalf("missing public call %q: %v", required, fake.calls)
		}
	}
	ensureIndex, deleteIndex := -1, -1
	for index, call := range fake.calls {
		if call == "image.ensure" {
			ensureIndex = index
		}
		if call == "sandbox.delete" {
			deleteIndex = index
		}
	}
	if ensureIndex < 0 || deleteIndex < 0 || ensureIndex <= deleteIndex {
		t.Fatalf("content-reading image verification ran before the final sample cleanup: %v", fake.calls)
	}
	records := filesystemTestRawRecords(t, output.Bytes())
	if len(records) != 3 || records[0].RecordType != "filesystem_warmup" || records[0].Formal || records[1].RecordType != "filesystem_sample" || !records[1].Formal || records[2].RecordType != "run_summary" {
		t.Fatalf("raw record sequence = %#v", records)
	}
	for _, sample := range records[:2] {
		if !sample.EventEvidenceComplete || !sample.Cleanup.Complete || !sample.Cleanup.NaturalExit || sample.Cleanup.ForcedTermination {
			t.Fatalf("sample evidence incomplete: %#v", sample)
		}
		foundBoundary := false
		for _, event := range sample.Events {
			foundBoundary = foundBoundary || event.Stage == "snapshot_prepare" && event.SemanticBoundary == filesystemSnapshotBoundary
		}
		if !foundBoundary {
			t.Fatalf("sample omitted corrected snapshot boundary: %#v", sample.Events)
		}
	}
	formalLine := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte{'\n'})[1]
	var golden map[string]json.RawMessage
	if err := json.Unmarshal(formalLine, &golden); err != nil {
		t.Fatalf("Unmarshal(raw-v7 golden): %v", err)
	}
	assertFilesystemJSONKeys(t, golden, []string{
		"schema_version", "record_type", "experiment_id", "scenario", "environment", "classification", "sample_index", "formal", "arm", "fixture", "workload",
		"before_usage", "after_usage", "workload_result", "operations", "events", "event_evidence_complete", "cleanup", "comparison", "success",
	})
	var goldenEnvironment map[string]json.RawMessage
	if err := json.Unmarshal(golden["environment"], &goldenEnvironment); err != nil {
		t.Fatalf("Unmarshal(raw-v7 environment): %v", err)
	}
	assertFilesystemJSONKeys(t, goldenEnvironment, []string{
		"id", "goos", "goarch", "daemon_build", "evaluator_build", "managed_storage", "fixture_storage", "scratch_storage",
		"page_cache_declaration", "concurrency", "background_noise", "warmup", "experiment_started_at",
	})
	for _, forbidden := range []string{fixturePath, scratchPath, filepath.Dir(fixturePath), "/bin/mydocker-fs-workload", "/benchmark/work", "--spec-base64"} {
		if strings.Contains(output.String(), forbidden) {
			t.Fatalf("raw-v7 leaked host path/argv/cwd %q: %s", forbidden, output.String())
		}
	}
}

// TestFilesystemOverlayFailureCleansThroughPublicAPI verifies a failed start
// triggers failure-only termination and complete public teardown evidence.
func TestFilesystemOverlayFailureCleansThroughPublicAPI(t *testing.T) {
	fixturePath, scratchPath, identity, storage := filesystemTestFixture(t)
	input, result := filesystemTestScenario(identity, "cold")
	fake := &filesystemFakeClient{
		storage: v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
			Source: v1.ManagedStorageIdentitySource, ImageRoot: &storage,
			OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: identity.LayoutID, Storage: storage}},
		}}, fixture: identity, workloadResult: result, failStart: true,
	}
	ids := &sequentialIDs{}
	var output bytes.Buffer
	var stderr bytes.Buffer
	options := commandOptions{filesystemFixturePath: fixturePath, filesystemScratchPath: scratchPath, outputPath: "-", experimentID: "experiment-failure"}
	status := runFilesystemBenchmark(context.Background(), options, input, strings.Repeat("e", 64), filesystemTestDaemonInfo(), fake, &output, &stderr, ids.Next, &fakeClock{now: time.Unix(10, 0)})
	if status == 0 || !strings.Contains(strings.Join(fake.calls, ","), "container.kill") || !strings.Contains(strings.Join(fake.calls, ","), "container.delete") || !strings.Contains(strings.Join(fake.calls, ","), "sandbox.delete") {
		t.Fatalf("failed run did not perform bounded cleanup: status=%d calls=%v stderr=%q", status, fake.calls, stderr.String())
	}
	records := filesystemTestRawRecords(t, output.Bytes())
	if len(records) != 2 || records[0].Success || records[0].EventEvidenceComplete || !records[0].Cleanup.ForcedTermination || !records[0].Cleanup.Complete || records[1].Summary == nil || records[1].Summary.LifecycleSuccess {
		t.Fatalf("failure raw evidence = %#v", records)
	}
}

// TestFilesystemErrorResponseStillRequiresAndAcceptsTerminalEvent verifies an
// unavailable mutation response can have failed terminal evidence without API-result equality.
func TestFilesystemErrorResponseStillRequiresAndAcceptsTerminalEvent(t *testing.T) {
	fixturePath, scratchPath, identity, storage := filesystemTestFixture(t)
	input, result := filesystemTestScenario(identity, "cold")
	fake := &filesystemFakeClient{
		storage: v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
			Source: v1.ManagedStorageIdentitySource, ImageRoot: &storage,
			OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: identity.LayoutID, Storage: storage}},
		}}, fixture: identity, workloadResult: result, failStart: true, failedStartEvent: true,
	}
	ids := &sequentialIDs{}
	var output bytes.Buffer
	var stderr bytes.Buffer
	options := commandOptions{filesystemFixturePath: fixturePath, filesystemScratchPath: scratchPath, outputPath: "-", experimentID: "experiment-failed-event"}
	status := runFilesystemBenchmark(context.Background(), options, input, strings.Repeat("a", 64), filesystemTestDaemonInfo(), fake, &output, &stderr, ids.Next, &fakeClock{now: time.Unix(10, 0)})
	if status == 0 {
		t.Fatal("lifecycle failure unexpectedly returned success")
	}
	records := filesystemTestRawRecords(t, output.Bytes())
	if len(records) != 2 || !records[0].EventEvidenceComplete || records[0].Success || records[1].Summary == nil || !records[1].Summary.EventEvidenceComplete {
		t.Fatalf("terminal event was not retained independently of API failure: %#v", records)
	}
	startResult := ""
	for _, operation := range records[0].Operations {
		if operation.Action == "container.start" {
			startResult = operation.APIResult
		}
	}
	if startResult != "response_unavailable" {
		t.Fatalf("failed response evidence = %q", startResult)
	}
}

// TestFilesystemScratchRejectsForeignParentAndReplacement verifies cleanup
// never removes a foreign replacement inode and refuses a non-private parent.
func TestFilesystemScratchRejectsForeignParentAndReplacement(t *testing.T) {
	foreignParent := t.TempDir()
	if err := os.Chmod(foreignParent, 0o755); err != nil {
		t.Fatalf("Chmod(foreign parent): %v", err)
	}
	if _, err := createFilesystemScratch(filepath.Join(foreignParent, "scratch")); err == nil {
		t.Fatal("createFilesystemScratch accepted a non-private parent")
	}
	privateParent := filepath.Join(t.TempDir(), "owned-parent")
	if err := os.Mkdir(privateParent, 0o700); err != nil {
		t.Fatalf("Mkdir(private parent): %v", err)
	}
	path := filepath.Join(privateParent, "scratch")
	ownership, err := createFilesystemScratch(path)
	if err != nil {
		t.Fatalf("createFilesystemScratch(): %v", err)
	}
	original := filepath.Join(privateParent, "moved-original")
	if err := os.Rename(path, original); err != nil {
		t.Fatalf("Rename(original): %v", err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("Mkdir(replacement): %v", err)
	}
	marker := filepath.Join(path, "must-survive")
	if err := os.WriteFile(marker, []byte("foreign"), 0o600); err != nil {
		t.Fatalf("WriteFile(marker): %v", err)
	}
	if err := ownership.ValidateCurrent(); err == nil {
		t.Fatal("ValidateCurrent accepted a replacement scratch inode")
	}
	if err := ownership.Remove(); err == nil {
		t.Fatal("Remove accepted a replacement scratch inode")
	}
	if payload, err := os.ReadFile(marker); err != nil || string(payload) != "foreign" {
		t.Fatalf("replacement was removed or changed: payload=%q err=%v", payload, err)
	}
}

// TestFilesystemOutputRejectsSymlinkParentBeforeLifecycle verifies raw output
// creation cannot traverse a parent presented or replaced through a symlink.
func TestFilesystemOutputRejectsSymlinkParentBeforeLifecycle(t *testing.T) {
	fixturePath, scratchPath, identity, storage := filesystemTestFixture(t)
	input, result := filesystemTestScenario(identity, "cold")
	fake := &filesystemFakeClient{
		storage: v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
			Source: v1.ManagedStorageIdentitySource, ImageRoot: &storage,
			OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: identity.LayoutID, Storage: storage}},
		}}, fixture: identity, workloadResult: result,
	}
	outputRoot := filepath.Join(t.TempDir(), "actual-output")
	if err := os.Mkdir(outputRoot, 0o700); err != nil {
		t.Fatalf("Mkdir(output root): %v", err)
	}
	outputAlias := filepath.Join(filepath.Dir(outputRoot), "output-alias")
	if err := os.Symlink(outputRoot, outputAlias); err != nil {
		t.Fatalf("Symlink(output root): %v", err)
	}
	outputPath := filepath.Join(outputAlias, "raw-v7.jsonl")
	options := commandOptions{
		filesystemFixturePath: fixturePath, filesystemScratchPath: scratchPath,
		outputPath: outputPath, experimentID: "experiment-output-symlink",
	}
	if err := validateFilesystemCLIOptions(input, options); err != nil {
		t.Fatalf("preflight overlap validation unexpectedly rejected separate output: %v", err)
	}
	var stderr bytes.Buffer
	status := runFilesystemBenchmark(context.Background(), options, input, strings.Repeat("6", 64), filesystemTestDaemonInfo(), fake, io.Discard, &stderr, (&sequentialIDs{}).Next, &fakeClock{now: time.Unix(10, 0)})
	if status == 0 {
		t.Fatal("filesystem benchmark created raw output through a symlink parent")
	}
	if _, err := os.Lstat(filepath.Join(outputRoot, "raw-v7.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("raw output appeared beneath symlink target: %v", err)
	}
	if strings.Contains(strings.Join(fake.calls, ","), "sandbox.create") {
		t.Fatalf("lifecycle began after unsafe output rejection: calls=%v", fake.calls)
	}
}

// TestFilesystemReferenceCleanupChecksPublishedAndStagingTrees verifies every
// copy error path removes a possible target and refuses to claim hidden staging cleanup.
func TestFilesystemReferenceCleanupChecksPublishedAndStagingTrees(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "owned-parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatalf("Mkdir(parent): %v", err)
	}
	scratchPath := filepath.Join(parent, "scratch")
	ownership, err := createFilesystemScratch(scratchPath)
	if err != nil {
		t.Fatalf("createFilesystemScratch(): %v", err)
	}
	runner := filesystemBenchmarkRunner{scratchPath: scratchPath, scratch: ownership}
	target := filepath.Join(scratchPath, "sample-cold-000000")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("Mkdir(target): %v", err)
	}
	if err := os.Mkdir(filepath.Join(scratchPath, ".sample.fsbench-copy-leftover"), 0o700); err != nil {
		t.Fatalf("Mkdir(staging): %v", err)
	}
	var record filesystemRawRecord
	if err := runner.cleanupReferenceTarget(target, &record); err == nil || record.Cleanup.Complete {
		t.Fatalf("cleanup claimed success with staging residue: cleanup=%#v err=%v", record.Cleanup, err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published target was not actually removed: %v", err)
	}
	if err := ownership.Remove(); err != nil {
		t.Fatalf("Remove(scratch): %v", err)
	}
}

// TestFilesystemScenarioStrictSchemaAndMatrix verifies unknown fields and
// invalid arm/classification combinations fail before API or output work.
func TestFilesystemScenarioStrictSchemaAndMatrix(t *testing.T) {
	identity := fsbench.FixtureIdentity{
		SchemaVersion: fsbench.FixtureSchemaVersion, Version: fsbench.FixtureVersion, Kind: "filesystem_fixture",
		LayoutID: fsbench.FixtureLayoutID, Reference: fsbench.FixtureReference,
		SourceTree:   fsbench.Digest{Method: fsbench.TreeDigestMethod, SHA256: "sha256:" + strings.Repeat("1", 64)},
		BinaryDigest: "sha256:" + strings.Repeat("2", 64), ConfigDigest: "sha256:" + strings.Repeat("3", 64),
		LayerDigest: "sha256:" + strings.Repeat("4", 64), DiffID: "sha256:" + strings.Repeat("4", 64), ManifestDigest: "sha256:" + strings.Repeat("5", 64),
	}
	input, _ := filesystemTestScenario(identity, "cold")
	payload, err := marshalScenarioDocument(input)
	if err != nil {
		t.Fatalf("marshalScenarioDocument(): %v", err)
	}
	payload = bytes.Replace(payload, []byte(`"arm":"overlay"`), []byte(`"arm":"overlay","fixture_path":"/secret"`), 1)
	if _, err := loadScenario("-", bytes.NewReader(payload)); err == nil {
		t.Fatal("loadScenario accepted a path-bearing unknown field")
	}
	input.Filesystem.Arm = filesystemArmNative
	input.Filesystem.Sandbox = nil
	if err := input.Validate(); err == nil {
		t.Fatal("Validate accepted a cold native_reference arm")
	}
}

// TestFilesystemBaselineGateAllowsOnlyReadModeDifference verifies every VFS
// and superblock option except per-mount ro/rw participates in eligibility.
func TestFilesystemBaselineGateAllowsOnlyReadModeDifference(t *testing.T) {
	clean := false
	revision := strings.Repeat("a", 40)
	device := v1.ManagedStorageDeviceIdentity{Major: 8, Minor: 1, Model: "disk", ModelSource: v1.ManagedStorageModelSourceSysfs}
	superOptions := "sha256:" + strings.Repeat("1", 64)
	imageRoot := v1.ManagedStorageLocationIdentity{Filesystem: "ext4", MountOptions: []string{"relatime", "rw"}, SuperOptionsSHA256: superOptions, Device: device}
	fixtureStorage := v1.ManagedStorageLocationIdentity{Filesystem: "ext4", MountOptions: []string{"relatime", "ro"}, SuperOptionsSHA256: superOptions, Device: device}
	environment := filesystemRecordedEnvironment{
		ID: "vm-clean", DaemonBuild: filesystemDaemonBuildEvidence{Source: v1.DaemonBuildIdentitySource, VCSRevision: revision, VCSModified: &clean},
		EvaluatorBuild: filesystemEvaluatorBuildEvidence{VCSRevision: revision, VCSModified: "false"},
		ManagedStorage: v1.ManagedStorageIdentity{Source: v1.ManagedStorageIdentitySource, ImageRoot: &imageRoot, OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: fsbench.FixtureLayoutID, Storage: fixtureStorage}}},
		FixtureStorage: fixtureStorage, ScratchStorage: v1.ManagedStorageLocationIdentity{Filesystem: "ext4", MountOptions: []string{"relatime", "rw"}, SuperOptionsSHA256: superOptions, Device: device},
	}
	fixture := fsbench.FixtureIdentity{LayoutID: fsbench.FixtureLayoutID}
	if reasons := filesystemEnvironmentIneligibilityReasons(environment, fixture); len(reasons) != 0 {
		t.Fatalf("clean same-device environment reasons = %v", reasons)
	}
	environment.ScratchStorage.MountOptions = []string{"rw", "sync"}
	if reasons := filesystemEnvironmentIneligibilityReasons(environment, fixture); !reflect.DeepEqual(reasons, []string{"scratch_image_root_storage_mismatch"}) {
		t.Fatalf("VFS option mismatch reasons = %v", reasons)
	}
	environment.ScratchStorage.MountOptions = []string{"relatime", "rw"}
	environment.ScratchStorage.SuperOptionsSHA256 = "sha256:" + strings.Repeat("2", 64)
	if reasons := filesystemEnvironmentIneligibilityReasons(environment, fixture); !reflect.DeepEqual(reasons, []string{"scratch_image_root_storage_mismatch"}) {
		t.Fatalf("super option mismatch reasons = %v", reasons)
	}
	environment.ScratchStorage.SuperOptionsSHA256 = superOptions
	environment.ScratchStorage.Device.Minor++
	if reasons := filesystemEnvironmentIneligibilityReasons(environment, fixture); !reflect.DeepEqual(reasons, []string{"scratch_image_root_storage_mismatch"}) {
		t.Fatalf("device mismatch reasons = %v", reasons)
	}
}

// TestFilesystemMissingStageDisqualifiesEvidence verifies a successful API
// create cannot qualify when one provider-boundary event is absent.
func TestFilesystemMissingStageDisqualifiesEvidence(t *testing.T) {
	fixturePath, scratchPath, identity, storage := filesystemTestFixture(t)
	input, result := filesystemTestScenario(identity, "cold")
	fake := &filesystemFakeClient{
		storage: v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
			Source: v1.ManagedStorageIdentitySource, ImageRoot: &storage,
			OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: identity.LayoutID, Storage: storage}},
		}}, fixture: identity, workloadResult: result, omitStage: "overlay_mount",
	}
	ids := &sequentialIDs{}
	var output bytes.Buffer
	var stderr bytes.Buffer
	options := commandOptions{filesystemFixturePath: fixturePath, filesystemScratchPath: scratchPath, outputPath: "-", experimentID: "experiment-events"}
	status := runFilesystemBenchmark(context.Background(), options, input, strings.Repeat("f", 64), filesystemTestDaemonInfo(), fake, &output, &stderr, ids.Next, &fakeClock{now: time.Unix(10, 0)})
	if status == 0 {
		t.Fatal("runFilesystemBenchmark accepted incomplete provider-stage evidence")
	}
	records := filesystemTestRawRecords(t, output.Bytes())
	if records[0].EventEvidenceComplete || records[0].Comparison.Eligible || records[1].Summary.EventEvidenceComplete || !records[1].Summary.LifecycleSuccess {
		t.Fatalf("missing stage qualified raw evidence: %#v", records)
	}
}

// TestFilesystemLostCreateResponseStillRequiresSuccessfulStages verifies a
// terminal success cannot bypass M4B stage completeness through response loss.
func TestFilesystemLostCreateResponseStillRequiresSuccessfulStages(t *testing.T) {
	fixturePath, scratchPath, identity, storage := filesystemTestFixture(t)
	input, result := filesystemTestScenario(identity, "cold")
	fake := &filesystemFakeClient{
		storage: v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
			Source: v1.ManagedStorageIdentitySource, ImageRoot: &storage,
			OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: identity.LayoutID, Storage: storage}},
		}}, fixture: identity, workloadResult: result, failCreateResponse: true, omitStage: "overlay_mount",
	}
	var output, stderr bytes.Buffer
	options := commandOptions{filesystemFixturePath: fixturePath, filesystemScratchPath: scratchPath, outputPath: "-", experimentID: "experiment-lost-create"}
	status := runFilesystemBenchmark(context.Background(), options, input, strings.Repeat("9", 64), filesystemTestDaemonInfo(), fake, &output, &stderr, (&sequentialIDs{}).Next, &fakeClock{now: time.Unix(10, 0)})
	if status == 0 {
		t.Fatal("response-lost successful create accepted incomplete stage evidence")
	}
	records := filesystemTestRawRecords(t, output.Bytes())
	if len(records) != 2 || records[0].EventEvidenceComplete || records[1].Summary == nil || records[1].Summary.EventEvidenceComplete {
		t.Fatalf("response-loss stage evidence = %#v", records)
	}
}

// TestFilesystemSummaryAggregatesSampleCleanup verifies successful lifecycle
// work cannot hide a failed daemon teardown behind successful scratch removal.
func TestFilesystemSummaryAggregatesSampleCleanup(t *testing.T) {
	fixturePath, scratchPath, identity, storage := filesystemTestFixture(t)
	input, result := filesystemTestScenario(identity, "cold")
	fake := &filesystemFakeClient{
		storage: v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
			Source: v1.ManagedStorageIdentitySource, ImageRoot: &storage,
			OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: identity.LayoutID, Storage: storage}},
		}}, fixture: identity, workloadResult: result, failDeleteSandbox: true,
	}
	var output, stderr bytes.Buffer
	options := commandOptions{filesystemFixturePath: fixturePath, filesystemScratchPath: scratchPath, outputPath: "-", experimentID: "experiment-cleanup"}
	status := runFilesystemBenchmark(context.Background(), options, input, strings.Repeat("8", 64), filesystemTestDaemonInfo(), fake, &output, &stderr, (&sequentialIDs{}).Next, &fakeClock{now: time.Unix(10, 0)})
	if status == 0 {
		t.Fatal("failed daemon cleanup returned success")
	}
	records := filesystemTestRawRecords(t, output.Bytes())
	if len(records) != 2 || records[0].Cleanup.Complete || records[1].Summary == nil || records[1].Summary.CleanupComplete || !records[1].Summary.LifecycleSuccess {
		t.Fatalf("cleanup summary = %#v", records)
	}
}

// TestFilesystemCLIFlagsDoNotAlterLegacy verifies new private paths are both
// required for schema-v4 and rejected for all legacy schemas.
func TestFilesystemCLIFlagsDoNotAlterLegacy(t *testing.T) {
	legacy := validScenario("cold", 1)
	if err := validateFilesystemCLIOptions(legacy, commandOptions{}); err != nil {
		t.Fatalf("legacy options changed without filesystem flags: %v", err)
	}
	if err := validateFilesystemCLIOptions(legacy, commandOptions{filesystemFixturePath: "/private/fixture"}); err == nil {
		t.Fatal("legacy schema accepted filesystem-only CLI input")
	}
	input := scenario{SchemaVersion: filesystemScenarioVersion}
	if err := validateFilesystemCLIOptions(input, commandOptions{}); err == nil {
		t.Fatal("schema-v4 accepted missing private roots")
	}
	privateParent := filepath.Join(t.TempDir(), "owned-parent")
	if err := os.Mkdir(privateParent, 0o700); err != nil {
		t.Fatalf("Mkdir(private parent): %v", err)
	}
	fixturePath := filepath.Join(privateParent, "fixture")
	if err := os.Mkdir(fixturePath, 0o700); err != nil {
		t.Fatalf("Mkdir(fixture): %v", err)
	}
	scratchPath := filepath.Join(privateParent, "scratch")
	if err := validateFilesystemCLIOptions(input, commandOptions{
		filesystemFixturePath: fixturePath, filesystemScratchPath: scratchPath,
		outputPath: filepath.Join(scratchPath, "raw-v7.jsonl"),
	}); err == nil {
		t.Fatal("schema-v4 accepted raw output inside scratch")
	}
}

// TestFilesystemScenarioTemplatesFormTheRequiredMatrix verifies every shipped
// template strict-decodes and the ten arm/classification/workload cells are complete.
func TestFilesystemScenarioTemplatesFormTheRequiredMatrix(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "scenarios", "filesystem-*.template.json"))
	if err != nil {
		t.Fatalf("Glob(filesystem templates): %v", err)
	}
	want := map[string]bool{
		"byte_copy_reference/cold/noop": true, "byte_copy_reference/warm/noop": true,
		"overlay/cold/noop": true, "overlay/warm/noop": true,
		"native_reference/warm/sequential_write": true, "overlay/warm/sequential_write": true,
		"native_reference/warm/random_write": true, "overlay/warm/random_write": true,
		"native_reference/warm/metadata": true, "overlay/warm/metadata": true,
	}
	seen := make(map[string]bool)
	for _, path := range paths {
		input, err := loadScenario(path, strings.NewReader(""))
		if err != nil {
			t.Fatalf("loadScenario(%s): %v", filepath.Base(path), err)
		}
		if err := input.Validate(); err != nil {
			t.Fatalf("Validate(%s): %v", filepath.Base(path), err)
		}
		key := input.Filesystem.Arm + "/" + input.Classification + "/" + input.Filesystem.Workload.Kind
		if !want[key] || seen[key] {
			t.Fatalf("unexpected or duplicate template cell %q", key)
		}
		seen[key] = true
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("template matrix = %v, want %v", seen, want)
	}
}

var _ filesystemPublicClient = (*filesystemFakeClient)(nil)
