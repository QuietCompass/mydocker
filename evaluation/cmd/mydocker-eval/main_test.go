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
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/pkg/client"
)

type fakeClock struct {
	now time.Time
}

type stepClock struct {
	now  time.Time
	step time.Duration
}

type fakeEvaluationClient struct {
	calls                  []string
	info                   v1.InfoResponse
	infoErr                error
	storageInfo            v1.StorageInfoResponse
	storageInfoErr         error
	events                 []v1.Event
	failPhase              string
	failures               map[string]v1.ErrorCode
	omitEventDuration      bool
	emitPending            bool
	omitCompletePhase      string
	nonSuccessComplete     string
	duplicateComplete      string
	omitImageStage         string
	omitImageDuration      string
	omitImageInventory     bool
	imageAPIResult         string
	mutateImageEvent       func(string, *v1.Event)
	omitFilesystemStage    string
	omitFilesystemDuration string
	mutateFilesystemEvent  func(string, *v1.Event)
	omitNetworkStage       string
	omitNetworkDuration    string
	mutateNetworkEvent     func(string, *v1.Event)
	imageImportCalls       int
	operationResults       map[string]string
	sandboxRequests        []v1.CreateSandboxRequest
	containerRequests      []v1.CreateContainerRequest
}

// Info records the evaluator's mandatory preflight read and returns an immutable fake daemon identity.
func (fake *fakeEvaluationClient) Info(context.Context) (v1.InfoResponse, error) {
	fake.calls = append(fake.calls, "info")
	if fake.infoErr != nil {
		return v1.InfoResponse{}, fake.infoErr
	}
	if fake.info.DaemonBuild.Source != "" {
		return fake.info, nil
	}
	modified := false
	return v1.InfoResponse{
		DaemonBuild: v1.DaemonBuildIdentity{
			Source: v1.DaemonBuildIdentitySource, GoVersion: "go-test", VCSRevision: "fake-commit", VCSModified: &modified,
		},
	}, nil
}

// StorageInfo records the M4-only provenance preflight and returns immutable fake managed-storage facts.
func (fake *fakeEvaluationClient) StorageInfo(context.Context) (v1.StorageInfoResponse, error) {
	fake.calls = append(fake.calls, "storage.info")
	if fake.storageInfoErr != nil {
		return v1.StorageInfoResponse{}, fake.storageInfoErr
	}
	if fake.storageInfo.ManagedStorage.Source != "" {
		return fake.storageInfo, nil
	}
	return v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
		Source: v1.ManagedStorageIdentitySource, Unavailable: true, UnavailableReason: v1.ManagedStorageUnavailableNotConfigured,
	}}, nil
}

// validManagedStorageInfo returns complete path-free storage facts for baseline-gate tests.
func validManagedStorageInfo(layoutIDs ...string) v1.StorageInfoResponse {
	location := v1.ManagedStorageLocationIdentity{
		Filesystem:         "ext4",
		MountOptions:       []string{"relatime", "rw"},
		SuperOptionsSHA256: "sha256:" + strings.Repeat("0", 64),
		Device: v1.ManagedStorageDeviceIdentity{
			Major: 8, Minor: 1, Model: "QEMU HARDDISK", ModelSource: v1.ManagedStorageModelSourceSysfs,
		},
	}
	var layouts []v1.OCIManagedStorageIdentity
	if len(layoutIDs) > 0 {
		layouts = make([]v1.OCIManagedStorageIdentity, len(layoutIDs))
	}
	for index, layoutID := range layoutIDs {
		layouts[index] = v1.OCIManagedStorageIdentity{LayoutID: layoutID, Storage: location}
	}
	return v1.StorageInfoResponse{
		ManagedStorage: v1.ManagedStorageIdentity{
			Source: v1.ManagedStorageIdentitySource, ImageRoot: &location, OCILayouts: layouts,
		},
	}
}

// ImportImage records one fake public M4A acquisition and emits the three
// bounded daemon phase events before its terminal operation event.
func (fake *fakeEvaluationClient) ImportImage(_ context.Context, operationID string, request v1.ImportImageRequest) (v1.ImageResponse, error) {
	fake.imageImportCalls++
	for _, stage := range []string{"persist_intent", "image_import", "digest_verification", "layer_unpack"} {
		if fake.omitImageStage == stage {
			continue
		}
		var duration *int64
		if fake.omitImageDuration != stage && !fake.omitEventDuration {
			measured := int64(time.Millisecond)
			duration = &measured
		}
		target := v1.ResourceRef{Kind: "image", ID: request.ManifestDigest}
		event := v1.Event{
			Sequence: uint64(len(fake.events) + 1), OperationID: operationID, Type: "import",
			Target: target, Resources: []v1.ResourceRef{target}, Stage: stage, Result: "pending",
			Reason: "none", OccurredAt: time.Unix(1700000000, 0).UTC(), DurationNanoseconds: duration,
		}
		if fake.mutateImageEvent != nil {
			fake.mutateImageEvent(stage, &event)
		}
		fake.events = append(fake.events, event)
	}
	err := fake.complete("image.import", operationID)
	result := fake.operationResults[operationID]
	if fake.imageAPIResult != "" {
		result = fake.imageAPIResult
	}
	response := fakeImageResponse(request.ManifestDigest)
	response.Operation = &v1.Operation{
		ID: operationID, Type: "import", Target: v1.ResourceRef{Kind: "image", ID: request.ManifestDigest},
		Fingerprint: v1.RequestFingerprint{Version: 1, SHA256: strings.Repeat("1", 64)},
		State:       "succeeded", Stage: "complete", Result: result, Reason: "none",
	}
	return response, err
}

// EnsureImage records the read-only local completeness check without creating
// an operation or daemon mutation event.
func (fake *fakeEvaluationClient) EnsureImage(_ context.Context, digest string) (v1.ImageResponse, error) {
	fake.calls = append(fake.calls, "image.ensure")
	if code := fake.failures["image.ensure"]; code != "" {
		return v1.ImageResponse{}, v1.NewError(code, "image.ensure", "injected fake image availability failure")
	}
	response := fakeImageResponse(digest)
	if !fake.omitImageInventory {
		response.Inventory = &v1.ImageInventory{
			ContentLogicalBytes: 190, ContentUniqueBytes: 190,
			UnpackedApparentBytes: 64, UnpackedAllocatedBytes: 4096, UnpackedInodes: 2,
		}
	}
	return response, nil
}

// fakeImageResponse constructs one schema-valid single-layer Linux Image used
// by the evaluator's public ImportImage and EnsureImage fake boundaries.
func fakeImageResponse(digest string) v1.ImageResponse {
	diffID := "sha256:" + strings.Repeat("e", 64)
	return v1.ImageResponse{Image: v1.Image{
		Digest:   digest,
		Manifest: v1.ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: digest, Size: 100},
		Config:   v1.ImageDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: "sha256:" + strings.Repeat("c", 64), Size: 80},
		Layers:   []v1.ImageDescriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: "sha256:" + strings.Repeat("d", 64), Size: 10}},
		DiffIDs:  []string{diffID}, ChainID: diffID, References: []string{"evaluation.example/mydocker:test"},
		OS: "linux", Architecture: "amd64", Availability: "available", CreatedAt: time.Unix(1, 0).UTC(),
	}}
}

type sequentialIDs struct {
	counts map[string]int
}

// Now advances deterministically so duration tests assert clock semantics without millisecond thresholds.
func (clock *fakeClock) Now() time.Time {
	value := clock.now
	clock.now = clock.now.Add(time.Millisecond)
	return value
}

// Now returns the current scripted boundary and advances by a caller-selected
// step, including zero or negative steps used to test invalid clock evidence.
func (clock *stepClock) Now() time.Time {
	value := clock.now
	clock.now = clock.now.Add(clock.step)
	return value
}

// Next returns a stable path-safe identity for each semantic resource prefix.
func (source *sequentialIDs) Next(prefix string) (string, error) {
	if source.counts == nil {
		source.counts = make(map[string]int)
	}
	source.counts[prefix]++
	return fmt.Sprintf("%s-%d", prefix, source.counts[prefix]), nil
}

// CreateSandbox records a fake public API call and emits the ordered M4C
// setup stages only for a bridge-network request.
func (fake *fakeEvaluationClient) CreateSandbox(_ context.Context, operationID string, request v1.CreateSandboxRequest) (v1.SandboxResponse, error) {
	fake.sandboxRequests = append(fake.sandboxRequests, request)
	if request.Spec.Network.Mode == v1.NetworkModeBridge {
		for _, stage := range networkLifecycleEventStages {
			if fake.omitNetworkStage == stage {
				continue
			}
			var duration *int64
			if fake.omitNetworkDuration != stage && !fake.omitEventDuration {
				measured := int64(time.Millisecond)
				duration = &measured
			}
			target := v1.ResourceRef{Kind: "sandbox", ID: request.SandboxID}
			event := v1.Event{
				Sequence: uint64(len(fake.events) + 1), OperationID: operationID, Type: "create",
				Target: target, Resources: []v1.ResourceRef{target}, Stage: stage, Result: "pending",
				Reason: "none", OccurredAt: time.Unix(1700000000, 0).UTC(), DurationNanoseconds: duration,
			}
			if fake.mutateNetworkEvent != nil {
				fake.mutateNetworkEvent(stage, &event)
			}
			fake.events = append(fake.events, event)
		}
	}
	err := fake.complete("sandbox.create", operationID)
	if err != nil {
		return v1.SandboxResponse{}, err
	}
	status := v1.NetworkStatus{}
	if request.Spec.Network.Mode == v1.NetworkModeBridge {
		status = v1.NetworkStatus{
			Mode: v1.NetworkModeBridge, Ready: true,
			Attachments: []v1.NetworkAttachmentStatus{{
				NetworkID: request.Spec.Network.Attachments[0], Address: request.Spec.Network.RequestedAddress,
				Gateway: "198.18.64.1", ControlPortMappings: append([]v1.PortMapping(nil), request.Spec.Network.ControlPortMappings...),
				PreviewPortMappings: append([]v1.PortMapping(nil), request.Spec.Network.PreviewPortMappings...),
				EgressAllowlist:     append([]v1.EgressEndpoint(nil), request.Spec.Network.EgressAllowlist...), Ready: true,
			}},
		}
	}
	result := fake.operationResults[operationID]
	response := v1.SandboxResponse{
		Sandbox: v1.Sandbox{
			ID: request.SandboxID, Spec: request.Spec,
			Status: v1.SandboxStatus{
				Phase: "ready", Generation: 1, ObservedGeneration: 1, Network: status,
				LastObservation: v1.LifecycleObservation{OperationID: operationID, EventSequence: uint64(len(fake.events)), Reason: "none"},
			},
		},
		Operation: &v1.Operation{
			ID: operationID, Type: "create", Target: v1.ResourceRef{Kind: "sandbox", ID: request.SandboxID},
			Fingerprint: v1.RequestFingerprint{Version: 1, SHA256: strings.Repeat("1", 64)},
			State:       "succeeded", Stage: "complete", Result: result, Reason: "none",
		},
	}
	return response, nil
}

// StopSandbox records a fake public API call without changing host namespaces or cgroups.
func (fake *fakeEvaluationClient) StopSandbox(_ context.Context, operationID, sandboxID string) (v1.SandboxResponse, error) {
	err := fake.complete("sandbox.stop", operationID)
	return v1.SandboxResponse{Sandbox: v1.Sandbox{ID: sandboxID}}, err
}

// DeleteSandbox records a fake public API call and returns only its operation projection.
func (fake *fakeEvaluationClient) DeleteSandbox(_ context.Context, operationID, _ string) (v1.OperationResponse, error) {
	err := fake.complete("sandbox.delete", operationID)
	return v1.OperationResponse{Operation: v1.Operation{ID: operationID}}, err
}

// CreateContainer records either public lifecycle source and emits M4B
// filesystem stages only for an image-backed Attempt.
func (fake *fakeEvaluationClient) CreateContainer(_ context.Context, operationID, sandboxID string, request v1.CreateContainerRequest) (v1.ContainerResponse, error) {
	fake.containerRequests = append(fake.containerRequests, request)
	if request.ImageDigest != "" {
		for _, stage := range imageLifecycleEventStages {
			if fake.omitFilesystemStage == stage {
				continue
			}
			var duration *int64
			if fake.omitFilesystemDuration != stage && !fake.omitEventDuration {
				measured := int64(time.Millisecond)
				duration = &measured
			}
			target := v1.ResourceRef{Kind: "container", ID: request.ContainerID}
			event := v1.Event{
				Sequence: uint64(len(fake.events) + 1), OperationID: operationID, Type: "create",
				Target: target, Resources: []v1.ResourceRef{
					{Kind: "sandbox", ID: sandboxID}, target, {Kind: "attempt", ID: request.AttemptID},
				}, Stage: stage, Result: "pending",
				Reason: "none", OccurredAt: time.Unix(1700000000, 0).UTC(), DurationNanoseconds: duration,
			}
			if fake.mutateFilesystemEvent != nil {
				fake.mutateFilesystemEvent(stage, &event)
			}
			fake.events = append(fake.events, event)
		}
	}
	err := fake.complete("container.create", operationID)
	return v1.ContainerResponse{Container: v1.Container{
		ID: request.ContainerID, SandboxID: sandboxID, AttemptID: request.AttemptID,
		Spec:   v1.ContainerSpec{Process: request.Process, ImageDigest: request.ImageDigest, RootFS: request.RootFS},
		Status: v1.ContainerStatus{Phase: "created"},
	}}, err
}

// StartContainer records a fake gate release while spawning no child process.
func (fake *fakeEvaluationClient) StartContainer(_ context.Context, operationID, containerID string) (v1.ContainerResponse, error) {
	err := fake.complete("container.start", operationID)
	return v1.ContainerResponse{Container: v1.Container{ID: containerID, Status: v1.ContainerStatus{Phase: "running"}}}, err
}

// KillContainer records the explicit policy while sending no signal.
func (fake *fakeEvaluationClient) KillContainer(_ context.Context, operationID, containerID string, _ v1.TerminationPolicy) (v1.ContainerResponse, error) {
	err := fake.complete("container.kill", operationID)
	return v1.ContainerResponse{Container: v1.Container{ID: containerID}}, err
}

// DeleteContainer records fake verified teardown without touching mounts or metadata.
func (fake *fakeEvaluationClient) DeleteContainer(_ context.Context, operationID, _ string) (v1.OperationResponse, error) {
	err := fake.complete("container.delete", operationID)
	return v1.OperationResponse{Operation: v1.Operation{ID: operationID}}, err
}

// Events returns the fake daemon stage stream after the supplied opaque sequence as one canonical page.
func (fake *fakeEvaluationClient) Events(_ context.Context, after v1.ResumeToken, _ int) (v1.EventListResponse, error) {
	fake.calls = append(fake.calls, "events")
	sequence, err := v1.ParseResumeToken(after)
	if err != nil {
		return v1.EventListResponse{}, err
	}
	events := make([]v1.Event, 0, len(fake.events))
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

// complete appends deterministic success/failure evidence for one mutation call.
func (fake *fakeEvaluationClient) complete(phase, operationID string) error {
	fake.calls = append(fake.calls, phase)
	parts := strings.Split(phase, ".")
	operationType := parts[len(parts)-1]
	result := "succeeded"
	if phase == "image.import" && fake.imageImportCalls > 1 {
		result = "noop"
	}
	var err error
	failureCode := fake.failures[phase]
	if phase == fake.failPhase && failureCode == "" {
		failureCode = v1.CodeFailedPrecondition
	}
	if failureCode != "" {
		result = "failed"
		err = v1.NewError(failureCode, phase, "injected fake lifecycle failure")
	}
	if fake.nonSuccessComplete == phase {
		result = "failed"
	}
	if fake.operationResults == nil {
		fake.operationResults = make(map[string]string)
	}
	fake.operationResults[operationID] = result
	var duration *int64
	if !fake.omitEventDuration {
		measured := int64(time.Millisecond)
		duration = &measured
	}
	if fake.emitPending {
		fake.events = append(fake.events, v1.Event{
			Sequence:    uint64(len(fake.events) + 1),
			OperationID: operationID,
			Type:        operationType,
			Target:      v1.ResourceRef{Kind: strings.Split(phase, ".")[0], ID: "fake-target"},
			Stage:       "provider.apply",
			Result:      "pending",
			Reason:      "fake",
			OccurredAt:  time.Unix(1700000000, 0).UTC(),
		})
	}
	if fake.omitCompletePhase == phase {
		return err
	}
	target := v1.ResourceRef{Kind: strings.Split(phase, ".")[0], ID: "fake-target"}
	resources := []v1.ResourceRef{target}
	if phase == "image.import" || phase == "container.create" || phase == "sandbox.create" {
		for index := len(fake.events) - 1; index >= 0; index-- {
			if fake.events[index].OperationID == operationID {
				target = fake.events[index].Target
				resources = append([]v1.ResourceRef(nil), fake.events[index].Resources...)
				break
			}
		}
	}
	reason := "none"
	if result == "failed" {
		reason = "precondition"
	}
	completeEvent := v1.Event{
		Sequence:            uint64(len(fake.events) + 1),
		OperationID:         operationID,
		Type:                operationType,
		Target:              target,
		Resources:           resources,
		Stage:               "complete",
		Result:              result,
		Reason:              reason,
		OccurredAt:          time.Unix(1700000000, 0).UTC(),
		DurationNanoseconds: duration,
	}
	if phase == "image.import" && fake.mutateImageEvent != nil {
		fake.mutateImageEvent("complete", &completeEvent)
	}
	if phase == "container.create" && fake.mutateFilesystemEvent != nil {
		fake.mutateFilesystemEvent("complete", &completeEvent)
	}
	if phase == "sandbox.create" && fake.mutateNetworkEvent != nil {
		fake.mutateNetworkEvent("complete", &completeEvent)
	}
	fake.events = append(fake.events, completeEvent)
	if fake.duplicateComplete == phase {
		completeEvent.Sequence = uint64(len(fake.events) + 1)
		fake.events = append(fake.events, completeEvent)
	}
	return err
}

// validScenario returns the smallest executable M3 prepared-rootfs+loopback scenario contract.
func validScenario(classification string, samples int) scenario {
	input := scenario{
		SchemaVersion:  scenarioSchemaVersion,
		Name:           "prepared-rootfs-loopback-lifecycle",
		Version:        "v1",
		Classification: classification,
		Samples:        samples,
		Concurrency:    1,
		RootFS:         "prepared-rootfs-baseline-v1",
		Sandbox: v1.SandboxSpec{
			Network:   v1.NetworkIntent{Mode: "loopback"},
			Resources: v1.Resources{},
		},
		Process:    v1.ProcessSpec{Argv: []string{"/bin/sleep", "30"}},
		KillPolicy: v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"},
		Environment: scenarioEnvironment{
			ID:     "fake-linux-host",
			Labels: map[string]string{"purpose": "unit-test", "privilege": "none"},
			Cache: scenarioCacheState{
				Content:         "present-verified",
				UnpackedChain:   "present-verified",
				Snapshot:        preparedRootfsSnapshot,
				PageCache:       "unknown",
				ImmutableLayers: "reused",
			},
			Noise:  "none",
			Warmup: "none",
		},
	}
	if classification == "warm" {
		input.WarmupAttempts = 1
	}
	return input
}

// validImageImportScenario returns a deterministic schema-v2 M4A scenario
// whose digest is only test input and is never presented as measured output.
func validImageImportScenario(classification string, samples int) scenario {
	cacheState := imageCacheCold
	warmupAttempts := 0
	warmup := "none"
	if classification == "warm" {
		cacheState = imageCacheWarm
		warmupAttempts = 1
		warmup = "one-complete-image-import-before-formal-samples"
	}
	return scenario{
		SchemaVersion: imageScenarioVersion, Kind: imageImportScenarioKind,
		Name: "oci-image-import", Version: "v1", Classification: classification,
		Samples: samples, WarmupAttempts: warmupAttempts, Concurrency: 1,
		ImageImport: &imageImportScenario{
			LayoutID: "evaluation-layout", ManifestDigest: "sha256:" + strings.Repeat("a", 64),
			Reference: "evaluation.example/mydocker:test",
		},
		Environment: scenarioEnvironment{
			ID: "fake-linux-host", Labels: map[string]string{"purpose": "unit-test", "privilege": "none"},
			Cache: scenarioCacheState{
				Content: cacheState, UnpackedChain: cacheState, Snapshot: imageImportSnapshot,
				PageCache: "dropped-verified", ImmutableLayers: cacheState,
			},
			Noise: "none", Warmup: warmup,
		},
	}
}

// validImageLifecycleScenario returns a deterministic schema-v3 M4B workload
// whose explicit cache vocabulary requires a fresh snapshot for every Attempt.
func validImageLifecycleScenario(classification string, samples int) scenario {
	warmupAttempts := 0
	warmup := "none"
	pageCache := imageLifecyclePageCold
	if classification == "warm" {
		warmupAttempts = 1
		warmup = "one-complete-image-attempt-before-formal-samples"
		pageCache = imageLifecyclePageWarm
	}
	return scenario{
		SchemaVersion: imageLifecycleVersion, Kind: imageLifecycleScenarioKind,
		Name: "oci-image-lifecycle", Version: "v1", Classification: classification,
		Samples: samples, WarmupAttempts: warmupAttempts, Concurrency: 1,
		ImageDigest: "sha256:" + strings.Repeat("a", 64),
		Sandbox: v1.SandboxSpec{
			Network: v1.NetworkIntent{Mode: "loopback"}, Resources: v1.Resources{},
		},
		Process: v1.ProcessSpec{Argv: []string{"/bin/sleep", "30"}},
		KillPolicy: v1.TerminationPolicy{
			Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL",
		},
		Environment: scenarioEnvironment{
			ID: "fake-linux-host", Labels: map[string]string{"purpose": "unit-test", "privilege": "none"},
			Cache: scenarioCacheState{
				Content: imageLifecycleContent, UnpackedChain: imageLifecycleContent,
				Snapshot: imageLifecycleSnapshot, PageCache: pageCache, ImmutableLayers: imageLifecycleContent,
			},
			Noise: "none", Warmup: warmup,
		},
	}
}

// validNetworkLifecycleScenario returns a deterministic schema-v5 M4C
// prepared-rootfs workload with distinct control, preview, and egress policy.
func validNetworkLifecycleScenario(classification string, samples int) scenario {
	warmupAttempts := 0
	warmup := "none"
	if classification == "warm" {
		warmupAttempts = 1
		warmup = networkLifecycleWarmup
	}
	return scenario{
		SchemaVersion: networkLifecycleVersion, Kind: networkLifecycleScenarioKind,
		Name: "network-lifecycle-bridge", Version: "v1", Classification: classification,
		Samples: samples, WarmupAttempts: warmupAttempts, Concurrency: 1,
		RootFS: "prepared-rootfs-baseline-v1",
		Sandbox: v1.SandboxSpec{
			Network: v1.NetworkIntent{
				Mode: v1.NetworkModeBridge, Attachments: []string{"network-blue"}, RequestedAddress: "198.18.64.10",
				ControlPortMappings: []v1.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080}},
				PreviewPortMappings: []v1.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18081, ContainerPort: 8081}},
				EgressAllowlist:     []v1.EgressEndpoint{{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53}},
			},
			Resources: v1.Resources{},
		},
		Process: v1.ProcessSpec{Argv: []string{"/bin/sleep", "30"}},
		KillPolicy: v1.TerminationPolicy{
			Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL",
		},
		Environment: scenarioEnvironment{
			ID: "fake-linux-host", Labels: map[string]string{
				"purpose": "unit-test", "privilege": "rootful-disposable-vm", "result_kind": "raw-debug-evidence",
			},
			Cache: scenarioCacheState{
				Content: networkLifecycleContent, UnpackedChain: networkLifecycleContent,
				Snapshot: preparedRootfsSnapshot, PageCache: networkLifecyclePageCache,
				ImmutableLayers: networkLifecycleContent,
			},
			Noise: "none", Warmup: warmup,
		},
	}
}

// fakeRecordedEnvironment returns complete deterministic evidence without reading procfs or executing host inspection commands.
func fakeRecordedEnvironment(input scenario, _ string, clock wallClock) recordedEnvironment {
	startedAt := clock.Now()
	filesystemProfile := "prepared-rootfs"
	networkMode := input.Sandbox.Network.Mode
	if input.Kind == imageImportScenarioKind {
		filesystemProfile = "oci-image-import"
		networkMode = "not-applicable"
	} else if input.Kind == imageLifecycleScenarioKind {
		filesystemProfile = "oci-image-lifecycle-overlay"
	} else if input.Kind == networkLifecycleScenarioKind {
		filesystemProfile = "prepared-rootfs-network-lifecycle"
	}
	return recordedEnvironment{
		ID:                    input.Environment.ID,
		Labels:                cloneLabels(input.Environment.Labels),
		GOOS:                  "linux",
		GOARCH:                "amd64",
		FilesystemProfile:     filesystemProfile,
		NetworkMode:           networkMode,
		ScenarioTag:           formatScenarioLabel(input),
		EvaluatorBuildCommit:  "fake-commit",
		EvaluatorBuild:        buildEnvironment{GoVersion: "go-test", MainModule: "mydocker", MainVersion: "devel", MainChecksum: unknownEvidence, BuildMode: "test", Compiler: "gc", CGOEnabled: "0", BuildTags: unknownEvidence, RaceEnabled: unknownEvidence, Profiling: "disabled", VCS: "git", VCSRevision: "fake-commit", VCSTime: "fake-time", VCSModified: "false"},
		OperatorWorktree:      worktreeEnvironment{Root: "/fake/repo", Head: "operator-context-head", Branch: "test", Status: "dirty", StatusSHA256: "fake-status", TrackedDiffSHA256: "fake-diff", UntrackedContentNote: "fake"},
		Kernel:                kernelEnvironment{Distribution: "fake-linux", Release: "fake-release", Version: "fake-version", BootParameters: "fake-boot"},
		Cgroup:                cgroupEnvironment{Mode: "v2", SelfPath: "/fake", EffectiveRoot: "/sys/fs/cgroup/fake", AvailableControllers: []string{"cpu", "memory"}, EnabledControllers: []string{"cpu", "memory"}},
		CPU:                   cpuEnvironment{Model: "fake-cpu", LogicalCPUs: 2, GOMAXPROCS: 2, Governor: "performance", TopologyNote: "fake"},
		Memory:                memoryEnvironment{HostCapacityBytes: "1024", CgroupLimitBytes: "512", CgroupCurrent: "128"},
		Storage:               storageEnvironment{ObservedPath: "/fake/result", MountPoint: "/fake", Filesystem: "tmpfs", Source: "tmpfs", MountOptions: "rw", DeviceModel: unknownEvidence},
		Cache:                 normalizeCacheState(input.Environment.Cache),
		Concurrency:           input.Concurrency,
		BackgroundNoise:       knownOrUnknown(input.Environment.Noise),
		Warmup:                knownOrUnknown(input.Environment.Warmup),
		ExperimentStartedAt:   startedAt,
		TimeZone:              "UTC",
		TimeZoneOffsetSeconds: 0,
	}
}

// encodeScenario serializes a typed test scenario for the same strict loader used by the command.
func encodeScenario(t *testing.T, input scenario) string {
	t.Helper()
	payload, err := marshalScenarioDocument(input)
	if err != nil {
		t.Fatalf("marshal scenario: %v", err)
	}
	return string(payload)
}

// decodeRecords parses every raw JSONL line independently to verify stream recoverability.
func decodeRecords(t *testing.T, payload string) []rawRecord {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(payload), "\n")
	records := make([]rawRecord, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		var record rawRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode JSONL record %q: %v", line, err)
		}
		records = append(records, record)
	}
	return records
}

// runFakeScenario executes one scenario with a deterministic increasing clock
// and returns the process status plus both output streams.
func runFakeScenario(t *testing.T, input scenario, fake *fakeEvaluationClient) (int, string, string) {
	t.Helper()
	return runFakeScenarioWithClock(t, input, fake, &fakeClock{now: time.Unix(1700000000, 0).UTC()})
}

// runFakeScenarioWithClock injects an exact wall/monotonic boundary sequence
// without accessing a daemon, host process, namespace, cgroup, or mount.
func runFakeScenarioWithClock(t *testing.T, input scenario, fake *fakeEvaluationClient, clock wallClock) (int, string, string) {
	t.Helper()
	ids := &sequentialIDs{}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	status := run(context.Background(), []string{"--scenario", "-", "--experiment-id", "experiment-one"}, strings.NewReader(encodeScenario(t, input)), &stdout, &stderr,
		func(client.Config) (evaluationClient, error) { return fake, nil }, ids.Next, clock, fakeRecordedEnvironment)
	return status, stdout.String(), stderr.String()
}

// TestEvaluatorReadsDaemonInfoBeforeLifecycleSideEffects verifies an unavailable info endpoint stops before event or mutation calls.
func TestEvaluatorReadsDaemonInfoBeforeLifecycleSideEffects(t *testing.T) {
	fake := &fakeEvaluationClient{infoErr: v1.NewError(v1.CodeUnavailable, "daemon_info", "injected info failure")}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeUnavailable) {
		t.Fatalf("status = %d, want unavailable; stderr = %s", status, stderr)
	}
	if stdout != "" {
		t.Fatalf("preflight failure wrote raw evidence without a daemon identity: %q", stdout)
	}
	if !reflect.DeepEqual(fake.calls, []string{"info"}) {
		t.Fatalf("calls = %#v, want only the read-only info preflight", fake.calls)
	}
}

// TestM3DoesNotQueryStorageInfo verifies the legacy prepared-rootfs evaluator contract remains independent of the additive M4 endpoint.
func TestM3DoesNotQueryStorageInfo(t *testing.T) {
	fake := &fakeEvaluationClient{storageInfoErr: v1.NewError(v1.CodeUnavailable, "storage_info", "must not be called")}
	status, _, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	for _, call := range fake.calls {
		if call == "storage.info" {
			t.Fatalf("M3 unexpectedly queried storage info: calls=%#v", fake.calls)
		}
	}
}

// TestM4StorageInfoFailurePrecedesOutputCreation verifies missing or invalid provenance cannot publish a file or start lifecycle work.
func TestM4StorageInfoFailurePrecedesOutputCreation(t *testing.T) {
	scenarios := []struct {
		name  string
		input scenario
	}{
		{name: "image import", input: validImageImportScenario("cold", 1)},
		{name: "image lifecycle", input: validImageLifecycleScenario("cold", 1)},
	}
	storageFailures := []struct {
		name       string
		configure  func(*fakeEvaluationClient)
		wantStatus int
	}{
		{name: "missing endpoint", configure: func(fake *fakeEvaluationClient) {
			fake.storageInfoErr = v1.NewError(v1.CodeUnavailable, "storage_info", "endpoint is unavailable")
		}, wantStatus: v1.ExitStatus(v1.CodeUnavailable)},
		{name: "invalid response", configure: func(fake *fakeEvaluationClient) {
			fake.storageInfo = v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{Source: "operator_claim"}}
		}, wantStatus: v1.ExitStatus(v1.CodeInternal)},
	}
	for _, scenarioTest := range scenarios {
		for _, failureTest := range storageFailures {
			t.Run(scenarioTest.name+"/"+failureTest.name, func(t *testing.T) {
				fake := &fakeEvaluationClient{}
				failureTest.configure(fake)
				outputPath := filepath.Join(t.TempDir(), "evidence.jsonl")
				ids := &sequentialIDs{}
				var stdout bytes.Buffer
				var stderr bytes.Buffer
				status := run(context.Background(), []string{
					"--scenario", "-", "--experiment-id", "experiment-one", "--output", outputPath,
				}, strings.NewReader(encodeScenario(t, scenarioTest.input)), &stdout, &stderr,
					func(client.Config) (evaluationClient, error) { return fake, nil }, ids.Next,
					&fakeClock{now: time.Unix(1700000000, 0).UTC()}, fakeRecordedEnvironment)
				if status != failureTest.wantStatus {
					t.Fatalf("status = %d, want %d; stderr = %s", status, failureTest.wantStatus, stderr.String())
				}
				if !reflect.DeepEqual(fake.calls, []string{"info", "storage.info"}) || fake.imageImportCalls != 0 || len(fake.containerRequests) != 0 {
					t.Fatalf("preflight failure calls/effects = %#v imports=%d containers=%d", fake.calls, fake.imageImportCalls, len(fake.containerRequests))
				}
				if _, err := os.Stat(outputPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("output was created before storage preflight completed: err=%v", err)
				}
				if stdout.Len() != 0 {
					t.Fatalf("preflight failure wrote stdout: %q", stdout.String())
				}
			})
		}
	}
}

// TestBaselineEligibilityUsesMatchingCleanBinaryRevisions verifies build identity qualification ignores optional sums and tags.
func TestBaselineEligibilityUsesMatchingCleanBinaryRevisions(t *testing.T) {
	input := validScenario("cold", 1)
	input.Environment.Cache.PageCache = "dropped-verified"
	status, stdout, stderr := runFakeScenario(t, input, &fakeEvaluationClient{})
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	summary := records[len(records)-1].Summary
	if summary == nil || !summary.BaselineEligible || summary.EvidenceQuality != "baseline" || len(summary.IneligibilityReasons) != 0 {
		t.Fatalf("matching clean build summary = %#v", summary)
	}
}

// TestBaselineIneligibilityReasonsBoundBuildConflicts verifies revision and dirty-build failures use stable low-cardinality reasons.
func TestBaselineIneligibilityReasonsBoundBuildConflicts(t *testing.T) {
	input := validScenario("cold", 1)
	input.Environment.Cache.PageCache = "dropped-verified"
	base := fakeRecordedEnvironment(input, "-", &fakeClock{now: time.Unix(1700000000, 0).UTC()})
	clean := false
	dirty := true
	tests := []struct {
		name      string
		daemon    v1.DaemonBuildIdentity
		evaluator buildEnvironment
		want      []string
	}{
		{
			name:      "revision mismatch",
			daemon:    v1.DaemonBuildIdentity{Source: v1.DaemonBuildIdentitySource, VCSRevision: "other-commit", VCSModified: &clean},
			evaluator: base.EvaluatorBuild,
			want:      []string{"daemon_evaluator_revision_mismatch"},
		},
		{
			name:      "daemon modified",
			daemon:    v1.DaemonBuildIdentity{Source: v1.DaemonBuildIdentitySource, VCSRevision: "fake-commit", VCSModified: &dirty},
			evaluator: base.EvaluatorBuild,
			want:      []string{"daemon_build_modified"},
		},
		{
			name:   "evaluator modified",
			daemon: v1.DaemonBuildIdentity{Source: v1.DaemonBuildIdentitySource, VCSRevision: "fake-commit", VCSModified: &clean},
			evaluator: func() buildEnvironment {
				build := base.EvaluatorBuild
				build.VCSModified = "true"
				return build
			}(),
			want: []string{"evaluator_build_modified"},
		},
		{
			name:      "daemon unavailable",
			daemon:    v1.DaemonBuildIdentity{Source: v1.DaemonBuildIdentitySource, Unavailable: true, UnavailableReason: v1.DaemonBuildUnavailableRevision},
			evaluator: base.EvaluatorBuild,
			want:      []string{"daemon_build_identity_unavailable"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			environment := base
			environment.DaemonBuild = test.daemon
			environment.EvaluatorBuild = test.evaluator
			runner := evaluator{scenario: input, environment: environment}
			if reasons := runner.baselineIneligibilityReasons(); !reflect.DeepEqual(reasons, test.want) {
				t.Fatalf("reasons = %#v, want %#v", reasons, test.want)
			}
		})
	}
}

// TestScenarioEnvironmentPlaceholderGateCoversAllDeclaredEvidence verifies non-cache placeholders cannot become baseline eligible.
func TestScenarioEnvironmentPlaceholderGateCoversAllDeclaredEvidence(t *testing.T) {
	base := validScenario("cold", 1)
	base.Environment.Cache.PageCache = "dropped-verified"
	tests := []struct {
		name   string
		mutate func(*scenario)
	}{
		{name: "environment id", mutate: func(input *scenario) { input.Environment.ID = "replace-with-host" }},
		{name: "background noise", mutate: func(input *scenario) { input.Environment.Noise = unknownEvidence }},
		{name: "warmup vocabulary", mutate: func(input *scenario) { input.Environment.Warmup = "replace-before-run" }},
		{name: "label value", mutate: func(input *scenario) { input.Environment.Labels["privilege"] = unknownEvidence }},
		{name: "label key", mutate: func(input *scenario) { input.Environment.Labels["replace-label"] = "known" }},
	}
	if scenarioEnvironmentHasPlaceholder(base) {
		t.Fatal("fully specified cold environment was classified as a placeholder")
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := base
			input.Environment.Labels = cloneLabels(base.Environment.Labels)
			test.mutate(&input)
			if !scenarioEnvironmentHasPlaceholder(input) {
				t.Fatalf("scenario environment placeholder was accepted: %#v", input.Environment)
			}
		})
	}
	warm := validScenario("warm", 1)
	warm.Environment.Cache.PageCache = "warm-verified"
	warm.Environment.Warmup = "one-complete-unmeasured-attempt-before-formal-samples"
	if scenarioEnvironmentHasPlaceholder(warm) {
		t.Fatal("explicit one-attempt warmup vocabulary was classified as a placeholder")
	}
	network := validNetworkLifecycleScenario("cold", 1)
	network.Sandbox.Network.Attachments[0] = "replace-with-network-id"
	if !scenarioEnvironmentHasPlaceholder(network) {
		t.Fatal("unresolved M4C network ID was accepted as baseline evidence")
	}
}

// TestBaselineEligibilityHonorsExplicitResultKind verifies a signed scenario
// cannot contradict the machine-readable summary by retaining its debug-only
// declaration after every factual placeholder has been resolved.
func TestBaselineEligibilityHonorsExplicitResultKind(t *testing.T) {
	input := validScenario("cold", 1)
	input.Environment.Cache.PageCache = "dropped-verified"
	input.Environment.Labels["result_kind"] = "raw-debug-evidence"
	clean := false
	runner := evaluator{
		scenario: input,
		environment: recordedEnvironment{
			DaemonBuild: v1.DaemonBuildIdentity{
				Source: v1.DaemonBuildIdentitySource, VCSRevision: "revision-one", VCSModified: &clean,
			},
			EvaluatorBuild: buildEnvironment{VCSRevision: "revision-one", VCSModified: "false"},
		},
	}
	if reasons := runner.baselineIneligibilityReasons(); !reflect.DeepEqual(reasons, []string{"scenario_declares_debug_evidence"}) {
		t.Fatalf("debug result-kind reasons = %#v", reasons)
	}
	input.Environment.Labels["result_kind"] = "raw-baseline-evidence"
	runner.scenario = input
	if reasons := runner.baselineIneligibilityReasons(); len(reasons) != 0 {
		t.Fatalf("baseline result-kind reasons = %#v", reasons)
	}
}

// TestWarmScenarioReusesSandboxAndEmitsRawJSONL verifies one complete warmup
// Attempt precedes the single formal Attempt in the same setup Sandbox.
func TestWarmScenarioReusesSandboxAndEmitsRawJSONL(t *testing.T) {
	fake := &fakeEvaluationClient{}
	status, stdout, stderr := runFakeScenario(t, validScenario("warm", 1), fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	wantCalls := []string{
		"info",
		"events",
		"sandbox.create", "events",
		"container.create", "container.start", "container.kill", "container.delete", "events",
		"container.create", "container.start", "container.kill", "container.delete",
		"events", "sandbox.stop", "sandbox.delete", "events", "events",
	}
	if !reflect.DeepEqual(fake.calls, wantCalls) {
		t.Fatalf("calls = %#v, want %#v", fake.calls, wantCalls)
	}
	records := decodeRecords(t, stdout)
	callerSpans := 0
	e2eSpans := 0
	warmupSpans := 0
	stageEvents := 0
	for _, record := range records {
		if record.Environment.ScenarioTag != "prepared-rootfs+loopback/warm" || record.Classification != "warm" && record.Classification != "warmup" || record.Environment.Labels["privilege"] != "none" || record.Environment.DaemonBuild.Source != v1.DaemonBuildIdentitySource || record.Environment.DaemonBuild.VCSRevision != "fake-commit" || record.Environment.EvaluatorBuildCommit == "" || record.Environment.Cgroup.Mode == "" || record.Environment.Cache.PageCache == "" || record.Environment.Concurrency != 1 || record.Environment.TimeZone == "" {
			t.Fatalf("missing reproducibility tags: %#v", record)
		}
		switch record.RecordType {
		case "caller_span":
			callerSpans++
			if record.Phase == "warm.create_container_to_running" {
				e2eSpans++
				if len(record.OperationIDs) != 2 || record.DurationNanoseconds == nil || *record.DurationNanoseconds != 5*int64(time.Millisecond) {
					t.Fatalf("warm E2E correlation/duration = %#v/%v", record.OperationIDs, record.DurationNanoseconds)
				}
			} else if record.Phase == "warmup.create_container_to_running" {
				warmupSpans++
				if record.Classification != "warmup" || len(record.OperationIDs) != 2 || record.DurationNanoseconds == nil || *record.DurationNanoseconds != 5*int64(time.Millisecond) {
					t.Fatalf("warmup E2E evidence = %#v", record)
				}
			} else if record.DurationNanoseconds == nil || *record.DurationNanoseconds != int64(time.Millisecond) {
				t.Fatalf("caller duration = %v, want deterministic monotonic delta", record.DurationNanoseconds)
			}
		case "stage_event":
			stageEvents++
			if record.Event == nil || record.Event.OperationID != record.OperationID {
				t.Fatalf("uncorrelated stage event: %#v", record)
			}
		}
	}
	if callerSpans != len(wantCalls)+1 || e2eSpans != 1 || warmupSpans != 1 || stageEvents != 11 {
		t.Fatalf("caller/formal-E2E/warmup-E2E/event counts = %d/%d/%d/%d", callerSpans, e2eSpans, warmupSpans, stageEvents)
	}
}

// TestEvaluatorClockEvidencePreservesMeasuredZeroAndRejectsInvalidBoundaries
// verifies caller spans distinguish a real zero duration from unusable clocks.
func TestEvaluatorClockEvidencePreservesMeasuredZeroAndRejectsInvalidBoundaries(t *testing.T) {
	base := time.Unix(1700000000, 0).UTC()
	t.Run("equal nonzero boundaries", func(t *testing.T) {
		status, stdout, stderr := runFakeScenarioWithClock(t, validScenario("cold", 1), &fakeEvaluationClient{}, &stepClock{now: base})
		if status != 0 {
			t.Fatalf("status = %d, stderr = %s", status, stderr)
		}
		callerSpans := 0
		for _, record := range decodeRecords(t, stdout) {
			if record.RecordType != "caller_span" {
				continue
			}
			callerSpans++
			if record.DurationNanoseconds == nil || *record.DurationNanoseconds != 0 {
				t.Fatalf("measured zero duration was not preserved: %#v", record)
			}
			if record.Success == nil || !*record.Success {
				t.Fatalf("valid zero-duration caller span was not successful: %#v", record)
			}
		}
		if callerSpans == 0 {
			t.Fatal("evaluator emitted no caller spans for the zero-duration run")
		}
	})

	tests := []struct {
		name  string
		clock wallClock
	}{
		{name: "zero clock boundary", clock: &stepClock{}},
		{name: "regressing clock", clock: &stepClock{now: base, step: -time.Millisecond}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status, stdout, stderr := runFakeScenarioWithClock(t, validScenario("cold", 1), &fakeEvaluationClient{}, test.clock)
			if status != v1.ExitStatus(v1.CodeInternal) {
				t.Fatalf("status = %d, want internal clock failure; stderr = %s", status, stderr)
			}
			foundClockFailure := false
			records := decodeRecords(t, stdout)
			for _, record := range records {
				if record.RecordType == "caller_span" && record.Error != nil && record.Error.Code == v1.CodeInternal {
					foundClockFailure = record.DurationNanoseconds == nil && record.Success != nil && !*record.Success
				}
			}
			if !foundClockFailure {
				t.Fatal("invalid clock did not emit an explicit failed caller span without duration")
			}
			if len(records) == 0 || records[len(records)-1].Summary == nil || records[len(records)-1].Summary.LifecycleSuccess || records[len(records)-1].Summary.FormalSamples != 0 {
				t.Fatalf("pre-lifecycle clock failure summary = %#v", records)
			}
		})
	}
}

// TestPendingStageEventOmitsSuccessField verifies an intermediate daemon event
// cannot be decoded by downstream consumers as a completed successful sample.
func TestPendingStageEventOmitsSuccessField(t *testing.T) {
	fake := &fakeEvaluationClient{emitPending: true}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	foundPending := false
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatalf("decode raw JSONL line: %v", err)
		}
		var recordType string
		var phase string
		if err := json.Unmarshal(fields["record_type"], &recordType); err != nil {
			t.Fatalf("decode record type: %v", err)
		}
		if err := json.Unmarshal(fields["phase"], &phase); err != nil {
			t.Fatalf("decode phase: %v", err)
		}
		if recordType != "stage_event" || phase != "provider.apply" {
			continue
		}
		foundPending = true
		if _, exists := fields["success"]; exists {
			t.Fatalf("pending stage event wrote a success field: %s", line)
		}
	}
	if !foundPending {
		t.Fatal("fake daemon emitted no pending stage event")
	}
}

// TestMissingCompleteEventFailsEvidenceAndSealsSummary verifies a successful
// API response is insufficient when its owned terminal event never appears.
func TestMissingCompleteEventFailsEvidenceAndSealsSummary(t *testing.T) {
	fake := &fakeEvaluationClient{omitCompletePhase: "container.start"}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeUnavailable) {
		t.Fatalf("status = %d, want unavailable evidence failure; stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	if len(records) == 0 || records[len(records)-1].RecordType != "run_summary" {
		t.Fatal("failed evidence run was not sealed by a final summary")
	}
	last := records[len(records)-1]
	if last.Summary == nil || last.Success == nil || *last.Success || !last.Summary.LifecycleSuccess || last.Summary.EventEvidenceComplete {
		t.Fatalf("missing event summary = %#v", last)
	}
	if last.Summary.ExpectedOperations != 7 || last.Summary.CompletedOperations != 6 || last.Summary.FormalSamples != 1 {
		t.Fatalf("missing event counts = %#v", last.Summary)
	}
	if last.Error == nil || last.Error.Code != v1.CodeUnavailable {
		t.Fatalf("missing event summary error = %#v", last.Error)
	}
}

// TestFailedDispatchedOperationStillRequiresTerminalEvidence verifies a sent
// request cannot disappear from completeness accounting merely because its API
// response was an error or could have been lost after durable acceptance.
func TestFailedDispatchedOperationStillRequiresTerminalEvidence(t *testing.T) {
	fake := &fakeEvaluationClient{failPhase: "container.create", omitCompletePhase: "container.create"}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeFailedPrecondition) {
		t.Fatalf("status = %d, want lifecycle failure; stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	if len(records) == 0 {
		t.Fatal("failed dispatched operation emitted no summary")
	}
	last := records[len(records)-1]
	if last.Summary == nil || last.Summary.EventEvidenceComplete || last.Summary.LifecycleSuccess {
		t.Fatalf("failed dispatched operation summary = %#v", last)
	}
	if last.Summary.ExpectedOperations != 5 || last.Summary.CompletedOperations != 4 || last.Summary.FormalSamples != 0 {
		t.Fatalf("failed dispatched operation counts = %#v", last.Summary)
	}
}

// TestEventEvidenceRejectsContradictoryOrDuplicateComplete verifies one
// successful API operation accepts exactly one succeeded/noop terminal event.
func TestEventEvidenceRejectsContradictoryOrDuplicateComplete(t *testing.T) {
	tests := []struct {
		name string
		fake *fakeEvaluationClient
	}{
		{name: "non-success terminal result", fake: &fakeEvaluationClient{nonSuccessComplete: "container.start"}},
		{name: "duplicate terminal event after all required operations", fake: &fakeEvaluationClient{duplicateComplete: "sandbox.delete"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), test.fake)
			if status != v1.ExitStatus(v1.CodeInternal) {
				t.Fatalf("status = %d, want internal evidence conflict; stderr = %s", status, stderr)
			}
			records := decodeRecords(t, stdout)
			if len(records) == 0 {
				t.Fatal("event evidence conflict emitted no records")
			}
			last := records[len(records)-1]
			if last.RecordType != "run_summary" || last.Success == nil || *last.Success || last.Summary == nil || !last.Summary.LifecycleSuccess || last.Summary.EventEvidenceComplete {
				t.Fatalf("event evidence conflict summary = %#v", last)
			}
			if last.Error == nil || last.Error.Code != v1.CodeInternal {
				t.Fatalf("event evidence conflict error = %#v", last.Error)
			}
		})
	}
}

// TestEarlyEventFailureMarksUnexecutedFormalSamplesIncomplete verifies event
// corruption cannot leave a partially executed multi-sample run lifecycle-ok.
func TestEarlyEventFailureMarksUnexecutedFormalSamplesIncomplete(t *testing.T) {
	fake := &fakeEvaluationClient{nonSuccessComplete: "container.start"}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 2), fake)
	if status != v1.ExitStatus(v1.CodeInternal) {
		t.Fatalf("status = %d, want internal event failure; stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	if len(records) == 0 {
		t.Fatal("partial multi-sample run emitted no records")
	}
	last := records[len(records)-1]
	if last.RecordType != "run_summary" || last.Summary == nil {
		t.Fatalf("partial multi-sample final record = %#v", last)
	}
	if last.Summary.LifecycleSuccess || last.Summary.EventEvidenceComplete || last.Summary.FormalSamples != 1 {
		t.Fatalf("partial multi-sample summary = %#v", last.Summary)
	}
}

// TestCanonicalScenarioDigestIsStableAndBindsInput verifies insignificant JSON
// representation changes preserve identity while process argv changes do not.
func TestCanonicalScenarioDigestIsStableAndBindsInput(t *testing.T) {
	canonical := encodeScenario(t, validScenario("cold", 1))
	originalPrefix := `{"schema_version":1,"name":"prepared-rootfs-loopback-lifecycle","version":"v1",`
	reorderedPrefix := `{"version":"v1","name":"prepared-rootfs-loopback-lifecycle","schema_version":1,`
	reordered := strings.Replace(canonical, originalPrefix, reorderedPrefix, 1)
	if reordered == canonical {
		t.Fatal("test fixture did not reorder scenario object fields")
	}
	first, err := loadScenario("-", strings.NewReader(canonical))
	if err != nil {
		t.Fatalf("load canonical scenario: %v", err)
	}
	second, err := loadScenario("-", strings.NewReader("\n  "+reordered+"\n"))
	if err != nil {
		t.Fatalf("load reordered scenario: %v", err)
	}
	firstDigest, err := canonicalScenarioDigest(first)
	if err != nil {
		t.Fatalf("digest canonical scenario: %v", err)
	}
	secondDigest, err := canonicalScenarioDigest(second)
	if err != nil {
		t.Fatalf("digest reordered scenario: %v", err)
	}
	if firstDigest != secondDigest || len(firstDigest) != sha256.Size*2 {
		t.Fatalf("stable digests = %q/%q", firstDigest, secondDigest)
	}
	changed := first
	changed.Process.Argv = append([]string(nil), first.Process.Argv...)
	changed.Process.Argv[1] = "31"
	changedDigest, err := canonicalScenarioDigest(changed)
	if err != nil {
		t.Fatalf("digest changed scenario: %v", err)
	}
	if changedDigest == firstDigest {
		t.Fatal("process argv change did not change scenario digest")
	}
}

// TestSuccessfulRunEndsWithV2Summary verifies the last raw line seals schema,
// event completeness, formal sample count, and current baseline eligibility.
func TestSuccessfulRunEndsWithV2Summary(t *testing.T) {
	input := validScenario("cold", 1)
	status, stdout, stderr := runFakeScenario(t, input, &fakeEvaluationClient{})
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	wantDigest, err := canonicalScenarioDigest(input)
	if err != nil {
		t.Fatalf("digest scenario: %v", err)
	}
	records := decodeRecords(t, stdout)
	summaryCount := 0
	for _, record := range records {
		if record.SchemaVersion != rawRecordSchemaVersion || record.Scenario.DigestSHA256 != wantDigest {
			t.Fatalf("raw v2 provenance = %#v", record)
		}
		if record.ImageInput != nil || record.ImageInventory != nil || record.NetworkInput != nil || record.NetworkStatus != nil || record.Environment.ManagedStorage != nil {
			t.Fatalf("raw v2 record leaked additive M4 fields: %#v", record)
		}
		if record.RecordType == "run_summary" {
			summaryCount++
		}
	}
	if len(records) == 0 || summaryCount != 1 || records[len(records)-1].RecordType != "run_summary" {
		t.Fatalf("summary count/final record = %d/%#v", summaryCount, records)
	}
	last := records[len(records)-1]
	if last.Success == nil || !*last.Success || last.Summary == nil {
		t.Fatalf("successful final summary = %#v", last)
	}
	summary := last.Summary
	if !summary.Completed || !summary.LifecycleSuccess || !summary.EventEvidenceComplete || summary.ExpectedOperations != 7 || summary.CompletedOperations != 7 || summary.FormalSamples != 1 {
		t.Fatalf("summary completeness = %#v", summary)
	}
	if summary.BaselineEligible || summary.EvidenceQuality != "debug" || !reflect.DeepEqual(summary.IneligibilityReasons, []string{"scenario_environment_placeholder"}) {
		t.Fatalf("summary baseline classification = %#v", summary)
	}
}

// TestManagedStorageRawVersionsReserveLegacySchemas verifies provenance evidence uses new versions without redefining raw-v3/raw-v4.
func TestManagedStorageRawVersionsReserveLegacySchemas(t *testing.T) {
	if legacyImageRawVersion != 3 || legacyImageLifecycleRawVersion != 4 || imageRawSchemaVersion != 5 || imageLifecycleRawVersion != 6 {
		t.Fatalf("raw schema allocation = legacy %d/%d, current %d/%d", legacyImageRawVersion, legacyImageLifecycleRawVersion, imageRawSchemaVersion, imageLifecycleRawVersion)
	}
	if filesystemRawSchemaVersion != 7 || networkLifecycleRawVersion != 8 {
		t.Fatalf("additive raw schema allocation = filesystem %d, network %d", filesystemRawSchemaVersion, networkLifecycleRawVersion)
	}
}

// TestEvaluatorPreservesMissingDaemonDuration verifies stage evidence remains unavailable instead of being normalized to a zero sample.
func TestEvaluatorPreservesMissingDaemonDuration(t *testing.T) {
	fake := &fakeEvaluationClient{omitEventDuration: true}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	found := false
	for _, record := range decodeRecords(t, stdout) {
		if record.RecordType != "stage_event" {
			continue
		}
		found = true
		if record.Event == nil || record.Event.DurationNanoseconds != nil {
			t.Fatalf("missing daemon duration became a sample: %#v", record.Event)
		}
	}
	if !found {
		t.Fatal("evaluator emitted no stage event fixture")
	}
}

// TestColdScenarioCreatesOneSandboxPerSample verifies cold samples never silently reuse Sandbox identity.
func TestColdScenarioCreatesOneSandboxPerSample(t *testing.T) {
	fake := &fakeEvaluationClient{}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 2), fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	createIndices := make(map[int]bool)
	e2eIndices := make(map[int]bool)
	for _, record := range decodeRecords(t, stdout) {
		if record.RecordType == "caller_span" && record.Phase == "sandbox.create" {
			createIndices[record.SampleIndex] = true
			if record.Environment.ScenarioTag != "prepared-rootfs+loopback/cold" {
				t.Fatalf("cold tag = %q", record.Environment.ScenarioTag)
			}
		}
		if record.RecordType == "caller_span" && record.Phase == "cold.create_sandbox_to_running" {
			e2eIndices[record.SampleIndex] = true
			if len(record.OperationIDs) != 3 || record.DurationNanoseconds == nil || *record.DurationNanoseconds != 7*int64(time.Millisecond) {
				t.Fatalf("cold E2E correlation/duration = %#v/%v", record.OperationIDs, record.DurationNanoseconds)
			}
		}
	}
	if !reflect.DeepEqual(createIndices, map[int]bool{0: true, 1: true}) {
		t.Fatalf("cold Sandbox sample indices = %#v", createIndices)
	}
	if !reflect.DeepEqual(e2eIndices, map[int]bool{0: true, 1: true}) {
		t.Fatalf("cold E2E sample indices = %#v", e2eIndices)
	}
}

// TestLifecycleFailureIsRecordedAndKnownResourcesAreCleaned verifies raw failure evidence survives safe cleanup attempts.
func TestLifecycleFailureIsRecordedAndKnownResourcesAreCleaned(t *testing.T) {
	fake := &fakeEvaluationClient{failPhase: "container.create"}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeFailedPrecondition) {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	wantCalls := []string{"info", "events", "sandbox.create", "container.create", "container.delete", "sandbox.stop", "sandbox.delete", "events", "events"}
	if !reflect.DeepEqual(fake.calls, wantCalls) {
		t.Fatalf("calls = %#v, want safe known-resource cleanup %#v", fake.calls, wantCalls)
	}
	foundFailure := false
	for _, record := range decodeRecords(t, stdout) {
		if record.RecordType == "caller_span" && record.Phase == "container.create" {
			foundFailure = record.Error != nil && record.Error.Code == v1.CodeFailedPrecondition && record.Success != nil && !*record.Success
		}
	}
	if !foundFailure {
		t.Fatal("raw JSONL omitted the injected lifecycle failure")
	}
}

// TestSandboxCreateResponseLossStillCleansKnownID verifies an ambiguous create response cannot suppress stop/delete attempts for the preselected Sandbox ID.
func TestSandboxCreateResponseLossStillCleansKnownID(t *testing.T) {
	fake := &fakeEvaluationClient{failures: map[string]v1.ErrorCode{"sandbox.create": v1.CodeUnavailable}}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeUnavailable) {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	wantCalls := []string{"info", "events", "sandbox.create", "sandbox.stop", "sandbox.delete", "events", "events"}
	if !reflect.DeepEqual(fake.calls, wantCalls) {
		t.Fatalf("calls = %#v, want ambiguous Sandbox cleanup %#v", fake.calls, wantCalls)
	}
	foundE2EFailure := false
	for _, record := range decodeRecords(t, stdout) {
		if record.Phase == "cold.create_sandbox_to_running" {
			foundE2EFailure = record.Success != nil && !*record.Success && record.Error != nil && record.Error.Code == v1.CodeUnavailable && len(record.OperationIDs) == 1
		}
	}
	if !foundE2EFailure {
		t.Fatal("ambiguous Sandbox create omitted its failed E2E evidence")
	}
}

// TestAmbiguousContainerCreateRecordsIncompleteCleanup verifies cleanup is still attempted and its own conflict remains explicit when create may be active.
func TestAmbiguousContainerCreateRecordsIncompleteCleanup(t *testing.T) {
	fake := &fakeEvaluationClient{failures: map[string]v1.ErrorCode{
		"container.create": v1.CodeUnavailable,
		"container.delete": v1.CodeFailedPrecondition,
	}}
	status, stdout, stderr := runFakeScenario(t, validScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeUnavailable) {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	wantCalls := []string{"info", "events", "sandbox.create", "container.create", "container.delete", "sandbox.stop", "sandbox.delete", "events", "events"}
	if !reflect.DeepEqual(fake.calls, wantCalls) {
		t.Fatalf("calls = %#v, want ambiguous Container cleanup %#v", fake.calls, wantCalls)
	}
	foundCleanupFailure := false
	for _, record := range decodeRecords(t, stdout) {
		if record.RecordType == "caller_span" && record.Phase == "container.delete" {
			foundCleanupFailure = record.Success != nil && !*record.Success && record.Error != nil && record.Error.Code == v1.CodeFailedPrecondition
		}
	}
	if !foundCleanupFailure {
		t.Fatal("raw evidence did not preserve incomplete cleanup after the ambiguous create")
	}
}

// TestOutputFinalizeReportsSyncAndCloseFailures verifies neither durability failure is swallowed and close still runs after sync fails.
func TestOutputFinalizeReportsSyncAndCloseFailures(t *testing.T) {
	syncFailure := errors.New("injected sync failure")
	closeFailure := errors.New("injected close failure")
	closeCalled := false
	destination := outputDestination{
		writer: io.Discard,
		sync:   func() error { return syncFailure },
		close: func() error {
			closeCalled = true
			return closeFailure
		},
	}
	err := destination.Finalize()
	if !closeCalled || !errors.Is(err, syncFailure) || !errors.Is(err, closeFailure) {
		t.Fatalf("Finalize close/errors = %v/%v", closeCalled, err)
	}
}

// TestEvidenceParsersUseExplicitUnknown verifies missing host/cache facts never collapse to empty JSON values.
func TestEvidenceParsersUseExplicitUnknown(t *testing.T) {
	cache := normalizeCacheState(scenarioCacheState{})
	if cache.Content != unknownEvidence || cache.PageCache != unknownEvidence || parseMemoryCapacity("") != unknownEvidence || parseUnifiedCgroupPath("") != unknownEvidence {
		t.Fatalf("unknown normalization = %#v", cache)
	}
	mount := parseMountInfo("", "/result")
	if mount.Filesystem != unknownEvidence || mount.Source != unknownEvidence {
		t.Fatalf("unknown mount evidence = %#v", mount)
	}
}

// TestInvalidScenarioFailsBeforeClientConstruction verifies unsupported network scope cannot touch a daemon transport.
func TestInvalidScenarioFailsBeforeClientConstruction(t *testing.T) {
	input := validScenario("cold", 1)
	input.Sandbox.Network.Mode = "bridge"
	factoryCalled := false
	var stderr bytes.Buffer
	status := run(context.Background(), []string{"--scenario", "-"}, strings.NewReader(encodeScenario(t, input)), io.Discard, &stderr,
		func(client.Config) (evaluationClient, error) {
			factoryCalled = true
			return nil, errors.New("must not be called")
		}, (&sequentialIDs{}).Next, &fakeClock{now: time.Unix(1700000000, 0).UTC()}, fakeRecordedEnvironment)
	if status != 2 || factoryCalled {
		t.Fatalf("status/factory = %d/%v, stderr = %s", status, factoryCalled, stderr.String())
	}
}

// TestScenarioRejectsInventedSnapshotEvidence verifies the M3 evaluator cannot
// sign a per-Attempt snapshot claim while its provider uses one shared prepared rootfs.
func TestScenarioRejectsInventedSnapshotEvidence(t *testing.T) {
	input := validScenario("cold", 1)
	input.Environment.Cache.Snapshot = "new-per-attempt"
	if err := input.Validate(); err == nil {
		t.Fatal("scenario with invented snapshot evidence was accepted")
	}
}

// TestScenarioWarmupAttemptsMatchClassification verifies only warm scenarios
// request at least one bounded unmeasured Attempt before formal samples.
func TestScenarioWarmupAttemptsMatchClassification(t *testing.T) {
	cold := validScenario("cold", 1)
	cold.WarmupAttempts = 1
	if err := cold.Validate(); err == nil {
		t.Fatal("cold scenario accepted warmup_attempts")
	}
	warm := validScenario("warm", 1)
	warm.WarmupAttempts = 0
	if err := warm.Validate(); err == nil {
		t.Fatal("warm scenario accepted zero warmup_attempts")
	}
}

// TestStrictScenarioRejectsUnknownFields verifies future schema fields require an explicit evaluator version update.
func TestStrictScenarioRejectsUnknownFields(t *testing.T) {
	payload := strings.TrimSuffix(encodeScenario(t, validScenario("cold", 1)), "}") + `,"future":true}`
	status := run(context.Background(), []string{"--scenario", "-"}, strings.NewReader(payload), io.Discard, io.Discard,
		func(client.Config) (evaluationClient, error) { return &fakeEvaluationClient{}, nil },
		(&sequentialIDs{}).Next, &fakeClock{now: time.Unix(1700000000, 0).UTC()}, fakeRecordedEnvironment)
	if status != 2 {
		t.Fatalf("status = %d, want invalid scenario schema", status)
	}
}

// TestScenarioVersionsRejectCrossSchemaFieldsAtDecodeTime verifies null and
// zero-valued fields cannot cross the closed M3/M4A/M4B top-level schema boundary
// and then disappear from the canonical scenario digest.
func TestScenarioVersionsRejectCrossSchemaFieldsAtDecodeTime(t *testing.T) {
	prepared := strings.TrimSuffix(encodeScenario(t, validScenario("cold", 1)), "}")
	image := strings.TrimSuffix(encodeScenario(t, validImageImportScenario("cold", 1)), "}")
	lifecycle := strings.TrimSuffix(encodeScenario(t, validImageLifecycleScenario("cold", 1)), "}")
	network := strings.TrimSuffix(encodeScenario(t, validNetworkLifecycleScenario("cold", 1)), "}")
	tests := []struct {
		name    string
		payload string
	}{
		{name: "v1 null image payload", payload: prepared + `,"image_import":null}`},
		{name: "v1 empty image discriminator", payload: prepared + `,"kind":""}`},
		{name: "v1 empty image digest", payload: prepared + `,"image_digest":""}`},
		{name: "v2 null rootfs", payload: image + `,"rootfs":null}`},
		{name: "v2 empty rootfs", payload: image + `,"rootfs":""}`},
		{name: "v2 empty sandbox", payload: image + `,"sandbox":{}}`},
		{name: "v2 empty process", payload: image + `,"process":{}}`},
		{name: "v2 empty kill policy", payload: image + `,"kill_policy":{}}`},
		{name: "v3 empty rootfs", payload: lifecycle + `,"rootfs":""}`},
		{name: "v3 null image import", payload: lifecycle + `,"image_import":null}`},
		{name: "v5 empty image digest", payload: network + `,"image_digest":""}`},
		{name: "v5 null image import", payload: network + `,"image_import":null}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := loadScenario("-", strings.NewReader(test.payload)); err == nil {
				t.Fatal("closed scenario schema accepted a cross-version field")
			}
		})
	}
}

// TestImageImportTemplatesRenderIntoValidClosedScenarios verifies both shipped
// operator templates still become executable schema-v2 inputs after every
// explicitly documented placeholder is replaced.
func TestImageImportTemplatesRenderIntoValidClosedScenarios(t *testing.T) {
	for _, test := range []struct {
		name           string
		classification string
	}{
		{name: "oci-image-import-cold.template.json", classification: "cold"},
		{name: "oci-image-import-warm.template.json", classification: "warm"},
	} {
		t.Run(test.classification, func(t *testing.T) {
			payload, err := os.ReadFile(filepath.Join("..", "..", "scenarios", test.name))
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", test.name, err)
			}
			rendered := strings.ReplaceAll(string(payload), "replace-with-daemon-layout-id", "fixture-layout")
			rendered = strings.ReplaceAll(rendered, "replace-with-sha256-manifest-digest", "sha256:"+strings.Repeat("a", 64))
			rendered = strings.ReplaceAll(rendered, "evaluation.example/mydocker:replace-before-run", "evaluation.example/mydocker:test")
			rendered = strings.ReplaceAll(rendered, "replace-with-environment-id", "disposable-linux-vm")
			rendered = strings.ReplaceAll(rendered, "replace-before-run", "rootful-disposable-vm")
			loaded, err := loadScenario("-", strings.NewReader(rendered))
			if err != nil {
				t.Fatalf("loadScenario(rendered %s) error = %v", test.name, err)
			}
			if err := loaded.Validate(); err != nil {
				t.Fatalf("Validate(rendered %s) error = %v", test.name, err)
			}
			if loaded.SchemaVersion != imageScenarioVersion || loaded.Kind != imageImportScenarioKind || loaded.Classification != test.classification {
				t.Fatalf("rendered template identity = %#v", loaded)
			}
		})
	}
}

// TestImageLifecycleTemplatesRenderIntoValidClosedScenarios verifies both
// checked-in M4B templates become executable only after their explicit digest
// and environment placeholders are resolved by an operator.
func TestImageLifecycleTemplatesRenderIntoValidClosedScenarios(t *testing.T) {
	for _, test := range []struct {
		name           string
		classification string
	}{
		{name: "oci-image-lifecycle-cold.template.json", classification: "cold"},
		{name: "oci-image-lifecycle-warm.template.json", classification: "warm"},
	} {
		t.Run(test.classification, func(t *testing.T) {
			payload, err := os.ReadFile(filepath.Join("..", "..", "scenarios", test.name))
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", test.name, err)
			}
			template, err := loadScenario("-", strings.NewReader(string(payload)))
			if err != nil {
				t.Fatalf("loadScenario(template %s) error = %v", test.name, err)
			}
			if err := template.Validate(); err == nil {
				t.Fatal("unresolved manifest digest placeholder unexpectedly became executable or baseline-eligible")
			}
			rendered := strings.ReplaceAll(string(payload), "replace-with-sha256-manifest-digest", "sha256:"+strings.Repeat("a", 64))
			rendered = strings.ReplaceAll(rendered, "replace-with-environment-id", "disposable-linux-vm")
			rendered = strings.ReplaceAll(rendered, "replace-before-run", "rootful-disposable-vm")
			loaded, err := loadScenario("-", strings.NewReader(rendered))
			if err != nil {
				t.Fatalf("loadScenario(rendered %s) error = %v", test.name, err)
			}
			if err := loaded.Validate(); err != nil {
				t.Fatalf("Validate(rendered %s) error = %v", test.name, err)
			}
			if loaded.SchemaVersion != imageLifecycleVersion || loaded.Kind != imageLifecycleScenarioKind || loaded.Classification != test.classification {
				t.Fatalf("rendered M4B template identity = %#v", loaded)
			}
		})
	}
}

// TestStrictScenarioRejectsAmbiguousDocuments verifies scenario evidence cannot
// be reinterpreted through duplicate keys, case aliases, lossy UTF-8, or a second value.
func TestStrictScenarioRejectsAmbiguousDocuments(t *testing.T) {
	canonical := []byte(encodeScenario(t, validScenario("cold", 1)))
	invalidUTF8 := append([]byte(nil), canonical...)
	nameValue := bytes.Index(invalidUTF8, []byte(`"name":"`))
	if nameValue < 0 {
		t.Fatal("encoded scenario omitted name")
	}
	invalidUTF8[nameValue+len(`"name":"`)] = 0xff
	tests := []struct {
		name    string
		payload []byte
	}{
		{
			name: "duplicate decoded key",
			payload: bytes.Replace(canonical, []byte(`"schema_version":1`),
				[]byte(`"schema_version":1,"\u0073chema_version":1`), 1),
		},
		{
			name:    "case aliased struct field",
			payload: bytes.Replace(canonical, []byte(`"schema_version"`), []byte(`"Schema_Version"`), 1),
		},
		{
			name:    "invalid UTF-8",
			payload: invalidUTF8,
		},
		{
			name:    "second JSON value",
			payload: append(append([]byte(nil), canonical...), []byte("\n{}")...),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := loadScenario("-", bytes.NewReader(test.payload)); err == nil {
				t.Fatal("loadScenario() accepted an ambiguous document")
			}
		})
	}
}

// TestRandomIdentitySatisfiesPublicContract verifies real evaluation IDs are distinct and path safe.
func TestRandomIdentitySatisfiesPublicContract(t *testing.T) {
	first, err := randomIdentity("sandbox")
	if err != nil {
		t.Fatalf("randomIdentity: %v", err)
	}
	second, err := randomIdentity("sandbox")
	if err != nil {
		t.Fatalf("randomIdentity second: %v", err)
	}
	if first == second {
		t.Fatal("random evaluation identities unexpectedly match")
	}
	if err := v1.ValidateResourceID("sandbox_id", first); err != nil {
		t.Fatalf("generated resource identity: %v", err)
	}
}

// TestImageImportScenarioRecordsPublicLatencyAndDaemonStages verifies the M4A
// runner uses only public image APIs and retains the pinned input and all three
// duration-bearing daemon phases in provenance-bearing raw-v5 evidence.
func TestImageImportScenarioRecordsPublicLatencyAndDaemonStages(t *testing.T) {
	input := validImageImportScenario("cold", 1)
	fake := &fakeEvaluationClient{}
	status, stdout, stderr := runFakeScenario(t, input, fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	wantCalls := []string{"info", "storage.info", "events", "image.import", "image.ensure", "events", "events"}
	if !reflect.DeepEqual(fake.calls, wantCalls) {
		t.Fatalf("calls = %#v, want public M4A sequence %#v", fake.calls, wantCalls)
	}
	callerPhases := make(map[string]bool)
	stagePhases := make(map[string]bool)
	inventoryRecorded := false
	records := decodeRecords(t, stdout)
	for _, record := range records {
		if record.SchemaVersion != imageRawSchemaVersion || record.ImageInput == nil {
			t.Fatalf("M4A raw provenance = %#v", record)
		}
		if record.ImageInput.ManifestDigest != input.ImageImport.ManifestDigest || record.ImageInput.LayoutID != input.ImageImport.LayoutID {
			t.Fatalf("M4A input evidence = %#v", record.ImageInput)
		}
		if record.Environment.FilesystemProfile != "oci-image-import" || record.Environment.NetworkMode != "not-applicable" || record.Environment.Cache.Content != imageCacheCold || record.Environment.Cache.UnpackedChain != imageCacheCold {
			t.Fatalf("M4A environment inventory = %#v", record.Environment)
		}
		if record.RecordType == "caller_span" && (record.Phase == "image_import_api_latency" || record.Phase == "image_ensure_api_latency") {
			callerPhases[record.Phase] = record.DurationNanoseconds != nil && record.Success != nil && *record.Success
		}
		if record.RecordType == "stage_event" && (record.Phase == "image_import" || record.Phase == "digest_verification" || record.Phase == "layer_unpack") {
			stagePhases[record.Phase] = record.Event != nil && record.Event.DurationNanoseconds != nil
		}
		if record.RecordType == "image_inventory" {
			inventoryRecorded = record.ImageInventory != nil && record.ImageInventory.ContentLogicalBytes == 190 &&
				record.ImageInventory.ContentUniqueBytes == 190 && record.ImageInventory.ContentDedupRatio == 0 &&
				record.ImageInventory.UnpackedInodes == 2 && record.ImageInventory.ContentByteBasis == "compressed-descriptor-bytes" &&
				record.ImageInventory.UnpackedScope == "final-chain-unique-inodes"
		}
	}
	if !reflect.DeepEqual(callerPhases, map[string]bool{"image_import_api_latency": true, "image_ensure_api_latency": true}) {
		t.Fatalf("caller metric evidence = %#v", callerPhases)
	}
	if !reflect.DeepEqual(stagePhases, map[string]bool{"image_import": true, "digest_verification": true, "layer_unpack": true}) {
		t.Fatalf("daemon stage evidence = %#v", stagePhases)
	}
	if !inventoryRecorded {
		t.Fatal("M4A run omitted authoritative image inventory evidence")
	}
	last := records[len(records)-1]
	if last.Summary == nil || !last.Summary.LifecycleSuccess || !last.Summary.EventEvidenceComplete || last.Summary.ExpectedOperations != 1 || last.Summary.CompletedOperations != 1 || last.Summary.FormalSamples != 1 {
		t.Fatalf("M4A summary = %#v", last)
	}
	if last.Summary.BaselineEligible || last.Summary.EvidenceQuality != "debug" || !reflect.DeepEqual(last.Summary.IneligibilityReasons, []string{"managed_storage_environment_unavailable"}) {
		t.Fatalf("M4A managed-storage baseline gate = %#v", last.Summary)
	}
}

// TestImageImportBaselineRequiresTheSelectedLayoutProvenance verifies M4A unlocks only when StorageInfo covers both image-root and its opaque source ID.
func TestImageImportBaselineRequiresTheSelectedLayoutProvenance(t *testing.T) {
	input := validImageImportScenario("cold", 1)
	for _, test := range []struct {
		name        string
		storageInfo v1.StorageInfoResponse
		eligible    bool
		wantReason  []string
	}{
		{name: "matching layout", storageInfo: validManagedStorageInfo(input.ImageImport.LayoutID), eligible: true},
		{name: "different layout", storageInfo: validManagedStorageInfo("different-layout"), wantReason: []string{"managed_storage_environment_unavailable"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeEvaluationClient{storageInfo: test.storageInfo}
			status, stdout, stderr := runFakeScenario(t, input, fake)
			if status != 0 {
				t.Fatalf("status = %d, stderr = %s", status, stderr)
			}
			records := decodeRecords(t, stdout)
			for _, record := range records {
				if record.Environment.ManagedStorage == nil || !reflect.DeepEqual(*record.Environment.ManagedStorage, test.storageInfo.ManagedStorage) {
					t.Fatalf("raw record changed managed storage facts: got=%#v want=%#v", record.Environment.ManagedStorage, test.storageInfo.ManagedStorage)
				}
			}
			summary := records[len(records)-1].Summary
			if summary == nil || summary.BaselineEligible != test.eligible || !reflect.DeepEqual(summary.IneligibilityReasons, test.wantReason) {
				t.Fatalf("M4A storage gate summary = %#v", summary)
			}
		})
	}
}

// TestWarmImageImportRunsOneWarmupBeforeAFormalNoop verifies warm M4A evidence
// retains the unmeasured import while requiring the formal operation to make no
// durable Image/reference change.
func TestWarmImageImportRunsOneWarmupBeforeAFormalNoop(t *testing.T) {
	fake := &fakeEvaluationClient{}
	status, stdout, stderr := runFakeScenario(t, validImageImportScenario("warm", 1), fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	wantCalls := []string{
		"info", "storage.info", "events",
		"image.import", "image.ensure", "events",
		"image.import", "image.ensure", "events", "events",
	}
	if !reflect.DeepEqual(fake.calls, wantCalls) {
		t.Fatalf("warm image calls = %#v, want %#v", fake.calls, wantCalls)
	}
	completeResults := make(map[string]string)
	inventories := make(map[string]int)
	records := decodeRecords(t, stdout)
	for _, record := range records {
		if record.RecordType == "stage_event" && record.Phase == "complete" && record.Event != nil {
			completeResults[record.Classification] = record.Event.Result
		}
		if record.RecordType == "image_inventory" {
			inventories[record.Classification]++
		}
	}
	if !reflect.DeepEqual(completeResults, map[string]string{"warmup": "succeeded", "warm": "noop"}) {
		t.Fatalf("warmup/formal terminal results = %#v", completeResults)
	}
	if !reflect.DeepEqual(inventories, map[string]int{"warmup": 1, "warm": 1}) {
		t.Fatalf("warmup/formal inventory records = %#v", inventories)
	}
	last := records[len(records)-1]
	if last.Summary == nil || !last.Summary.LifecycleSuccess || !last.Summary.EventEvidenceComplete || last.Summary.ExpectedOperations != 2 || last.Summary.CompletedOperations != 2 || last.Summary.FormalSamples != 1 {
		t.Fatalf("warm M4A summary = %#v", last)
	}
}

// TestWarmImageImportRejectsAStateChangingFormalSample verifies a warmup may
// publish missing metadata, but the following formal import must be a no-op.
func TestWarmImageImportRejectsAStateChangingFormalSample(t *testing.T) {
	fake := &fakeEvaluationClient{imageAPIResult: "succeeded"}
	fake.mutateImageEvent = func(stage string, event *v1.Event) {
		if stage == "complete" {
			event.Result = "succeeded"
			event.Reason = "none"
		}
	}
	status, stdout, stderr := runFakeScenario(t, validImageImportScenario("warm", 1), fake)
	if status != v1.ExitStatus(v1.CodeFailedPrecondition) {
		t.Fatalf("status = %d, want failed_precondition; stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	last := records[len(records)-1]
	if last.Summary == nil || last.Summary.LifecycleSuccess || !last.Summary.EventEvidenceComplete || last.Summary.FormalSamples != 0 || last.Success == nil || *last.Success {
		t.Fatalf("state-changing warm formal summary = %#v", last)
	}
}

// TestImageImportEvidenceRejectsMissingOrderedStage verifies a successful API
// result cannot qualify when one required daemon phase is absent.
func TestImageImportEvidenceRejectsMissingOrderedStage(t *testing.T) {
	fake := &fakeEvaluationClient{omitImageStage: "digest_verification"}
	status, stdout, stderr := runFakeScenario(t, validImageImportScenario("cold", 1), fake)
	if status == 0 {
		t.Fatalf("missing stage unexpectedly succeeded; stderr = %s", stderr)
	}
	records := decodeRecords(t, stdout)
	last := records[len(records)-1]
	if last.Summary == nil || !last.Summary.LifecycleSuccess || last.Summary.EventEvidenceComplete || last.Success == nil || *last.Success {
		t.Fatalf("missing ordered-stage summary = %#v", last)
	}
}

// TestImageImportEvidenceRejectsWrongEventContracts verifies event type,
// target, ordering, result, and API-result binding are all checked before an
// M4A daemon duration can qualify as evidence.
func TestImageImportEvidenceRejectsWrongEventContracts(t *testing.T) {
	differentDigest := "sha256:" + strings.Repeat("b", 64)
	tests := []struct {
		name   string
		mutate func(string, *v1.Event)
	}{
		{
			name: "operation type",
			mutate: func(stage string, event *v1.Event) {
				if stage == "image_import" {
					event.Type = "remove"
				}
			},
		},
		{
			name: "manifest target",
			mutate: func(stage string, event *v1.Event) {
				if stage == "image_import" {
					event.Target.ID = differentDigest
					event.Resources = []v1.ResourceRef{event.Target}
				}
			},
		},
		{
			name: "ordered phase",
			mutate: func(stage string, event *v1.Event) {
				if stage == "digest_verification" {
					event.Stage = "layer_unpack"
				}
			},
		},
		{
			name: "nonterminal result",
			mutate: func(stage string, event *v1.Event) {
				if stage == "image_import" {
					event.Result = "noop"
				}
			},
		},
		{
			name: "API terminal result",
			mutate: func(stage string, event *v1.Event) {
				if stage == "complete" {
					event.Result = "noop"
					event.Reason = "none"
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeEvaluationClient{mutateImageEvent: test.mutate}
			status, stdout, stderr := runFakeScenario(t, validImageImportScenario("cold", 1), fake)
			if status != v1.ExitStatus(v1.CodeInternal) {
				t.Fatalf("status = %d, want internal evidence conflict; stderr = %s", status, stderr)
			}
			records := decodeRecords(t, stdout)
			last := records[len(records)-1]
			if last.Summary == nil || !last.Summary.LifecycleSuccess || last.Summary.EventEvidenceComplete || last.Success == nil || *last.Success {
				t.Fatalf("invalid image event summary = %#v", last)
			}
		})
	}
}

// TestImageImportRejectsMissingInventory verifies a successful import is not a
// complete sample unless the read-only EnsureImage result supplies validated,
// path-free storage accounting.
func TestImageImportRejectsMissingInventory(t *testing.T) {
	fake := &fakeEvaluationClient{omitImageInventory: true}
	status, stdout, stderr := runFakeScenario(t, validImageImportScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeInternal) {
		t.Fatalf("status = %d, want internal inventory failure; stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	for _, record := range records {
		if record.RecordType == "image_inventory" {
			t.Fatalf("missing EnsureImage inventory produced a raw inventory record: %#v", record)
		}
	}
	last := records[len(records)-1]
	if last.Summary == nil || last.Summary.LifecycleSuccess || !last.Summary.EventEvidenceComplete || last.Summary.FormalSamples != 0 || last.Success == nil || *last.Success {
		t.Fatalf("missing inventory summary = %#v", last)
	}
}

// TestImageImportEvidenceRejectsMissingStageDuration verifies a successful API
// response cannot become complete benchmark evidence when one daemon phase has
// no same-process monotonic duration.
func TestImageImportEvidenceRejectsMissingStageDuration(t *testing.T) {
	fake := &fakeEvaluationClient{omitImageDuration: "layer_unpack"}
	status, stdout, stderr := runFakeScenario(t, validImageImportScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeUnavailable) {
		t.Fatalf("status = %d, want unavailable stage evidence; stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	last := records[len(records)-1]
	if last.SchemaVersion != imageRawSchemaVersion || last.Summary == nil || !last.Summary.LifecycleSuccess || last.Summary.EventEvidenceComplete || last.Success == nil || *last.Success {
		t.Fatalf("missing M4A stage-duration summary = %#v", last)
	}
}

// TestImageImportScenarioValidationBindsCacheState verifies cold and warm
// classifications cannot silently contradict content/unpacked preconditions.
func TestImageImportScenarioValidationBindsCacheState(t *testing.T) {
	if err := validImageImportScenario("cold", 1).Validate(); err != nil {
		t.Fatalf("valid cold image scenario: %v", err)
	}
	if err := validImageImportScenario("warm", 1).Validate(); err != nil {
		t.Fatalf("valid warm image scenario: %v", err)
	}
	wrongCache := validImageImportScenario("cold", 1)
	wrongCache.Environment.Cache.Content = imageCacheWarm
	if err := wrongCache.Validate(); err == nil {
		t.Fatal("cold image scenario accepted warm content evidence")
	}
	multipleCold := validImageImportScenario("cold", 2)
	if err := multipleCold.Validate(); err == nil {
		t.Fatal("cold image scenario accepted repeated samples in one mutated storage root")
	}
	mutableSelection := validImageImportScenario("cold", 1)
	mutableSelection.ImageImport.ManifestDigest = ""
	if err := mutableSelection.Validate(); err == nil {
		t.Fatal("image scenario accepted a mutable layout-default selection")
	}
}

// TestImageScenarioDigestBindsManifest verifies changing only the selected OCI
// manifest changes the canonical scenario identity attached to every raw line.
func TestImageScenarioDigestBindsManifest(t *testing.T) {
	first := validImageImportScenario("cold", 1)
	second := first
	copyInput := *first.ImageImport
	copyInput.ManifestDigest = "sha256:" + strings.Repeat("b", 64)
	second.ImageImport = &copyInput
	firstDigest, err := canonicalScenarioDigest(first)
	if err != nil {
		t.Fatalf("digest first image scenario: %v", err)
	}
	secondDigest, err := canonicalScenarioDigest(second)
	if err != nil {
		t.Fatalf("digest second image scenario: %v", err)
	}
	if firstDigest == secondDigest {
		t.Fatal("manifest digest change did not change canonical scenario identity")
	}
}

// TestImageLifecycleScenarioUsesPublicImageCreateAndRawV6Stages verifies one
// cold M4B run sends image_digest without rootfs and preserves all filesystem
// stage durations under the provenance-bearing raw-v6 schema.
func TestImageLifecycleScenarioUsesPublicImageCreateAndRawV6Stages(t *testing.T) {
	input := validImageLifecycleScenario("cold", 1)
	fake := &fakeEvaluationClient{}
	status, stdout, stderr := runFakeScenario(t, input, fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	if len(fake.containerRequests) != 1 {
		t.Fatalf("CreateContainer requests = %d, want 1", len(fake.containerRequests))
	}
	if strings.Contains(stdout, `"layout_id"`) {
		t.Fatal("M4B raw-v6 evidence invented an image-import layout source")
	}
	request := fake.containerRequests[0]
	if request.ImageDigest != input.ImageDigest || request.RootFS != "" || request.AttemptID == "" {
		t.Fatalf("image-backed public request = %#v", request)
	}
	wantDigest, err := canonicalScenarioDigest(input)
	if err != nil {
		t.Fatalf("canonicalScenarioDigest: %v", err)
	}
	stages := make(map[string]bool)
	records := decodeRecords(t, stdout)
	for _, record := range records {
		if record.SchemaVersion != imageLifecycleRawVersion || record.Scenario.DigestSHA256 != wantDigest {
			t.Fatalf("M4B raw provenance = %#v", record)
		}
		if record.ImageInput == nil || record.ImageInput.ManifestDigest != input.ImageDigest || record.ImageInput.LayoutID != "" {
			t.Fatalf("M4B immutable image evidence = %#v", record.ImageInput)
		}
		if record.Environment.FilesystemProfile != "oci-image-lifecycle-overlay" || record.Environment.NetworkMode != "loopback" {
			t.Fatalf("M4B environment profile = %#v", record.Environment)
		}
		if record.RecordType == "stage_event" {
			for _, stage := range imageLifecycleEventStages {
				if record.Phase == stage {
					stages[stage] = record.Event != nil && record.Event.DurationNanoseconds != nil
				}
			}
		}
	}
	if !reflect.DeepEqual(stages, map[string]bool{
		"snapshot_prepare": true, "overlay_mount": true, "bundle_prepare": true,
	}) {
		t.Fatalf("M4B filesystem stage evidence = %#v", stages)
	}
	last := records[len(records)-1]
	if last.Summary == nil || !last.Summary.LifecycleSuccess || !last.Summary.EventEvidenceComplete || last.Summary.FormalSamples != 1 {
		t.Fatalf("M4B summary = %#v", last)
	}
	if last.Summary.BaselineEligible || !reflect.DeepEqual(last.Summary.IneligibilityReasons, []string{"managed_storage_environment_unavailable"}) {
		t.Fatalf("M4B managed-storage baseline gate = %#v", last.Summary)
	}
}

// TestImageLifecycleBaselineRequiresImageRootProvenance verifies M4B does not require a layout once the immutable image is already managed.
func TestImageLifecycleBaselineRequiresImageRootProvenance(t *testing.T) {
	input := validImageLifecycleScenario("cold", 1)
	storageInfo := validManagedStorageInfo()
	fake := &fakeEvaluationClient{storageInfo: storageInfo}
	status, stdout, stderr := runFakeScenario(t, input, fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	for _, record := range records {
		if record.Environment.ManagedStorage == nil || !reflect.DeepEqual(*record.Environment.ManagedStorage, storageInfo.ManagedStorage) {
			t.Fatalf("raw record changed M4B managed storage facts: got=%#v want=%#v", record.Environment.ManagedStorage, storageInfo.ManagedStorage)
		}
	}
	summary := records[len(records)-1].Summary
	if summary == nil || !summary.BaselineEligible || summary.EvidenceQuality != "baseline" || len(summary.IneligibilityReasons) != 0 {
		t.Fatalf("M4B storage gate summary = %#v", summary)
	}
}

// TestWarmImageLifecycleCreatesFreshAttemptPerSample verifies warm reuse is
// limited to the stable Sandbox and declared immutable/page caches: both the
// warmup and formal execution receive distinct Container and Attempt IDs.
func TestWarmImageLifecycleCreatesFreshAttemptPerSample(t *testing.T) {
	input := validImageLifecycleScenario("warm", 1)
	fake := &fakeEvaluationClient{}
	status, stdout, stderr := runFakeScenario(t, input, fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	if len(fake.containerRequests) != 2 {
		t.Fatalf("warm CreateContainer requests = %d, want warmup plus formal", len(fake.containerRequests))
	}
	first := fake.containerRequests[0]
	second := fake.containerRequests[1]
	if first.ContainerID == second.ContainerID || first.AttemptID == second.AttemptID {
		t.Fatalf("warm image lifecycle reused mutable Attempt identity: first=%#v second=%#v", first, second)
	}
	for _, request := range fake.containerRequests {
		if request.ImageDigest != input.ImageDigest || request.RootFS != "" {
			t.Fatalf("warm image request changed immutable source: %#v", request)
		}
	}
	stageCounts := make(map[string]map[string]int)
	for _, record := range decodeRecords(t, stdout) {
		if record.RecordType != "stage_event" {
			continue
		}
		for _, stage := range imageLifecycleEventStages {
			if record.Phase == stage {
				if stageCounts[record.Classification] == nil {
					stageCounts[record.Classification] = make(map[string]int)
				}
				stageCounts[record.Classification][stage]++
			}
		}
	}
	wantStages := map[string]map[string]int{
		"warmup": {"snapshot_prepare": 1, "overlay_mount": 1, "bundle_prepare": 1},
		"warm":   {"snapshot_prepare": 1, "overlay_mount": 1, "bundle_prepare": 1},
	}
	if !reflect.DeepEqual(stageCounts, wantStages) {
		t.Fatalf("per-Attempt M4B stages = %#v, want %#v", stageCounts, wantStages)
	}
	records := decodeRecords(t, stdout)
	last := records[len(records)-1]
	if last.Summary == nil || !last.Summary.LifecycleSuccess || !last.Summary.EventEvidenceComplete || last.Summary.FormalSamples != 1 || last.Summary.ExpectedOperations != 11 {
		t.Fatalf("warm M4B summary = %#v", last)
	}
}

// TestImageLifecycleEvidenceRejectsMissingFilesystemStage verifies a public
// create success cannot qualify when the daemon omits one required M4B phase.
func TestImageLifecycleEvidenceRejectsMissingFilesystemStage(t *testing.T) {
	fake := &fakeEvaluationClient{omitFilesystemStage: "bundle_prepare"}
	status, stdout, stderr := runFakeScenario(t, validImageLifecycleScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeUnavailable) {
		t.Fatalf("status = %d, want unavailable; stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	last := records[len(records)-1]
	if last.Summary == nil || !last.Summary.LifecycleSuccess || last.Summary.EventEvidenceComplete || last.Success == nil || *last.Success {
		t.Fatalf("missing M4B stage summary = %#v", last)
	}
}

// TestImageLifecycleEvidenceRejectsMissingFilesystemDuration verifies a stage
// without daemon same-process timing remains unavailable rather than zero.
func TestImageLifecycleEvidenceRejectsMissingFilesystemDuration(t *testing.T) {
	fake := &fakeEvaluationClient{omitFilesystemDuration: "bundle_prepare"}
	status, stdout, stderr := runFakeScenario(t, validImageLifecycleScenario("cold", 1), fake)
	if status != v1.ExitStatus(v1.CodeUnavailable) {
		t.Fatalf("status = %d, want unavailable; stderr = %s", status, stderr)
	}
	records := decodeRecords(t, stdout)
	last := records[len(records)-1]
	if last.SchemaVersion != imageLifecycleRawVersion || last.Summary == nil || last.Summary.EventEvidenceComplete {
		t.Fatalf("missing M4B duration summary = %#v", last)
	}
}

// TestImageLifecycleEvidenceRejectsWrongFilesystemContracts verifies stage
// target, Attempt identity, order, and pending-result semantics remain bound
// to the public Container create operation.
func TestImageLifecycleEvidenceRejectsWrongFilesystemContracts(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(string, *v1.Event)
	}{
		{
			name: "container target",
			mutate: func(stage string, event *v1.Event) {
				if stage == "snapshot_prepare" {
					event.Target.ID = "different-container"
					event.Resources[1] = event.Target
				}
			},
		},
		{
			name: "attempt identity",
			mutate: func(stage string, event *v1.Event) {
				if stage == "snapshot_prepare" {
					event.Resources[2].ID = "different-attempt"
				}
			},
		},
		{
			name: "stage order",
			mutate: func(stage string, event *v1.Event) {
				if stage == "overlay_mount" {
					event.Stage = "bundle_prepare"
				}
			},
		},
		{
			name: "stage result",
			mutate: func(stage string, event *v1.Event) {
				if stage == "snapshot_prepare" {
					event.Result = "noop"
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeEvaluationClient{mutateFilesystemEvent: test.mutate}
			status, stdout, stderr := runFakeScenario(t, validImageLifecycleScenario("cold", 1), fake)
			if status != v1.ExitStatus(v1.CodeInternal) {
				t.Fatalf("status = %d, want internal evidence conflict; stderr = %s", status, stderr)
			}
			records := decodeRecords(t, stdout)
			last := records[len(records)-1]
			if last.Summary == nil || !last.Summary.LifecycleSuccess || last.Summary.EventEvidenceComplete || last.Success == nil || *last.Success {
				t.Fatalf("invalid M4B event summary = %#v", last)
			}
		})
	}
}

// TestImageLifecycleScenarioValidationClosesCacheSemantics verifies v3 binds
// executable, kill, immutable-cache, snapshot, and page-cache declarations.
func TestImageLifecycleScenarioValidationClosesCacheSemantics(t *testing.T) {
	if err := validImageLifecycleScenario("cold", 1).Validate(); err != nil {
		t.Fatalf("valid cold image lifecycle: %v", err)
	}
	if err := validImageLifecycleScenario("warm", 2).Validate(); err != nil {
		t.Fatalf("valid warm image lifecycle: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*scenario)
	}{
		{name: "rootfs", mutate: func(input *scenario) { input.RootFS = "forbidden" }},
		{name: "mutable digest", mutate: func(input *scenario) { input.ImageDigest = "latest" }},
		{name: "missing executable", mutate: func(input *scenario) { input.Process.Argv = nil }},
		{name: "missing kill policy", mutate: func(input *scenario) { input.KillPolicy = v1.TerminationPolicy{} }},
		{name: "content absent", mutate: func(input *scenario) { input.Environment.Cache.Content = imageCacheCold }},
		{name: "snapshot reused", mutate: func(input *scenario) { input.Environment.Cache.Snapshot = "present-reused" }},
		{name: "warm page cache", mutate: func(input *scenario) { input.Environment.Cache.PageCache = imageLifecyclePageWarm }},
		{name: "multiple cold samples", mutate: func(input *scenario) { input.Samples = 2 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := validImageLifecycleScenario("cold", 1)
			test.mutate(&input)
			if err := input.Validate(); err == nil {
				t.Fatal("closed M4B scenario accepted contradictory input")
			}
		})
	}
}

// TestImageLifecycleScenarioDigestBindsManifest verifies changing only the
// M4B manifest digest changes the canonical scenario identity.
func TestImageLifecycleScenarioDigestBindsManifest(t *testing.T) {
	first := validImageLifecycleScenario("cold", 1)
	second := first
	second.ImageDigest = "sha256:" + strings.Repeat("b", 64)
	firstDigest, err := canonicalScenarioDigest(first)
	if err != nil {
		t.Fatalf("digest first lifecycle scenario: %v", err)
	}
	secondDigest, err := canonicalScenarioDigest(second)
	if err != nil {
		t.Fatalf("digest second lifecycle scenario: %v", err)
	}
	if firstDigest == secondDigest {
		t.Fatal("M4B manifest digest change did not change canonical scenario identity")
	}
}

// TestNetworkLifecycleScenarioUsesPublicBridgeAndRawV8Stages verifies one cold
// M4C run preserves its immutable public intent, six setup stages, environment,
// scenario digest, and summary without querying private managed storage.
func TestNetworkLifecycleScenarioUsesPublicBridgeAndRawV8Stages(t *testing.T) {
	input := validNetworkLifecycleScenario("cold", 1)
	fake := &fakeEvaluationClient{}
	status, stdout, stderr := runFakeScenario(t, input, fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	if len(fake.sandboxRequests) != 1 || !reflect.DeepEqual(fake.sandboxRequests[0].Spec.Network, input.Sandbox.Network) {
		t.Fatalf("public bridge request = %#v, want %#v", fake.sandboxRequests, input.Sandbox.Network)
	}
	for _, call := range fake.calls {
		if call == "storage.info" {
			t.Fatalf("prepared-rootfs network lifecycle unexpectedly queried managed image storage: calls=%#v", fake.calls)
		}
	}
	wantDigest, err := canonicalScenarioDigest(input)
	if err != nil {
		t.Fatalf("canonicalScenarioDigest: %v", err)
	}
	stages := make(map[string]bool)
	networkObservation := false
	records := decodeRecords(t, stdout)
	for _, record := range records {
		if record.SchemaVersion != networkLifecycleRawVersion || record.Scenario.DigestSHA256 != wantDigest {
			t.Fatalf("M4C raw provenance = %#v", record)
		}
		if record.NetworkInput == nil || !reflect.DeepEqual(*record.NetworkInput, input.Sandbox.Network) || record.ImageInput != nil {
			t.Fatalf("M4C immutable network input = %#v", record.NetworkInput)
		}
		if record.Environment.FilesystemProfile != "prepared-rootfs-network-lifecycle" || record.Environment.NetworkMode != v1.NetworkModeBridge ||
			record.Environment.ScenarioTag != "prepared-rootfs+bridge-network/cold" || record.Environment.EvaluatorBuildCommit == "" {
			t.Fatalf("M4C environment metadata = %#v", record.Environment)
		}
		if record.RecordType == "stage_event" {
			for _, stage := range networkLifecycleEventStages {
				if record.Phase == stage {
					stages[stage] = record.Event != nil && record.Event.DurationNanoseconds != nil
				}
			}
		}
		if record.RecordType == "network_observation" {
			networkObservation = record.NetworkStatus != nil && record.NetworkStatus.Ready &&
				len(record.NetworkStatus.Attachments) == 1 && record.NetworkStatus.Attachments[0].Address == "198.18.64.10" &&
				record.OperationID != "" && record.Success != nil && *record.Success
		}
	}
	wantStages := map[string]bool{
		"reserve_ip": true, "create_link": true, "attach_bridge": true,
		"configure_network": true, "configure_firewall": true, "verify_network": true,
	}
	if !reflect.DeepEqual(stages, wantStages) || !networkObservation {
		t.Fatalf("M4C network stage/Ready evidence = %#v/%v, want %#v/true", stages, networkObservation, wantStages)
	}
	last := records[len(records)-1]
	if last.Summary == nil || !last.Summary.LifecycleSuccess || !last.Summary.EventEvidenceComplete || last.Summary.FormalSamples != 1 ||
		last.Summary.BaselineEligible || !reflect.DeepEqual(last.Summary.IneligibilityReasons, []string{"scenario_declares_debug_evidence"}) {
		t.Fatalf("M4C summary = %#v", last)
	}
}

// TestWarmNetworkLifecycleKeepsSetupOutsideAttemptBoundary verifies warm M4C
// evidence creates one stable Sandbox, records setup at index -1, and gives
// warmup/formal Attempts fresh identities under the existing warm boundary.
func TestWarmNetworkLifecycleKeepsSetupOutsideAttemptBoundary(t *testing.T) {
	input := validNetworkLifecycleScenario("warm", 1)
	fake := &fakeEvaluationClient{}
	status, stdout, stderr := runFakeScenario(t, input, fake)
	if status != 0 {
		t.Fatalf("status = %d, stderr = %s", status, stderr)
	}
	if len(fake.sandboxRequests) != 1 || len(fake.containerRequests) != 2 {
		t.Fatalf("warm M4C resources = sandboxes:%d containers:%d, want 1/2", len(fake.sandboxRequests), len(fake.containerRequests))
	}
	if fake.containerRequests[0].ContainerID == fake.containerRequests[1].ContainerID || fake.containerRequests[0].AttemptID == fake.containerRequests[1].AttemptID {
		t.Fatalf("warm M4C reused mutable Attempt identity: %#v", fake.containerRequests)
	}
	networkStages := 0
	formalBoundary := false
	for _, record := range decodeRecords(t, stdout) {
		if record.RecordType == "stage_event" {
			for _, stage := range networkLifecycleEventStages {
				if record.Phase == stage {
					networkStages++
					if record.Classification != "warm" || record.SampleIndex != -1 {
						t.Fatalf("warm network setup leaked into an Attempt sample: %#v", record)
					}
				}
			}
		}
		if record.RecordType == "caller_span" && record.Phase == "warm.create_container_to_running" && record.Classification == "warm" && record.SampleIndex == 0 {
			formalBoundary = len(record.OperationIDs) == 2 && record.DurationNanoseconds != nil
		}
	}
	if networkStages != len(networkLifecycleEventStages) || !formalBoundary {
		t.Fatalf("warm M4C network stages/formal boundary = %d/%v", networkStages, formalBoundary)
	}
}

// TestNetworkLifecycleEvidenceRejectsMissingStageOrDuration verifies successful
// lifecycle calls remain separately visible when M4C event evidence is incomplete.
func TestNetworkLifecycleEvidenceRejectsMissingStageOrDuration(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*fakeEvaluationClient)
	}{
		{name: "missing stage", configure: func(fake *fakeEvaluationClient) { fake.omitNetworkStage = "configure_firewall" }},
		{name: "missing duration", configure: func(fake *fakeEvaluationClient) { fake.omitNetworkDuration = "configure_firewall" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeEvaluationClient{}
			test.configure(fake)
			status, stdout, stderr := runFakeScenario(t, validNetworkLifecycleScenario("cold", 1), fake)
			if status != v1.ExitStatus(v1.CodeUnavailable) {
				t.Fatalf("status = %d, want unavailable; stderr = %s", status, stderr)
			}
			records := decodeRecords(t, stdout)
			last := records[len(records)-1]
			if last.SchemaVersion != networkLifecycleRawVersion || last.Summary == nil || !last.Summary.LifecycleSuccess ||
				last.Summary.EventEvidenceComplete || last.Success == nil || *last.Success || last.Error == nil || last.Error.Code != v1.CodeUnavailable {
				t.Fatalf("incomplete M4C evidence summary = %#v", last)
			}
		})
	}
}

// TestNetworkLifecycleEvidenceRejectsIdentityAndOrderConflicts verifies M4C
// raw evidence cannot be rebound to another Sandbox or reordered after capture.
func TestNetworkLifecycleEvidenceRejectsIdentityAndOrderConflicts(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(string, *v1.Event)
	}{
		{
			name: "sandbox target",
			mutate: func(stage string, event *v1.Event) {
				if stage == "reserve_ip" {
					event.Target.ID = "different-sandbox"
					event.Resources[0] = event.Target
				}
			},
		},
		{
			name: "stage order",
			mutate: func(stage string, event *v1.Event) {
				if stage == "create_link" {
					event.Stage = "attach_bridge"
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeEvaluationClient{mutateNetworkEvent: test.mutate}
			status, stdout, stderr := runFakeScenario(t, validNetworkLifecycleScenario("cold", 1), fake)
			if status != v1.ExitStatus(v1.CodeInternal) {
				t.Fatalf("status = %d, want internal evidence conflict; stderr = %s", status, stderr)
			}
			last := decodeRecords(t, stdout)
			summary := last[len(last)-1]
			if summary.Summary == nil || !summary.Summary.LifecycleSuccess || summary.Summary.EventEvidenceComplete || summary.Error == nil || summary.Error.Code != v1.CodeInternal {
				t.Fatalf("conflicting M4C evidence summary = %#v", summary)
			}
		})
	}
}

// TestNetworkLifecycleFailureRetainsRawV8Metadata verifies a failed public
// bridge create still seals its scenario, build/environment, policy, and typed
// failure without counting a formal sample.
func TestNetworkLifecycleFailureRetainsRawV8Metadata(t *testing.T) {
	input := validNetworkLifecycleScenario("cold", 1)
	fake := &fakeEvaluationClient{failPhase: "sandbox.create"}
	status, stdout, stderr := runFakeScenario(t, input, fake)
	if status != v1.ExitStatus(v1.CodeFailedPrecondition) {
		t.Fatalf("status = %d, want failed precondition; stderr = %s", status, stderr)
	}
	wantDigest, err := canonicalScenarioDigest(input)
	if err != nil {
		t.Fatalf("canonicalScenarioDigest: %v", err)
	}
	records := decodeRecords(t, stdout)
	last := records[len(records)-1]
	if last.SchemaVersion != networkLifecycleRawVersion || last.Scenario.DigestSHA256 != wantDigest || last.NetworkInput == nil ||
		last.Environment.EvaluatorBuildCommit == "" || last.Error == nil || last.Error.Code != v1.CodeFailedPrecondition ||
		last.Summary == nil || last.Summary.LifecycleSuccess || last.Summary.FormalSamples != 0 || last.Success == nil || *last.Success {
		t.Fatalf("failed M4C raw metadata = %#v", last)
	}
}

// TestNetworkLifecycleScenarioValidationClosesBridgeAndCacheSemantics verifies
// schema-v5 is the only evaluator contract that accepts bridge and that its
// prepared-rootfs/cache declarations cannot masquerade as image evidence.
func TestNetworkLifecycleScenarioValidationClosesBridgeAndCacheSemantics(t *testing.T) {
	if err := validNetworkLifecycleScenario("cold", 1).Validate(); err != nil {
		t.Fatalf("valid cold network lifecycle: %v", err)
	}
	if err := validNetworkLifecycleScenario("warm", 2).Validate(); err != nil {
		t.Fatalf("valid warm network lifecycle: %v", err)
	}
	defaultDeny := validNetworkLifecycleScenario("cold", 1)
	defaultDeny.Sandbox.Network.EgressAllowlist = nil
	if err := defaultDeny.Validate(); err != nil {
		t.Fatalf("explicit empty default-deny egress policy: %v", err)
	}
	legacy := validScenario("cold", 1)
	legacy.Sandbox.Network = validNetworkLifecycleScenario("cold", 1).Sandbox.Network
	if err := legacy.Validate(); err == nil {
		t.Fatal("schema-v1 accepted bridge networking")
	}
	image := validImageLifecycleScenario("cold", 1)
	image.Sandbox.Network = validNetworkLifecycleScenario("cold", 1).Sandbox.Network
	if err := image.Validate(); err == nil {
		t.Fatal("schema-v3 accepted bridge networking")
	}
	tests := []struct {
		name   string
		mutate func(*scenario)
	}{
		{name: "loopback", mutate: func(input *scenario) { input.Sandbox.Network = v1.NetworkIntent{Mode: v1.NetworkModeLoopback} }},
		{name: "dynamic address", mutate: func(input *scenario) { input.Sandbox.Network.RequestedAddress = "" }},
		{name: "image digest", mutate: func(input *scenario) { input.ImageDigest = "sha256:" + strings.Repeat("a", 64) }},
		{name: "snapshot claim", mutate: func(input *scenario) { input.Environment.Cache.Snapshot = imageLifecycleSnapshot }},
		{name: "page cache claim", mutate: func(input *scenario) { input.Environment.Cache.PageCache = imageLifecyclePageCold }},
		{name: "cold warmup", mutate: func(input *scenario) { input.WarmupAttempts = 1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := validNetworkLifecycleScenario("cold", 1)
			test.mutate(&input)
			if err := input.Validate(); err == nil {
				t.Fatal("closed M4C scenario accepted contradictory input")
			}
		})
	}
}

// TestNetworkLifecycleScenarioDigestBindsPublicPolicy verifies address,
// publication roles, and egress authorization cannot change without producing
// a different canonical scenario identity.
func TestNetworkLifecycleScenarioDigestBindsPublicPolicy(t *testing.T) {
	first := validNetworkLifecycleScenario("cold", 1)
	second := first
	second.Sandbox = first.Sandbox
	second.Sandbox.Network = first.Sandbox.Network
	second.Sandbox.Network.RequestedAddress = "198.18.64.11"
	firstDigest, err := canonicalScenarioDigest(first)
	if err != nil {
		t.Fatalf("digest first network scenario: %v", err)
	}
	secondDigest, err := canonicalScenarioDigest(second)
	if err != nil {
		t.Fatalf("digest second network scenario: %v", err)
	}
	if firstDigest == secondDigest {
		t.Fatal("M4C requested-address change did not change canonical scenario identity")
	}
}

// TestNetworkLifecycleTemplatesRenderIntoValidClosedScenarios verifies the
// checked-in M4C templates require operator-supplied environment and network
// identities before they become executable inputs.
func TestNetworkLifecycleTemplatesRenderIntoValidClosedScenarios(t *testing.T) {
	for _, test := range []struct {
		name           string
		classification string
	}{
		{name: "network-lifecycle-bridge-cold.template.json", classification: "cold"},
		{name: "network-lifecycle-bridge-warm.template.json", classification: "warm"},
	} {
		t.Run(test.classification, func(t *testing.T) {
			payload, err := os.ReadFile(filepath.Join("..", "..", "scenarios", test.name))
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", test.name, err)
			}
			template, err := loadScenario("-", strings.NewReader(string(payload)))
			if err != nil {
				t.Fatalf("loadScenario(template %s) error = %v", test.name, err)
			}
			if err := template.Validate(); err == nil {
				t.Fatal("unresolved network placeholders unexpectedly became executable")
			}
			rendered := strings.ReplaceAll(string(payload), "replace-with-network-id", "network-blue")
			rendered = strings.ReplaceAll(rendered, "replace-with-sandbox-ip", "198.18.64.10")
			rendered = strings.ReplaceAll(rendered, "replace-with-control-host-ip", "127.0.0.1")
			rendered = strings.ReplaceAll(rendered, "replace-with-preview-host-ip", "127.0.0.1")
			rendered = strings.ReplaceAll(rendered, "replace-with-egress-ip", "192.0.2.53")
			rendered = strings.ReplaceAll(rendered, "replace-with-environment-id", "disposable-linux-vm")
			rendered = strings.ReplaceAll(rendered, "replace-before-run", "verified-before-run")
			loaded, err := loadScenario("-", strings.NewReader(rendered))
			if err != nil {
				t.Fatalf("loadScenario(rendered %s) error = %v", test.name, err)
			}
			if err := loaded.Validate(); err != nil {
				t.Fatalf("Validate(rendered %s) error = %v", test.name, err)
			}
			if loaded.SchemaVersion != networkLifecycleVersion || loaded.Kind != networkLifecycleScenarioKind || loaded.Classification != test.classification {
				t.Fatalf("rendered M4C template identity = %#v", loaded)
			}
		})
	}
}

// TestCheckedInScenariosValidate verifies both cold and warm examples remain executable inputs for this schema version.
func TestCheckedInScenariosValidate(t *testing.T) {
	paths := []string{
		filepath.Join("..", "..", "scenarios", "prepared-rootfs-loopback-cold.json"),
		filepath.Join("..", "..", "scenarios", "prepared-rootfs-loopback-warm.json"),
	}
	for _, path := range paths {
		loaded, err := loadScenario(path, strings.NewReader(""))
		if err != nil {
			t.Fatalf("load %s: %v", path, err)
		}
		if err := loaded.Validate(); err != nil {
			t.Fatalf("validate %s: %v", path, err)
		}
	}
}
