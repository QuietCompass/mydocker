package v1

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mydocker/internal/strictjson"
)

// TestResponseValidationAcceptsBoundedDTOs verifies each lifecycle resource and
// list response accepts complete v1 identity, phase, generation, and operation data.
func TestResponseValidationAcceptsBoundedDTOs(t *testing.T) {
	modified := false
	sandbox := validSandboxResponse("sandbox-one", "operation-sandbox")
	container := validContainerResponse("container-one", "sandbox-one", "attempt-one", "operation-container")
	event := validResponseEvent(1)
	frame := validResponseLogFrame(1, 1, "stdout", []byte("hello"))
	logCursor, err := NewLogCursor(frame.ContainerID, frame.AttemptID, frame.Cursor)
	if err != nil {
		t.Fatalf("NewLogCursor() error = %v", err)
	}
	responses := []struct {
		name     string
		validate func() error
	}{
		{name: "Info", validate: (InfoResponse{DaemonBuild: DaemonBuildIdentity{Source: DaemonBuildIdentitySource, VCSRevision: "revision-one", VCSModified: &modified}}).Validate},
		{name: "Storage info", validate: (StorageInfoResponse{ManagedStorage: validManagedStorageIdentity()}).Validate},
		{name: "Sandbox", validate: sandbox.Validate},
		{name: "Sandbox list", validate: (SandboxListResponse{Sandboxes: []Sandbox{sandbox.Sandbox}}).Validate},
		{name: "Container", validate: container.Validate},
		{name: "Container list", validate: (ContainerListResponse{Containers: []Container{container.Container}}).Validate},
		{name: "Operation", validate: (OperationResponse{Operation: *container.Operation}).Validate},
		{name: "Event", validate: event.Validate},
		{name: "Event list", validate: (EventListResponse{Events: []Event{event}, NextResumeToken: NewResumeToken(event.Sequence)}).Validate},
		{name: "Log frame", validate: frame.Validate},
		{name: "Log list", validate: (LogListResponse{Frames: []LogFrame{frame}, NextCursor: logCursor}).Validate},
	}
	for _, response := range responses {
		t.Run(response.name, func(t *testing.T) {
			if err := response.validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}

// TestResponseValidationAcceptsNetworkOperationStages verifies operation and
// event projections expose every resumable M4C network checkpoint.
func TestResponseValidationAcceptsNetworkOperationStages(t *testing.T) {
	stages := []string{
		"reserve_ip", "create_link", "attach_bridge",
		"configure_network", "configure_firewall", "verify_network",
	}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			operation := validResponseOperation("operation-network", "create", "sandbox", "sandbox-one")
			operation.State = "running"
			operation.Stage = stage
			operation.Result = "pending"
			if err := (OperationResponse{Operation: operation}).Validate(); err != nil {
				t.Fatalf("OperationResponse.Validate() error = %v", err)
			}

			event := validResponseEvent(1)
			event.Stage = stage
			event.Result = "pending"
			if err := event.Validate(); err != nil {
				t.Fatalf("Event.Validate() error = %v", err)
			}
		})
	}
}

// TestImageContainerResponseAllowsDeferredArgv verifies immutable API
// projections preserve the caller's absent Image override while still
// rejecting an explicitly empty argv or an ambiguous filesystem source.
func TestImageContainerResponseAllowsDeferredArgv(t *testing.T) {
	response := validContainerResponse("container-image", "sandbox-one", "attempt-image", "operation-image")
	response.Container.Spec.RootFS = ""
	response.Container.Spec.ImageDigest = "sha256:" + strings.Repeat("a", 64)
	response.Container.Spec.Process.Argv = nil
	if err := response.Validate(); err != nil {
		t.Fatalf("Image Container response validation error = %v", err)
	}
	response.Container.Spec.Process.Argv = []string{}
	if err := response.Validate(); err == nil {
		t.Fatal("Image Container response accepted an explicitly empty argv")
	}
	response.Container.Spec.Process.Argv = nil
	response.Container.Spec.RootFS = "rootfs-one"
	if err := response.Validate(); err == nil {
		t.Fatal("Image Container response accepted two filesystem sources")
	}
}

// TestContainerFilesystemUsageResponseValidationAcceptsPathFreeEvidence verifies the exact successful GET projection is self-contained and path-free.
func TestContainerFilesystemUsageResponseValidationAcceptsPathFreeEvidence(t *testing.T) {
	for _, phase := range []string{"created", "stopped"} {
		response := validContainerFilesystemUsageResponse()
		response.ContainerPhase = phase
		if err := response.Validate(); err != nil {
			t.Fatalf("ContainerFilesystemUsageResponse.Validate(%s) error = %v", phase, err)
		}
	}
	response := validContainerFilesystemUsageResponse()
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.ContainsAny(string(encoded), `/\`) {
		t.Fatalf("filesystem usage response leaked a path separator: %s", encoded)
	}
}

// TestContainerFilesystemUsageRequestValidationRejectsAliases verifies both read selectors are mandatory path-safe resource identities.
func TestContainerFilesystemUsageRequestValidationRejectsAliases(t *testing.T) {
	if err := (GetContainerFilesystemUsageRequest{ContainerID: "container-one", AttemptID: "attempt-one"}).Validate(); err != nil {
		t.Fatalf("valid request error = %v", err)
	}
	for _, request := range []GetContainerFilesystemUsageRequest{
		{},
		{ContainerID: "container-one"},
		{ContainerID: "container/one", AttemptID: "attempt-one"},
		{ContainerID: "container-one", AttemptID: "attempt:one"},
	} {
		if err := request.Validate(); err == nil {
			t.Fatalf("request unexpectedly validated: %#v", request)
		}
	}
}

// TestContainerFilesystemUsageResponseValidationRejectsUnsafeEvidence verifies identities, phases, accounting vocabulary, and mount shape all fail closed.
func TestContainerFilesystemUsageResponseValidationRejectsUnsafeEvidence(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ContainerFilesystemUsageResponse)
	}{
		{name: "Container path", mutate: func(response *ContainerFilesystemUsageResponse) { response.ContainerID = "container/one" }},
		{name: "Attempt alias", mutate: func(response *ContainerFilesystemUsageResponse) { response.AttemptID = "attempt:one" }},
		{name: "Image digest", mutate: func(response *ContainerFilesystemUsageResponse) { response.ImageDigest = "sha256:ABC" }},
		{name: "filesystem instance", mutate: func(response *ContainerFilesystemUsageResponse) {
			response.FilesystemInstanceID = strings.Repeat("b", 64)
		}},
		{name: "running phase", mutate: func(response *ContainerFilesystemUsageResponse) { response.ContainerPhase = "running" }},
		{name: "creating phase", mutate: func(response *ContainerFilesystemUsageResponse) { response.ContainerPhase = "creating" }},
		{name: "usage method", mutate: func(response *ContainerFilesystemUsageResponse) { response.Usage.Method = "du_v1" }},
		{name: "usage scope", mutate: func(response *ContainerFilesystemUsageResponse) { response.Usage.Scope = "/upper" }},
		{name: "zero inodes", mutate: func(response *ContainerFilesystemUsageResponse) { response.Usage.Inodes = 0 }},
		{name: "unaligned allocated bytes", mutate: func(response *ContainerFilesystemUsageResponse) { response.Usage.AllocatedBytes = 1 }},
		{name: "filesystem", mutate: func(response *ContainerFilesystemUsageResponse) { response.MountProfile.Filesystem = "ext4" }},
		{name: "unverified readback", mutate: func(response *ContainerFilesystemUsageResponse) { response.MountProfile.ReadbackVerified = false }},
		{name: "zero lower directories", mutate: func(response *ContainerFilesystemUsageResponse) { response.MountProfile.LowerdirCount = 0 }},
		{name: "too many lower directories", mutate: func(response *ContainerFilesystemUsageResponse) {
			response.MountProfile.LowerdirCount = FilesystemMountProfileMaximumLowerdirs + 1
		}},
		{name: "missing option", mutate: func(response *ContainerFilesystemUsageResponse) {
			response.MountProfile.OptionNames = []string{"lowerdir", "upperdir"}
		}},
		{name: "unsorted options", mutate: func(response *ContainerFilesystemUsageResponse) {
			response.MountProfile.OptionNames = []string{"upperdir", "lowerdir", "workdir"}
		}},
		{name: "duplicate options", mutate: func(response *ContainerFilesystemUsageResponse) {
			response.MountProfile.OptionNames = []string{"lowerdir", "lowerdir", "workdir"}
		}},
		{name: "option value leak", mutate: func(response *ContainerFilesystemUsageResponse) {
			response.MountProfile.OptionNames = []string{"lowerdir=/host/lower", "upperdir", "workdir"}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := validContainerFilesystemUsageResponse()
			test.mutate(&response)
			if err := response.Validate(); err == nil {
				t.Fatalf("unsafe response unexpectedly validated: %#v", response)
			}
		})
	}
}

// TestContainerFilesystemUsageStrictWireRejectsUnknownAndAliasedFields verifies the shared response decoder cannot hide a leaked path or schema spelling drift.
func TestContainerFilesystemUsageStrictWireRejectsUnknownAndAliasedFields(t *testing.T) {
	encoded, err := json.Marshal(validContainerFilesystemUsageResponse())
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	unknown := bytes.Replace(encoded, []byte(`{"container_id"`), []byte(`{"upperdir":"/host/secret","container_id"`), 1)
	aliased := bytes.Replace(encoded, []byte(`"container_id"`), []byte(`"Container_ID"`), 1)
	for name, payload := range map[string][]byte{"unknown path field": unknown, "case alias": aliased} {
		t.Run(name, func(t *testing.T) {
			var response ContainerFilesystemUsageResponse
			if err := strictjson.Decode(payload, &response); err == nil {
				t.Fatalf("strict decode accepted %s: %s", name, payload)
			}
		})
	}
}

// validContainerFilesystemUsageResponse constructs one exact Image-backed Attempt usage projection without host paths.
func validContainerFilesystemUsageResponse() ContainerFilesystemUsageResponse {
	return ContainerFilesystemUsageResponse{
		ContainerID:          "container-one",
		AttemptID:            "attempt-one",
		ImageDigest:          "sha256:" + strings.Repeat("a", 64),
		FilesystemInstanceID: "sha256:" + strings.Repeat("b", 64),
		ContainerPhase:       "created",
		Usage: ContainerFilesystemUsage{
			Method: FilesystemUsageMethodUniqueInodeLstatV1, Scope: FilesystemUsageScopeOverlayWritableUpper,
			ApparentBytes: 0, AllocatedBytes: 0, Inodes: 1,
		},
		MountProfile: ContainerFilesystemMountProfile{
			Filesystem: FilesystemMountProfileOverlay, ReadbackVerified: true, LowerdirCount: 1,
			OptionNames: []string{"lowerdir", "upperdir", "workdir"},
		},
	}
}

// TestDaemonBuildIdentityValidationRejectsContradictions verifies availability and source fields fail closed.
func TestDaemonBuildIdentityValidationRejectsContradictions(t *testing.T) {
	modified := false
	tests := []DaemonBuildIdentity{
		{},
		{Source: DaemonBuildIdentitySource, VCSRevision: "unknown", VCSModified: &modified},
		{Source: DaemonBuildIdentitySource, VCSRevision: "revision-one"},
		{Source: DaemonBuildIdentitySource, Unavailable: true},
		{Source: DaemonBuildIdentitySource, Unavailable: true, UnavailableReason: "future_reason"},
	}
	for index, identity := range tests {
		if err := identity.Validate(); err == nil {
			t.Fatalf("identity[%d] unexpectedly validated: %#v", index, identity)
		}
	}
	validUnavailable := DaemonBuildIdentity{
		Source: DaemonBuildIdentitySource, Unavailable: true, UnavailableReason: DaemonBuildUnavailableBuildInfo,
	}
	if err := validUnavailable.Validate(); err != nil {
		t.Fatalf("valid unavailable identity error = %v", err)
	}
}

// TestManagedStorageIdentityValidationRejectsUntrustedEvidence verifies storage info cannot carry paths, aliases, placeholders, or incomplete availability.
func TestManagedStorageIdentityValidationRejectsUntrustedEvidence(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ManagedStorageIdentity)
	}{
		{name: "wrong source", mutate: func(identity *ManagedStorageIdentity) { identity.Source = "operator_claim" }},
		{name: "unavailable with facts", mutate: func(identity *ManagedStorageIdentity) {
			identity.Unavailable = true
			identity.UnavailableReason = ManagedStorageUnavailableInspection
		}},
		{name: "filesystem path", mutate: func(identity *ManagedStorageIdentity) { identity.ImageRoot.Filesystem = "/dev/sda" }},
		{name: "mount option path", mutate: func(identity *ManagedStorageIdentity) {
			identity.ImageRoot.MountOptions = []string{"lowerdir=/secret", "rw"}
		}},
		{name: "missing read mode", mutate: func(identity *ManagedStorageIdentity) { identity.ImageRoot.MountOptions = []string{"relatime"} }},
		{name: "missing super options digest", mutate: func(identity *ManagedStorageIdentity) { identity.ImageRoot.SuperOptionsSHA256 = "" }},
		{name: "model path", mutate: func(identity *ManagedStorageIdentity) { identity.ImageRoot.Device.Model = "/dev/vda" }},
		{name: "unknown model", mutate: func(identity *ManagedStorageIdentity) { identity.ImageRoot.Device.Model = "unknown" }},
		{name: "non-block source with block major", mutate: func(identity *ManagedStorageIdentity) {
			identity.ImageRoot.Device.Model = ManagedStorageModelNotApplicable
			identity.ImageRoot.Device.ModelSource = ManagedStorageModelSourceNotApplicable
		}},
		{name: "unsorted layouts", mutate: func(identity *ManagedStorageIdentity) {
			identity.OCILayouts = append(identity.OCILayouts, OCIManagedStorageIdentity{LayoutID: "aaa", Storage: *identity.ImageRoot})
		}},
		{name: "aliased layout", mutate: func(identity *ManagedStorageIdentity) { identity.OCILayouts[0].LayoutID = "bad/layout" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			identity := validManagedStorageIdentity()
			test.mutate(&identity)
			if err := identity.Validate(); err == nil {
				t.Fatalf("ManagedStorageIdentity.Validate() accepted %#v", identity)
			}
		})
	}
	for _, identity := range []ManagedStorageIdentity{
		{Source: ManagedStorageIdentitySource, Unavailable: true, UnavailableReason: ManagedStorageUnavailableNotConfigured},
		{Source: ManagedStorageIdentitySource, Unavailable: true, UnavailableReason: ManagedStorageUnavailableInspection},
	} {
		if err := identity.Validate(); err != nil {
			t.Fatalf("valid unavailable identity error = %v", err)
		}
	}
	nonBlock := validManagedStorageIdentity()
	nonBlock.ImageRoot.Device = ManagedStorageDeviceIdentity{
		Model: ManagedStorageModelNotApplicable, ModelSource: ManagedStorageModelSourceNotApplicable,
	}
	if err := nonBlock.Validate(); err != nil {
		t.Fatalf("valid anonymous non-block identity error = %v", err)
	}
}

// TestInfoResponseCloneOwnsBuildPointer verifies caller mutation cannot cross the legacy Info ownership boundary.
func TestInfoResponseCloneOwnsBuildPointer(t *testing.T) {
	modified := false
	original := InfoResponse{DaemonBuild: DaemonBuildIdentity{Source: DaemonBuildIdentitySource, VCSRevision: "revision-one", VCSModified: &modified}}
	cloned := original.Clone()
	*cloned.DaemonBuild.VCSModified = true
	if *original.DaemonBuild.VCSModified {
		t.Fatalf("Clone() aliased original: original=%#v cloned=%#v", original, cloned)
	}
}

// TestStorageInfoResponseCloneOwnsNestedEvidence verifies storage pointers and slices cannot alias across response ownership boundaries.
func TestStorageInfoResponseCloneOwnsNestedEvidence(t *testing.T) {
	original := StorageInfoResponse{ManagedStorage: validManagedStorageIdentity()}
	cloned := original.Clone()
	cloned.ManagedStorage.ImageRoot.MountOptions[0] = "ro"
	cloned.ManagedStorage.OCILayouts[0].LayoutID = "other-layout"
	cloned.ManagedStorage.OCILayouts[0].Storage.MountOptions[0] = "ro"
	if original.ManagedStorage.ImageRoot.MountOptions[0] != "relatime" ||
		original.ManagedStorage.OCILayouts[0].LayoutID != "layout-one" || original.ManagedStorage.OCILayouts[0].Storage.MountOptions[0] != "relatime" {
		t.Fatalf("Clone() aliased original: original=%#v cloned=%#v", original, cloned)
	}
}

// validManagedStorageIdentity returns complete, canonical path-free storage evidence for response tests.
func validManagedStorageIdentity() ManagedStorageIdentity {
	location := ManagedStorageLocationIdentity{
		Filesystem:         "ext4",
		MountOptions:       []string{"relatime", "rw"},
		SuperOptionsSHA256: "sha256:" + strings.Repeat("0", 64),
		Device: ManagedStorageDeviceIdentity{
			Major: 8, Minor: 1, Model: "QEMU HARDDISK", ModelSource: ManagedStorageModelSourceSysfs,
		},
	}
	return ManagedStorageIdentity{
		Source:    ManagedStorageIdentitySource,
		ImageRoot: &location,
		OCILayouts: []OCIManagedStorageIdentity{{
			LayoutID: "layout-one", Storage: location,
		}},
	}
}

// TestResponseValidationRejectsZeroIdentityPhaseGenerationAndTarget verifies
// complete JSON with unsafe lifecycle semantics cannot pass DTO validation.
func TestResponseValidationRejectsZeroIdentityPhaseGenerationAndTarget(t *testing.T) {
	tests := []struct {
		name     string
		validate func() error
	}{
		{name: "zero Sandbox", validate: (SandboxResponse{}).Validate},
		{name: "zero Container", validate: (ContainerResponse{}).Validate},
		{name: "zero Operation", validate: (OperationResponse{}).Validate},
		{name: "Sandbox phase", validate: func() error {
			response := validSandboxResponse("sandbox-one", "operation-one")
			response.Sandbox.Status.Phase = "future"
			return response.Validate()
		}},
		{name: "Sandbox generation", validate: func() error {
			response := validSandboxResponse("sandbox-one", "operation-one")
			response.Sandbox.Status.Generation = 0
			return response.Validate()
		}},
		{name: "Sandbox operation target", validate: func() error {
			response := validSandboxResponse("sandbox-one", "operation-one")
			response.Operation.Target = ResourceRef{Kind: "sandbox", ID: "sandbox-other"}
			return response.Validate()
		}},
		{name: "Container phase", validate: func() error {
			response := validContainerResponse("container-one", "sandbox-one", "attempt-one", "operation-one")
			response.Container.Status.Phase = "future"
			return response.Validate()
		}},
		{name: "Container generation", validate: func() error {
			response := validContainerResponse("container-one", "sandbox-one", "attempt-one", "operation-one")
			response.Container.Status.ObservedGeneration = 2
			return response.Validate()
		}},
		{name: "Container operation target", validate: func() error {
			response := validContainerResponse("container-one", "sandbox-one", "attempt-one", "operation-one")
			response.Operation.Target = ResourceRef{Kind: "container", ID: "container-other"}
			return response.Validate()
		}},
		{name: "unordered Sandbox list", validate: func() error {
			first := validSandboxResponse("sandbox-two", "operation-two").Sandbox
			second := validSandboxResponse("sandbox-one", "operation-one").Sandbox
			return (SandboxListResponse{Sandboxes: []Sandbox{first, second}}).Validate()
		}},
		{name: "unordered Container list", validate: func() error {
			first := validContainerResponse("container-two", "sandbox-one", "attempt-two", "operation-two").Container
			second := validContainerResponse("container-one", "sandbox-one", "attempt-one", "operation-one").Container
			return (ContainerListResponse{Containers: []Container{first, second}}).Validate()
		}},
		{name: "event missing resource", validate: func() error {
			event := validResponseEvent(1)
			event.Resources = nil
			return event.Validate()
		}},
		{name: "event generation", validate: func() error {
			event := validResponseEvent(1)
			event.ObservedGeneration = 2
			return event.Validate()
		}},
		{name: "negative event duration", validate: func() error {
			event := validResponseEvent(1)
			duration := int64(-1)
			event.DurationNanoseconds = &duration
			return event.Validate()
		}},
		{name: "event token", validate: func() error {
			event := validResponseEvent(2)
			return (EventListResponse{Events: []Event{event}, NextResumeToken: NewResumeToken(1)}).Validate()
		}},
		{name: "unordered event page", validate: func() error {
			return (EventListResponse{
				Events:          []Event{validResponseEvent(2), validResponseEvent(1)},
				NextResumeToken: NewResumeToken(1),
			}).Validate()
		}},
		{name: "gapped event page", validate: func() error {
			return (EventListResponse{
				Events:          []Event{validResponseEvent(1), validResponseEvent(3)},
				NextResumeToken: NewResumeToken(3),
			}).Validate()
		}},
		{name: "log checksum", validate: func() error {
			frame := validResponseLogFrame(1, 1, "stdout", []byte("hello"))
			frame.PayloadSHA256 = strings.Repeat("0", 64)
			return frame.Validate()
		}},
		{name: "mixed log identity", validate: func() error {
			first := validResponseLogFrame(1, 1, "stdout", []byte("first"))
			second := validResponseLogFrame(2, 1, "stderr", []byte("second"))
			second.ContainerID = "container-other"
			cursor, err := NewLogCursor(second.ContainerID, second.AttemptID, second.Cursor)
			if err != nil {
				return err
			}
			return (LogListResponse{Frames: []LogFrame{first, second}, NextCursor: cursor}).Validate()
		}},
		{name: "log cursor", validate: func() error {
			frame := validResponseLogFrame(1, 1, "stdout", []byte("hello"))
			cursor, err := NewLogCursor(frame.ContainerID, frame.AttemptID, 2)
			if err != nil {
				return err
			}
			return (LogListResponse{Frames: []LogFrame{frame}, NextCursor: cursor}).Validate()
		}},
		{name: "gapped log page", validate: func() error {
			first := validResponseLogFrame(1, 1, "stdout", []byte("first"))
			second := validResponseLogFrame(3, 1, "stderr", []byte("second"))
			cursor, err := NewLogCursor(second.ContainerID, second.AttemptID, second.Cursor)
			if err != nil {
				return err
			}
			return (LogListResponse{Frames: []LogFrame{first, second}, NextCursor: cursor}).Validate()
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.validate(); err == nil {
				t.Fatal("Validate() error = nil, want semantic rejection")
			}
		})
	}
}

// TestEventDurationJSONDistinguishesMissingAndZero verifies v1 omits unavailable timing evidence while preserving a real measured zero sample.
func TestEventDurationJSONDistinguishesMissingAndZero(t *testing.T) {
	event := validResponseEvent(1)
	missing, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("json.Marshal(missing) error = %v", err)
	}
	if strings.Contains(string(missing), `"duration_ns"`) {
		t.Fatalf("missing duration JSON = %s, want field omitted", missing)
	}
	zero := int64(0)
	event.DurationNanoseconds = &zero
	measured, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("json.Marshal(zero) error = %v", err)
	}
	if !strings.Contains(string(measured), `"duration_ns":0`) {
		t.Fatalf("measured zero duration JSON = %s, want explicit zero", measured)
	}
}

// validSandboxResponse constructs one complete Ready Sandbox mutation projection.
func validSandboxResponse(sandboxID, operationID string) SandboxResponse {
	operation := validResponseOperation(operationID, "create", "sandbox", sandboxID)
	return SandboxResponse{
		Sandbox: Sandbox{
			ID: sandboxID, Spec: SandboxSpec{Network: NetworkIntent{Mode: "none"}},
			Status: SandboxStatus{
				Phase: "ready", Generation: 1, ObservedGeneration: 1,
				LastObservation: LifecycleObservation{OperationID: operationID, EventSequence: 1, Reason: "none"},
			},
		},
		Operation: &operation,
	}
}

// validContainerResponse constructs one complete Created Container Attempt mutation projection.
func validContainerResponse(containerID, sandboxID, attemptID, operationID string) ContainerResponse {
	operation := validResponseOperation(operationID, "create", "container", containerID)
	return ContainerResponse{
		Container: Container{
			ID: containerID, SandboxID: sandboxID, AttemptID: attemptID,
			Spec: ContainerSpec{
				Process: ProcessSpec{Argv: []string{"/bin/workload"}}, RootFS: "rootfs-one",
				Limits: ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 1024},
			},
			Status: ContainerStatus{
				Phase: "created", Generation: 1, ObservedGeneration: 1,
				Outcome:         Outcome{Presence: "pending", OOM: "unknown"},
				LastObservation: LifecycleObservation{OperationID: operationID, EventSequence: 1, Reason: "none"},
			},
		},
		Operation: &operation,
	}
}

// validResponseOperation constructs one terminal successful operation with a canonical fingerprint.
func validResponseOperation(operationID, operationType, targetKind, targetID string) Operation {
	return Operation{
		ID: operationID, Type: operationType, Target: ResourceRef{Kind: targetKind, ID: targetID},
		Fingerprint: RequestFingerprint{Version: 1, SHA256: strings.Repeat("a", 64)},
		State:       "succeeded", Stage: "complete", Result: "succeeded", Reason: "none",
	}
}

// validResponseEvent constructs one complete public lifecycle event projection.
func validResponseEvent(sequence uint64) Event {
	return Event{
		Sequence: sequence, OperationID: "operation-event", Type: "create",
		Target:    ResourceRef{Kind: "sandbox", ID: "sandbox-one"},
		Resources: []ResourceRef{{Kind: "sandbox", ID: "sandbox-one"}},
		Stage:     "complete", Result: "succeeded", Reason: "none",
		OccurredAt: time.Unix(1, 0).UTC(), Generation: 1, ObservedGeneration: 1,
	}
}

// validResponseLogFrame constructs one checksum-bound public workload-log frame.
func validResponseLogFrame(cursor, sequence uint64, stream string, payload []byte) LogFrame {
	digest := sha256.Sum256(payload)
	return LogFrame{
		ContainerID: "container-one", AttemptID: "attempt-one", Stream: stream,
		Cursor: cursor, Sequence: sequence, Payload: append([]byte(nil), payload...),
		PayloadSHA256: hex.EncodeToString(digest[:]),
	}
}
