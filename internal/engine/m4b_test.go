package engine

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

const m4bTestImageDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// DiscoverFilesystem models the complete read-only inventory independently of
// retained receipts so orphan-state failures can block all engine recovery.
func (host *fakeHost) DiscoverFilesystem(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	host.filesystemDiscoveryCalls++
	return host.filesystemDiscoveryErr
}

// ResolveProcess supplies a deterministic Image-default process while retaining
// an explicit argv override, allowing engine tests to prove resolution occurs
// before the gated init provider is called.
func (host *fakeHost) ResolveProcess(_ context.Context, request provider.ImageProcessRequest) (domain.ProcessSpec, error) {
	if err := request.Validate(); err != nil {
		return domain.ProcessSpec{}, err
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	host.resolveProcessCalls++
	host.imageProcessRequests = append(host.imageProcessRequests, request.Clone())
	if host.resolveProcessErr != nil {
		return domain.ProcessSpec{}, provider.MarkNoEffect(host.resolveProcessErr)
	}
	resolved := request.Process.Clone()
	if resolved.Argv == nil {
		resolved = host.resolvedImageProcess.Clone()
		resolved.Security = request.Process.Clone().Security
		if resolved.Argv == nil {
			resolved.Argv = []string{"/image/default"}
		}
	}
	if err := resolved.Validate(); err != nil {
		return domain.ProcessSpec{}, err
	}
	return resolved, nil
}

// EnsureSnapshot returns one owner-bound fake snapshot and records only opaque
// Attempt and Image identities required by the next filesystem boundary.
func (host *fakeHost) EnsureSnapshot(_ context.Context, request provider.SnapshotRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	host.mu.Lock()
	host.snapshotRequests = append(host.snapshotRequests, request)
	host.mu.Unlock()
	receipt, err := host.ensure(request.Owner, ownership.KindSnapshot)
	if err != nil {
		return ownership.Receipt{}, err
	}
	receipt.Attributes["attempt_id"] = string(request.AttemptID)
	receipt.Attributes["image_digest"] = request.ImageDigest
	receipt.Attributes["snapshot_key"] = "snapshot-key"
	host.mu.Lock()
	host.receipts[ownership.KindSnapshot] = receipt.Clone()
	host.mu.Unlock()
	return receipt, nil
}

// CancelSnapshot models receipt-free cancellation of only the original request
// and exposes failures before legacy rollback inverses run. It never reacquires.
func (host *fakeHost) CancelSnapshot(_ context.Context, request provider.SnapshotCancelRequest) (provider.CleanupObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.CleanupObservation{}, err
	}
	host.mu.Lock()
	host.snapshotCancelRequests = append(host.snapshotCancelRequests, request.Clone())
	for _, original := range host.snapshotRequests {
		if original.Owner == request.Request.Owner && original != request.Request {
			host.mu.Unlock()
			return provider.CleanupObservation{}, errors.New("snapshot cancellation changed original request")
		}
	}
	receipt, present := host.receipts[ownership.KindSnapshot], host.present[ownership.KindSnapshot]
	fault, hook := host.snapshotCancelErr, host.snapshotCancelHook
	host.mu.Unlock()
	if hook != nil {
		hook()
	}
	if fault != nil {
		return provider.CleanupObservation{}, fault
	}
	if !present {
		return provider.CleanupObservation{Disposition: provider.CleanupAlreadyAbsent, After: provider.ResourceObservation{Presence: provider.PresenceAbsent, Verified: true}}, nil
	}
	return host.remove(provider.OwnedReceiptRequest{Owner: request.Request.Owner, Receipt: receipt}, ownership.KindSnapshot)
}

// InspectSnapshot reports exact fake snapshot presence through the shared
// owner-validating observation path.
func (host *fakeHost) InspectSnapshot(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	return host.inspect(request, ownership.KindSnapshot)
}

// InspectSnapshotForCleanup verifies the fake original receipt without making
// acquisition or cleanup effects during the global recovery discovery barrier.
func (host *fakeHost) InspectSnapshotForCleanup(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	return host.inspect(request, ownership.KindSnapshot)
}

// RemoveSnapshot proves the exact fake snapshot absent and participates in the
// same teardown trace as Linux and cgroup resources.
func (host *fakeHost) RemoveSnapshot(_ context.Context, request provider.OwnedReceiptRequest) (provider.CleanupObservation, error) {
	return host.remove(request, ownership.KindSnapshot)
}

// EnsureOverlayMount returns one owner-bound fake merged view whose attributes
// remain linked to the previously checkpointed snapshot.
func (host *fakeHost) EnsureOverlayMount(_ context.Context, request provider.OverlayMountRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	receipt, err := host.ensure(request.Owner, ownership.KindOverlayMount)
	if err != nil {
		return ownership.Receipt{}, err
	}
	receipt.Attributes["attempt_id"] = string(request.AttemptID)
	receipt.Attributes["snapshot_key"] = request.Snapshot.Attributes["snapshot_key"]
	host.mu.Lock()
	host.receipts[ownership.KindOverlayMount] = receipt.Clone()
	host.mu.Unlock()
	return receipt, nil
}

// InspectOverlayMount reports exact fake OverlayFS presence through the shared
// owner-validating observation path.
func (host *fakeHost) InspectOverlayMount(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	return host.inspect(request, ownership.KindOverlayMount)
}

// RemoveOverlayMount proves the exact fake merged view absent and records its
// position in dependency-ordered teardown.
func (host *fakeHost) RemoveOverlayMount(_ context.Context, request provider.OwnedReceiptRequest) (provider.CleanupObservation, error) {
	return host.remove(request, ownership.KindOverlayMount)
}

// EnsureBundle validates every already checkpointed dependency before returning
// an owner-bound fake bundle receipt.
func (host *fakeHost) EnsureBundle(_ context.Context, request provider.BundleRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	resolved := request.Process.Clone()
	host.mu.Lock()
	host.bundleRequests = append(host.bundleRequests, request.Clone())
	if resolved.Argv == nil {
		resolved = host.resolvedImageProcess.Clone()
		resolved.Security = request.Process.Clone().Security
		if resolved.Argv == nil {
			resolved.Argv = []string{"/image/default"}
		}
	}
	if host.bundleProcessOverride != nil {
		resolved = host.bundleProcessOverride.Clone()
	}
	host.resolvedBundleProcess = resolved
	host.resolvedBundleRootfsView = request.RootfsView.Clone()
	if host.dropBundleRootfsView {
		host.resolvedBundleRootfsView = nil
	}
	view := host.resolvedBundleRootfsView.Clone()
	host.mu.Unlock()
	receipt, err := host.ensure(request.Owner, ownership.KindBundle)
	if err != nil {
		return ownership.Receipt{}, err
	}
	if view != nil {
		if receipt.Attributes == nil {
			receipt.Attributes = make(map[string]string)
		}
		receipt.Attributes["rootfs_view_profile"] = view.Profile
		receipt.Attributes["image_digest"] = request.ImageDigest
		receipt.Attributes["attempt_id"] = string(request.AttemptID)
		receipt.Attributes["rootfs_source_id"] = "m4b-rootfs-source"
		host.mu.Lock()
		host.receipts[ownership.KindBundle] = receipt.Clone()
		host.mu.Unlock()
	}
	return receipt, nil
}

// InspectBundle reports exact fake bundle presence through the shared
// owner-validating observation path.
func (host *fakeHost) InspectBundle(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	return host.inspect(request, ownership.KindBundle)
}

// RemoveBundle proves the exact fake bundle absent and records its position in
// dependency-ordered teardown.
func (host *fakeHost) RemoveBundle(_ context.Context, request provider.OwnedReceiptRequest) (provider.CleanupObservation, error) {
	return host.remove(request, ownership.KindBundle)
}

// ResolveBundle returns an opaque managed-source identity after exact owner
// validation and supports a one-shot definite read failure for rollback tests.
func (host *fakeHost) ResolveBundle(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResolvedBundle, error) {
	if err := request.ValidateFor(ownership.ProviderFilesystem, ownership.KindBundle); err != nil {
		return provider.ResolvedBundle{}, err
	}
	host.mu.Lock()
	if host.failResolveBundle && !host.resolveBundleFailedOnce {
		host.resolveBundleFailedOnce = true
		host.mu.Unlock()
		return provider.ResolvedBundle{}, provider.MarkNoEffect(errors.New("injected bundle resolution failure"))
	}
	resolved := host.resolvedBundleProcess.Clone()
	view := host.resolvedBundleRootfsView.Clone()
	host.mu.Unlock()
	if resolved.Argv == nil {
		resolved.Argv = []string{"/image/default"}
	}
	result := provider.ResolvedBundle{
		Process: resolved, RootfsSourceID: "m4b-rootfs-source",
		BundleEvidenceSHA256: request.Receipt.EvidenceSHA256,
		RootfsView:           view,
	}
	if err := result.ValidateFor(request); err != nil {
		return provider.ResolvedBundle{}, err
	}
	return result, nil
}

// FilesystemUsage records the exact adopted inventory request and returns a
// deterministic path-free result for engine boundary tests.
func (host *fakeHost) FilesystemUsage(_ context.Context, request provider.FilesystemUsageRequest) (provider.FilesystemUsageObservation, error) {
	if err := request.Validate(); err != nil {
		return provider.FilesystemUsageObservation{}, err
	}
	request.Snapshot = request.Snapshot.Clone()
	request.Overlay = request.Overlay.Clone()
	host.mu.Lock()
	host.filesystemUsageRequests = append(host.filesystemUsageRequests, request)
	configured := host.filesystemUsageResult
	configuredErr := host.filesystemUsageErr
	host.mu.Unlock()
	if configuredErr != nil {
		return provider.FilesystemUsageObservation{}, configuredErr
	}
	if configured != nil {
		result := *configured
		result.MountProfile.OptionNames = append([]string(nil), configured.MountProfile.OptionNames...)
		return result, nil
	}
	instanceID, err := provider.FilesystemInstanceID(request.Snapshot)
	if err != nil {
		return provider.FilesystemUsageObservation{}, err
	}
	return provider.FilesystemUsageObservation{
		FilesystemInstanceID: instanceID,
		Usage: provider.FilesystemUsage{
			Method: provider.FilesystemUsageMethodUniqueInodeLstatV1, Scope: provider.FilesystemUsageScopeOverlayWritableUpper,
			ApparentBytes: 17, AllocatedBytes: 4096, Inodes: 2,
		},
		MountProfile: provider.FilesystemMountProfile{
			Filesystem: provider.FilesystemUsageOverlay, ReadbackVerified: true, LowerdirCount: 1,
			OptionNames: []string{"lowerdir", "upperdir", "workdir"},
		},
	}, nil
}

// prepareM4BSandbox creates the stable Sandbox prerequisite and clears provider
// traces so each assertion describes only the image-backed Attempt path.
func prepareM4BSandbox(t *testing.T, engine *Engine, host *fakeHost, sandboxID domain.SandboxID) {
	t.Helper()
	if _, err := engine.CreateSandbox(context.Background(), lifecycle.SandboxCreateRequest{
		OperationID: operation.OperationID("op-create-" + string(sandboxID)), SandboxID: sandboxID,
		Spec: domain.SandboxSpec{Hostname: string(sandboxID), Network: domain.NetworkIntent{Mode: "none"}},
	}); err != nil {
		t.Fatalf("CreateSandbox() error = %v", err)
	}
	host.mu.Lock()
	host.callOrder = nil
	host.cleanupOrder = nil
	host.initRequests = nil
	host.rootfsRequests = nil
	host.releaseGateRequests = nil
	host.mu.Unlock()
}

// m4bContainerRequest returns one immutable Image-backed Container create intent
// with identifiers derived from a short unique suffix.
func m4bContainerRequest(suffix string, process domain.ProcessSpec) lifecycle.ContainerCreateRequest {
	return lifecycle.ContainerCreateRequest{
		OperationID: operation.OperationID("op-container-" + suffix), SandboxID: domain.SandboxID("sandbox-" + suffix),
		ContainerID: domain.ContainerID("container-" + suffix), AttemptID: domain.AttemptID("attempt-" + suffix),
		Process: process, ImageDigest: m4bTestImageDigest,
	}
}

// receiptKinds projects a durable journal to its dependency-significant kind
// sequence without retaining mutable receipt data.
func receiptKinds(receipts []ownership.Receipt) []ownership.Kind {
	kinds := make([]ownership.Kind, len(receipts))
	for index := range receipts {
		kinds[index] = receipts[index].Kind
	}
	return kinds
}

// rollbackKinds decodes persisted bounded inverses so tests verify their exact
// resource order rather than relying on descriptor display strings.
func rollbackKinds(t *testing.T, progress lifecycle.OperationProgress) []ownership.Kind {
	t.Helper()
	kinds := make([]ownership.Kind, len(progress.Rollback))
	for index, record := range progress.Rollback {
		receipt, _, err := ownership.ReceiptFromDescriptor(record.Descriptor)
		if err != nil {
			t.Fatalf("ReceiptFromDescriptor(%d) error = %v", index, err)
		}
		kinds[index] = receipt.Kind
	}
	return kinds
}

// TestM4BImageContainerUsesCanonicalJournalAndTeardown verifies the ten-resource
// Image path, Image-default argv resolution, kind-based Start lookup, and exact
// reverse dependency order during terminal Container deletion.
func TestM4BImageContainerUsesCanonicalJournalAndTeardown(t *testing.T) {
	host := newFakeHost()
	host.resolvedImageProcess = domain.ProcessSpec{
		Argv:             []string{"/image/entrypoint", "serve"},
		Environment:      []domain.EnvVar{{Name: "IMAGE_DEFAULT", Value: "true"}},
		WorkingDirectory: "/work",
	}
	engine, _ := testEngine(t, host)
	request := m4bContainerRequest("image-path", domain.ProcessSpec{})
	prepareM4BSandbox(t, engine, host, request.SandboxID)

	result, err := engine.CreateContainer(context.Background(), request)
	if err != nil {
		t.Fatalf("CreateContainer() error = %v", err)
	}
	if result.ContainerAttempt == nil || result.ContainerAttempt.Attempt.Phase != domain.AttemptCreated {
		t.Fatalf("CreateContainer() result = %#v, want Created", result.ContainerAttempt)
	}
	inventory, err := engine.containerInventory(context.Background(), request.ContainerID)
	if err != nil {
		t.Fatalf("containerInventory() error = %v", err)
	}
	wantJournal := []ownership.Kind{
		ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams,
		ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindInitProcess,
		ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindBundle,
		ownership.KindRootfsMount,
	}
	if got := receiptKinds(inventory); !reflect.DeepEqual(got, wantJournal) {
		t.Fatalf("receipt journal = %v, want %v", got, wantJournal)
	}
	host.mu.Lock()
	callOrder := append([]ownership.Kind(nil), host.callOrder...)
	initRequests := append([]provider.InitProcessRequest(nil), host.initRequests...)
	rootfsRequests := append([]provider.RootfsRequest(nil), host.rootfsRequests...)
	resolveProcessCalls := host.resolveProcessCalls
	host.mu.Unlock()
	if !reflect.DeepEqual(callOrder, wantJournal) {
		t.Fatalf("provider acquisition order = %v, want %v", callOrder, wantJournal)
	}
	if resolveProcessCalls != 2 || len(initRequests) != 1 || !reflect.DeepEqual(initRequests[0].Process, host.resolvedImageProcess) {
		t.Fatalf("resolved init input = calls:%d requests:%#v, want %#v", resolveProcessCalls, initRequests, host.resolvedImageProcess)
	}
	if len(rootfsRequests) != 1 || rootfsRequests[0].SourceID != provider.OpaqueID("m4b-rootfs-source") {
		t.Fatalf("rootfs requests = %#v, want managed bundle source", rootfsRequests)
	}

	if _, err := engine.StartContainer(context.Background(), lifecycle.ContainerActionRequest{
		OperationID: "op-start-image-path", ContainerID: request.ContainerID,
	}); err != nil {
		t.Fatalf("StartContainer() error = %v", err)
	}
	host.mu.Lock()
	gateRequests := append([]provider.ReleaseGateRequest(nil), host.releaseGateRequests...)
	host.mu.Unlock()
	if len(gateRequests) != 1 || gateRequests[0].Cgroup.Kind != ownership.KindAttemptCgroup ||
		gateRequests[0].Gate.Kind != ownership.KindStartGate || gateRequests[0].Process.Kind != ownership.KindInitProcess ||
		gateRequests[0].Rootfs.Kind != ownership.KindRootfsMount {
		t.Fatalf("ReleaseStartGate() request = %#v, want kind-selected M4B receipts", gateRequests)
	}
	startedAt := fixedClock{}.Now()
	finishedAt := startedAt.Add(time.Second)
	host.mu.Lock()
	host.attempt = AttemptObservation{
		Terminal: true, Evidence: "m4b-terminal-evidence",
		Outcome: domain.ExitOutcome(0, domain.EvidenceFalse, startedAt, finishedAt, time.Second),
	}
	host.mu.Unlock()
	if _, err := engine.RecordTerminal(context.Background(), "op-terminal-image-path", request.ContainerID); err != nil {
		t.Fatalf("RecordTerminal() error = %v", err)
	}
	host.mu.Lock()
	host.cleanupOrder = nil
	host.mu.Unlock()
	if result, err := engine.DeleteContainer(context.Background(), lifecycle.ContainerActionRequest{
		OperationID: "op-delete-image-path", ContainerID: request.ContainerID,
	}); err != nil || !result.Removed {
		t.Fatalf("DeleteContainer() = (%#v, %v), want removed", result, err)
	}
	host.mu.Lock()
	cleanupOrder := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	wantCleanup := []ownership.Kind{
		ownership.KindRootfsMount, ownership.KindBundle, ownership.KindMountNamespace,
		ownership.KindPIDNamespace, ownership.KindInitProcess, ownership.KindOverlayMount,
		ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate,
		ownership.KindAttemptCgroup,
	}
	if !reflect.DeepEqual(cleanupOrder, wantCleanup) {
		t.Fatalf("cleanup order = %v, want %v", cleanupOrder, wantCleanup)
	}
}

// TestM4BFilesystemUsageBindsCurrentInventory verifies Created and Stopped
// queries pass the exact adopted snapshot/Overlay receipts to the provider,
// while a cross-Attempt selector and Running phase fail before provider access.
func TestM4BFilesystemUsageBindsCurrentInventory(t *testing.T) {
	host := newFakeHost()
	host.resolvedImageProcess = domain.ProcessSpec{Argv: []string{"/image/default"}}
	engine, _ := testEngine(t, host)
	request := m4bContainerRequest("filesystem-usage", domain.ProcessSpec{})
	prepareM4BSandbox(t, engine, host, request.SandboxID)
	if _, err := engine.CreateContainer(context.Background(), request); err != nil {
		t.Fatalf("CreateContainer() error = %v", err)
	}

	created, err := engine.GetContainerFilesystemUsage(context.Background(), request.ContainerID, request.AttemptID)
	if err != nil {
		t.Fatalf("GetContainerFilesystemUsage(Created) error = %v", err)
	}
	if created.ContainerID != request.ContainerID || created.AttemptID != request.AttemptID ||
		created.ImageDigest != request.ImageDigest || created.Phase != domain.AttemptCreated ||
		created.Observation.Usage.Inodes != 2 || created.Observation.MountProfile.LowerdirCount != 1 {
		t.Fatalf("GetContainerFilesystemUsage(Created) = %+v", created)
	}
	host.mu.Lock()
	requests := append([]provider.FilesystemUsageRequest(nil), host.filesystemUsageRequests...)
	host.mu.Unlock()
	if len(requests) != 1 || requests[0].AttemptID != request.AttemptID || requests[0].ImageDigest != request.ImageDigest ||
		requests[0].Snapshot.Kind != ownership.KindSnapshot || requests[0].Overlay.Kind != ownership.KindOverlayMount ||
		!requests[0].Snapshot.Adopted || !requests[0].Overlay.Adopted || requests[0].Snapshot.Owner != requests[0].Overlay.Owner {
		t.Fatalf("FilesystemUsage provider requests = %+v", requests)
	}

	if _, err := engine.GetContainerFilesystemUsage(context.Background(), request.ContainerID, "attempt-other"); !domain.IsCode(err, domain.CodeFailedPrecondition) {
		t.Fatalf("GetContainerFilesystemUsage(cross-Attempt) error = %v, want failed_precondition", err)
	}
	if _, err := engine.StartContainer(context.Background(), lifecycle.ContainerActionRequest{
		OperationID: "op-start-filesystem-usage", ContainerID: request.ContainerID,
	}); err != nil {
		t.Fatalf("StartContainer() error = %v", err)
	}
	if _, err := engine.GetContainerFilesystemUsage(context.Background(), request.ContainerID, request.AttemptID); !domain.IsCode(err, domain.CodeFailedPrecondition) {
		t.Fatalf("GetContainerFilesystemUsage(Running) error = %v, want failed_precondition", err)
	}
	host.mu.Lock()
	requestsBeforeStop := len(host.filesystemUsageRequests)
	host.mu.Unlock()
	if requestsBeforeStop != 1 {
		t.Fatalf("unsafe selectors reached filesystem provider %d times, want only Created query", requestsBeforeStop)
	}
	if _, err := engine.KillContainer(context.Background(), lifecycle.KillRequest{
		OperationID: "op-kill-filesystem-usage", ContainerID: request.ContainerID,
		Policy: domain.TerminationPolicy{Signal: "SIGTERM", EscalationSignal: "SIGKILL"},
	}); err != nil {
		t.Fatalf("KillContainer() error = %v", err)
	}
	stopped, err := engine.GetContainerFilesystemUsage(context.Background(), request.ContainerID, request.AttemptID)
	if err != nil || stopped.Phase != domain.AttemptStopped {
		t.Fatalf("GetContainerFilesystemUsage(Stopped) = (%+v, %v)", stopped, err)
	}
}

// TestM4BFilesystemUsageRejectsNonImageAndInvalidProviderEvidence verifies a
// prepared-rootfs Attempt cannot enter the filesystem provider and a malformed
// provider projection cannot cross the engine read boundary.
func TestM4BFilesystemUsageRejectsNonImageAndInvalidProviderEvidence(t *testing.T) {
	t.Run("creating phase", func(t *testing.T) {
		host := newFakeHost()
		engine, _ := testEngine(t, host)
		request := m4bContainerRequest("filesystem-usage-creating", domain.ProcessSpec{})
		prepareM4BSandbox(t, engine, host, request.SandboxID)
		if _, err := engine.lifecycle.BeginContainerCreate(context.Background(), request); err != nil {
			t.Fatalf("BeginContainerCreate() error = %v", err)
		}
		if _, err := engine.GetContainerFilesystemUsage(context.Background(), request.ContainerID, request.AttemptID); !domain.IsCode(err, domain.CodeFailedPrecondition) {
			t.Fatalf("GetContainerFilesystemUsage(Creating) error = %v, want failed_precondition", err)
		}
		host.mu.Lock()
		calls := len(host.filesystemUsageRequests)
		host.mu.Unlock()
		if calls != 0 {
			t.Fatalf("Creating usage reached filesystem provider %d times", calls)
		}
	})

	t.Run("prepared rootfs", func(t *testing.T) {
		host := newFakeHost()
		engine, _ := testEngine(t, host)
		sandboxID := domain.SandboxID("sandbox-prepared-usage")
		prepareM4BSandbox(t, engine, host, sandboxID)
		request := lifecycle.ContainerCreateRequest{
			OperationID: "op-container-prepared-usage", SandboxID: sandboxID,
			ContainerID: "container-prepared-usage", AttemptID: "attempt-prepared-usage",
			Process: domain.ProcessSpec{Argv: []string{"/bin/work"}}, RootFS: "prepared-rootfs-usage",
		}
		if _, err := engine.CreateContainer(context.Background(), request); err != nil {
			t.Fatalf("CreateContainer(prepared-rootfs) error = %v", err)
		}
		if _, err := engine.GetContainerFilesystemUsage(context.Background(), request.ContainerID, request.AttemptID); !domain.IsCode(err, domain.CodeFailedPrecondition) {
			t.Fatalf("GetContainerFilesystemUsage(prepared-rootfs) error = %v, want failed_precondition", err)
		}
		host.mu.Lock()
		calls := len(host.filesystemUsageRequests)
		host.mu.Unlock()
		if calls != 0 {
			t.Fatalf("prepared-rootfs usage reached filesystem provider %d times", calls)
		}
	})

	t.Run("invalid provider response", func(t *testing.T) {
		host := newFakeHost()
		host.resolvedImageProcess = domain.ProcessSpec{Argv: []string{"/image/default"}}
		engine, _ := testEngine(t, host)
		request := m4bContainerRequest("filesystem-usage-invalid", domain.ProcessSpec{})
		prepareM4BSandbox(t, engine, host, request.SandboxID)
		if _, err := engine.CreateContainer(context.Background(), request); err != nil {
			t.Fatalf("CreateContainer() error = %v", err)
		}
		host.filesystemUsageResult = &provider.FilesystemUsageObservation{
			FilesystemInstanceID: "sha256:" + strings.Repeat("f", 64),
			Usage: provider.FilesystemUsage{
				Method: provider.FilesystemUsageMethodUniqueInodeLstatV1, Scope: provider.FilesystemUsageScopeOverlayWritableUpper, Inodes: 1,
			},
			MountProfile: provider.FilesystemMountProfile{
				Filesystem: provider.FilesystemUsageOverlay, ReadbackVerified: true, LowerdirCount: 1,
				OptionNames: []string{"lowerdir", "upperdir", "workdir"},
			},
		}
		if _, err := engine.GetContainerFilesystemUsage(context.Background(), request.ContainerID, request.AttemptID); err == nil {
			t.Fatal("GetContainerFilesystemUsage() accepted a filesystem instance not derived from the snapshot receipt")
		}
	})
}

// TestFilesystemUsageReceiptRequiresOneAdoptedKind verifies the engine's
// inventory selector cannot silently accept missing, duplicate, or pending
// receipt evidence even if a future Store implementation loses an invariant.
func TestFilesystemUsageReceiptRequiresOneAdoptedKind(t *testing.T) {
	host := newFakeHost()
	owner, err := ownership.NewOwnerKey(
		"op-filesystem-usage-receipt",
		operation.Target{Kind: operation.TargetContainer, ID: "container-filesystem-usage-receipt"},
		domain.InitialGeneration,
	)
	if err != nil {
		t.Fatalf("NewOwnerKey() error = %v", err)
	}
	receipt, err := host.ensure(owner, ownership.KindSnapshot)
	if err != nil {
		t.Fatalf("ensure(snapshot) error = %v", err)
	}
	adopted, err := receipt.Adopt()
	if err != nil {
		t.Fatalf("Receipt.Adopt() error = %v", err)
	}
	for _, test := range []struct {
		name     string
		receipts []ownership.Receipt
		wantErr  bool
	}{
		{name: "exact adopted", receipts: []ownership.Receipt{adopted}},
		{name: "missing", receipts: nil, wantErr: true},
		{name: "duplicate", receipts: []ownership.Receipt{adopted, adopted.Clone()}, wantErr: true},
		{name: "pending", receipts: []ownership.Receipt{receipt}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := filesystemUsageReceipt(test.receipts, ownership.KindSnapshot)
			if test.wantErr {
				if !domain.IsCode(err, domain.CodeFailedPrecondition) {
					t.Fatalf("filesystemUsageReceipt() error = %v, want failed_precondition", err)
				}
				return
			}
			if err != nil || got.EvidenceSHA256 != adopted.EvidenceSHA256 || !got.Adopted {
				t.Fatalf("filesystemUsageReceipt() = (%+v, %v), want exact adopted receipt", got, err)
			}
		})
	}
}

// TestM4BCreateRejectsBundleProcessDrift verifies rootfs preparation never
// proceeds when the final checksum-bound bundle resolves a process different
// from the immutable Image process used for the gated init launch intent.
func TestM4BCreateRejectsBundleProcessDrift(t *testing.T) {
	host := newFakeHost()
	host.resolvedImageProcess = domain.ProcessSpec{Argv: []string{"/image/expected"}, WorkingDirectory: "/"}
	drifted := domain.ProcessSpec{Argv: []string{"/image/drifted"}, WorkingDirectory: "/"}
	host.bundleProcessOverride = &drifted
	engine, _ := testEngine(t, host)
	request := m4bContainerRequest("bundle-process-drift", domain.ProcessSpec{})
	prepareM4BSandbox(t, engine, host, request.SandboxID)

	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("CreateContainer(bundle process drift) error = nil, want mismatch failure")
	}
	progress, err := engine.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
	if err != nil {
		t.Fatalf("GetOperationProgress() error = %v", err)
	}
	if progress.Operation.State != operation.StateFailed || progress.RollbackCause == nil ||
		!strings.Contains(progress.RollbackCause.Message, "bundle process differs") {
		t.Fatalf("operation progress = %#v, want failed create with persisted rollback cause", progress)
	}
	host.mu.Lock()
	rootfsRequests := append([]provider.RootfsRequest(nil), host.rootfsRequests...)
	resolveProcessCalls := host.resolveProcessCalls
	host.mu.Unlock()
	if len(rootfsRequests) != 0 || resolveProcessCalls != 2 {
		t.Fatalf("rootfs requests/process resolutions = (%d, %d), want (0, 2)", len(rootfsRequests), resolveProcessCalls)
	}
}

// TestM4BCreateStageFailuresPersistLIFORollback verifies definite failures at
// snapshot, overlay, and published-bundle resolution boundaries persist and
// execute only the reverse of each checkpointed acquisition prefix.
func TestM4BCreateStageFailuresPersistLIFORollback(t *testing.T) {
	tests := []struct {
		name         string
		configure    func(*fakeHost)
		wantReceipts []ownership.Kind
		wantRollback []ownership.Kind
		wantCleanup  []ownership.Kind
	}{
		{
			name:         "snapshot",
			configure:    func(host *fakeHost) { host.failBeforeEnsureKind = ownership.KindSnapshot },
			wantReceipts: []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams},
			wantRollback: []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams},
			wantCleanup:  []ownership.Kind{ownership.KindStreams, ownership.KindStartGate, ownership.KindAttemptCgroup},
		},
		{
			name:         "overlay",
			configure:    func(host *fakeHost) { host.failBeforeEnsureKind = ownership.KindOverlayMount },
			wantReceipts: []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindSnapshot},
			wantRollback: []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindSnapshot},
			wantCleanup:  []ownership.Kind{ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate, ownership.KindAttemptCgroup},
		},
		{
			name:      "bundle",
			configure: func(host *fakeHost) { host.failResolveBundle = true },
			wantReceipts: []ownership.Kind{
				ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams,
				ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindInitProcess,
				ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindBundle,
			},
			wantRollback: []ownership.Kind{
				ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams,
				ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindInitProcess,
				ownership.KindBundle,
			},
			wantCleanup: []ownership.Kind{
				ownership.KindBundle, ownership.KindInitProcess, ownership.KindOverlayMount,
				ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate,
				ownership.KindAttemptCgroup,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host := newFakeHost()
			host.resolvedImageProcess = domain.ProcessSpec{Argv: []string{"/image/default"}}
			engine, _ := testEngine(t, host)
			request := m4bContainerRequest("rollback-"+test.name, domain.ProcessSpec{Argv: []string{"/bin/workload"}})
			prepareM4BSandbox(t, engine, host, request.SandboxID)
			test.configure(host)
			if _, err := engine.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("CreateContainer() error = nil, want definite M4B stage failure")
			}
			progress, err := engine.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
			if err != nil {
				t.Fatalf("GetOperationProgress() error = %v", err)
			}
			if progress.Operation.State != operation.StateFailed || progress.Operation.Stage != operation.StageComplete || progress.RollbackCause == nil {
				t.Fatalf("operation progress = %#v, want terminal persisted rollback", progress)
			}
			if got := receiptKinds(progress.Receipts); !reflect.DeepEqual(got, test.wantReceipts) {
				t.Fatalf("checkpointed receipts = %v, want %v", got, test.wantReceipts)
			}
			if got := rollbackKinds(t, progress); !reflect.DeepEqual(got, test.wantRollback) {
				t.Fatalf("rollback records = %v, want %v", got, test.wantRollback)
			}
			for index, record := range progress.Rollback {
				if !record.Succeeded {
					t.Fatalf("rollback record %d = %#v, want durable success", index, record)
				}
			}
			host.mu.Lock()
			cleanupOrder := append([]ownership.Kind(nil), host.cleanupOrder...)
			host.mu.Unlock()
			if !reflect.DeepEqual(cleanupOrder, test.wantCleanup) {
				t.Fatalf("cleanup order = %v, want strict LIFO %v", cleanupOrder, test.wantCleanup)
			}
			pair, err := engine.Coordinator().GetContainer(context.Background(), request.ContainerID)
			if err != nil || pair.Attempt.Phase != domain.AttemptStopped {
				t.Fatalf("GetContainer(after rollback) = (%#v, %v), want retained Stopped history", pair, err)
			}
		})
	}
}

// TestM4BDeleteCompleteFailedCreateHistory verifies a fully successful create
// rollback authorizes metadata deletion without repeating provider cleanup,
// while the normal receipt-backed teardown path remains unchanged.
func TestM4BDeleteCompleteFailedCreateHistory(t *testing.T) {
	host := newFakeHost()
	host.resolvedImageProcess = domain.ProcessSpec{Argv: []string{"/image/default"}}
	host.resolveProcessErr = errors.New("unsupported Image user")
	engine, _ := testEngine(t, host)
	request := m4bContainerRequest("delete-failed-history", domain.ProcessSpec{})
	prepareM4BSandbox(t, engine, host, request.SandboxID)

	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("CreateContainer() error = nil, want deterministic process-resolution failure")
	}
	host.mu.Lock()
	cleanupBeforeDelete := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	wantRollback := []ownership.Kind{
		ownership.KindOverlayMount, ownership.KindSnapshot, ownership.KindStreams,
		ownership.KindStartGate, ownership.KindAttemptCgroup,
	}
	if !reflect.DeepEqual(cleanupBeforeDelete, wantRollback) {
		t.Fatalf("create rollback order = %v, want %v", cleanupBeforeDelete, wantRollback)
	}

	deleted, err := engine.DeleteContainer(context.Background(), lifecycle.ContainerActionRequest{
		OperationID: "op-delete-failed-history", ContainerID: request.ContainerID,
	})
	if err != nil || !deleted.Removed {
		t.Fatalf("DeleteContainer(complete failed history) = (%#v, %v), want removed", deleted, err)
	}
	host.mu.Lock()
	cleanupAfterDelete := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	if !reflect.DeepEqual(cleanupAfterDelete, cleanupBeforeDelete) {
		t.Fatalf("DeleteContainer repeated provider cleanup: before=%v after=%v", cleanupBeforeDelete, cleanupAfterDelete)
	}
	if _, err := engine.Coordinator().GetContainer(context.Background(), request.ContainerID); !lifecycle.IsCheckpointNotFound(err) {
		t.Fatalf("GetContainer(after failed-history delete) error = %v, want not found", err)
	}
}

// TestM4BDeleteFailedCreateHistoryAfterDaemonRestart verifies FileStore reopen
// and engine reconciliation preserve the exact incarnation proof needed for a
// later inventory-free delete without repeating any provider cleanup.
func TestM4BDeleteFailedCreateHistoryAfterDaemonRestart(t *testing.T) {
	host := newFakeHost()
	host.resolvedImageProcess = domain.ProcessSpec{Argv: []string{"/image/default"}}
	host.resolveProcessErr = errors.New("unsupported Image user")
	path := filepath.Join(secureEngineStateDirectory(t), "state.json")
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatalf("state.NewFileStore() error = %v", err)
	}
	host.mu.Lock()
	host.networkStore = store
	host.mu.Unlock()
	first, err := NewWithClock(store, testProviders(t, host), fixedClock{})
	if err != nil {
		t.Fatalf("NewWithClock(first daemon) error = %v", err)
	}
	request := m4bContainerRequest("restart-failed-history", domain.ProcessSpec{})
	prepareM4BSandbox(t, first, host, request.SandboxID)
	if _, err := first.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("CreateContainer() error = nil, want deterministic process-resolution failure")
	}
	host.mu.Lock()
	cleanupBeforeRestart := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	if err := store.Close(); err != nil {
		t.Fatalf("FileStore.Close(first daemon) error = %v", err)
	}

	reopened, err := state.NewFileStore(path)
	if err != nil {
		t.Fatalf("state.NewFileStore(restart) error = %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	host.mu.Lock()
	host.networkStore = reopened
	host.mu.Unlock()
	restarted, err := NewWithClock(reopened, testProviders(t, host), fixedClock{})
	if err != nil {
		t.Fatalf("NewWithClock(restarted daemon) error = %v", err)
	}
	if _, err := restarted.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile(restarted daemon) error = %v", err)
	}
	deleted, err := restarted.DeleteContainer(context.Background(), lifecycle.ContainerActionRequest{
		OperationID: "op-delete-restarted-failed-history", ContainerID: request.ContainerID,
	})
	if err != nil || !deleted.Removed {
		t.Fatalf("DeleteContainer(after daemon restart) = (%#v, %v), want removed", deleted, err)
	}
	host.mu.Lock()
	cleanupAfterDelete := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	if !reflect.DeepEqual(cleanupAfterDelete, cleanupBeforeRestart) {
		t.Fatalf("restart delete repeated provider cleanup: before=%v after=%v", cleanupBeforeRestart, cleanupAfterDelete)
	}
}

// TestM4BRollbackStopsAtFailedInverseAndResumes verifies a failed OverlayFS
// inverse cannot authorize cleanup of its snapshot or earlier dependencies,
// while an exact request retry resumes that persisted inverse without reacquisition.
func TestM4BRollbackStopsAtFailedInverseAndResumes(t *testing.T) {
	host := newFakeHost()
	host.resolvedImageProcess = domain.ProcessSpec{Argv: []string{"/image/default"}}
	engine, _ := testEngine(t, host)
	request := m4bContainerRequest("rollback-resume", domain.ProcessSpec{Argv: []string{"/bin/workload"}})
	prepareM4BSandbox(t, engine, host, request.SandboxID)
	host.mu.Lock()
	host.failResolveBundle = true
	host.failCleanupKind = ownership.KindOverlayMount
	host.mu.Unlock()

	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("CreateContainer(first) error = nil, want persisted inverse failure")
	}
	progress, err := engine.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
	if err != nil {
		t.Fatalf("GetOperationProgress(first) error = %v", err)
	}
	if progress.Operation.Stage != operation.StageRollback || progress.RollbackCause == nil {
		t.Fatalf("first rollback progress = %#v, want active rollback", progress)
	}
	host.mu.Lock()
	firstCleanup := append([]ownership.Kind(nil), host.cleanupOrder...)
	createdBefore := cloneKindCounts(host.created)
	presentAfterFailure := make(map[ownership.Kind]bool, len(host.present))
	for kind, present := range host.present {
		presentAfterFailure[kind] = present
	}
	host.mu.Unlock()
	wantFirstCleanup := []ownership.Kind{ownership.KindBundle, ownership.KindInitProcess, ownership.KindOverlayMount}
	if !reflect.DeepEqual(firstCleanup, wantFirstCleanup) {
		t.Fatalf("first cleanup order = %v, want stop at failed inverse %v", firstCleanup, wantFirstCleanup)
	}
	for _, kind := range []ownership.Kind{
		ownership.KindOverlayMount, ownership.KindSnapshot, ownership.KindStreams,
		ownership.KindStartGate, ownership.KindAttemptCgroup,
	} {
		if !presentAfterFailure[kind] {
			t.Fatalf("%s presence after failed inverse = false, want dependency retained", kind)
		}
	}
	failedRecordFound := false
	for _, record := range progress.Rollback {
		receipt, _, decodeErr := ownership.ReceiptFromDescriptor(record.Descriptor)
		if decodeErr != nil {
			t.Fatalf("ReceiptFromDescriptor() error = %v", decodeErr)
		}
		if receipt.Kind == ownership.KindOverlayMount {
			failedRecordFound = record.Attempts == 1 && !record.Succeeded && record.LastError != ""
		}
		if (receipt.Kind == ownership.KindSnapshot || receipt.Kind == ownership.KindStreams ||
			receipt.Kind == ownership.KindStartGate || receipt.Kind == ownership.KindAttemptCgroup) && record.Succeeded {
			t.Fatalf("earlier dependency %s was cleaned after failed OverlayFS inverse", receipt.Kind)
		}
	}
	if !failedRecordFound {
		t.Fatalf("rollback records = %#v, want one persisted OverlayFS failure", progress.Rollback)
	}

	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("CreateContainer(retry) error = nil, want terminal failed operation replay")
	}
	host.mu.Lock()
	cleanupAfterRetry := append([]ownership.Kind(nil), host.cleanupOrder...)
	createdAfter := cloneKindCounts(host.created)
	host.mu.Unlock()
	wantAfterRetry := []ownership.Kind{
		ownership.KindBundle, ownership.KindInitProcess, ownership.KindOverlayMount,
		ownership.KindOverlayMount, ownership.KindSnapshot, ownership.KindStreams,
		ownership.KindStartGate, ownership.KindAttemptCgroup,
	}
	if !reflect.DeepEqual(cleanupAfterRetry, wantAfterRetry) {
		t.Fatalf("cleanup order after retry = %v, want %v", cleanupAfterRetry, wantAfterRetry)
	}
	if !reflect.DeepEqual(createdAfter, createdBefore) {
		t.Fatalf("provider create counts after retry = %v, want no reacquisition %v", createdAfter, createdBefore)
	}
	finished, err := engine.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
	if err != nil {
		t.Fatalf("GetOperationProgress(retry) error = %v", err)
	}
	if finished.Operation.State != operation.StateFailed || finished.Operation.Stage != operation.StageComplete {
		t.Fatalf("operation after retry = %#v, want terminal failed", finished.Operation)
	}
	pair, err := engine.Coordinator().GetContainer(context.Background(), request.ContainerID)
	if err != nil || pair.Attempt.Phase != domain.AttemptStopped {
		t.Fatalf("GetContainer(after retry) = (%#v, %v), want retained Stopped history", pair, err)
	}
}
