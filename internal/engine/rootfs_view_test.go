package engine

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// rootfsViewContainerRequest selects the explicit image-backed restricted view while leaving argv to the image.
func rootfsViewContainerRequest(suffix string) lifecycle.ContainerCreateRequest {
	request := m4bContainerRequest(suffix, domain.ProcessSpec{Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}})
	request.RootfsView = &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	return request
}

// assertEngineRootfsViewInputs verifies both early init and late rootfs inputs
// retain the same immutable image, security, owner, source and bundle binding.
func assertEngineRootfsViewInputs(t *testing.T, host *fakeHost, request lifecycle.ContainerCreateRequest) {
	t.Helper()
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.initRequests) == 0 || len(host.rootfsRequests) == 0 || len(host.imageProcessRequests) == 0 || len(host.bundleRequests) == 0 {
		t.Fatalf("missing view boundary: init=%d rootfs=%d image=%d bundle=%d", len(host.initRequests), len(host.rootfsRequests), len(host.imageProcessRequests), len(host.bundleRequests))
	}
	for _, input := range host.imageProcessRequests {
		if !sameRootfsView(input.RootfsView, request.RootfsView) || input.ImageDigest != request.ImageDigest || !reflect.DeepEqual(input.Process.Security, request.Process.Security) {
			t.Fatalf("image resolution lost immutable input: %#v", input)
		}
	}
	for _, input := range host.initRequests {
		if !sameRootfsView(input.RootfsView, request.RootfsView) || input.ImageDigest != request.ImageDigest || !reflect.DeepEqual(input.Process.Security, request.Process.Security) {
			t.Fatalf("early init lost immutable input: %#v", input)
		}
		if input.RootfsView == request.RootfsView || input.Process.Security == request.Process.Security {
			t.Fatal("init input aliases caller intent")
		}
	}
	for _, input := range host.bundleRequests {
		if !sameRootfsView(input.RootfsView, request.RootfsView) || input.ImageDigest != request.ImageDigest {
			t.Fatalf("bundle preparation lost view: %#v", input)
		}
	}
	for _, input := range host.rootfsRequests {
		if err := input.Validate(); err != nil {
			t.Fatalf("rootfs input: %v", err)
		}
		if !sameRootfsView(input.RootfsView, request.RootfsView) || input.Bundle == nil || input.Bundle.Attributes["image_digest"] != request.ImageDigest || input.Bundle.Attributes["attempt_id"] != string(request.AttemptID) || input.Bundle.Attributes["rootfs_source_id"] != string(input.SourceID) {
			t.Fatalf("rootfs input lost exact bundle binding: %#v", input)
		}
		if input.Bundle.Owner != input.Owner || input.Bundle.EvidenceSHA256 != host.receipts[ownership.KindBundle].EvidenceSHA256 {
			t.Fatal("rootfs input differs from checkpointed bundle authority")
		}
	}
}

// TestRootfsViewEngineCreateAndExactReplay propagates intent before bundle
// realization and confirms replay does not reacquire any host resource.
func TestRootfsViewEngineCreateAndExactReplay(t *testing.T) {
	host := newFakeHost()
	engine, _ := testEngine(t, host)
	request := rootfsViewContainerRequest("view-propagation")
	prepareM4BSandbox(t, engine, host, request.SandboxID)
	created, err := engine.CreateContainer(context.Background(), request)
	if err != nil || created.ContainerAttempt == nil || created.ContainerAttempt.Attempt.Phase != domain.AttemptCreated {
		t.Fatalf("CreateContainer = %#v, %v", created, err)
	}
	assertEngineRootfsViewInputs(t, host, request)
	host.mu.Lock()
	before := append([]ownership.Kind(nil), host.callOrder...)
	host.mu.Unlock()
	replay, err := engine.CreateContainer(context.Background(), request)
	if err != nil || replay.ContainerAttempt == nil || !sameRootfsView(replay.ContainerAttempt.Container.Spec.RootfsView, request.RootfsView) {
		t.Fatalf("exact replay = %#v, %v", replay, err)
	}
	host.mu.Lock()
	after := append([]ownership.Kind(nil), host.callOrder...)
	host.mu.Unlock()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("replay reacquired resources: %v -> %v", before, after)
	}
	replay.ContainerAttempt.Container.Spec.RootfsView.Profile = "response-mutation"
	retained, err := engine.Coordinator().GetContainer(context.Background(), request.ContainerID)
	if err != nil || !sameRootfsView(retained.Container.Spec.RootfsView, request.RootfsView) {
		t.Fatalf("replay response aliases retained intent: %#v, %v", retained, err)
	}
}

// TestRootfsViewEngineRejectsUnsupportedIntentBeforeHost prevents a prepared
// source or legacy process from triggering any resource acquisition.
func TestRootfsViewEngineRejectsUnsupportedIntentBeforeHost(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*lifecycle.ContainerCreateRequest)
	}{
		{"prepared", func(request *lifecycle.ContainerCreateRequest) {
			request.ImageDigest = ""
			request.RootFS = "prepared-root"
			request.Process.Argv = []string{"/workload"}
		}},
		{"legacy-security", func(request *lifecycle.ContainerCreateRequest) { request.Process.Security = nil }},
		{"unknown-view", func(request *lifecycle.ContainerCreateRequest) { request.RootfsView.Profile = "private-devpts-v2" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := newFakeHost()
			engine, _ := testEngine(t, host)
			request := rootfsViewContainerRequest(test.name)
			prepareM4BSandbox(t, engine, host, request.SandboxID)
			test.mutate(&request)
			if _, err := engine.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("unsupported view was accepted")
			}
			host.mu.Lock()
			defer host.mu.Unlock()
			if len(host.callOrder) != 0 || host.resolveProcessCalls != 0 {
				t.Fatalf("unsupported intent reached host: %v", host.callOrder)
			}
		})
	}
}

// TestRootfsViewEngineRejectsLegacyBundleBeforeRootfs proves a provider cannot
// drop explicit intent even if its returned legacy projection is self-consistent.
func TestRootfsViewEngineRejectsLegacyBundleBeforeRootfs(t *testing.T) {
	host := newFakeHost()
	host.dropBundleRootfsView = true
	engine, _ := testEngine(t, host)
	request := rootfsViewContainerRequest("dropped-view")
	prepareM4BSandbox(t, engine, host, request.SandboxID)
	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("dropped bundle view was accepted")
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.rootfsRequests) != 0 || host.releaseCalls != 0 {
		t.Fatal("mismatched view reached rootfs or workload gate")
	}
	wantCleanup := []ownership.Kind{ownership.KindBundle, ownership.KindInitProcess, ownership.KindOverlayMount, ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate, ownership.KindAttemptCgroup}
	if !reflect.DeepEqual(host.cleanupOrder, wantCleanup) {
		t.Fatalf("mismatched projection did not reverse exact prior acquisitions: %v", host.cleanupOrder)
	}
}

// TestRootfsViewEngineReconstructsIntentAfterFileStoreReopen resumes response loss
// at early init, bundle publication and rootfs ACK without losing the persisted view.
func TestRootfsViewEngineReconstructsIntentAfterFileStoreReopen(t *testing.T) {
	for _, kind := range []ownership.Kind{ownership.KindInitProcess, ownership.KindBundle, ownership.KindRootfsMount} {
		t.Run(string(kind), func(t *testing.T) {
			host := newFakeHost()
			path := filepath.Join(secureEngineStateDirectory(t), "state.json")
			store, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			host.networkStore = store
			first, err := NewWithClock(store, testProviders(t, host), fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			request := rootfsViewContainerRequest("reopen-" + string(kind))
			prepareM4BSandbox(t, first, host, request.SandboxID)
			host.failAfterEnsureKind = kind
			if _, err := first.CreateContainer(context.Background(), request); err == nil {
				t.Fatal("response-loss injection did not interrupt create")
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			host.networkStore = reopened
			restarted, err := NewWithClock(reopened, testProviders(t, host), fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.Reconcile(context.Background()); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			result, err := restarted.CreateContainer(context.Background(), request)
			if err != nil || result.ContainerAttempt == nil || result.ContainerAttempt.Attempt.Phase != domain.AttemptCreated || !sameRootfsView(result.ContainerAttempt.Container.Spec.RootfsView, request.RootfsView) {
				t.Fatalf("recovered create = %#v, %v", result, err)
			}
			assertEngineRootfsViewInputs(t, host, request)
			host.mu.Lock()
			defer host.mu.Unlock()
			for _, resource := range host.callOrder {
				if host.created[resource] != 1 {
					t.Fatalf("recovery reacquired %s %d times", resource, host.created[resource])
				}
			}
		})
	}
}

// TestRootfsViewEngineFailureKeepsRollbackAndReplayBoundToIntent verifies a
// no-effect rootfs failure cleans exactly the nine prior receipts and is replayable.
func TestRootfsViewEngineFailureKeepsRollbackAndReplayBoundToIntent(t *testing.T) {
	host := newFakeHost()
	engine, _ := testEngine(t, host)
	request := rootfsViewContainerRequest("view-rollback")
	prepareM4BSandbox(t, engine, host, request.SandboxID)
	host.failBeforeEnsureKind = ownership.KindRootfsMount
	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("rootfs failure injection did not fail")
	}
	progress, err := engine.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
	if err != nil || progress.Operation.State != operation.StateFailed {
		t.Fatalf("failed operation = %#v, %v", progress, err)
	}
	host.mu.Lock()
	before := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	wantCleanup := []ownership.Kind{ownership.KindBundle, ownership.KindInitProcess, ownership.KindOverlayMount, ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate, ownership.KindAttemptCgroup}
	if !reflect.DeepEqual(before, wantCleanup) {
		t.Fatalf("rollback order = %v", before)
	}
	replay, err := engine.CreateContainer(context.Background(), request)
	if err == nil || replay.Resolution != operation.ResolutionReplay || !reflect.DeepEqual(replay.Operation.Response, progress.Operation.Response) {
		t.Fatalf("failed exact replay = %#v, %v", replay, err)
	}
	host.mu.Lock()
	after := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	if !reflect.DeepEqual(before, after) {
		t.Fatal("terminal replay repeated cleanup")
	}
	changed := request
	changed.RootfsView = nil
	if _, err := engine.CreateContainer(context.Background(), changed); err == nil {
		t.Fatal("changed view reused failed operation binding")
	}
}
