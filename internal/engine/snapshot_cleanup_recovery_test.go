package engine

import (
	"context"
	"path/filepath"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// deletingSnapshotHost distinguishes ordinary pending discovery from verified
// original publication evidence reserved for an already-fenced cleanup.
type deletingSnapshotHost struct {
	*fakeHost
	deleting        bool
	unknownOriginal bool
	ordinaryReads   int
	cleanupReads    int
}

// InspectSnapshot keeps deleting snapshots unusable through the ordinary path.
func (host *deletingSnapshotHost) InspectSnapshot(ctx context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	host.ordinaryReads++
	if host.deleting && host.present[ownership.KindSnapshot] {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "original snapshot deletion is pending"}, nil
	}
	return host.fakeHost.InspectSnapshot(ctx, request)
}

// InspectSnapshotForCleanup models exact original receipt validation, retaining
// Unknown when the deletion journal itself cannot establish that original graph.
func (host *deletingSnapshotHost) InspectSnapshotForCleanup(ctx context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	host.cleanupReads++
	if host.unknownOriginal {
		return provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "original deletion graph is unverified"}, nil
	}
	return host.fakeHost.InspectSnapshotForCleanup(ctx, request)
}

// TestSnapshotCleanupDiscoveryResumesFencedOperationsAfterReopen proves actual
// FileStore reopening uses original deletion evidence for both active Delete and
// create rollback, while unknown evidence blocks every recovery mutation first.
func TestSnapshotCleanupDiscoveryResumesFencedOperationsAfterReopen(t *testing.T) {
	for _, kind := range []string{"delete", "rollback"} {
		t.Run(kind, func(t *testing.T) {
			host := newFakeHost()
			backend := &deletingSnapshotHost{fakeHost: host}
			path := filepath.Join(secureEngineStateDirectory(t), "state.json")
			store, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			host.networkStore = store
			providers := testProviders(t, host)
			providers.Filesystem = backend
			runtime, err := NewWithClock(store, providers, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			request := m4bContainerRequest("deleting-reopen-"+kind, domain.ProcessSpec{})
			prepareM4BSandbox(t, runtime, host, request.SandboxID)
			activeID := request.OperationID
			host.failCleanupKind = ownership.KindSnapshot
			if kind == "rollback" {
				host.failBeforeEnsureKind = ownership.KindOverlayMount
				if _, err := runtime.CreateContainer(context.Background(), request); err == nil {
					t.Fatal("expected interrupted rollback")
				}
			} else {
				if _, err := runtime.CreateContainer(context.Background(), request); err != nil {
					t.Fatal(err)
				}
				activeID = "delete-" + request.OperationID
				if _, err := runtime.DeleteContainer(context.Background(), lifecycle.ContainerActionRequest{OperationID: activeID, ContainerID: request.ContainerID}); err == nil {
					t.Fatal("expected interrupted delete")
				}
			}
			backend.deleting, backend.unknownOriginal = true, true
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			host.networkStore = store
			providers = testProviders(t, host)
			providers.Filesystem = backend
			runtime, err = NewWithClock(store, providers, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			backend.ordinaryReads, backend.cleanupReads = 0, 0
			cleanups := len(host.cleanupOrder)
			if _, err := runtime.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			progress, err := runtime.Coordinator().GetOperationProgress(context.Background(), activeID)
			if err != nil || !progress.Operation.State.Active() || len(host.cleanupOrder) != cleanups || backend.cleanupReads == 0 || backend.ordinaryReads != 0 {
				t.Fatalf("unknown original graph bypassed cleanup discovery barrier: %+v %v reads=%d/%d", progress, err, backend.cleanupReads, backend.ordinaryReads)
			}
			backend.unknownOriginal = false
			if _, err := runtime.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			progress, err = runtime.Coordinator().GetOperationProgress(context.Background(), activeID)
			want := operation.StateSucceeded
			if kind == "rollback" {
				want = operation.StateFailed
			}
			if err != nil || progress.Operation.State != want || host.present[ownership.KindSnapshot] {
				t.Fatalf("original deleting snapshot did not recover: %+v %v", progress, err)
			}
		})
	}
}

// TestSnapshotCleanupDiscoveryDoesNotAuthorizeOrdinaryCreatedState ensures the
// cleanup-only getter cannot turn a deleting snapshot into ordinary presence
// without an active persisted Delete or create rollback fence.
func TestSnapshotCleanupDiscoveryDoesNotAuthorizeOrdinaryCreatedState(t *testing.T) {
	host := newFakeHost()
	runtime, _ := testEngine(t, host)
	request := m4bContainerRequest("cleanup-discovery-scope", domain.ProcessSpec{})
	prepareM4BSandbox(t, runtime, host, request.SandboxID)
	if _, err := runtime.CreateContainer(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	backend := &deletingSnapshotHost{fakeHost: host, deleting: true}
	runtime.providers.Filesystem = backend
	plan, err := runtime.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, issue := range plan.Issues {
		if issue.Kind == ownership.KindSnapshot && issue.Presence == provider.PresenceUnknown {
			found = true
		}
	}
	if !found || backend.cleanupReads != 0 || backend.ordinaryReads == 0 {
		t.Fatalf("ordinary state borrowed cleanup authority: issues=%+v reads=%d/%d", plan.Issues, backend.cleanupReads, backend.ordinaryReads)
	}
}
