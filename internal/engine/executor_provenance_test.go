package engine

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
)

// executorAcquisitionFixture persists real Sandbox/create/lease transactions and
// their three common protocol receipts. It never models an actor as already live.
func executorAcquisitionFixture(t *testing.T) (*Engine, *executorResolvingHost, executorCreateOriginals, ownership.OwnerKey) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(secureEngineStateDirectory(t), "executor-acquisition.json")
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	engine, host, request, _ := executorNodeResourceFixture(t, store, []string{"A=1", "B=2"}, domain.Resources{Limits: domain.ResourceLimits{Storage: &storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128}}})
	request.RootfsView = &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	binding, err := engine.resolveFreshExecutor(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.ExecutorBinding = binding
	created, err := engine.lifecycle.BeginContainerCreate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := engine.lifecycle.GetContainer(ctx, request.ContainerID)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := ownership.NewOwnerKey(request.OperationID, created.Operation.Target, pair.Container.Status.Generation)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		kind  ownership.Kind
		stage operation.Stage
	}{{ownership.KindAttemptCgroup, operation.StagePrepareCgroup}, {ownership.KindStartGate, operation.StagePrepareStartGate}, {ownership.KindStreams, operation.StagePrepareStreams}} {
		receipt, err := host.ensure(owner, step.kind)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := engine.checkpointReceipt(ctx, request.OperationID, owner.Target, created.Fingerprint, step.stage, receipt, engine.unmeasuredCheckpoint()); err != nil {
			t.Fatal(err)
		}
	}
	progress, err := engine.lifecycle.GetOperationProgress(ctx, request.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	// Checkpoint events update the projected observation; the obsolete pair
	// must still fail the exact fence rather than being silently normalized.
	if _, err := engine.executorCreateOriginalsFor(ctx, owner, pair, progress.Receipts); err == nil {
		t.Fatal("stale pair accepted")
	}
	original, err := engine.executorStageSnapshot(ctx, owner, pair, created.Fingerprint, binding)
	if err != nil {
		t.Fatal(err)
	}
	pair = original.Pair.ContainerAttempt.Clone()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	engine.store = store
	engine.lifecycle, err = lifecycle.NewCoordinatorForProfile(store, state.HostProfileLinuxM2, engine)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := engine.executorCreateOriginalsFor(ctx, owner, pair, progress.Receipts)
	if err != nil || reopened.Pair.ExecutorBinding == nil || !reflect.DeepEqual(reopened.Pair.ExecutorBinding, original.Pair.ExecutorBinding) {
		t.Fatalf("original FileStore admission did not reopen: %v", err)
	}
	return engine, host, reopened, owner
}

// cloneExecutorOriginals isolates pure corruption cases from the FileStore's
// actual records so rejected metadata cannot accidentally become test authority.
func cloneExecutorOriginals(original executorCreateOriginals) executorCreateOriginals {
	return executorCreateOriginals{Create: original.Create.Clone(), Pair: original.Pair.Clone(), Sandbox: original.Sandbox.Clone(), Lease: original.Lease}
}

// TestExecutorAcquisitionOriginals rejects independently plausible records that
// no longer join the same active create, admission, lease and Sandbox originals.
func TestExecutorAcquisitionOriginals(t *testing.T) {
	engine, _, original, owner := executorAcquisitionFixture(t)
	if err := engine.verifyExecutorCreateOriginals(context.Background(), original, owner); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*executorCreateOriginals){
		"binding-missing":     func(v *executorCreateOriginals) { v.Pair.ExecutorBinding = nil },
		"operation-binding":   func(v *executorCreateOriginals) { v.Create.ExecutorBinding.ExecutableSHA256 = strings.Repeat("e", 64) },
		"create-fingerprint":  func(v *executorCreateOriginals) { v.Pair.CreateBinding.SpecIdentitySHA256 = strings.Repeat("e", 64) },
		"lease-owner":         func(v *executorCreateOriginals) { v.Lease.SandboxOwner.Token = strings.Repeat("e", 64) },
		"sandbox-incarnation": func(v *executorCreateOriginals) { v.Sandbox.Sandbox.Status.Generation++ },
		"sandbox-not-adopted": func(v *executorCreateOriginals) { v.Sandbox.HostResources[0].Adopted = false },
		"sandbox-stopped":     func(v *executorCreateOriginals) { v.Sandbox.Sandbox.Status.Phase = domain.SandboxStopped },
		"receipt-owner":       func(v *executorCreateOriginals) { v.Create.Receipts[1].Owner = v.Lease.SandboxOwner },
		"receipt-adopted":     func(v *executorCreateOriginals) { v.Create.Receipts[1].Adopted = true },
		"already-retained":    func(v *executorCreateOriginals) { v.Pair.HostResources = cloneReceipts(v.Create.Receipts) },
		"private-view-lost":   func(v *executorCreateOriginals) { v.Pair.ContainerAttempt.Container.Spec.RootfsView = nil },
		"storage-lost":        func(v *executorCreateOriginals) { v.Pair.ContainerAttempt.Container.Spec.Limits.Storage = nil },
		"storage-changed":     func(v *executorCreateOriginals) { v.Pair.ContainerAttempt.Container.Spec.Limits.Storage.Inodes++ },
		"rollback-stage":      func(v *executorCreateOriginals) { v.Create.Operation.Stage = operation.StageRollback },
		"rollback-intent":     func(v *executorCreateOriginals) { v.Create.RollbackCause = &rollback.Cause{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := cloneExecutorOriginals(original)
			change(&changed)
			if err := changed.validate(owner); err == nil {
				t.Fatal("crossed original graph authorized actor effect")
			}
		})
	}
}

// executorObservedImageHost executes the production immutable image resolver,
// then injects one deterministic metadata change across the read/effect interval.
type executorObservedImageHost struct {
	*executorResolvingHost
	after func() error
}

// ResolveExecutorImage keeps the actual image/default validation in the test;
// only the controlled checkpoint between observation and dispatch is injected.
func (host *executorObservedImageHost) ResolveExecutorImage(ctx context.Context, request provider.ExecutorImageRequest) (provider.ExecutorImageResolution, error) {
	result, err := host.resolver.ResolveExecutorImage(ctx, request)
	if err == nil && host.after != nil {
		err = host.after()
	}
	return result, err
}

// TestExecutorAcquisitionImageReadFence requires exact original metadata after
// an actual immutable image read, including an otherwise valid next-stage CAS.
func TestExecutorAcquisitionImageReadFence(t *testing.T) {
	engine, host, original, owner := executorAcquisitionFixture(t)
	wrapped := &executorObservedImageHost{executorResolvingHost: host}
	engine.providers.Filesystem = wrapped
	if _, err := engine.executorImageForOriginals(context.Background(), original, owner); err != nil {
		t.Fatal(err)
	}
	wrapped.after = func() error {
		_, err := engine.checkpointProgress(context.Background(), owner.OperationID, owner.Target, original.Create.Operation.Fingerprint,
			operation.StageExecutorNewborn, map[string]string{"test": "concurrent-progress"}, engine.unmeasuredCheckpoint())
		return err
	}
	if _, err := engine.executorImageForOriginals(context.Background(), original, owner); err == nil || !strings.Contains(err.Error(), "graph changed") {
		t.Fatalf("stale original survived actual image read: %v", err)
	}
	if len(host.initRequests) != 0 || len(host.snapshotRequests) != 0 {
		t.Fatal("read fence invoked a legacy process or storage effect")
	}
}

// TestExecutorRuntimeNeverFallsBack verifies that an exact bound common receipt
// requires an actual actor, while unrelated receipt replacement grants nothing.
func TestExecutorRuntimeNeverFallsBack(t *testing.T) {
	engine, _, original, _ := executorAcquisitionFixture(t)
	receipt := original.Create.Receipts[0].Clone()
	if _, owned, err := engine.executorRuntimeForReceipt(context.Background(), receipt); !owned || err == nil || !strings.Contains(err.Error(), "actor dispatcher") {
		t.Fatalf("bound receipt fell through without actual actor: owned=%v err=%v", owned, err)
	}
	receipt.EvidenceSHA256 = strings.Repeat("f", 64)
	if _, _, err := engine.executorRuntimeForReceipt(context.Background(), receipt); err == nil || errors.Is(err, state.ErrNotFound) {
		t.Fatalf("changed original selected a runtime: %v", err)
	}
}
