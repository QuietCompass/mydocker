package engine

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
)

// executorBirthBoundaryActor captures the first real dispatcher request and
// returns an unknown transport result. It cannot simulate a successful child.
type executorBirthBoundaryActor struct {
	ExecutorActor
	births     []provider.ExecutorNewbornRequest
	failure    error
	shimChecks int
	shimErr    error
}

// RequireExecutorStaticShim records fresh admission without granting a newborn
// receipt. Its fixed error exercises the real engine's pre-reservation path.
func (actor *executorBirthBoundaryActor) RequireExecutorStaticShim(context.Context) error {
	actor.shimChecks++
	return actor.shimErr
}

// EnsureNewborn validates and detaches the actual request before returning the
// fixed response-loss error; all unimplemented later operations remain unusable.
func (actor *executorBirthBoundaryActor) EnsureNewborn(_ context.Context, birth provider.ExecutorNewbornRequest) (ownership.Receipt, error) {
	if err := birth.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	actor.births = append(actor.births, birth.Clone())
	return ownership.Receipt{}, actor.failure
}

// TestExecutorShimAdmissionPrecedesReservation verifies that repeated fresh
// requests with an unsuitable node shim leave no operation, pair, identity
// lease or host acquisition. The same request can proceed after correction.
func TestExecutorShimAdmissionPrecedesReservation(t *testing.T) {
	ctx := context.Background()
	limits := domain.ResourceLimits{Storage: &storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128}}
	runtime, host, request, _ := executorNodeResourceFixture(t, state.NewMemoryStore(), []string{"A=1", "B=2"}, domain.Resources{Limits: limits})
	actor := &executorBirthBoundaryActor{
		shimErr: domain.NewError(domain.CodeFailedPrecondition, "process.executor", "incompatible static shim"),
		failure: errors.New("original newborn response lost"),
	}
	runtime.providers.Executor = actor
	before := len(host.callOrder)
	for i := 1; i <= 2; i++ {
		if _, err := runtime.CreateContainer(ctx, request); !errors.Is(err, actor.shimErr) || actor.shimChecks != i || len(actor.births) != 0 {
			t.Fatalf("fresh admission %d: %v, checks %d, births %d", i, err, actor.shimChecks, len(actor.births))
		}
		assertExecutorNoCreate(t, runtime, host, request, before)
	}
	actor.shimErr = nil
	if _, err := runtime.CreateContainer(ctx, request); !errors.Is(err, actor.failure) || actor.shimChecks != 3 || len(actor.births) != 1 {
		t.Fatalf("corrected admission: %v, checks %d, births %d", err, actor.shimChecks, len(actor.births))
	}
}

// TestExecutorCreateRefreshesCheckpointSnapshot exercises real FileStore Create
// through three common checkpoints and the actual image resolver. Retry keeps
// the original birth and receipts despite each checkpoint's observation update,
// and never repeats the fresh-only node admission.
func TestExecutorCreateRefreshesCheckpointSnapshot(t *testing.T) {
	store, err := state.NewFileStore(filepath.Join(secureEngineStateDirectory(t), "executor-stage.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	runtime, host, request, _ := executorNodeResourceFixture(t, store, []string{"A=1", "B=2"}, domain.Resources{Limits: domain.ResourceLimits{Storage: &storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128}}})
	actor := &executorBirthBoundaryActor{failure: errors.New("original newborn response lost")}
	runtime.providers.Executor = actor
	var originals []ownership.Receipt
	for round := 0; round < 2; round++ {
		_, err := runtime.CreateContainer(context.Background(), request)
		if !errors.Is(err, actor.failure) {
			t.Fatalf("round %d did not reach original newborn: %v", round, err)
		}
		progress, err := runtime.lifecycle.GetOperationProgress(context.Background(), request.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		if len(progress.Receipts) != 3 || progress.Operation.Stage != operation.StagePrepareStreams || progress.RollbackCause != nil {
			t.Fatal("response loss changed original prefix", progress)
		}
		if round == 0 {
			originals = cloneReceipts(progress.Receipts)
		} else if !reflect.DeepEqual(originals, progress.Receipts) {
			t.Fatal("retry replaced common originals")
		}
	}
	if actor.shimChecks != 1 {
		t.Fatalf("fresh admission ran %d times across a transport retry", actor.shimChecks)
	}
	if len(actor.births) != 2 || !reflect.DeepEqual(actor.births[0], actor.births[1]) {
		t.Fatal("transport retry changed admitted birth")
	}
	if len(host.initRequests) != 0 || len(host.snapshotRequests) != 0 {
		t.Fatal("Executor reached legacy process/storage")
	}
	for _, kind := range []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams} {
		if host.created[kind] != 1 {
			t.Fatal("checkpointed original reacquired", kind, host.created[kind])
		}
	}
}

// TestExecutorStageRefreshKeepsImmutableAdmission proves a fresh atomic stage
// may absorb observation changes but cannot change the original launch/binding.
func TestExecutorStageRefreshKeepsImmutableAdmission(t *testing.T) {
	runtime, _, original, owner := executorAcquisitionFixture(t)
	initial := original.Pair.ContainerAttempt.Clone()
	fingerprint := original.Create.Operation.Fingerprint
	binding := original.Pair.ExecutorBinding.Clone()
	for name, change := range map[string]func(*domain.ContainerAttempt, *domain.ExecutorBinding){
		"attempt": func(pair *domain.ContainerAttempt, _ *domain.ExecutorBinding) {
			pair.Attempt.ID = "other-attempt"
			pair.Container.AttemptID = "other-attempt"
		},
		"process": func(pair *domain.ContainerAttempt, _ *domain.ExecutorBinding) {
			pair.Container.Spec.Process.Argv = append(pair.Container.Spec.Process.Argv, "different")
		},
		"admission": func(_ *domain.ContainerAttempt, binding *domain.ExecutorBinding) {
			binding.ExecutableSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		},
	} {
		t.Run(name, func(t *testing.T) {
			pair := initial.Clone()
			bound := binding.Clone()
			change(&pair, bound)
			if _, err := runtime.executorStageSnapshot(context.Background(), owner, pair, fingerprint, bound); err == nil {
				t.Fatal("changed stage identity admitted")
			}
		})
	}
	// A valid new checkpoint is captured atomically, but it invalidates the old
	// full observation fence rather than silently advancing that prior snapshot.
	if _, err := runtime.checkpointProgress(context.Background(), owner.OperationID, owner.Target, fingerprint, operation.StageExecutorNewborn, map[string]string{"probe": "next-checkpoint"}, runtime.unmeasuredCheckpoint()); err != nil {
		t.Fatal(err)
	}
	if err := runtime.verifyExecutorCreateOriginals(context.Background(), original, owner); err == nil {
		t.Fatal("old complete snapshot stayed valid")
	}
	current, err := runtime.executorStageSnapshot(context.Background(), owner, initial, fingerprint, binding)
	if err != nil {
		t.Fatal(err)
	}
	if current.Create.Revision <= original.Create.Revision || current.Pair.Revision <= original.Pair.Revision || current.Pair.ContainerAttempt.Attempt.LastObservation.EventSequence <= initial.Attempt.LastObservation.EventSequence {
		t.Fatal("stage snapshot did not include checkpoint pair and operation")
	}
	if err := runtime.verifyExecutorCreateOriginals(context.Background(), current, owner); err != nil {
		t.Fatal(err)
	}
}
