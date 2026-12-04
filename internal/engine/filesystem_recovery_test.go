package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// retainedFilesystemHost exercises the production optional recovery contract
// while preserving the ordinary fake provider's real engine lifecycle behavior.
type retainedFilesystemHost struct {
	*fakeHost
	capture   func([]state.ContainerAttemptRecord, []state.OperationRecord) (func(context.Context) error, error)
	inspected bool
}

// CaptureRecoverySnapshot delegates only the immutable same-View records to
// the test observer; no state lock or host mutation is available through it.
func (host *retainedFilesystemHost) CaptureRecoverySnapshot(_ context.Context, containers []state.ContainerAttemptRecord, operations []state.OperationRecord) (func(context.Context) error, error) {
	return host.capture(containers, operations)
}

// InspectSnapshot records the intervening host observation so a retained
// verifier cannot accidentally run only at the start of engine discovery.
func (host *retainedFilesystemHost) InspectSnapshot(ctx context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	host.inspected = true
	return host.fakeHost.InspectSnapshot(ctx, request)
}

// TestFilesystemRetainedOriginalsFenceEngineEffects uses a real created image
// Container to prove late original drift blocks identity publication and all
// reconciliation effects, with the original pair/operation values passed intact.
func TestFilesystemRetainedOriginalsFenceEngineEffects(t *testing.T) {
	host := newFakeHost()
	first, store := testEngine(t, host)
	request := m4bContainerRequest("retained-quota-graph", domain.ProcessSpec{Argv: []string{"/bin/true"}})
	prepareM4BSandbox(t, first, host, request.SandboxID)
	if _, err := first.CreateContainer(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	want, err := first.recoverySnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	beforeEvents := engineEventCount(t, store)
	beforeCreated, beforeCleanup := cloneKindCounts(host.created), len(host.cleanupOrder)
	fault := errors.New("original Snapshot control inode changed after host discovery")
	retained := &retainedFilesystemHost{fakeHost: host}
	retained.capture = func(containers []state.ContainerAttemptRecord, operations []state.OperationRecord) (func(context.Context) error, error) {
		retained.inspected = false
		if !reflect.DeepEqual(containers, want.containers) || !reflect.DeepEqual(operations, want.operations) {
			t.Fatal("capture changed original same-View records")
		}
		return func(context.Context) error {
			if !retained.inspected {
				t.Fatal("original verifier ran before host receipt observation")
			}
			return fault
		}, nil
	}
	providers := testProviders(t, host)
	providers.Filesystem = retained
	reopened, err := NewWithClock(store, providers, fixedClock{})
	if err != nil {
		t.Fatal(err)
	}
	for _, reconcile := range []bool{false, true} {
		if reconcile {
			_, err = reopened.Reconcile(context.Background())
		} else {
			_, err = reopened.Discover(context.Background())
		}
		if !errors.Is(err, fault) {
			t.Fatalf("late drift: %v", err)
		}
		if len(reopened.identities) != 0 || engineEventCount(t, store) != beforeEvents || len(host.cleanupOrder) != beforeCleanup || !reflect.DeepEqual(host.created, beforeCreated) {
			t.Fatal("late unknown inventory caused identity publication or recovery effects")
		}
	}
}

// TestFilesystemCaptureCannotOmitVerifier prevents a configured retained
// recovery provider from bypassing the final gate with a successful nil result.
func TestFilesystemCaptureCannotOmitVerifier(t *testing.T) {
	host := newFakeHost()
	runtime, _ := testEngine(t, host)
	runtime.providers.Filesystem = &retainedFilesystemHost{fakeHost: host, capture: func([]state.ContainerAttemptRecord, []state.OperationRecord) (func(context.Context) error, error) {
		return nil, nil
	}}
	if _, err := runtime.Discover(context.Background()); err == nil {
		t.Fatal("nil retained verifier accepted")
	}
}

// TestSplitExecutorRecoveryIncludesCleanupAfterPairDeletion verifies that the
// adopted create still routes its completed delete with no pair left in Store.
func TestSplitExecutorRecoveryIncludesCleanupAfterPairDeletion(t *testing.T) {
	target := operation.Target{Kind: operation.TargetContainer, ID: "deleted-container"}
	create := state.OperationRecord{ExecutorBinding: &domain.ExecutorBinding{}, Operation: operation.Operation{ID: "create-original", Type: operation.TypeCreate, Target: target}}
	cleanup := state.OperationRecord{Operation: operation.Operation{ID: "delete-original", Type: operation.TypeDelete, Target: target}}
	legacy := state.OperationRecord{Operation: operation.Operation{ID: "delete-unrelated", Type: operation.TypeDelete, Target: operation.Target{Kind: operation.TargetContainer, ID: "other"}}}
	rest, pairs, ops, err := splitExecutorRecovery(recoverySnapshot{operations: []state.OperationRecord{cleanup, legacy, create}})
	if err != nil || len(pairs) != 0 || len(ops) != 2 || ops[0].Operation.ID != cleanup.Operation.ID || ops[1].Operation.ID != create.Operation.ID || len(rest.operations) != 1 || rest.operations[0].Operation.ID != legacy.Operation.ID {
		t.Fatal("cleanup separated from original Executor create", err)
	}
}
