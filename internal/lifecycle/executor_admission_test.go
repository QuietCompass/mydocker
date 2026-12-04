package lifecycle

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/executor"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// executorAdmissionFixture uses the real coordinator and catalog over synthetic
// host receipts. It prepares metadata only and never claims native ownership.
func executorAdmissionFixture(t *testing.T, store state.Store, id string) (*Coordinator, ContainerCreateRequest) {
	t.Helper()
	c := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	sandboxRequest := SandboxCreateRequest{OperationID: operation.OperationID("sandbox-create-" + id), SandboxID: domain.SandboxID(id), Spec: testSandboxSpec()}
	begin, err := c.BeginSandboxCreate(context.Background(), sandboxRequest)
	if err != nil {
		t.Fatal(err)
	}
	target := operation.Target{Kind: operation.TargetSandbox, ID: id}
	receipts, rollback := testCheckpointProfile(t, sandboxRequest.OperationID, target)
	checkpointTestProfile(t, c, sandboxRequest.OperationID, target, begin.Fingerprint, receipts, rollback)
	if _, err := c.ConfirmSandboxCreate(context.Background(), SandboxConfirmRequest{OperationID: sandboxRequest.OperationID, SandboxID: sandboxRequest.SandboxID, Fingerprint: begin.Fingerprint, Verification: testVerification(VerificationSandboxReady, nil)}); err != nil {
		t.Fatal(err)
	}
	process := domain.ProcessSpec{Argv: []string{"/opt/executor", "--config", "/run/mydocker-executor/config.json"}, WorkingDirectory: "/", Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 20000, GID: 21000}, Executor: &domain.ExecutorSpec{ArtifactID: "reference"}}
	image := "sha256:" + strings.Repeat("a", 64)
	catalog, err := executor.NewCatalog(executor.Config{SchemaVersion: 1, Profile: "executor-dedicated-node-v1", IdentityPool: executor.IdentityPool{UIDMin: 20000, UIDMax: 20010, GIDMin: 21000, GIDMax: 21010}, Artifacts: []executor.Artifact{{ID: "reference", ImageDigest: image, ExecutableSHA256: strings.Repeat("b", 64), ABI: "executor-birth-v1", FilterFamily: "executor-ec-v2", Argv: process.Argv, WorkingDirectory: "/"}}})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := state.NewExecutorIdentityLease(receipts[0].Owner, process.Security.UID, process.Security.GID)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := catalog.Resolve(image, process, lease.ID)
	if err != nil {
		t.Fatal(err)
	}
	return c, ContainerCreateRequest{OperationID: operation.OperationID("container-create-" + id), SandboxID: sandboxRequest.SandboxID, ContainerID: domain.ContainerID("container-" + id), AttemptID: domain.AttemptID("attempt-" + id), Process: process, ImageDigest: image, ExecutorBinding: &binding}
}

// TestExecutorCreateAdmissionAtomicAndRetry verifies that first persistence joins
// pair, original operation and lease; retry uses stored approval without a catalog.
func TestExecutorCreateAdmissionAtomicAndRetry(t *testing.T) {
	store := state.NewMemoryStore()
	c, request := executorAdmissionFixture(t, store, "executor-atomic")
	expected := request.ExecutorBinding.Clone()
	first, err := c.BeginContainerCreate(context.Background(), request)
	if err != nil || first.Resolution != operation.ResolutionNew {
		t.Fatalf("new: %+v, %v", first, err)
	}
	request.ExecutorBinding.ExecutableSHA256 = strings.Repeat("c", 64)
	request.ExecutorBinding = nil
	retry, err := c.BeginContainerCreate(context.Background(), request)
	if err != nil || retry.Resolution != operation.ResolutionResume || !retry.Fingerprint.Equal(first.Fingerprint) {
		t.Fatalf("retry: %+v, %v", retry, err)
	}
	if err := store.View(context.Background(), func(reader state.Reader) error {
		pair, err := reader.GetContainerAttempt(request.ContainerID)
		if err != nil {
			return err
		}
		op, err := reader.GetOperation(request.OperationID)
		if err != nil {
			return err
		}
		leases, err := reader.ListExecutorIdentityLeases()
		if err != nil {
			return err
		}
		if len(leases) != 1 || leases[0].ID != expected.IdentityLeaseID || !reflect.DeepEqual(pair.ExecutorBinding, expected) || !reflect.DeepEqual(op.ExecutorBinding, expected) {
			return errors.New("atomic binding/lease changed on retry or caller mutation")
		}
		if pair.CreateBinding == nil || pair.CreateBinding.CreateOperationID != request.OperationID {
			return errors.New("original create identity missing")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	request.Process.Argv = append(request.Process.Argv, "changed")
	if _, err := c.BeginContainerCreate(context.Background(), request); err == nil {
		t.Fatal("transport retry accepted changed client launch")
	}
}

// TestExecutorCreateRejectedAdmissionLeavesNoIntent checks invalid joins and a
// failure after staged reservation, so partial metadata cannot leak a lease.
func TestExecutorCreateRejectedAdmissionLeavesNoIntent(t *testing.T) {
	for _, name := range []string{"missing-binding", "wrong-lease", "changed-launch", "binding-without-selector", "missing-workspace", "abstract-profile"} {
		t.Run(name, func(t *testing.T) {
			store := state.NewMemoryStore()
			c, request := executorAdmissionFixture(t, store, "executor-reject")
			switch name {
			case "missing-binding":
				request.ExecutorBinding = nil
			case "wrong-lease":
				request.ExecutorBinding.IdentityLeaseID = "foreign-lease"
			case "changed-launch":
				request.Process.Argv = append(request.Process.Argv, "changed")
			case "binding-without-selector":
				request.Process.Executor = nil
			case "missing-workspace":
				request.Workspace = &domain.WorkspaceAttachmentSpec{WorkspaceID: "missing-workspace", Mode: domain.WorkspaceReadWrite}
			case "abstract-profile":
				c.profile = state.HostProfileAbstractM1
			}
			if _, err := c.BeginContainerCreate(context.Background(), request); err == nil {
				t.Fatal("accepted invalid admission")
			}
			assertExecutorAdmissionAbsent(t, store, request)
		})
	}
}

// assertExecutorAdmissionAbsent verifies the full rejected create transaction,
// including the Sandbox current pair and permanently reserved identity history.
func assertExecutorAdmissionAbsent(t *testing.T, store state.Store, request ContainerCreateRequest) {
	t.Helper()
	if err := store.View(context.Background(), func(reader state.Reader) error {
		if _, err := reader.GetContainerAttempt(request.ContainerID); !errors.Is(err, state.ErrNotFound) {
			return errors.New("rejected pair was persisted")
		}
		if _, err := reader.GetOperation(request.OperationID); !errors.Is(err, state.ErrNotFound) {
			return errors.New("rejected operation was persisted")
		}
		leases, err := reader.ListExecutorIdentityLeases()
		if err != nil {
			return err
		}
		if len(leases) != 0 {
			return errors.New("rejected create leaked identity lease")
		}
		sandbox, err := reader.GetSandbox(request.SandboxID)
		if err != nil {
			return err
		}
		if sandbox.Sandbox.Status.CurrentContainerID != nil || sandbox.Sandbox.Status.CurrentAttemptID != nil {
			return errors.New("rejected create changed Sandbox current pair")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestExecutorIdentityAdmissionConcurrentCollision verifies two distinct
// Sandboxes cannot commit the same UID/GID despite concurrent valid approvals.
func TestExecutorIdentityAdmissionConcurrentCollision(t *testing.T) {
	store := state.NewMemoryStore()
	c1, r1 := executorAdmissionFixture(t, store, "executor-one")
	c2, r2 := executorAdmissionFixture(t, store, "executor-two")
	errorsOut := make(chan error, 2)
	var wg sync.WaitGroup
	for _, input := range []struct {
		c       *Coordinator
		request ContainerCreateRequest
	}{{c1, r1}, {c2, r2}} {
		input := input
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := input.c.BeginContainerCreate(context.Background(), input.request)
			errorsOut <- err
		}()
	}
	wg.Wait()
	close(errorsOut)
	success, conflict := 0, 0
	for err := range errorsOut {
		if err == nil {
			success++
		} else if errors.Is(err, state.ErrExecutorIdentityConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("success=%d conflict=%d", success, conflict)
	}
	if err := store.View(context.Background(), func(reader state.Reader) error {
		leases, err := reader.ListExecutorIdentityLeases()
		if err != nil {
			return err
		}
		firstPairs, err := reader.ListContainerAttempts(r1.SandboxID)
		if err != nil {
			return err
		}
		secondPairs, err := reader.ListContainerAttempts(r2.SandboxID)
		if err != nil {
			return err
		}
		if len(leases) != 1 || len(firstPairs)+len(secondPairs) != 1 {
			return errors.New("losing admission committed metadata")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestExecutorAdmissionFileReopenRetainsOriginal verifies the actual FileStore
// preserves one allocation and immutable admission across a closed/reopened daemon.
func TestExecutorAdmissionFileReopenRetainsOriginal(t *testing.T) {
	path := secureLifecycleStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c, request := executorAdmissionFixture(t, store, "executor-reopen")
	if _, err := c.BeginContainerCreate(context.Background(), request); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	c = testCoordinatorForStoreProfile(t, reopened, state.HostProfileLinuxM2)
	expected := request.ExecutorBinding.Clone()
	request.ExecutorBinding = nil
	result, err := c.BeginContainerCreate(context.Background(), request)
	if err != nil || result.Resolution != operation.ResolutionResume {
		t.Fatalf("reopen retry: %+v, %v", result, err)
	}
	if err := reopened.View(context.Background(), func(reader state.Reader) error {
		pair, err := reader.GetContainerAttempt(request.ContainerID)
		if err != nil {
			return err
		}
		lease, err := reader.GetExecutorIdentityLease(expected.IdentityLeaseID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(pair.ExecutorBinding, expected) || lease.UID != expected.UID || lease.GID != expected.GID {
			return errors.New("reopened admission changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
