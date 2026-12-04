package lifecycle

import (
	"context"
	"errors"
	"os"
	"reflect"
	"sync"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// executorExclusionStore creates either real transactional store and supplies a
// checked file reopen. It performs no host resource or workload operation.
func executorExclusionStore(t *testing.T, file bool) (state.Store, func()) {
	t.Helper()
	if !file {
		return state.NewMemoryStore(), func() {}
	}
	path := secureLifecycleStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store, func() {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := state.NewFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Fatal("reopen changed current schema bytes")
		}
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// executorExclusionSnapshot compares committed graph content and event order,
// so a late exclusion failure cannot leak staged reservations or create intent.
func executorExclusionSnapshot(t *testing.T, store state.Store) any {
	t.Helper()
	var result struct {
		Sandboxes  []state.SandboxRecord
		Pairs      []state.ContainerAttemptRecord
		Workspaces []state.WorkspaceRecord
		Leases     []state.ExecutorIdentityLease
		Operations []state.OperationRecord
		Events     []operation.Event
	}
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		result.Sandboxes, err = reader.ListSandboxes()
		if err != nil {
			return err
		}
		for _, sandbox := range result.Sandboxes {
			pairs, e := reader.ListContainerAttempts(sandbox.Sandbox.ID)
			if e != nil {
				return e
			}
			result.Pairs = append(result.Pairs, pairs...)
		}
		result.Workspaces, err = reader.ListWorkspaces("")
		if err != nil {
			return err
		}
		result.Leases, err = reader.ListExecutorIdentityLeases()
		if err != nil {
			return err
		}
		result.Operations, err = reader.ListOperations()
		if err != nil {
			return err
		}
		result.Events, err = reader.EventsAfter(0, 0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return result
}

// TestExecutorIdentityExclusionCreateOrders drives real BeginContainerCreate in
// both orders and stores, with independent UID/GID collisions and a legacy control.
func TestExecutorIdentityExclusionCreateOrders(t *testing.T) {
	for _, file := range []bool{false, true} {
		for _, leaseFirst := range []bool{false, true} {
			for _, axis := range []string{"uid", "gid", "both", "unrelated"} {
				name := map[bool]string{false: "memory", true: "file"}[file] + "/" + map[bool]string{false: "legacy-first", true: "lease-first"}[leaseFirst] + "/" + axis
				t.Run(name, func(t *testing.T) {
					store, reopen := executorExclusionStore(t, file)
					c, request := executorAdmissionFixture(t, store, "reserved")
					_, legacy := executorAdmissionFixture(t, store, "legacy")
					legacy.Process.Executor = nil
					legacy.ExecutorBinding = nil
					if axis == "gid" || axis == "unrelated" {
						legacy.Process.Security.UID = 22000
					}
					if axis == "uid" || axis == "unrelated" {
						legacy.Process.Security.GID = 23000
					}
					first, second := legacy, request
					if leaseFirst {
						first, second = request, legacy
					}
					if _, err := c.BeginContainerCreate(context.Background(), first); err != nil {
						t.Fatal(err)
					}
					before := executorExclusionSnapshot(t, store)
					_, err := c.BeginContainerCreate(context.Background(), second)
					if axis == "unrelated" {
						if err != nil {
							t.Fatal(err)
						}
					} else {
						if !errors.Is(err, state.ErrExecutorIdentityConflict) {
							t.Fatalf("collision: %v", err)
						}
						if !reflect.DeepEqual(before, executorExclusionSnapshot(t, store)) {
							t.Fatal("rejected transaction changed graph")
						}
					}
					reopen()
				})
			}
		}
	}
}

// TestExecutorIdentityExclusionWorkspaceOrders proves the original Sandbox may
// use its own data identity, while foreign or single-axis reuse fails atomically.
func TestExecutorIdentityExclusionWorkspaceOrders(t *testing.T) {
	for _, file := range []bool{false, true} {
		for _, leaseFirst := range []bool{false, true} {
			for _, scope := range []string{"same", "foreign", "uid-only", "gid-only", "unrelated"} {
				name := map[bool]string{false: "memory", true: "file"}[file] + "/" + map[bool]string{false: "workspace-first", true: "lease-first"}[leaseFirst] + "/" + scope
				t.Run(name, func(t *testing.T) {
					store, reopen := executorExclusionStore(t, file)
					c, request := executorAdmissionFixture(t, store, "workspace-owner")
					_, other := executorAdmissionFixture(t, store, "workspace-foreign")
					ws := WorkspaceCreateRequest{OperationID: "workspace-create", WorkspaceID: "workspace", Spec: domain.WorkspaceSpec{SandboxID: request.SandboxID, UID: 20000, GID: 21000}}
					if scope == "foreign" || scope == "unrelated" {
						ws.Spec.SandboxID = other.SandboxID
					}
					if scope == "gid-only" || scope == "unrelated" {
						ws.Spec.UID = 22000
					}
					if scope == "uid-only" || scope == "unrelated" {
						ws.Spec.GID = 23000
					}
					createWorkspace := func() error { _, err := c.BeginWorkspaceCreate(context.Background(), ws); return err }
					createExecutor := func() error { _, err := c.BeginContainerCreate(context.Background(), request); return err }
					first, second := createWorkspace, createExecutor
					if leaseFirst {
						first, second = createExecutor, createWorkspace
					}
					if err := first(); err != nil {
						t.Fatal(err)
					}
					before := executorExclusionSnapshot(t, store)
					err := second()
					if scope == "same" || scope == "unrelated" {
						if err != nil {
							t.Fatal(err)
						}
					} else {
						if !errors.Is(err, state.ErrExecutorIdentityConflict) {
							t.Fatalf("workspace collision: %v", err)
						}
						if !reflect.DeepEqual(before, executorExclusionSnapshot(t, store)) {
							t.Fatal("rejected workspace/reservation changed graph")
						}
					}
					reopen()
				})
			}
		}
	}
}

// TestExecutorIdentityExclusionConcurrentLegacyCreate commits only one of two
// racing new Attempts, including when the legacy request wins the writer lock.
func TestExecutorIdentityExclusionConcurrentLegacyCreate(t *testing.T) {
	for _, file := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "file"}[file], func(t *testing.T) {
			store, reopen := executorExclusionStore(t, file)
			c, request := executorAdmissionFixture(t, store, "race-executor")
			_, legacy := executorAdmissionFixture(t, store, "race-legacy")
			legacy.Process.Executor = nil
			legacy.ExecutorBinding = nil
			gate := make(chan struct{})
			results := make(chan error, 2)
			var wg sync.WaitGroup
			for _, request := range []ContainerCreateRequest{request, legacy} {
				request := request
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-gate
					_, err := c.BeginContainerCreate(context.Background(), request)
					results <- err
				}()
			}
			close(gate)
			wg.Wait()
			close(results)
			passed, rejected := 0, 0
			for err := range results {
				if err == nil {
					passed++
				} else if errors.Is(err, state.ErrExecutorIdentityConflict) {
					rejected++
				} else {
					t.Fatal(err)
				}
			}
			if passed != 1 || rejected != 1 {
				t.Fatalf("passed=%d rejected=%d", passed, rejected)
			}
			if err := store.View(context.Background(), func(reader state.Reader) error {
				leases, err := reader.ListExecutorIdentityLeases()
				if err != nil {
					return err
				}
				pairsA, err := reader.ListContainerAttempts(request.SandboxID)
				if err != nil {
					return err
				}
				pairsB, err := reader.ListContainerAttempts(legacy.SandboxID)
				if err != nil {
					return err
				}
				if len(pairsA)+len(pairsB) != 1 || len(leases) != len(pairsA) {
					return errors.New("race committed mixed graph")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			reopen()
		})
	}
}
