//go:build linux

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// sourceServiceState records committed source snapshots independently of
// backend callbacks and injects failures before a selected atomic transaction.
type sourceServiceState struct {
	state.Store
	views, updates int
	failUpdate     int
	last           sourceStateSnapshot
	leaseRead      func([]state.WorkspaceAttachmentRecord) []state.WorkspaceAttachmentRecord
	beforeView     func(int)
}

// View counts snapshot boundaries while preserving the real store's reader
// lifetime and mutual exclusion with concurrent metadata updates.
func (store *sourceServiceState) View(ctx context.Context, fn func(state.Reader) error) error {
	store.views++
	if store.beforeView != nil {
		store.beforeView(store.views)
	}
	return store.Store.View(ctx, func(reader state.Reader) error {
		if store.leaseRead != nil {
			return fn(sourceServiceReader{Reader: reader, leaseRead: store.leaseRead})
		}
		return fn(reader)
	})
}

// sourceServiceReader exposes a legacy decoded lease fixture without creating
// invalid new v12 state or changing the production store's validation rules.
type sourceServiceReader struct {
	state.Reader
	leaseRead func([]state.WorkspaceAttachmentRecord) []state.WorkspaceAttachmentRecord
}

// ListWorkspaceAttachments injects only detached readback fields to verify the
// service barrier for old effects that lack the v12 kernel authority journal.
func (reader sourceServiceReader) ListWorkspaceAttachments() ([]state.WorkspaceAttachmentRecord, error) {
	leases, err := reader.Reader.ListWorkspaceAttachments()
	if err != nil {
		return nil, err
	}
	return reader.leaseRead(leases), nil
}

// Update remembers only committed graph state, making pre-effect assertions
// independent of the service's returned result and its intended transaction.
func (store *sourceServiceState) Update(ctx context.Context, fn func(state.Tx) error) error {
	store.updates++
	if store.failUpdate == store.updates {
		return errors.New("injected metadata commit failure")
	}
	if err := store.Store.Update(ctx, fn); err != nil {
		return err
	}
	return store.Store.View(context.WithoutCancel(ctx), func(reader state.Reader) error {
		var err error
		store.last, err = readSourceState(reader)
		return err
	})
}

// sourceServiceBackend wraps the actual ordinary-file source backend to inject
// control-plane faults without substituting source identity or absence proofs.
type sourceServiceBackend struct {
	SourceStore
	prepares, removes, discovers int
	prepare                      func(context.Context, Request, ownership.WorkspaceSourceAuthority, error) (ownership.WorkspaceSourceAuthority, error)
	remove                       func(context.Context, Request, *ownership.WorkspaceSourceAuthority, ownership.WorkspaceDeleteAuthority) error
	discover                     func(SourceDiscoveryRequest, SourceDiscovery, error) (SourceDiscovery, error)
}

// Prepare uses real temporary files and injected inode-generation identity,
// then permits a deterministic failure or cancellation after source publication.
func (backend *sourceServiceBackend) Prepare(ctx context.Context, request Request) (ownership.WorkspaceSourceAuthority, error) {
	backend.prepares++
	source, err := backend.SourceStore.Prepare(ctx, request)
	if backend.prepare != nil {
		return backend.prepare(ctx, request, source, err)
	}
	return source, err
}

// Remove checks any test assertion before the real inverse and retains the
// production outside journal and independent absence proof across retries.
func (backend *sourceServiceBackend) Remove(ctx context.Context, request Request, source *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) (ownership.WorkspaceSourceAbsenceProof, error) {
	backend.removes++
	if backend.remove != nil {
		if err := backend.remove(ctx, request, source, authority); err != nil {
			return ownership.WorkspaceSourceAbsenceProof{}, err
		}
	}
	return backend.SourceStore.Remove(ctx, request, source, authority)
}

// Discover counts real read-only observations and injects either unknown state
// or a concurrent metadata change only after the real metadata View has ended.
func (backend *sourceServiceBackend) Discover(ctx context.Context, request SourceDiscoveryRequest) (SourceDiscovery, error) {
	backend.discovers++
	observation, err := backend.SourceStore.Discover(ctx, request)
	if backend.discover != nil {
		return backend.discover(request, observation, err)
	}
	return observation, err
}

// sourceServiceFixture combines the production coordinator and source backend;
// its only synthetic kernel facts are the existing ordinary identity reader.
type sourceServiceFixture struct {
	storage workspaceStoreFixture
	state   *sourceServiceState
	backend *sourceServiceBackend
	service *Service
	create  lifecycle.WorkspaceCreateRequest
}

// seedSourceServiceSandbox installs a labelled Ready metadata fixture without
// creating a namespace, cgroup, process or claim of a running Sandbox.
func seedSourceServiceSandbox(t *testing.T, store state.Store, id domain.SandboxID) {
	t.Helper()
	sandbox, err := domain.NewSandbox(id, domain.SandboxSpec{Hostname: string(id), Network: domain.NetworkIntent{Mode: domain.NetworkModeNone}, Labels: map[string]string{"fixture": "metadata-only"}})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Status.Phase, sandbox.Status.ObservedGeneration = domain.SandboxReady, domain.InitialGeneration
	if err := store.Update(context.Background(), func(tx state.Tx) error { _, err := tx.PutSandbox(state.NewSandboxRecord(sandbox), 0); return err }); err != nil {
		t.Fatal(err)
	}
}

// newSourceServiceFixture allocates ordinary private files and real lifecycle
// state, using caller-selected persistence to exercise reopen and memory equally.
func newSourceServiceFixture(t *testing.T, persistence state.Store) *sourceServiceFixture {
	t.Helper()
	storage := newWorkspaceRemoveFixture(t)
	if persistence == nil {
		persistence = state.NewMemoryStore()
	}
	store := &sourceServiceState{Store: persistence}
	seedSourceServiceSandbox(t, store, storage.request.Spec.SandboxID)
	backend := &sourceServiceBackend{SourceStore: storage.store}
	service, err := NewService(store, backend)
	if err != nil {
		t.Fatal(err)
	}
	return &sourceServiceFixture{storage: storage, state: store, backend: backend, service: service, create: lifecycle.WorkspaceCreateRequest{OperationID: storage.request.Owner.OperationID, WorkspaceID: storage.request.WorkspaceID, Spec: storage.request.Spec}}
}

// requireSourceServiceReady obtains the real source identity and requires the
// Ready metadata publication before a test introduces later failures.
func requireSourceServiceReady(t *testing.T, fixture *sourceServiceFixture) lifecycle.WorkspaceResult {
	t.Helper()
	result, err := fixture.service.Create(context.Background(), fixture.create)
	if err != nil || result.Workspace == nil || result.Workspace.Workspace.Phase != domain.WorkspaceReady || result.Workspace.Source == nil {
		t.Fatalf("create=%+v err=%v", result, err)
	}
	return result
}

// sourceServiceStatePath uses trusted workspace ancestry and removes only this
// fixture's own state directory and outside lock anchors after stores close.
func sourceServiceStatePath(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp(".", ".source-service-state-")
	if err != nil {
		t.Fatal(err)
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
		anchors, err := filepath.Glob(filepath.Join(filepath.Dir(directory), "."+filepath.Base(directory)+"-*.state.lock"))
		if err != nil {
			t.Error(err)
			return
		}
		for _, anchor := range anchors {
			if err := os.Remove(anchor); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Error(err)
			}
		}
	})
	return filepath.Join(directory, "state.json")
}

// TestSourceServiceCreateDeleteReplay checks actual source data, exact terminal
// responses and historical replay after a new same-ID source incarnation exists.
func TestSourceServiceCreateDeleteReplay(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	ready := requireSourceServiceReady(t, f)
	if f.backend.prepares != 1 {
		t.Fatal("create did not prepare exactly once")
	}
	data := filepath.Join(f.storage.parentPath(), "data", "content")
	if err := os.WriteFile(data, []byte("retain until explicit delete"), 0600); err != nil {
		t.Fatal(err)
	}
	before := workspaceRemoveTree(t, f.storage.root)
	queries := f.backend.discovers
	replayed, err := f.service.Create(context.Background(), f.create)
	if err != nil || replayed.Resolution != operation.ResolutionReplay || !reflect.DeepEqual(ready.Workspace, replayed.Workspace) || f.backend.prepares != 1 || f.backend.discovers != queries {
		t.Fatalf("create replay=%+v err=%v", replayed, err)
	}
	changed := f.create
	changed.Spec.UID++
	if _, err := f.service.Create(context.Background(), changed); !errors.Is(err, operation.ErrBindingMismatch) {
		t.Fatalf("changed replay=%v", err)
	}
	if !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
		t.Fatal("replay changed content")
	}
	deletion := lifecycle.WorkspaceDeleteRequest{OperationID: "delete-service", WorkspaceID: f.create.WorkspaceID}
	removed, err := f.service.Delete(context.Background(), deletion)
	if err != nil || !removed.Removed || f.backend.removes != 1 {
		t.Fatalf("delete=%+v err=%v", removed, err)
	}
	f.create.OperationID = "new-incarnation"
	newReady := requireSourceServiceReady(t, f)
	if newReady.Workspace.Owner == ready.Workspace.Owner {
		t.Fatal("new create reused old owner")
	}
	before = workspaceRemoveTree(t, f.storage.root)
	queries = f.backend.discovers
	replayDelete, err := f.service.Delete(context.Background(), deletion)
	if err != nil || !replayDelete.Removed || replayDelete.Resolution != operation.ResolutionReplay || f.backend.removes != 1 || f.backend.discovers != queries || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
		t.Fatalf("historical delete=%+v err=%v", replayDelete, err)
	}
}

// TestSourceServiceCreateRollbackRetainsOriginalCause proves the original
// create transaction authorizes cleanup before Remove and persists failed replay.
func TestSourceServiceCreateRollbackRetainsOriginalCause(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	primary := errors.New("original preparation failure")
	f.backend.prepare = func(_ context.Context, _ Request, source ownership.WorkspaceSourceAuthority, err error) (ownership.WorkspaceSourceAuthority, error) {
		return source, errors.Join(primary, err)
	}
	f.backend.remove = func(_ context.Context, request Request, source *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) error {
		if len(f.state.last.Workspaces) != 1 || len(f.state.last.Operations) != 1 {
			t.Fatal("cleanup without committed original graph")
		}
		record, op := f.state.last.Workspaces[0], f.state.last.Operations[0]
		want, err := state.WorkspaceDeletionAuthority(record, op.Operation.ID)
		if err != nil || authority != want || authority.DeleteOperationID != f.create.OperationID || request.Owner != record.Owner || source == nil || *source != *record.Source || op.Operation.Stage != operation.StageRollback || op.RollbackCause == nil || op.RollbackCause.Message != primary.Error() {
			t.Fatalf("cleanup fence/cause differs: %+v %+v %v", record, op, err)
		}
		return errors.New("cleanup unavailable")
	}
	rolling, err := f.service.Create(context.Background(), f.create)
	if !errors.Is(err, primary) || !rolling.Operation.State.Active() || rolling.Operation.Stage != operation.StageRollback || f.backend.removes != 1 {
		t.Fatalf("rollback=%+v err=%v", rolling, err)
	}
	f.backend.remove = nil
	report, err := f.service.Reconcile(context.Background())
	if err != nil || len(report.Results) != 1 || !report.Results[0].Removed || report.Results[0].Operation.State != operation.StateFailed || f.backend.prepares != 1 {
		t.Fatalf("reconcile=%+v err=%v", report, err)
	}
	old := f.create
	f.backend.prepare = nil
	f.create.OperationID = "after-failed-create"
	requireSourceServiceReady(t, f)
	before := workspaceRemoveTree(t, f.storage.root)
	queries, prepares, removes := f.backend.discovers, f.backend.prepares, f.backend.removes
	result, err := f.service.Create(context.Background(), old)
	var failure *CreateFailure
	if !errors.As(err, &failure) || failure.Cause.Message != primary.Error() || !result.Removed || result.Operation.State != operation.StateFailed || result.Resolution != operation.ResolutionReplay {
		t.Fatalf("failed replay=%+v err=%v", result, err)
	}
	if f.backend.discovers != queries || f.backend.prepares != prepares || f.backend.removes != removes || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
		t.Fatal("failed historical replay touched a new incarnation")
	}
}

// TestSourceServiceCancellationSavesRollbackAndResumes leaves the prepared
// source intact after cancellation while durably retaining its first failure.
func TestSourceServiceCancellationSavesRollbackAndResumes(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	f.backend.prepare = func(_ context.Context, _ Request, source ownership.WorkspaceSourceAuthority, err error) (ownership.WorkspaceSourceAuthority, error) {
		cancel()
		return source, err
	}
	result, err := f.service.Create(ctx, f.create)
	if !errors.Is(err, context.Canceled) || result.Operation.Stage != operation.StageRollback || f.backend.removes != 0 || result.Workspace.Source == nil {
		t.Fatalf("cancellation=%+v err=%v", result, err)
	}
	if _, err := os.Stat(filepath.Join(f.storage.parentPath(), "data")); err != nil {
		t.Fatal("cancellation removed source", err)
	}
	cause := f.state.last.Operations[0].RollbackCause.Clone()
	report, err := f.service.Reconcile(context.Background())
	if err != nil || len(report.Results) != 1 || !report.Results[0].Removed || f.backend.prepares != 1 || f.backend.removes != 1 || *f.state.last.Operations[0].RollbackCause != cause {
		t.Fatalf("resume=%+v err=%v", report, err)
	}
}

// TestSourceServiceCommitFailuresDoNotInventCleanupAuthority exercises failure
// before rollback durability and before Ready confirmation as separate cases.
func TestSourceServiceCommitFailuresDoNotInventCleanupAuthority(t *testing.T) {
	for _, failure := range []string{"rollback", "ready"} {
		t.Run(failure, func(t *testing.T) {
			f := newSourceServiceFixture(t, nil)
			f.state.failUpdate = f.state.updates + 2
			if failure == "rollback" {
				f.backend.prepare = func(_ context.Context, _ Request, source ownership.WorkspaceSourceAuthority, err error) (ownership.WorkspaceSourceAuthority, error) {
					return source, errors.Join(errors.New("prepare failed"), err)
				}
			}
			result, err := f.service.Create(context.Background(), f.create)
			if err == nil {
				t.Fatal("metadata failure hidden")
			}
			if failure == "rollback" {
				if result.Operation.Stage != operation.StagePersistIntent || f.backend.removes != 0 || len(f.state.last.Workspaces) != 1 || f.state.last.Operations[0].RollbackCause != nil {
					t.Fatal("Remove ran without durable rollback authority")
				}
			} else if !result.Removed || result.Operation.State != operation.StateFailed || f.backend.removes != 1 {
				t.Fatalf("Ready failure did not roll back: %+v", result)
			}
		})
	}
}

// TestSourceServiceDeleteConfirmationFailureReopens replays the actual outside
// deletion journal after a failed final state commit and both stores reopening.
func TestSourceServiceDeleteConfirmationFailureReopens(t *testing.T) {
	path := sourceServiceStatePath(t)
	persistence, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persistence.Close(); err != nil {
			t.Error(err)
		}
	})
	f := newSourceServiceFixture(t, persistence)
	requireSourceServiceReady(t, f)
	f.state.failUpdate = f.state.updates + 2
	deletion := lifecycle.WorkspaceDeleteRequest{OperationID: "delete-reopen", WorkspaceID: f.create.WorkspaceID}
	result, err := f.service.Delete(context.Background(), deletion)
	if err == nil || !result.Operation.State.Active() || f.backend.removes != 1 {
		t.Fatalf("unconfirmed delete=%+v err=%v", result, err)
	}
	journal := readWorkspaceTestFile(t, filepath.Join(f.storage.root, deletionName(f.storage.request)))
	if err := errors.Join(persistence.Close(), f.storage.store.Close()); err != nil {
		t.Fatal(err)
	}
	persistence, err = state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	f.storage.store = openWorkspaceRemoveStore(t, f.storage.root)
	f.backend = &sourceServiceBackend{SourceStore: f.storage.store}
	f.state = &sourceServiceState{Store: persistence}
	f.service, err = NewService(f.state, f.backend)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.service.Discover(context.Background())
	if err != nil || len(plan.Workspaces) != 1 || plan.Workspaces[0].Observation.Presence != SourceRemoved {
		t.Fatalf("reopen discover=%+v err=%v", plan, err)
	}
	report, err := f.service.Reconcile(context.Background())
	if err != nil || len(report.Results) != 1 || !report.Results[0].Removed || f.backend.prepares != 0 || f.backend.removes != 1 || report.Results[0].Operation.ID != deletion.OperationID {
		t.Fatalf("reopen reconcile=%+v err=%v", report, err)
	}
	if string(journal) != string(readWorkspaceTestFile(t, filepath.Join(f.storage.root, deletionName(f.storage.request)))) {
		t.Fatal("reopen replaced original deletion journal")
	}
}

// TestSourceServiceDiscoverBlocksAllUnknownSources verifies a single complete
// metadata snapshot, source byte preservation, and no cleanup after any unknown.
func TestSourceServiceDiscoverBlocksAllUnknownSources(t *testing.T) {
	for _, unknown := range []string{"ready-absent", "active-unknown", "unknown-observation"} {
		t.Run(unknown, func(t *testing.T) {
			f := newSourceServiceFixture(t, nil)
			if unknown == "ready-absent" {
				requireSourceServiceReady(t, f)
				if err := os.Rename(f.storage.parentPath(), filepath.Join(f.storage.root, "retained-original")); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := f.service.coordinator.BeginWorkspaceCreate(context.Background(), f.create); err != nil {
					t.Fatal(err)
				}
				f.backend.discover = func(_ SourceDiscoveryRequest, observed SourceDiscovery, err error) (SourceDiscovery, error) {
					if unknown == "active-unknown" {
						return SourceDiscovery{}, ErrUnknown
					}
					return SourceDiscovery{Presence: "invented"}, err
				}
			}
			before := workspaceRemoveTree(t, f.storage.root)
			updates, views, prepares, removes := f.state.updates, f.state.views, f.backend.prepares, f.backend.removes
			if _, err := f.service.Discover(context.Background()); err == nil {
				t.Fatal("unknown discovery succeeded")
			}
			if f.state.views != views+1 || f.state.updates != updates {
				t.Fatal("Discover did not use exactly one read-only state View")
			}
			if _, err := f.service.Reconcile(context.Background()); err == nil {
				t.Fatal("unknown recovery succeeded")
			}
			if _, err := f.service.Delete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: "delete-unknown", WorkspaceID: f.create.WorkspaceID}); err == nil {
				t.Fatal("unknown source was converted to deletion authority")
			}
			if f.backend.prepares != prepares || f.backend.removes != removes || f.state.updates != updates || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
				t.Fatal("unknown barrier allowed mutation")
			}
		})
	}
}

// TestSourceServiceRevisionFenceStopsStaleEffects inserts another valid active
// intent after discovery; the old snapshot cannot authorize even the first Prepare.
func TestSourceServiceRevisionFenceStopsStaleEffects(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	seedSourceServiceSandbox(t, f.state, "sandbox-second")
	inserted := false
	f.backend.discover = func(_ SourceDiscoveryRequest, observed SourceDiscovery, err error) (SourceDiscovery, error) {
		if !inserted {
			inserted = true
			_, beginErr := f.service.coordinator.BeginWorkspaceCreate(context.Background(), lifecycle.WorkspaceCreateRequest{OperationID: "second-create", WorkspaceID: "workspace-second", Spec: domain.WorkspaceSpec{SandboxID: "sandbox-second", UID: f.create.Spec.UID, GID: f.create.Spec.GID}})
			if beginErr != nil {
				t.Fatal(beginErr)
			}
		}
		return observed, err
	}
	result, err := f.service.Create(context.Background(), f.create)
	if !errors.Is(err, state.ErrRevisionConflict) || f.backend.prepares != 0 || f.backend.removes != 0 || result.Operation.Stage != operation.StagePersistIntent {
		t.Fatalf("stale effect=%+v err=%v", result, err)
	}
	f.backend.discover = nil
	report, err := f.service.Reconcile(context.Background())
	if err != nil || len(report.Results) != 2 || f.backend.prepares != 2 {
		t.Fatalf("resume original intents=%+v err=%v", report, err)
	}
	for _, result := range report.Results {
		if result.Operation.ID != f.create.OperationID && result.Operation.ID != "second-create" {
			t.Fatal("recovery invented an operation")
		}
	}
}

// TestSourceServiceNewerValidPlanCannotAuthorizeOldTarget advances the create
// to rollback at the first persisted Creating read before discovery, proving a
// fresh global hash alone is insufficient regardless of earlier read-only gates.
func TestSourceServiceNewerValidPlanCannotAuthorizeOldTarget(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	injected := false
	f.state.beforeView = func(_ int) {
		if injected || len(f.state.last.Workspaces) == 0 {
			return
		}
		if len(f.state.last.Workspaces) != 1 || f.state.last.Workspaces[0].Workspace.Phase != domain.WorkspaceCreating || f.backend.prepares != 0 || f.backend.discovers != 0 {
			t.Fatal("injection missed persisted Creating boundary before discovery")
		}
		injected = true
		record := f.state.last.Workspaces[0]
		cause, err := rollback.NewCause(operation.ReasonInternal, "another recovery chose rollback")
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.service.coordinator.BeginWorkspaceCreateRollback(context.Background(), lifecycle.WorkspaceCreateRollbackRequest{OperationID: record.Owner.OperationID, WorkspaceID: record.Workspace.ID, Fingerprint: record.Fingerprint, Cause: cause})
		if err != nil {
			t.Fatal(err)
		}
	}
	result, err := f.service.Create(context.Background(), f.create)
	if !injected || !errors.Is(err, state.ErrRevisionConflict) || result.Operation.Stage != operation.StagePersistIntent || f.backend.prepares != 0 || f.backend.removes != 0 {
		t.Fatalf("old target effect=%+v err=%v", result, err)
	}
	f.state.beforeView = nil
	report, err := f.service.Reconcile(context.Background())
	if err != nil || len(report.Results) != 1 || !report.Results[0].Removed || f.backend.prepares != 0 || f.backend.removes != 1 || f.state.last.Operations[0].RollbackCause.Message != "another recovery chose rollback" {
		t.Fatalf("chosen rollback resume=%+v err=%v", report, err)
	}
}

// TestSourceServiceOccupiedLeaseRequiresIndependentRecovery exposes an existing
// reservation without releasing it, and blocks deletion until kernel cleanup.
func TestSourceServiceOccupiedLeaseRequiresIndependentRecovery(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	containerCoordinator, err := lifecycle.NewCoordinatorForProfile(f.state, state.HostProfileAbstractM1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = containerCoordinator.BeginContainerCreate(context.Background(), lifecycle.ContainerCreateRequest{OperationID: "container-create", SandboxID: f.create.Spec.SandboxID, ContainerID: "container-one", AttemptID: "attempt-one", ImageDigest: "sha256:" + strings.Repeat("a", 64), Process: domain.ProcessSpec{Argv: []string{"/bin/work"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: f.create.Spec.UID, GID: f.create.Spec.GID}}, Workspace: &domain.WorkspaceAttachmentSpec{WorkspaceID: f.create.WorkspaceID, Mode: domain.WorkspaceReadWrite}})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.service.Discover(context.Background())
	if err != nil || len(plan.Attachments) != 1 || plan.Attachments[0].State == state.WorkspaceLeaseReleased {
		t.Fatalf("occupied lease=%+v err=%v", plan, err)
	}
	if _, err := f.service.Delete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: "delete-occupied", WorkspaceID: f.create.WorkspaceID}); err == nil || f.backend.removes != 0 {
		t.Fatal("source service bypassed occupied attachment")
	}
	for _, released := range []bool{false, true} {
		f.state.leaseRead = func(leases []state.WorkspaceAttachmentRecord) []state.WorkspaceAttachmentRecord {
			lease := &leases[0]
			lease.EffectsStarted, lease.Kernel = true, nil
			if released {
				digest, err := lease.BindingDigest()
				if err != nil {
					t.Fatal(err)
				}
				lease.State = state.WorkspaceLeaseReleased
				lease.Pin = &ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderLinux, Kind: ownership.KindWorkspaceNamespacePin, LocalID: "legacy-pin", Owner: lease.Owner, EvidenceSHA256: strings.Repeat("c", 64), Attributes: map[string]string{"workspace_binding_sha256": digest, "workspace_id": string(lease.WorkspaceID), "attempt_id": string(lease.AttemptID), "workspace_generation": strconv.FormatUint(uint64(lease.WorkspaceGeneration), 10), "target": lease.Target, "mode": string(lease.Mode)}}
				lease.Release = &state.WorkspaceAttachmentReleaseProof{OperationID: lease.Owner.OperationID, BindingSHA256: digest, MountAbsentSHA256: strings.Repeat("a", 64), PinAbsentSHA256: strings.Repeat("b", 64)}
			}
			if err := lease.Validate(); err != nil {
				t.Fatal("legacy read fixture is not structurally valid", err)
			}
			return leases
		}
		queries, updates := f.backend.discovers, f.state.updates
		if _, err := f.service.Discover(context.Background()); !errors.Is(err, state.ErrWorkspaceKernelUnknown) {
			t.Fatalf("legacy unknown lease released=%t: %v", released, err)
		}
		if _, err := f.service.Reconcile(context.Background()); !errors.Is(err, state.ErrWorkspaceKernelUnknown) || f.backend.discovers != queries || f.state.updates != updates || f.backend.removes != 0 {
			t.Fatal("legacy effects were inferred released or allowed recovery", err)
		}
	}
}

// TestSourceServicePreparedCrashReopensWithoutDataLoss simulates process loss
// after source publication and resumes the original create from actual disk state.
func TestSourceServicePreparedCrashReopensWithoutDataLoss(t *testing.T) {
	path := sourceServiceStatePath(t)
	persistence, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persistence.Close(); err != nil {
			t.Error(err)
		}
	})
	f := newSourceServiceFixture(t, persistence)
	begin, err := f.service.coordinator.BeginWorkspaceCreate(context.Background(), f.create)
	if err != nil {
		t.Fatal(err)
	}
	source, err := f.storage.store.Prepare(context.Background(), sourceRequest(*begin.Workspace))
	if err != nil {
		t.Fatal(err)
	}
	content := filepath.Join(f.storage.parentPath(), "data", "content")
	if err := os.WriteFile(content, []byte("prepared data survives service restart"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(persistence.Close(), f.storage.store.Close()); err != nil {
		t.Fatal(err)
	}
	persistence, err = state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	f.storage.store = openWorkspaceRemoveStore(t, f.storage.root)
	f.backend = &sourceServiceBackend{SourceStore: f.storage.store}
	f.state = &sourceServiceState{Store: persistence}
	f.service, err = NewService(f.state, f.backend)
	if err != nil {
		t.Fatal(err)
	}
	before := readWorkspaceTestFile(t, path)
	views := f.state.views
	plan, err := f.service.Discover(context.Background())
	if err != nil || f.state.views != views+1 || len(plan.Workspaces) != 1 || plan.Workspaces[0].Observation.Presence != SourcePresent || *plan.Workspaces[0].Observation.Source != source || plan.Workspaces[0].Record.Source != nil {
		t.Fatalf("prepared discovery=%+v err=%v", plan, err)
	}
	plan.Workspaces[0].Observation.Source.Data.Generation++
	if string(before) != string(readWorkspaceTestFile(t, path)) {
		t.Fatal("read-only discovery changed actual state bytes")
	}
	report, err := f.service.Reconcile(context.Background())
	if err != nil || len(report.Results) != 1 || *report.Results[0].Workspace.Source != source || report.Results[0].Operation.ID != begin.Operation.ID || f.backend.prepares != 1 || f.backend.removes != 0 {
		t.Fatalf("prepared resume=%+v err=%v", report, err)
	}
	if string(readWorkspaceTestFile(t, content)) != "prepared data survives service restart" {
		t.Fatal("resume replaced prepared content")
	}
}

// TestSourceServiceUnknownPeerBlocksAuthorizedRollback verifies the global
// root inventory rejects an unknown peer before per-object observations or an
// already authorized inverse can run.
func TestSourceServiceUnknownPeerBlocksAuthorizedRollback(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	f.backend.prepare = func(_ context.Context, _ Request, source ownership.WorkspaceSourceAuthority, err error) (ownership.WorkspaceSourceAuthority, error) {
		return source, errors.Join(errors.New("original failure"), err)
	}
	f.backend.remove = func(context.Context, Request, *ownership.WorkspaceSourceAuthority, ownership.WorkspaceDeleteAuthority) error {
		return errors.New("leave active cleanup")
	}
	if result, err := f.service.Create(context.Background(), f.create); err == nil || result.Operation.Stage != operation.StageRollback {
		t.Fatal("missing active cleanup", err)
	}
	seedSourceServiceSandbox(t, f.state, "sandbox-peer")
	f.backend.prepare = nil
	peer, err := f.service.Create(context.Background(), lifecycle.WorkspaceCreateRequest{OperationID: "peer-create", WorkspaceID: "z-workspace-peer", Spec: domain.WorkspaceSpec{SandboxID: "sandbox-peer", UID: f.create.Spec.UID, GID: f.create.Spec.GID}})
	if err != nil {
		t.Fatal(err)
	}
	peerParent := filepath.Join(f.storage.root, parentName(sourceRequest(*peer.Workspace)))
	if err := os.Rename(peerParent, filepath.Join(f.storage.root, "preserved-peer")); err != nil {
		t.Fatal(err)
	}
	f.backend.remove = nil
	before := workspaceRemoveTree(t, f.storage.root)
	queries, removes, prepares, updates := f.backend.discovers, f.backend.removes, f.backend.prepares, f.state.updates
	if _, err := f.service.Reconcile(context.Background()); err == nil {
		t.Fatal("unknown peer permitted active rollback")
	}
	if f.backend.discovers != queries || f.backend.removes != removes || f.backend.prepares != prepares || f.state.updates != updates || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
		t.Fatal("global barrier did not preserve both sources before cleanup")
	}
}

// TestSourceServiceRejectsNilDependencies prevents typed-nil stores from
// reaching the first request and verifies construction has no side effects.
func TestSourceServiceRejectsNilDependencies(t *testing.T) {
	var backend *sourceServiceBackend
	var store *sourceServiceState
	for _, pair := range []struct {
		state  state.Store
		source SourceStore
	}{{nil, nil}, {store, backend}, {state.NewMemoryStore(), backend}} {
		if _, err := NewService(pair.state, pair.source); err == nil {
			t.Fatal("nil service dependency accepted")
		}
	}
}

// TestSourceServiceQueriesReadOnlyDomainObjects preserves creating/Ready state
// and deterministic filters even when live storage is unavailable or foreign.
func TestSourceServiceQueriesReadOnlyDomainObjects(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	ready := requireSourceServiceReady(t, f)
	seedSourceServiceSandbox(t, f.state, "sandbox-query")
	begin, err := f.service.coordinator.BeginWorkspaceCreate(context.Background(), lifecycle.WorkspaceCreateRequest{OperationID: "query-create", WorkspaceID: "a-workspace-query", Spec: domain.WorkspaceSpec{SandboxID: "sandbox-query", UID: f.create.Spec.UID, GID: f.create.Spec.GID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.storage.parentPath(), filepath.Join(f.storage.root, "foreign-location")); err != nil {
		t.Fatal(err)
	}
	before := workspaceRemoveTree(t, f.storage.root)
	updates, discoveries, prepares, removes := f.state.updates, f.backend.discovers, f.backend.prepares, f.backend.removes
	got, err := f.service.Get(context.Background(), ready.Workspace.Workspace.ID)
	if err != nil || got != ready.Workspace.Workspace {
		t.Fatalf("Get=%+v err=%v", got, err)
	}
	got.Spec.UID++
	again, err := f.service.Get(context.Background(), ready.Workspace.Workspace.ID)
	if err != nil || again != ready.Workspace.Workspace {
		t.Fatal("query result aliased persistence")
	}
	all, err := f.service.List(context.Background(), "")
	if err != nil || len(all) != 2 || all[0] != begin.Workspace.Workspace || all[1] != ready.Workspace.Workspace {
		t.Fatalf("List=%+v err=%v", all, err)
	}
	filtered, err := f.service.List(context.Background(), "sandbox-query")
	if err != nil || len(filtered) != 1 || filtered[0].Phase != domain.WorkspaceCreating {
		t.Fatalf("filtered=%+v err=%v", filtered, err)
	}
	if empty, err := f.service.List(context.Background(), "sandbox-missing"); err != nil || len(empty) != 0 {
		t.Fatalf("empty=%+v err=%v", empty, err)
	}
	if _, err := f.service.Get(context.Background(), "workspace-missing"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("missing Get=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.service.Get(ctx, f.create.WorkspaceID); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Get=%v", err)
	}
	if _, err := f.service.List(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled List=%v", err)
	}
	if f.state.updates != updates || f.backend.discovers != discoveries || f.backend.prepares != prepares || f.backend.removes != removes || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
		t.Fatal("domain query performed recovery or changed source data")
	}
}

// TestSourceServiceEngineSnapshotVerification binds every source record,
// original operation and historical lease before the engine's recovery barrier.
func TestSourceServiceEngineSnapshotVerification(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	var snapshot sourceStateSnapshot
	if err := f.state.View(context.Background(), func(reader state.Reader) error { var err error; snapshot, err = readSourceState(reader); return err }); err != nil {
		t.Fatal(err)
	}
	before := workspaceRemoveTree(t, f.storage.root)
	updates, prepares, removes := f.state.updates, f.backend.prepares, f.backend.removes
	if err := f.service.VerifyRecoverySnapshot(context.Background(), snapshot.Workspaces, snapshot.Operations, snapshot.Attachments); err != nil {
		t.Fatal("exact engine snapshot rejected", err)
	}
	for _, mutation := range []string{"workspace-revision", "operation-revision", "missing-workspace", "missing-operation", "extra-lease"} {
		workspaces := append([]state.WorkspaceRecord(nil), snapshot.Workspaces...)
		operations := append([]state.OperationRecord(nil), snapshot.Operations...)
		attachments := snapshot.Attachments
		switch mutation {
		case "workspace-revision":
			workspaces[0].Revision++
		case "operation-revision":
			operations[0].Revision++
		case "missing-workspace":
			workspaces = nil
		case "missing-operation":
			operations = nil
		case "extra-lease":
			attachments = []state.WorkspaceAttachmentRecord{{State: state.WorkspaceLeaseReleased}}
		}
		if err := f.service.VerifyRecoverySnapshot(context.Background(), workspaces, operations, attachments); !errors.Is(err, state.ErrRevisionConflict) {
			t.Fatalf("engine snapshot %s accepted: %v", mutation, err)
		}
	}
	// Unrelated operations remain the engine's authority; the source projection
	// must use the same filtering as its own wider state snapshot read.
	unrelated := snapshot.Operations[0].Clone()
	unrelated.HostProfile = state.HostProfileLinuxM2
	unrelated.Operation.Target = operation.Target{Kind: operation.TargetContainer, ID: "engine-container"}
	all := append(append([]state.OperationRecord(nil), snapshot.Operations...), unrelated)
	if err := f.service.VerifyRecoverySnapshot(context.Background(), snapshot.Workspaces, all, snapshot.Attachments); err != nil {
		t.Fatal("full engine operation inventory rejected", err)
	}
	if f.state.updates != updates || f.backend.prepares != prepares || f.backend.removes != removes || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
		t.Fatal("engine source verification mutated state or data")
	}
	if err := os.Rename(f.storage.parentPath(), filepath.Join(f.storage.root, "lost-source")); err != nil {
		t.Fatal(err)
	}
	if err := f.service.VerifyRecoverySnapshot(context.Background(), snapshot.Workspaces, snapshot.Operations, snapshot.Attachments); err == nil {
		t.Fatal("matching metadata hash bypassed missing live source")
	}
}
