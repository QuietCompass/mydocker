//go:build linux

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/server"
	"mydocker/internal/state"
	workspaceapi "mydocker/internal/workspace"
	"mydocker/pkg/client"
)

// workspaceAdapterSource supplies explicitly synthetic source evidence to
// actual Service/lifecycle transactions; it never opens or changes host storage.
type workspaceAdapterSource struct {
	mu                             sync.Mutex
	values                         map[string]ownership.WorkspaceSourceAuthority
	proofs                         map[string]ownership.WorkspaceSourceAbsenceProof
	requests                       map[string]workspaceapi.Request
	prepares, removes, discoveries atomic.Int64
	failure                        error
}

// Prepare creates a deterministic synthetic identity under the real durable
// owner, retaining exact replay without claiming any kernel or ext4 verification.
func (source *workspaceAdapterSource) Prepare(_ context.Context, request workspaceapi.Request) (ownership.WorkspaceSourceAuthority, error) {
	source.prepares.Add(1)
	source.mu.Lock()
	defer source.mu.Unlock()
	if source.failure != nil {
		return ownership.WorkspaceSourceAuthority{}, source.failure
	}
	if value, ok := source.values[request.Owner.Token]; ok {
		return value, nil
	}
	value := ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: request.WorkspaceID, Owner: request.Owner, UID: request.Spec.UID, GID: request.Spec.GID, FilesystemType: "ext4", FilesystemUUID: strings.Repeat("cd", 16), StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 10, Generation: 1}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 11, Generation: 2}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 12, Generation: 3}}
	if err := value.Validate(); err != nil {
		return ownership.WorkspaceSourceAuthority{}, err
	}
	source.values[request.Owner.Token] = value
	source.requests[request.Owner.Token] = request
	return value, nil
}

// DiscoverInventory exposes every synthetic incarnation in deterministic order
// so API tests exercise the service's real bidirectional state join; its digest
// represents fixture maps only and does not claim native filesystem evidence.
func (source *workspaceAdapterSource) DiscoverInventory(ctx context.Context) (workspaceapi.SourceInventory, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return workspaceapi.SourceInventory{}, err
	}
	tokens := make([]string, 0, len(source.requests))
	for token := range source.requests {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	var inventory workspaceapi.SourceInventory
	for _, token := range tokens {
		entry := workspaceapi.SourceInventoryEntry{Request: source.requests[token]}
		if proof, ok := source.proofs[token]; ok {
			authority := proof.Authority
			entry.Cleanup = &authority
			entry.Observation.Presence = workspaceapi.SourceRemoved
		} else if value, ok := source.values[token]; ok {
			entry.Observation = workspaceapi.SourceDiscovery{Presence: workspaceapi.SourcePresent, Source: &value}
		} else {
			return workspaceapi.SourceInventory{}, workspaceapi.ErrUnknown
		}
		inventory.Entries = append(inventory.Entries, entry)
	}
	digest, err := ownership.EvidenceDigest(inventory.Entries)
	if err != nil {
		return workspaceapi.SourceInventory{}, err
	}
	inventory.EvidenceSHA256 = digest
	return inventory, nil
}

// Inspect implements the published source contract without acquiring effects.
func (source *workspaceAdapterSource) Inspect(ctx context.Context, request workspaceapi.Request, expected ownership.WorkspaceSourceAuthority) error {
	observed, err := source.Discover(ctx, workspaceapi.SourceDiscoveryRequest{Request: request, Expected: &expected})
	if err != nil {
		return err
	}
	if observed.Presence != workspaceapi.SourcePresent {
		return workspaceapi.ErrUnknown
	}
	return nil
}

// Discover reads only the fixture map and checks expected immutable identity;
// the enclosing source service still owns the real metadata recovery barrier.
func (source *workspaceAdapterSource) Discover(_ context.Context, request workspaceapi.SourceDiscoveryRequest) (workspaceapi.SourceDiscovery, error) {
	source.discoveries.Add(1)
	source.mu.Lock()
	defer source.mu.Unlock()
	if err := request.Validate(); err != nil {
		return workspaceapi.SourceDiscovery{}, err
	}
	if proof, ok := source.proofs[request.Request.Owner.Token]; ok {
		if request.Cleanup == nil || *request.Cleanup != proof.Authority {
			return workspaceapi.SourceDiscovery{}, workspaceapi.ErrUnknown
		}
		return workspaceapi.SourceDiscovery{Presence: workspaceapi.SourceRemoved}, nil
	}
	value, exists := source.values[request.Request.Owner.Token]
	if !exists {
		if request.Expected != nil {
			return workspaceapi.SourceDiscovery{}, workspaceapi.ErrUnknown
		}
		return workspaceapi.SourceDiscovery{Presence: workspaceapi.SourceAbsent}, nil
	}
	if request.Expected != nil && *request.Expected != value {
		return workspaceapi.SourceDiscovery{}, workspaceapi.ErrConflict
	}
	return workspaceapi.SourceDiscovery{Presence: workspaceapi.SourcePresent, Source: &value}, nil
}

// Remove consumes the lifecycle's actual exact deletion fence and records a
// labelled synthetic absence digest, retaining it for terminal commit replay.
func (source *workspaceAdapterSource) Remove(_ context.Context, request workspaceapi.Request, expected *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) (ownership.WorkspaceSourceAbsenceProof, error) {
	source.removes.Add(1)
	source.mu.Lock()
	defer source.mu.Unlock()
	if err := (workspaceapi.SourceDiscoveryRequest{Request: request, Expected: expected, Cleanup: &authority}).Validate(); err != nil {
		return ownership.WorkspaceSourceAbsenceProof{}, err
	}
	if proof, exists := source.proofs[request.Owner.Token]; exists {
		if proof.Authority != authority {
			return ownership.WorkspaceSourceAbsenceProof{}, workspaceapi.ErrConflict
		}
		return proof, nil
	}
	if expected != nil && source.values[request.Owner.Token] != *expected {
		return ownership.WorkspaceSourceAbsenceProof{}, workspaceapi.ErrConflict
	}
	delete(source.values, request.Owner.Token)
	digest, err := ownership.EvidenceDigest(struct {
		Authority ownership.WorkspaceDeleteAuthority
		Fixture   string
		Absent    bool
	}{authority, "synthetic-no-kernel-readback", true})
	if err != nil {
		return ownership.WorkspaceSourceAbsenceProof{}, err
	}
	proof := ownership.WorkspaceSourceAbsenceProof{Authority: authority, EvidenceSHA256: digest}
	source.proofs[request.Owner.Token] = proof
	source.requests[request.Owner.Token] = request
	return proof, nil
}

// workspaceAdapterFixture wires real metadata/source coordination to the
// daemon adapter, reserving injected mutation recorders for unrelated resources.
func workspaceAdapterFixture(t *testing.T, failure error) (*Service, *state.MemoryStore, *workspaceAdapterSource, *workspaceapi.Service) {
	t.Helper()
	store := state.NewMemoryStore()
	sandbox, err := domain.NewSandbox("sandbox", domain.SandboxSpec{Hostname: "workspace-test", Network: domain.NetworkIntent{Mode: domain.NetworkModeNone}, Labels: map[string]string{"fixture": "metadata-only"}})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Status.Phase, sandbox.Status.ObservedGeneration = domain.SandboxReady, domain.InitialGeneration
	if err := store.Update(context.Background(), func(tx state.Tx) error { _, err := tx.PutSandbox(state.NewSandboxRecord(sandbox), 0); return err }); err != nil {
		t.Fatal(err)
	}
	coordinator, err := lifecycle.NewCoordinator(store)
	if err != nil {
		t.Fatal(err)
	}
	backend := &workspaceAdapterSource{values: make(map[string]ownership.WorkspaceSourceAuthority), proofs: make(map[string]ownership.WorkspaceSourceAbsenceProof), requests: make(map[string]workspaceapi.Request), failure: failure}
	sources, err := workspaceapi.NewService(store, backend)
	if err != nil {
		t.Fatal(err)
	}
	service, err := newServiceWithWorkspaceBackend(&recordingMutator{}, coordinator, NewLogRegistry(), nil, sources, defaultUnavailableInfo(), defaultUnavailableStorageInfo())
	if err != nil {
		t.Fatal(err)
	}
	return service, store, backend, sources
}

// workspaceAdapterUDS starts only an ordinary private local socket, exposing
// the actual server/client contract without launching a runtime process or VM.
func workspaceAdapterUDS(t *testing.T, service *Service) *client.Client {
	t.Helper()
	directory, err := os.MkdirTemp("", "md-ws-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	})
	socket := filepath.Join(directory, "api.sock")
	transport, err := server.New(server.Config{SocketPath: socket}, service)
	if err != nil {
		t.Fatal(err)
	}
	if err := transport.Start(); err != nil {
		t.Fatal(err)
	}
	api, err := client.New(client.Config{SocketPath: socket, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		api.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := transport.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	return api
}

// assertWorkspacePublicProjection checks raw public bytes rather than a
// summary flag so private authorities, replay JSON and event details cannot leak.
func assertWorkspacePublicProjection(t *testing.T, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{`"source"`, `"delete_authority"`, `"authority"`, `"filesystem_uuid"`, `"storage_root"`, `"owner"`, `"response"`, `"details"`, strings.Repeat("cd", 16), "/host/private"} {
		if strings.Contains(string(raw), private) {
			t.Fatalf("private field %s leaked: %s", private, raw)
		}
	}
}

// TestWorkspaceAdapterPublicUDSLifecycleProjection exercises real create,
// replay, read/list, deletion, history and events over the public Unix socket.
func TestWorkspaceAdapterPublicUDSLifecycleProjection(t *testing.T) {
	service, store, backend, _ := workspaceAdapterFixture(t, nil)
	api := workspaceAdapterUDS(t, service)
	input := v1.CreateWorkspaceRequest{WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 1000, GID: 1001}}
	created, err := api.CreateWorkspace(context.Background(), "workspace-create", "sandbox", input)
	if err != nil {
		t.Fatal(err)
	}
	assertWorkspacePublicProjection(t, created)
	if replay, err := api.CreateWorkspace(context.Background(), "workspace-create", "sandbox", input); err != nil || backend.prepares.Load() != 1 {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}
	queries := backend.discoveries.Load()
	got, err := api.GetWorkspace(context.Background(), "workspace")
	if err != nil || got.Workspace != created.Workspace {
		t.Fatal("read differs", err)
	}
	assertWorkspacePublicProjection(t, got)
	listed, err := api.ListWorkspaces(context.Background(), "sandbox")
	if err != nil || len(listed.Workspaces) != 1 {
		t.Fatal("list", err)
	}
	assertWorkspacePublicProjection(t, listed)
	if backend.discoveries.Load() != queries {
		t.Fatal("metadata read invoked source discovery")
	}
	changed := input
	changed.Spec.UID++
	if _, err := api.CreateWorkspace(context.Background(), "workspace-create", "sandbox", changed); err == nil || backend.prepares.Load() != 1 {
		t.Fatal("mismatched transport retry mutated source")
	}
	deleted, err := api.DeleteWorkspace(context.Background(), "workspace-delete", "workspace")
	if err != nil {
		t.Fatal(err)
	}
	assertWorkspacePublicProjection(t, deleted)
	if _, err := api.DeleteWorkspace(context.Background(), "workspace-delete", "workspace"); err != nil || backend.removes.Load() != 1 {
		t.Fatal("delete replay repeated inverse", err)
	}
	for _, id := range []string{"workspace-create", "workspace-delete"} {
		response, err := api.GetOperation(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		assertWorkspacePublicProjection(t, response)
		if err := store.View(context.Background(), func(reader state.Reader) error {
			record, err := reader.GetOperation(operation.OperationID(id))
			if err != nil {
				return err
			}
			if len(record.Operation.Response) == 0 {
				t.Fatal("fixture failed to retain private replay payload")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	events, err := api.Events(context.Background(), "", 100)
	if err != nil {
		t.Fatal(err)
	}
	assertWorkspacePublicProjection(t, events)
	if len(events.Events) != 4 {
		t.Fatalf("real Workspace transactions/events=%d", len(events.Events))
	}
	if remaining, err := api.ListWorkspaces(context.Background(), "sandbox"); err != nil || len(remaining.Workspaces) != 0 {
		t.Fatal("delete left metadata", err)
	}
}

// TestWorkspaceAdapterFailureIsDurableAndPrivate preserves the original
// failed create through rollback while redacting its private diagnostic over UDS.
func TestWorkspaceAdapterFailureIsDurableAndPrivate(t *testing.T) {
	service, store, backend, _ := workspaceAdapterFixture(t, errors.New("cannot prepare /host/private/source"))
	api := workspaceAdapterUDS(t, service)
	for index := 0; index < 2; index++ {
		_, err := api.CreateWorkspace(context.Background(), "workspace-fail", "sandbox", v1.CreateWorkspaceRequest{WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 1000, GID: 1001}})
		if err == nil || strings.Contains(err.Error(), "/host/private") {
			t.Fatal("failed create leaked or became success", err)
		}
	}
	if backend.prepares.Load() != 1 || backend.removes.Load() != 1 {
		t.Fatal("failed replay repeated source effects")
	}
	response, err := api.GetOperation(context.Background(), "workspace-fail")
	if err != nil || response.Operation.State != "failed" {
		t.Fatal("lost failed operation", err)
	}
	assertWorkspacePublicProjection(t, response)
	if err := store.View(context.Background(), func(reader state.Reader) error {
		record, err := reader.GetOperation("workspace-fail")
		if err != nil {
			return err
		}
		if record.RollbackCause == nil || !strings.Contains(record.RollbackCause.Message, "/host/private") {
			t.Fatal("original cause was not retained internally")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestWorkspaceAdapterMissingBackendPreventsAllMutation rejects source and
// attachment acquisition before the old mutation or image dependency is called.
func TestWorkspaceAdapterMissingBackendPreventsAllMutation(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	mutations := &recordingMutator{}
	service, err := newService(mutations, coordinator, NewLogRegistry())
	if err != nil {
		t.Fatal(err)
	}
	mutation := v1.RequestContext{RequestID: "request", OperationID: "operation"}
	read := v1.RequestContext{RequestID: "request"}
	if _, err := service.CreateWorkspace(context.Background(), mutation, v1.CreateWorkspaceRequest{SandboxID: "sandbox-1", WorkspaceID: "workspace", Spec: v1.WorkspaceSpec{UID: 1000, GID: 1001}}); err == nil {
		t.Fatal("missing backend create accepted")
	}
	if _, err := service.DeleteWorkspace(context.Background(), mutation, v1.DeleteWorkspaceRequest{WorkspaceID: "workspace"}); err == nil {
		t.Fatal("missing backend delete accepted")
	}
	if _, err := service.GetWorkspace(context.Background(), read, v1.GetWorkspaceRequest{WorkspaceID: "workspace"}); err == nil {
		t.Fatal("missing backend get accepted")
	}
	if _, err := service.ListWorkspaces(context.Background(), read, v1.ListWorkspacesRequest{SandboxID: "sandbox-1"}); err == nil {
		t.Fatal("missing backend list accepted")
	}
	input := v1.CreateContainerRequest{SandboxID: "sandbox-1", ContainerID: "other", AttemptID: "other-attempt", ImageDigest: "sha256:" + strings.Repeat("a", 64), Process: v1.ProcessSpec{Argv: []string{"/bin/work"}, Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1001}}, Workspace: &v1.WorkspaceAttachmentSpec{WorkspaceID: "workspace", Mode: "rw"}}
	if _, err := service.CreateContainer(context.Background(), mutation, input); err == nil {
		t.Fatal("missing backend attachment accepted")
	}
	if mutations.createContainerCalls != 0 || mutations.createSandboxCalls != 0 {
		t.Fatal("missing backend allowed unrelated host mutation")
	}
	if workspaceToDomain(nil) != nil || projectWorkspaceAttachment(nil) != nil {
		t.Fatal("nil additive field changed legacy projection")
	}
	copy := workspaceToDomain(input.Workspace)
	input.Workspace.Mode = "ro"
	if copy.Mode != domain.WorkspaceReadWrite {
		t.Fatal("attachment conversion aliases caller input")
	}
	projected := projectWorkspaceAttachment(copy)
	copy.Mode = domain.WorkspaceReadOnly
	if projected.Mode != "rw" {
		t.Fatal("attachment projection aliases internal input")
	}
}
