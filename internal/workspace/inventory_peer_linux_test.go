//go:build linux

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/engine"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// inventoryPeerBackend forwards every observation to the real ordinary-file
// backend and counts effects independently of the service's returned result.
type inventoryPeerBackend struct {
	*FileStore
	prepares, removes, inventories int
	afterInventory                 func(int)
}

// Prepare records any forbidden recovery creation before delegating to the
// production source protocol, whose ext4 identity alone is injected by fixtures.
func (backend *inventoryPeerBackend) Prepare(ctx context.Context, request Request) (ownership.WorkspaceSourceAuthority, error) {
	backend.prepares++
	return backend.FileStore.Prepare(ctx, request)
}

// Remove records any forbidden inverse before the actual ownership checks and
// file deletion; orphan discovery must never reach this boundary.
func (backend *inventoryPeerBackend) Remove(ctx context.Context, request Request, source *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) (ownership.WorkspaceSourceAbsenceProof, error) {
	backend.removes++
	return backend.FileStore.Remove(ctx, request, source, authority)
}

// DiscoverInventory retains the real complete inventory and allows an actual
// filesystem mutation after capture, without manufacturing observations/errors.
func (backend *inventoryPeerBackend) DiscoverInventory(ctx context.Context) (SourceInventory, error) {
	backend.inventories++
	result, err := backend.FileStore.DiscoverInventory(ctx)
	if err == nil && backend.afterInventory != nil {
		backend.afterInventory(backend.inventories)
	}
	return result, err
}

// inventoryPeerCgroups satisfies construction only; an empty metadata graph has
// no host resource to inspect, and an unexpected call fails through its nil seam.
type inventoryPeerCgroups struct{ provider.CgroupProvider }

// inventoryPeerIsolation has no Linux adapter and therefore cannot perform
// privileged work while the actual engine checks an empty recovery graph.
type inventoryPeerIsolation struct{ provider.IsolationProvider }

// inventoryPeerSupervisor cannot fabricate process evidence for the empty
// graph; the tests exercise the real engine's source dispatch instead.
type inventoryPeerSupervisor struct{ engine.Supervisor }

// newInventoryPeerEngine composes the actual engine and source service with a
// real state Store; only unreachable non-storage host interfaces are inert.
func newInventoryPeerEngine(t *testing.T, persistence state.Store, sources *Service) *engine.Engine {
	t.Helper()
	registry, err := provider.NewRollbackRegistry()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := engine.New(persistence, engine.Providers{
		Cgroup: inventoryPeerCgroups{}, Isolation: inventoryPeerIsolation{},
		Supervisor: inventoryPeerSupervisor{}, Rollback: registry, WorkspaceSources: sources,
	})
	if err != nil {
		t.Fatal(err)
	}
	return runtime
}

// inventoryPeerFiles captures independent file bytes and OS identity from the
// tiny fixture; it does not use the new inventory implementation as an oracle.
func inventoryPeerFiles(t *testing.T, root string) map[string]struct {
	Info  os.FileInfo
	Bytes string
} {
	t.Helper()
	result := make(map[string]struct {
		Info  os.FileInfo
		Bytes string
	})
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		var contents []byte
		if info.Mode().IsRegular() {
			contents, err = os.ReadFile(path)
			if err != nil {
				return err
			}
		}
		result[path] = struct {
			Info  os.FileInfo
			Bytes string
		}{info, string(contents)}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// requireInventoryPeerFilesUnchanged checks original names, inodes, ownership,
// modes and bytes after rejected recovery; access-time changes are irrelevant.
func requireInventoryPeerFilesUnchanged(t *testing.T, root string, before map[string]struct {
	Info  os.FileInfo
	Bytes string
}) {
	t.Helper()
	after := inventoryPeerFiles(t, root)
	if len(after) != len(before) {
		t.Fatalf("source root member count changed: %d -> %d", len(before), len(after))
	}
	for path, original := range before {
		current, ok := after[path]
		if !ok || !os.SameFile(original.Info, current.Info) || original.Info.Mode() != current.Info.Mode() || original.Bytes != current.Bytes {
			t.Fatalf("recovery changed original source %s", path)
		}
	}
}

// TestInventoryPeerEngineRejectsActualOrphanSources proves the production
// engine invokes production service/full-root discovery even with empty state.
// A valid prepared source is created through actual Prepare before monitoring;
// neither discovery nor reconciliation may repair/delete it or update state.
func TestInventoryPeerEngineRejectsActualOrphanSources(t *testing.T) {
	for _, kind := range []string{"prepared", "unknown-entry"} {
		for _, action := range []string{"discover", "reconcile"} {
			t.Run(kind+"/"+action, func(t *testing.T) {
				fixture := newWorkspaceStoreFixture(t)
				if kind == "prepared" {
					prepareWorkspaceTestSource(t, fixture)
				} else if err := os.WriteFile(filepath.Join(fixture.root, "unowned"), []byte("retained"), 0o600); err != nil {
					t.Fatal(err)
				}
				before := inventoryPeerFiles(t, fixture.root)
				syncs := 0
				fixture.store.syncFile = func(*os.File) error { syncs++; return errors.New("unexpected discovery synchronization") }
				persistence := &sourceServiceState{Store: state.NewMemoryStore()}
				backend := &inventoryPeerBackend{FileStore: fixture.store}
				service, err := NewService(persistence, backend)
				if err != nil {
					t.Fatal(err)
				}
				runtime := newInventoryPeerEngine(t, persistence, service)
				if action == "discover" {
					_, err = runtime.Discover(context.Background())
				} else {
					_, err = runtime.Reconcile(context.Background())
				}
				if err == nil {
					t.Fatal("real engine accepted an actual orphan source with empty authoritative state")
				}
				if backend.inventories == 0 || backend.prepares != 0 || backend.removes != 0 || persistence.updates != 0 || syncs != 0 {
					t.Fatalf("orphan recovery reached effects or omitted inventory: reads=%d prepare=%d remove=%d updates=%d sync=%d", backend.inventories, backend.prepares, backend.removes, persistence.updates, syncs)
				}
				requireInventoryPeerFilesUnchanged(t, fixture.root, before)
			})
		}
	}
}

// TestInventoryPeerEngineAcceptsEmptyOriginalRoot demonstrates that inert host
// dependencies do not create the rejection tested above: the same real service
// and engine accept an unchanged empty root without any mutation.
func TestInventoryPeerEngineAcceptsEmptyOriginalRoot(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	persistence := &sourceServiceState{Store: state.NewMemoryStore()}
	backend := &inventoryPeerBackend{FileStore: fixture.store}
	service, err := NewService(persistence, backend)
	if err != nil {
		t.Fatal(err)
	}
	runtime := newInventoryPeerEngine(t, persistence, service)
	if _, err := runtime.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if backend.inventories < 2 || backend.prepares != 0 || backend.removes != 0 || persistence.updates != 0 {
		t.Fatalf("empty original graph effects: %+v updates=%d", backend, persistence.updates)
	}
}

// TestInventoryPeerServiceRejectsLateRootEntry requires the engine's full
// read-only gate to compare its captured inventory after a real callback creates
// an orphan. An unchanged first result cannot authorize later recovery effects.
func TestInventoryPeerServiceRejectsLateRootEntry(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	persistence := &sourceServiceState{Store: state.NewMemoryStore()}
	backend := &inventoryPeerBackend{FileStore: fixture.store}
	backend.afterInventory = func(call int) {
		if call == 1 {
			if err := os.WriteFile(filepath.Join(fixture.root, "late-unowned"), []byte("retained"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	service, err := NewService(persistence, backend)
	if err != nil {
		t.Fatal(err)
	}
	runtime := newInventoryPeerEngine(t, persistence, service)
	plan, err := runtime.Discover(context.Background())
	if err == nil || !reflect.DeepEqual(plan, engine.RecoveryPlan{}) {
		t.Fatalf("late orphan returned usable recovery plan: %+v, %v", plan, err)
	}
	if backend.inventories != 2 || backend.prepares != 0 || backend.removes != 0 || persistence.updates != 0 {
		t.Fatalf("late orphan effects: inventories=%d prepare=%d remove=%d updates=%d", backend.inventories, backend.prepares, backend.removes, persistence.updates)
	}
}

// inventoryPeerReplaceControl installs identical bytes on a different real
// inode, preserving ordinary semantics while invalidating original evidence.
func inventoryPeerReplaceControl(t *testing.T, path string) {
	t.Helper()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	temporary := path + ".peer-replacement"
	if err := os.WriteFile(temporary, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temporary, path); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || os.SameFile(before, after) {
		t.Fatalf("control substitution did not change original inode: %v", err)
	}
}

// TestInventoryPeerServiceRejectsSameBytesNewControl proves service rechecks
// native original evidence rather than accepting semantically equal new files.
func TestInventoryPeerServiceRejectsSameBytesNewControl(t *testing.T) {
	fixture := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, fixture)
	backend := &inventoryPeerBackend{FileStore: fixture.storage.store}
	backend.afterInventory = func(call int) {
		if call == 1 {
			inventoryPeerReplaceControl(t, filepath.Join(fixture.storage.parentPath(), "owner.json"))
		}
	}
	service, err := NewService(fixture.state, backend)
	if err != nil {
		t.Fatal(err)
	}
	updates := fixture.state.updates
	if _, err := service.Discover(context.Background()); err == nil {
		t.Fatal("service adopted replacement owner inode after original inventory")
	}
	if backend.inventories != 2 || backend.prepares != 0 || backend.removes != 0 || fixture.state.updates != updates {
		t.Fatalf("replacement owner reached effects: inventories=%d prepare=%d remove=%d", backend.inventories, backend.prepares, backend.removes)
	}
}

// inventoryPeerLateHost supplies only read-only fixture presence while a later
// host observation makes a real change after source verification has completed.
type inventoryPeerLateHost struct {
	provider.CgroupProvider
	provider.IsolationProvider
	afterSource func()
	calls       int
}

// InspectSandboxCgroup injects a late source mutation at the actual engine
// provider ordering boundary, then returns correctly shaped fixture evidence.
func (host *inventoryPeerLateHost) InspectSandboxCgroup(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	host.calls++
	if host.afterSource != nil {
		host.afterSource()
	}
	return provider.ResourceObservation{Presence: provider.PresencePresent, Verified: true, EvidenceSHA256: request.Receipt.EvidenceSHA256}, nil
}

// InspectKeeperCgroup leaves the unrelated retained fixture evidence stable.
func (host *inventoryPeerLateHost) InspectKeeperCgroup(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	return provider.ResourceObservation{Presence: provider.PresencePresent, Verified: true, EvidenceSHA256: request.Receipt.EvidenceSHA256}, nil
}

// InspectProcess does not launch or restore a process; it preserves this
// metadata-only keeper receipt during the full engine ordering regression.
func (host *inventoryPeerLateHost) InspectProcess(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	return provider.ResourceObservation{Presence: provider.PresencePresent, Verified: true, EvidenceSHA256: request.Receipt.EvidenceSHA256}, nil
}

// InspectNamespace leaves the three metadata-only Sandbox namespace receipts
// unchanged; it never opens a namespace or invokes setns on the host.
func (host *inventoryPeerLateHost) InspectNamespace(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	return provider.ResourceObservation{Presence: provider.PresencePresent, Verified: true, EvidenceSHA256: request.Receipt.EvidenceSHA256}, nil
}

// TestInventoryPeerEngineRejectsMutationAfterSourceGate checks the complete
// engine barrier, including callbacks that run after the real source service.
// Repeating discovery with a new baseline cannot authenticate substituted files.
func TestInventoryPeerEngineRejectsMutationAfterSourceGate(t *testing.T) {
	fixture := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, fixture)
	owner, err := ownership.NewOwnerKey("peer-sandbox-create", operation.Target{Kind: operation.TargetSandbox, ID: string(fixture.storage.request.Spec.SandboxID)}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := ownership.EvidenceDigest("peer metadata-only host fixture")
	if err != nil {
		t.Fatal(err)
	}
	var receipts []ownership.Receipt
	for _, kind := range []ownership.Kind{ownership.KindSandboxCgroup, ownership.KindKeeperCgroup, ownership.KindKeeperProcess, ownership.KindUTSNamespace, ownership.KindIPCNamespace, ownership.KindNetworkNamespace} {
		backend := ownership.ProviderLinux
		if kind == ownership.KindSandboxCgroup || kind == ownership.KindKeeperCgroup {
			backend = ownership.ProviderCgroupV2
		}
		receipts = append(receipts, ownership.Receipt{SchemaVersion: 1, Provider: backend, Kind: kind, LocalID: string(kind), Owner: owner, EvidenceSHA256: evidence, Adopted: true})
	}
	if err := fixture.state.Update(context.Background(), func(tx state.Tx) error {
		fingerprint, err := operation.CanonicalRequestFingerprint("peer metadata-only Sandbox create")
		if err != nil {
			return err
		}
		original := state.NewOperationRecord(operation.Operation{SchemaVersion: 1, ID: owner.OperationID, Type: operation.TypeCreate, Target: owner.Target, Fingerprint: fingerprint, State: operation.StateSucceeded, Stage: operation.StageComplete, Result: operation.ResultSucceeded, Reason: operation.ReasonNone, Response: []byte(`{"fixture":"metadata-only"}`)})
		original.HostProfile, original.Receipts = state.HostProfileLinuxM2, receipts
		for index, action := range []ownership.Action{ownership.ActionRemoveCgroup, ownership.ActionRemoveCgroup, ownership.ActionStopProcess} {
			pending := receipts[index].Clone()
			pending.Adopted = false
			descriptor, err := ownership.InverseDescriptor(pending, action)
			if err != nil {
				return err
			}
			original.Rollback = append(original.Rollback, rollback.Record{Descriptor: descriptor})
		}
		if _, err := tx.PutOperation(original, 0); err != nil {
			return err
		}
		record, err := tx.GetSandbox(fixture.storage.request.Spec.SandboxID)
		if err != nil {
			return err
		}
		record.HostResources = receipts
		_, err = tx.PutSandbox(record, record.Revision)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	backend := &inventoryPeerBackend{FileStore: fixture.storage.store}
	service, err := NewService(fixture.state, backend)
	if err != nil {
		t.Fatal(err)
	}
	host := &inventoryPeerLateHost{afterSource: func() { inventoryPeerReplaceControl(t, filepath.Join(fixture.storage.parentPath(), "owner.json")) }}
	registry, err := provider.NewRollbackRegistry()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := engine.New(fixture.state, engine.Providers{Cgroup: host, Isolation: host, Supervisor: inventoryPeerSupervisor{}, Rollback: registry, WorkspaceSources: service})
	if err != nil {
		t.Fatal(err)
	}
	updates := fixture.state.updates
	plan, err := runtime.Discover(context.Background())
	if host.calls != 1 {
		t.Fatalf("late host boundary not exercised: %d", host.calls)
	}
	if err == nil || !reflect.DeepEqual(plan, engine.RecoveryPlan{}) {
		t.Fatalf("engine accepted replaced original after source gate: plan=%+v, error=%v", plan, err)
	}
	if backend.prepares != 0 || backend.removes != 0 || fixture.state.updates != updates {
		t.Fatal("late source replacement reached recovery effects")
	}
}
