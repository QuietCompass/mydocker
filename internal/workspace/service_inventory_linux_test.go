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
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// serviceInventoryBackend forwards real source operations and lets tests
// replace only the detached whole-inventory result after the actual disk scan.
type serviceInventoryBackend struct {
	SourceStore
	read func(SourceInventory) SourceInventory
}

// DiscoverInventory preserves the production scan before a deterministic test
// can expose an incomplete or substituted projection to the service boundary.
func (backend *serviceInventoryBackend) DiscoverInventory(ctx context.Context) (SourceInventory, error) {
	inventory, err := backend.SourceStore.DiscoverInventory(ctx)
	if err == nil && backend.read != nil {
		inventory = backend.read(inventory)
	}
	return inventory, err
}

// replaceServiceInventoryControl replaces an existing control file with its
// exact original bytes on a different real inode, without altering its meaning.
func replaceServiceInventoryControl(t *testing.T, path string) {
	t.Helper()
	raw := readWorkspaceTestFile(t, path)
	file, err := os.CreateTemp(filepath.Dir(path), ".inventory-replacement-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(raw); err != nil {
		t.Fatal(errors.Join(err, file.Close()))
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file.Name(), path); err != nil {
		t.Fatal(err)
	}
}

// serviceInventoryRequest creates an independent original owner/fingerprint
// for a real disk incarnation, without inventing corresponding state records.
func serviceInventoryRequest(t *testing.T, fixture *sourceServiceFixture, id domain.WorkspaceID, operationID operation.OperationID) Request {
	t.Helper()
	owner, err := ownership.NewOwnerKey(operationID, operation.Target{Kind: operation.TargetWorkspace, ID: string(id)}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{WorkspaceID: id, Spec: fixture.create.Spec, Owner: owner}
	request.Fingerprint, err = sourceCreateFingerprint(id, request.Spec)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// TestSourceServiceInventoryRejectsStateFreeSources proves that a complete
// root scan catches real published and partial objects even with empty state.
func TestSourceServiceInventoryRejectsStateFreeSources(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{false: "published", true: "partial"}[partial], func(t *testing.T) {
			f := newSourceServiceFixture(t, nil)
			prepareWorkspaceTestSource(t, f.storage)
			if partial {
				if err := os.Remove(filepath.Join(f.storage.parentPath(), "source.json")); err != nil {
					t.Fatal(err)
				}
			}
			inventory, err := f.storage.store.DiscoverInventory(context.Background())
			if err != nil || len(inventory.Entries) != 1 {
				t.Fatalf("fixture inventory=%+v error=%v", inventory, err)
			}
			before := workspaceRemoveTree(t, f.storage.root)
			updates := f.state.updates
			if _, err := f.service.Discover(context.Background()); !errors.Is(err, ErrUnknown) {
				t.Fatalf("state-free source accepted: %v", err)
			}
			if _, err := f.service.Reconcile(context.Background()); !errors.Is(err, ErrUnknown) {
				t.Fatalf("orphan recovery accepted: %v", err)
			}
			if _, err := f.service.Create(context.Background(), f.create); !errors.Is(err, ErrUnknown) {
				t.Fatalf("orphan source adopted by create: %v", err)
			}
			if f.backend.prepares != 0 || f.backend.removes != 0 || f.state.updates != updates || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
				t.Fatal("orphan source discovery caused an effect")
			}
		})
	}
}

// TestSourceServiceInventoryRetainsHistoricalIncarnations keeps the exact old
// deletion journal while creating a new owner with the same Workspace ID; the
// state snapshot digest remains independent of the extra disk tombstone.
func TestSourceServiceInventoryRetainsHistoricalIncarnations(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	deleteRequest := lifecycle.WorkspaceDeleteRequest{OperationID: "inventory-delete-old", WorkspaceID: f.create.WorkspaceID}
	removed, err := f.service.Delete(context.Background(), deleteRequest)
	if err != nil || !removed.Removed {
		t.Fatalf("delete=%+v error=%v", removed, err)
	}
	journalPath := filepath.Join(f.storage.root, deletionName(f.storage.request))
	originalJournal := readWorkspaceTestFile(t, journalPath)
	plan, err := f.service.Discover(context.Background())
	if err != nil || len(plan.Workspaces) != 0 || len(plan.Inventory.Entries) != 1 || plan.Inventory.Entries[0].Observation.Presence != SourceRemoved {
		t.Fatalf("historical discovery=%+v error=%v", plan, err)
	}
	replacement := f.create
	replacement.OperationID = "inventory-create-new-owner"
	created, err := f.service.Create(context.Background(), replacement)
	if err != nil || created.Workspace == nil || created.Workspace.Owner == f.storage.request.Owner {
		t.Fatalf("new incarnation=%+v error=%v", created, err)
	}
	plan, err = f.service.Discover(context.Background())
	if err != nil || len(plan.Workspaces) != 1 || len(plan.Inventory.Entries) != 2 {
		t.Fatalf("coexisting incarnations=%+v error=%v", plan, err)
	}
	var snapshot sourceStateSnapshot
	if err := f.state.Store.View(context.Background(), func(reader state.Reader) error {
		var err error
		snapshot, err = readSourceState(reader)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	digest, err := ownership.EvidenceDigest(snapshot)
	if err != nil || digest != plan.SnapshotSHA256 || digest == plan.Inventory.EvidenceSHA256 {
		t.Fatal("disk inventory changed the state-only snapshot meaning", err)
	}
	prepares, removes, discovers := f.backend.prepares, f.backend.removes, f.backend.discovers
	replayed, err := f.service.Delete(context.Background(), deleteRequest)
	if err != nil || !replayed.Removed || f.backend.prepares != prepares || f.backend.removes != removes || f.backend.discovers != discovers {
		t.Fatalf("historical replay touched new source: %+v %v", replayed, err)
	}
	if string(originalJournal) != string(readWorkspaceTestFile(t, journalPath)) {
		t.Fatal("new incarnation changed the original deletion journal")
	}
}

// TestSourceServiceInventoryRejectsMissingAndSubstitutedEntries exercises both
// directions of the join against real source observations, including complete
// omitted entries, duplicate owners and changed immutable create semantics.
func TestSourceServiceInventoryRejectsMissingAndSubstitutedEntries(t *testing.T) {
	for _, change := range []string{"omitted", "duplicate", "fingerprint", "owner", "observation", "digest"} {
		t.Run(change, func(t *testing.T) {
			f := newSourceServiceFixture(t, nil)
			requireSourceServiceReady(t, f)
			f.service.sources = &serviceInventoryBackend{SourceStore: f.backend, read: func(inventory SourceInventory) SourceInventory {
				switch change {
				case "omitted":
					inventory.Entries = nil
				case "duplicate":
					inventory.Entries = append(inventory.Entries, inventory.Entries[0].Clone())
				case "fingerprint":
					inventory.Entries[0].Request.Spec.UID++
					request := &inventory.Entries[0].Request
					var err error
					request.Fingerprint, err = sourceCreateFingerprint(request.WorkspaceID, request.Spec)
					if err != nil {
						t.Fatal(err)
					}
				case "owner":
					request := serviceInventoryRequest(t, f, f.create.WorkspaceID, "inventory-wrong-owner")
					inventory.Entries[0].Request = request
				case "observation":
					inventory.Entries[0].Observation = SourceDiscovery{Presence: SourceAbsent}
				case "digest":
					inventory.EvidenceSHA256 = ""
				}
				return inventory
			}}
			before := workspaceRemoveTree(t, f.storage.root)
			prepares, removes, updates := f.backend.prepares, f.backend.removes, f.state.updates
			if _, err := f.service.Reconcile(context.Background()); err == nil {
				t.Fatal("substituted inventory accepted")
			}
			if f.backend.prepares != prepares || f.backend.removes != removes || f.state.updates != updates || !reflect.DeepEqual(before, workspaceRemoveTree(t, f.storage.root)) {
				t.Fatal("bad inventory permitted an effect")
			}
		})
	}
}

// TestSourceServiceInventoryRechecksAfterPeerObservation replaces A's original
// control inode after B's successful per-object read; a new valid disk graph
// cannot authorize preparation or deleting-state publication for either source.
func TestSourceServiceInventoryRechecksAfterPeerObservation(t *testing.T) {
	for _, action := range []string{"create", "delete"} {
		t.Run(action, func(t *testing.T) {
			f := newSourceServiceFixture(t, nil)
			requireSourceServiceReady(t, f)
			peer := lifecycle.WorkspaceCreateRequest{OperationID: "inventory-peer-create", WorkspaceID: "z-inventory-peer", Spec: f.create.Spec}
			peer.Spec.SandboxID = "inventory-peer-sandbox"
			seedSourceServiceSandbox(t, f.state, peer.Spec.SandboxID)
			if _, err := f.service.Create(context.Background(), peer); err != nil {
				t.Fatal(err)
			}
			changed := false
			f.backend.discover = func(request SourceDiscoveryRequest, observation SourceDiscovery, err error) (SourceDiscovery, error) {
				if !changed && request.Request.WorkspaceID == peer.WorkspaceID {
					changed = true
					replaceServiceInventoryControl(t, filepath.Join(f.storage.parentPath(), "owner.json"))
				}
				return observation, err
			}
			prepares, removes, updates := f.backend.prepares, f.backend.removes, f.state.updates
			var err error
			if action == "create" {
				_, err = f.service.Create(context.Background(), lifecycle.WorkspaceCreateRequest{OperationID: "inventory-third-create", WorkspaceID: "inventory-third", Spec: f.create.Spec})
			} else {
				_, err = f.service.Delete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: "inventory-delete-changed", WorkspaceID: f.create.WorkspaceID})
			}
			if !changed || !errors.Is(err, state.ErrRevisionConflict) || f.backend.prepares != prepares || f.backend.removes != removes || f.state.updates != updates {
				t.Fatalf("late peer replacement passed: changed=%t error=%v", changed, err)
			}
		})
	}
}

// TestSourceServiceInventoryFencesOriginalPlanBeforeEffects changes the disk
// after a successful complete discovery but before the state-locked effect.
// Both a new actual source and a same-byte original-inode replacement must stop
// the pending Prepare or Remove instead of adopting a fresh valid inventory.
func TestSourceServiceInventoryFencesOriginalPlanBeforeEffects(t *testing.T) {
	for _, action := range []string{"prepare", "remove"} {
		for _, change := range []string{"new-source", "replaced-control"} {
			t.Run(action+"/"+change, func(t *testing.T) {
				f := newSourceServiceFixture(t, nil)
				requireSourceServiceReady(t, f)
				var pending lifecycle.WorkspaceResult
				var err error
				if action == "prepare" {
					request := lifecycle.WorkspaceCreateRequest{OperationID: "inventory-pending-create", WorkspaceID: "inventory-pending", Spec: f.create.Spec}
					request.Spec.SandboxID = "inventory-pending-sandbox"
					seedSourceServiceSandbox(t, f.state, request.Spec.SandboxID)
					pending, err = f.service.coordinator.BeginWorkspaceCreate(context.Background(), request)
				} else {
					pending, err = f.service.coordinator.BeginWorkspaceDelete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: "inventory-pending-delete", WorkspaceID: f.create.WorkspaceID})
				}
				if err != nil {
					t.Fatal(err)
				}
				plan, err := f.service.Discover(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if change == "new-source" {
					request := serviceInventoryRequest(t, f, "inventory-late-source", "inventory-late-create")
					if _, err := f.storage.store.Prepare(context.Background(), request); err != nil {
						t.Fatal(err)
					}
				} else {
					replaceServiceInventoryControl(t, filepath.Join(f.storage.parentPath(), "owner.json"))
				}
				prepares, removes, updates := f.backend.prepares, f.backend.removes, f.state.updates
				err = f.service.withSourceFence(context.Background(), plan, pending, func(state.Reader, state.WorkspaceRecord, state.OperationRecord) error {
					if action == "prepare" {
						_, err := f.backend.Prepare(context.Background(), sourceRequest(*pending.Workspace))
						return err
					}
					_, err := f.backend.Remove(context.Background(), sourceRequest(*pending.Workspace), pending.Workspace.Source, *pending.DeleteAuthority)
					return err
				})
				if !errors.Is(err, state.ErrRevisionConflict) || f.backend.prepares != prepares || f.backend.removes != removes || f.state.updates != updates {
					t.Fatalf("original inventory was replaced before effect: %v", err)
				}
			})
		}
	}
}

// TestSourceServiceInventoryResumesJournalWithLiveSource preserves the actual
// deletion journal after its first fsync fails while published data still exists;
// recovery must accept that exact SourcePresent plus Cleanup combination.
func TestSourceServiceInventoryResumesJournalWithLiveSource(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	failed := false
	originalSync := f.storage.store.syncFile
	f.storage.store.syncFile = func(file *os.File) error {
		if !failed && file.Name() == deletionName(f.storage.request) {
			failed = true
			return errors.New("injected first deletion journal fsync failure")
		}
		return originalSync(file)
	}
	request := lifecycle.WorkspaceDeleteRequest{OperationID: "inventory-interrupted-delete", WorkspaceID: f.create.WorkspaceID}
	pending, err := f.service.Delete(context.Background(), request)
	if !failed || err == nil || pending.Workspace == nil || pending.Workspace.Workspace.Phase != domain.WorkspaceDeleting {
		t.Fatalf("missing original deletion interruption: %+v %v", pending, err)
	}
	journalPath := filepath.Join(f.storage.root, deletionName(f.storage.request))
	original := readWorkspaceTestFile(t, journalPath)
	plan, err := f.service.Discover(context.Background())
	if err != nil || len(plan.Inventory.Entries) != 1 || plan.Inventory.Entries[0].Cleanup == nil || plan.Inventory.Entries[0].Observation.Presence != SourcePresent {
		t.Fatalf("live deleting source rejected: %+v %v", plan, err)
	}
	f.storage.store.syncFile = originalSync
	finished, err := f.service.Delete(context.Background(), request)
	if err != nil || !finished.Removed || string(original) != string(readWorkspaceTestFile(t, journalPath)) {
		t.Fatalf("original deletion did not resume: %+v %v", finished, err)
	}
}
