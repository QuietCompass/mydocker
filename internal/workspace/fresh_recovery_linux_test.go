//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/lifecycle"
	"mydocker/internal/ownership"
)

// peerFreshUnchanged compares ordinary file identity/contents after a rejected
// call; injected ext4 facts never authorize an actual kernel quota operation.
func peerFreshUnchanged(t *testing.T, f workspaceStoreFixture, before map[string]string) {
	t.Helper()
	if !reflect.DeepEqual(before, workspaceRemoveTree(t, f.root)) {
		t.Fatal("rejected fresh protocol mutated source tree")
	}
}

// TestFreshPeerPublishedMissingFreshNeverRecreates covers a source that exists
// while fresh alone, or both fresh and data, are missing; ENOENT is not birth.
func TestFreshPeerPublishedMissingFreshNeverRecreates(t *testing.T) {
	for _, missingData := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh-only", true: "fresh-and-data"}[missingData], func(t *testing.T) {
			f := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, f)
			if err := os.Remove(filepath.Join(f.parentPath(), "fresh.json")); err != nil {
				t.Fatal(err)
			}
			if missingData {
				if err := os.Remove(filepath.Join(f.parentPath(), "data")); err != nil {
					t.Fatal(err)
				}
			}
			before := workspaceRemoveTree(t, f.root)
			if got, err := f.store.Prepare(context.Background(), f.request); !errors.Is(err, ErrUnknown) || got != (ownership.WorkspaceSourceAuthority{}) {
				t.Fatalf("missing fresh recreated source: %+v %v", got, err)
			}
			peerFreshUnchanged(t, f, before)
			if got, err := f.store.OpenSource(context.Background(), f.request, source); err == nil || got != nil {
				t.Fatalf("missing fresh opened source: %v %v", got, err)
			}
			if _, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request, Expected: &source}); !errors.Is(err, ErrUnknown) {
				t.Fatalf("missing fresh discovered: %v", err)
			}
			requireWorkspaceRemoveFailure(t, f, &source, workspaceRemoveAuthority(t, f, &source))
			peerFreshUnchanged(t, f, before)
		})
	}
}

// TestFreshPeerUnrecordedBirthRemainsUnknown injects data Sync failure before
// fresh write, then proves the same empty inode is not adopted after reopen.
func TestFreshPeerUnrecordedBirthRemainsUnknown(t *testing.T) {
	f := newWorkspaceRemoveFixture(t)
	fired := false
	f.store.syncFile = func(file *os.File) error {
		if file.Name() == "data" && !fired {
			fired = true
			return unix.EIO
		}
		return file.Sync()
	}
	if got, err := f.store.Prepare(context.Background(), f.request); err == nil || !fired || got != (ownership.WorkspaceSourceAuthority{}) {
		t.Fatalf("checkpoint %+v %v fired=%v", got, err, fired)
	}
	if _, err := os.Lstat(filepath.Join(f.parentPath(), "data")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(f.parentPath(), "fresh.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fresh unexpectedly published", err)
	}
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	f.store = openWorkspaceRemoveStore(t, f.root)
	before := workspaceRemoveTree(t, f.root)
	if _, err := f.store.Prepare(context.Background(), f.request); !errors.Is(err, ErrUnknown) {
		t.Fatal("unrecorded inode adopted", err)
	}
	if _, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request}); !errors.Is(err, ErrUnknown) {
		t.Fatal("unrecorded inode discovered", err)
	}
	requireWorkspaceRemoveFailure(t, f, nil, workspaceRemoveAuthority(t, f, nil))
	peerFreshUnchanged(t, f, before)
}

// TestFreshPeerDeleteReplaysAfterLocalFreshRemoval proves the outside delete2
// record, rather than a recreated fresh file, supports a real unlink checkpoint.
func TestFreshPeerDeleteReplaysAfterLocalFreshRemoval(t *testing.T) {
	f := newWorkspaceRemoveFixture(t)
	source := prepareWorkspaceTestSource(t, f)
	authority := workspaceRemoveAuthority(t, f, &source)
	freshBytes := readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "fresh.json"))
	fired := false
	f.store.syncFile = func(file *os.File) error {
		_, freshErr := os.Lstat(filepath.Join(f.parentPath(), "fresh.json"))
		_, ownerErr := os.Lstat(filepath.Join(f.parentPath(), "owner.json"))
		if !fired && errors.Is(freshErr, os.ErrNotExist) && ownerErr == nil {
			fired = true
			return unix.EIO
		}
		return file.Sync()
	}
	requireWorkspaceRemoveFailure(t, f, &source, authority)
	if !fired {
		t.Fatal("fresh deletion checkpoint not reached")
	}
	var tombstone deleteRecord
	if err := json.Unmarshal(readWorkspaceTestFile(t, filepath.Join(f.root, deletionName(f.request))), &tombstone); err != nil {
		t.Fatal(err)
	}
	gotRaw, err := json.Marshal(tombstone.Fresh)
	if err != nil || tombstone.SchemaVersion != 2 || !bytes.Equal(gotRaw, bytes.TrimSpace(freshBytes)) {
		t.Fatal("outside journal lost fresh original", err)
	}
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	f.store = openWorkspaceRemoveStore(t, f.root)
	observed, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request, Expected: &source, Cleanup: &authority})
	if err != nil || observed.Presence != SourceCleanupPartial {
		t.Fatalf("partial delete %+v %v", observed, err)
	}
	first := requireWorkspaceRemoved(t, f, &source, authority)
	if second := requireWorkspaceRemoved(t, f, &source, authority); first != second {
		t.Fatal("replay changed absence evidence")
	}
}

// peerFreshLegacySource converts only fixture-private owner metadata to the
// previous version; the existing complete SourceAuthority remains byte exact.
func peerFreshLegacySource(t *testing.T, f workspaceStoreFixture) (ownerRecord, ownership.WorkspaceSourceAuthority) {
	t.Helper()
	source := prepareWorkspaceTestSource(t, f)
	var owner ownerRecord
	if err := json.Unmarshal(readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "owner.json")), &owner); err != nil {
		t.Fatal(err)
	}
	owner.SchemaVersion = 1
	owner.Checksum = ""
	var err error
	owner.Checksum, err = recordChecksum(owner)
	if err != nil {
		t.Fatal(err)
	}
	writeWorkspaceTestJSON(t, filepath.Join(f.parentPath(), "owner.json"), owner)
	if err := os.Remove(filepath.Join(f.parentPath(), "fresh.json")); err != nil {
		t.Fatal(err)
	}
	return owner, source
}

// TestFreshPeerLegacyPublishedBytesAndOriginalPartialFence separates allowed
// old published replay and old durable cancellation from forbidden empty adoption.
func TestFreshPeerLegacyPublishedBytesAndOriginalPartialFence(t *testing.T) {
	f := newWorkspaceRemoveFixture(t)
	owner, source := peerFreshLegacySource(t, f)
	before := workspaceRemoveTree(t, f.root)
	if got := prepareWorkspaceTestSource(t, f); got != source {
		t.Fatal("legacy source changed")
	}
	peerFreshUnchanged(t, f, before)
	if err := f.store.Inspect(context.Background(), f.request, source); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.parentPath(), "source.json")); err != nil {
		t.Fatal(err)
	}
	before = workspaceRemoveTree(t, f.root)
	if _, err := f.store.Prepare(context.Background(), f.request); !errors.Is(err, ErrUnknown) {
		t.Fatal("legacy unpublished inode adopted", err)
	}
	if _, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request}); !errors.Is(err, ErrUnknown) {
		t.Fatal("legacy unpublished inode discovered", err)
	}
	authority := workspaceRemoveAuthority(t, f, nil)
	requireWorkspaceRemoveFailure(t, f, nil, authority)
	peerFreshUnchanged(t, f, before)
	// This synthetic old journal models already-persisted v1 authority, not new adoption.
	old := deleteRecord{SchemaVersion: 1, Request: f.request, Authority: authority, FilesystemUUID: f.store.identity.FilesystemUUID, StorageRoot: f.store.identity.Stable, Parent: &owner, PartialData: &partialDataRecord{Identity: source.Data, UID: f.request.Spec.UID, GID: f.request.Spec.GID, Mode: unix.S_IFDIR | 0700}}
	var err error
	old.Checksum, err = recordChecksum(old)
	if err != nil {
		t.Fatal(err)
	}
	writeWorkspaceTestJSON(t, filepath.Join(f.root, deletionName(f.request)), old)
	raw := readWorkspaceTestFile(t, filepath.Join(f.root, deletionName(f.request)))
	if bytes.Contains(raw, []byte(`"fresh"`)) {
		t.Fatal("legacy journal gained fresh vocabulary")
	}
	observed, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request, Cleanup: &authority})
	if err != nil || observed.Presence != SourceOwnedPartial {
		t.Fatalf("old cancellation rejected %+v %v", observed, err)
	}
	requireWorkspaceRemoved(t, f, nil, authority)
	if !bytes.Equal(raw, readWorkspaceTestFile(t, filepath.Join(f.root, deletionName(f.request)))) {
		t.Fatal("legacy journal bytes rewritten")
	}
}

// TestFreshPeerUnknownFifthControlEntry verifies that the four declared names
// cannot conceal a fifth unrecognized control entry during prepare or deletion.
func TestFreshPeerUnknownFifthControlEntry(t *testing.T) {
	f := newWorkspaceRemoveFixture(t)
	source := prepareWorkspaceTestSource(t, f)
	if err := os.WriteFile(filepath.Join(f.parentPath(), "unexpected-fifth"), []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	before := workspaceRemoveTree(t, f.root)
	if _, err := f.store.Prepare(context.Background(), f.request); err == nil {
		t.Fatal("fifth entry hidden")
	}
	if _, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request, Expected: &source}); err == nil {
		t.Fatal("fifth entry discovered")
	}
	requireWorkspaceRemoveFailure(t, f, &source, workspaceRemoveAuthority(t, f, &source))
	peerFreshUnchanged(t, f, before)
}

// TestFreshPeerServiceBarrierRejectsLostFresh uses the real Coordinator and
// source backend: one broken Ready source prevents unrelated create or cleanup.
func TestFreshPeerServiceBarrierRejectsLostFresh(t *testing.T) {
	f := newSourceServiceFixture(t, nil)
	requireSourceServiceReady(t, f)
	if err := os.Remove(filepath.Join(f.storage.parentPath(), "fresh.json")); err != nil {
		t.Fatal(err)
	}
	before := workspaceRemoveTree(t, f.storage.root)
	updates, prepares, removes := f.state.updates, f.backend.prepares, f.backend.removes
	next := f.create
	next.OperationID = "second-create-peer"
	next.WorkspaceID = "workspace-second-peer"
	if _, err := f.service.Create(context.Background(), next); !errors.Is(err, ErrUnknown) {
		t.Fatal("broken Ready source allowed create", err)
	}
	if _, err := f.service.Delete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: "delete-peer", WorkspaceID: f.create.WorkspaceID}); !errors.Is(err, ErrUnknown) {
		t.Fatal("broken source allowed deleting fence", err)
	}
	if _, err := f.service.Reconcile(context.Background()); !errors.Is(err, ErrUnknown) {
		t.Fatal("broken source allowed recovery", err)
	}
	if f.state.updates != updates || f.backend.prepares != prepares || f.backend.removes != removes {
		t.Fatal("global discovery failure crossed mutation barrier")
	}
	peerFreshUnchanged(t, f.storage, before)
}
