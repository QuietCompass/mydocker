//go:build linux

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// inventoryFixtureIncarnation derives a distinct original create owner while
// retaining the same ordinary private store and explicitly selected Workspace ID.
func inventoryFixtureIncarnation(t *testing.T, fixture workspaceStoreFixture, id domain.WorkspaceID, create operation.OperationID) workspaceStoreFixture {
	t.Helper()
	request := fixture.request
	request.WorkspaceID = id
	var err error
	request.Owner, err = ownership.NewOwnerKey(create, operation.Target{Kind: operation.TargetWorkspace, ID: string(id)}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	request.Fingerprint, err = sourceCreateFingerprint(request.WorkspaceID, request.Spec)
	if err != nil {
		t.Fatal(err)
	}
	fixture.request = request
	return fixture
}

// discoverInventoryWithoutEffects compares all actual temporary filesystem
// bytes and identities and rejects any accidental durability callback.
func discoverInventoryWithoutEffects(t *testing.T, fixture workspaceStoreFixture) (SourceInventory, error) {
	t.Helper()
	before := workspaceRemoveTree(t, fixture.root)
	original := fixture.store.syncFile
	fixture.store.syncFile = func(*os.File) error {
		t.Error("inventory invoked a synchronization callback")
		return errors.New("unexpected inventory synchronization")
	}
	defer func() { fixture.store.syncFile = original }()
	inventory, err := fixture.store.DiscoverInventory(context.Background())
	if !reflect.DeepEqual(before, workspaceRemoveTree(t, fixture.root)) {
		t.Fatal("inventory changed controlled storage or workload bytes")
	}
	if err != nil && !reflect.DeepEqual(inventory, SourceInventory{}) {
		t.Fatalf("failed inventory returned usable partial evidence: %+v", inventory)
	}
	return inventory, err
}

// TestWorkspaceInventoryEnumeratesAllIncarnations includes every live source,
// owned partial and historical tombstone, including reuse of a deleted ID.
func TestWorkspaceInventoryEnumeratesAllIncarnations(t *testing.T) {
	fixture := newWorkspaceRemoveFixture(t)
	oldSource := prepareWorkspaceTestSource(t, fixture)
	oldCleanup := workspaceRemoveAuthority(t, fixture, &oldSource)
	requireWorkspaceRemoved(t, fixture, &oldSource, oldCleanup)
	current := inventoryFixtureIncarnation(t, fixture, fixture.request.WorkspaceID, "workspace-current-incarnation")
	currentSource := prepareWorkspaceTestSource(t, current)
	partial := inventoryFixtureIncarnation(t, fixture, "workspace-orphan-partial", "workspace-orphan-create")
	original := fixture.store.syncFile
	fixture.store.syncFile = func(file *os.File) error {
		if file.Name() == "owner.json" {
			return errors.New("owner publication checkpoint")
		}
		return file.Sync()
	}
	if _, err := partial.store.Prepare(context.Background(), partial.request); err == nil {
		t.Fatal("partial creation checkpoint was not reached")
	}
	fixture.store.syncFile = original
	inventory, err := discoverInventoryWithoutEffects(t, fixture)
	if err != nil || len(inventory.Entries) != 3 || len(inventory.EvidenceSHA256) != 64 {
		t.Fatalf("inventory=%+v err=%v", inventory, err)
	}
	byOwner := make(map[string]SourceInventoryEntry)
	for _, entry := range inventory.Entries {
		byOwner[entry.Request.Owner.Token] = entry
	}
	oldEntry := byOwner[fixture.request.Owner.Token]
	if oldEntry.Request != fixture.request || oldEntry.Cleanup == nil || *oldEntry.Cleanup != oldCleanup || oldEntry.Observation.Presence != SourceRemoved || oldEntry.Observation.Source != nil {
		t.Fatalf("historical incarnation changed: %+v", oldEntry)
	}
	currentEntry := byOwner[current.request.Owner.Token]
	if currentEntry.Request != current.request || currentEntry.Cleanup != nil || currentEntry.Observation.Presence != SourcePresent || currentEntry.Observation.Source == nil || *currentEntry.Observation.Source != currentSource {
		t.Fatalf("current incarnation changed: %+v", currentEntry)
	}
	partialEntry := byOwner[partial.request.Owner.Token]
	if partialEntry.Request != partial.request || partialEntry.Cleanup != nil || partialEntry.Observation.Presence != SourceOwnedPartial {
		t.Fatalf("unlisted partial was omitted: %+v", partialEntry)
	}
	repeated, err := discoverInventoryWithoutEffects(t, fixture)
	if err != nil || !reflect.DeepEqual(repeated, inventory) {
		t.Fatalf("unchanged inventory did not reproduce: %+v err=%v", repeated, err)
	}
	clone := inventory.Clone()
	for index := range clone.Entries {
		if clone.Entries[index].Cleanup != nil {
			clone.Entries[index].Cleanup.StateRevision++
		}
		if clone.Entries[index].Observation.Source != nil {
			clone.Entries[index].Observation.Source.Data.Generation++
		}
	}
	if !reflect.DeepEqual(repeated, inventory) || reflect.DeepEqual(clone, inventory) {
		t.Fatal("inventory clone retained optional-pointer aliases")
	}
}

// TestWorkspaceInventoryEmptyBoundAndClosed distinguishes an empty complete
// root from overflow, canceled input, nil context and a closed retained store.
func TestWorkspaceInventoryEmptyBoundAndClosed(t *testing.T) {
	fixture := newWorkspaceRemoveFixture(t)
	empty, err := discoverInventoryWithoutEffects(t, fixture)
	if err != nil || len(empty.Entries) != 0 || len(empty.EvidenceSHA256) != 64 {
		t.Fatalf("empty inventory=%+v err=%v", empty, err)
	}
	prepareWorkspaceTestSource(t, fixture)
	second := inventoryFixtureIncarnation(t, fixture, "workspace-second", "workspace-create-second")
	prepareWorkspaceTestSource(t, second)
	fixture.store.mu.Lock()
	limited, limitedErr := fixture.store.discoverInventory(context.Background(), 1)
	fixture.store.mu.Unlock()
	if limitedErr == nil || !reflect.DeepEqual(limited, SourceInventory{}) {
		t.Fatalf("truncated inventory accepted: %+v err=%v", limited, limitedErr)
	}
	for _, limit := range []int{0, sourceInventoryLimit + 1} {
		fixture.store.mu.Lock()
		_, err := fixture.store.discoverInventory(context.Background(), limit)
		fixture.store.mu.Unlock()
		if err == nil {
			t.Fatalf("invalid inventory bound %d accepted", limit)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.store.DiscoverInventory(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled discovery=%v", err)
	}
	if _, err := fixture.store.DiscoverInventory(nil); err == nil {
		t.Fatal("nil discovery context accepted")
	}
	if err := fixture.store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.DiscoverInventory(context.Background()); err == nil {
		t.Fatal("closed store inventory accepted")
	}
}

// TestWorkspaceInventoryRejectsUnrecognizedRootEntries rejects actual extra
// names and invalid kinds even when a valid state-known source also exists.
func TestWorkspaceInventoryRejectsUnrecognizedRootEntries(t *testing.T) {
	for _, mutation := range []string{"unknown-file", "unknown-directory", "temporary", "upper-token", "orphan-parent", "object-file", "object-symlink", "delete-symlink", "delete-directory", "unknown-child", "source-symlink", "owner-hardlink", "oversize-delete"} {
		t.Run(mutation, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			prepareWorkspaceTestSource(t, fixture)
			other := inventoryFixtureIncarnation(t, fixture, "workspace-other", "workspace-other-create")
			path := filepath.Join(fixture.root, "unknown")
			switch mutation {
			case "unknown-directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "orphan-parent", "delete-directory":
				path = other.parentPath()
				if mutation == "delete-directory" {
					path = filepath.Join(fixture.root, deletionName(other.request))
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "object-symlink", "delete-symlink":
				path = other.parentPath()
				if mutation == "delete-symlink" {
					path = filepath.Join(fixture.root, deletionName(other.request))
				}
				if err := os.Symlink(fixture.parentPath(), path); err != nil {
					t.Fatal(err)
				}
			case "source-symlink":
				path = filepath.Join(fixture.parentPath(), "source.json")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("owner.json", path); err != nil {
					t.Fatal(err)
				}
			case "owner-hardlink":
				if err := os.Link(filepath.Join(fixture.parentPath(), "owner.json"), filepath.Join(t.TempDir(), "retained-owner")); err != nil {
					t.Fatal(err)
				}
			default:
				switch mutation {
				case "temporary":
					path = filepath.Join(fixture.root, "delete-"+other.request.Owner.Token+".json.tmp")
				case "upper-token":
					path = filepath.Join(fixture.root, "object-"+strings.ToUpper(other.request.Owner.Token))
				case "object-file":
					path = other.parentPath()
				case "unknown-child":
					path = filepath.Join(fixture.parentPath(), "unrecognized.json")
				case "oversize-delete":
					path = filepath.Join(fixture.root, deletionName(other.request))
				}
				payload := []byte("preserve")
				if mutation == "oversize-delete" {
					payload = []byte(strings.Repeat("x", metadataLimit+1))
				}
				if err := os.WriteFile(path, payload, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := discoverInventoryWithoutEffects(t, fixture); err == nil {
				t.Fatalf("%s was silently omitted or accepted", mutation)
			}
		})
	}
}

// TestWorkspaceInventoryOriginalRecordBindings refuses rechecksummed but
// contradictory durable owner, source, birth and deletion evidence. The
// replacement case retains the removed inode because this ordinary fixture
// synthesizes ext4 generation and must not depend on filesystem inode reuse.
func TestWorkspaceInventoryOriginalRecordBindings(t *testing.T) {
	for _, mutation := range []string{"owner-name", "owner-root", "source-data", "fresh-generation", "delete-name", "delete-fingerprint", "delete-source-digest", "resurrected-parent"} {
		t.Run(mutation, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			if strings.HasPrefix(mutation, "delete-") || mutation == "resurrected-parent" {
				authority := workspaceRemoveAuthority(t, fixture, &source)
				var original os.FileInfo
				if mutation == "resurrected-parent" {
					parent, err := openChildDirectory(fixture.store.root, parentName(fixture.request))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := parent.Close(); err != nil {
							t.Error(err)
						}
					})
					original, err = parent.Stat()
					if err != nil {
						t.Fatal(err)
					}
				}
				requireWorkspaceRemoved(t, fixture, &source, authority)
				if mutation == "resurrected-parent" {
					if err := os.Mkdir(fixture.parentPath(), 0700); err != nil {
						t.Fatal(err)
					}
					replacement, err := os.Stat(fixture.parentPath())
					if err != nil {
						t.Fatal(err)
					}
					if os.SameFile(original, replacement) {
						t.Fatal("replacement fixture reused the still-retained original inode")
					}
				} else {
					journal, err := fixture.store.readDelete(fixture.request, authority)
					if err != nil {
						t.Fatal(err)
					}
					switch mutation {
					case "delete-name":
						other := inventoryFixtureIncarnation(t, fixture, "workspace-alien", "workspace-alien-create")
						journal.Request = other.request
					case "delete-fingerprint":
						journal.Request.Spec.SandboxID = "sandbox-alien"
					case "delete-source-digest":
						journal.Authority.SourceSHA256 = strings.Repeat("f", 64)
					}
					journal.Checksum = ""
					journal.Checksum, err = recordChecksum(journal)
					if err != nil {
						t.Fatal(err)
					}
					writeWorkspaceTestJSON(t, filepath.Join(fixture.root, deletionName(fixture.request)), journal)
				}
			} else {
				parent, err := openChildDirectory(fixture.store.root, parentName(fixture.request))
				if err != nil {
					t.Fatal(err)
				}
				owner, err := fixture.store.loadOwner(parent, fixture.request)
				if err != nil {
					t.Fatal(err)
				}
				switch mutation {
				case "owner-name", "owner-root":
					if mutation == "owner-name" {
						other := inventoryFixtureIncarnation(t, fixture, "workspace-alien", "workspace-alien-create")
						owner.Request = other.request
					} else {
						owner.StorageRoot.Generation++
					}
					owner.Checksum = ""
					owner.Checksum, err = recordChecksum(owner)
					if err != nil {
						t.Fatal(err)
					}
					writeWorkspaceTestJSON(t, filepath.Join(fixture.parentPath(), "owner.json"), owner)
				case "source-data":
					source.Data.Generation++
					record := preparedRecord{SchemaVersion: 1, Source: source}
					record.Checksum, err = recordChecksum(record)
					if err != nil {
						t.Fatal(err)
					}
					writeWorkspaceTestJSON(t, filepath.Join(fixture.parentPath(), "source.json"), record)
				case "fresh-generation":
					record, err := loadFresh(parent, owner)
					if err != nil {
						t.Fatal(err)
					}
					record.Data.Generation++
					record.Checksum = ""
					record.Checksum, err = recordChecksum(record)
					if err != nil {
						t.Fatal(err)
					}
					writeWorkspaceTestJSON(t, filepath.Join(fixture.parentPath(), "fresh.json"), record)
				}
				if err := parent.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := discoverInventoryWithoutEffects(t, fixture); err == nil {
				t.Fatalf("contradictory %s accepted", mutation)
			}
		})
	}
}

// inventoryOrderedSources creates two real sources and orders them by the same
// original token ordering used by complete production discovery.
func inventoryOrderedSources(t *testing.T) (workspaceStoreFixture, workspaceStoreFixture, ownership.WorkspaceSourceAuthority) {
	t.Helper()
	first := newWorkspaceRemoveFixture(t)
	second := inventoryFixtureIncarnation(t, first, "workspace-second", "workspace-second-create")
	fixtures := []workspaceStoreFixture{first, second}
	sort.Slice(fixtures, func(i, j int) bool { return fixtures[i].request.Owner.Token < fixtures[j].request.Owner.Token })
	prepareWorkspaceTestSource(t, fixtures[0])
	lastSource := prepareWorkspaceTestSource(t, fixtures[1])
	return fixtures[0], fixtures[1], lastSource
}

// TestWorkspaceInventoryRejectsLateCrossObjectDrift proves that a later valid
// source callback cannot replace an earlier source/control with usable evidence.
func TestWorkspaceInventoryRejectsLateCrossObjectDrift(t *testing.T) {
	for _, mutation := range []string{"owner-same-bytes", "fresh-same-bytes", "source-same-bytes", "source-bytes", "data", "parent", "root-extra", "root-replaced", "cancel"} {
		t.Run(mutation, func(t *testing.T) {
			first, _, lastSource := inventoryOrderedSources(t)
			originalRead := first.store.readIdentity
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mutated := false
			first.store.readIdentity = func(file *os.File) (directoryIdentity, error) {
				identity, err := originalRead(file)
				if err != nil || mutated || identity.Stable != lastSource.Data {
					return identity, err
				}
				mutated = true
				switch mutation {
				case "owner-same-bytes", "fresh-same-bytes", "source-same-bytes", "source-bytes":
					name := strings.TrimSuffix(mutation, "-same-bytes") + ".json"
					if mutation == "source-bytes" {
						name = "source.json"
					}
					path := filepath.Join(first.parentPath(), name)
					payload := readWorkspaceTestFile(t, path)
					if mutation == "source-bytes" {
						payload = append(payload, ' ')
					}
					if err := os.Rename(path, filepath.Join(t.TempDir(), "retained")); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, payload, 0600); err != nil {
						t.Fatal(err)
					}
				case "data", "parent", "root-replaced":
					path := filepath.Join(first.parentPath(), "data")
					if mutation == "parent" {
						path = first.parentPath()
					}
					if mutation == "root-replaced" {
						path = first.root
					}
					if err := os.Rename(path, filepath.Join(t.TempDir(), "retained")); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				case "root-extra":
					if err := os.WriteFile(filepath.Join(first.root, "late-orphan"), []byte("preserve"), 0600); err != nil {
						t.Fatal(err)
					}
				case "cancel":
					cancel()
				}
				return identity, nil
			}
			inventory, err := first.store.DiscoverInventory(ctx)
			if !mutated || err == nil || !reflect.DeepEqual(inventory, SourceInventory{}) {
				t.Fatalf("late %s accepted: mutated=%v inventory=%+v err=%v", mutation, mutated, inventory, err)
			}
			if mutation == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation lost: %v", err)
			}
		})
	}
}

// TestWorkspaceInventoryDoesNotHashMutableData accepts arbitrary live contents
// and detects no spurious drift when a later callback changes only user data.
func TestWorkspaceInventoryDoesNotHashMutableData(t *testing.T) {
	first, _, lastSource := inventoryOrderedSources(t)
	data := filepath.Join(first.parentPath(), "data")
	if err := os.Mkdir(filepath.Join(data, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "nested", "payload"), []byte("initial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/unrelated/never-open", filepath.Join(data, "user-symlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(data, 0750); err != nil {
		t.Fatal(err)
	}
	originalRead := first.store.readIdentity
	changed := false
	first.store.readIdentity = func(file *os.File) (directoryIdentity, error) {
		identity, err := originalRead(file)
		if err == nil && !changed && identity.Stable == lastSource.Data {
			changed = true
			if err := os.WriteFile(filepath.Join(data, "nested", "payload"), []byte("updated workload bytes"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(data, "later-workload-directory"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		return identity, err
	}
	inventory, err := first.store.DiscoverInventory(context.Background())
	if !changed || err != nil || len(inventory.Entries) != 2 {
		t.Fatalf("mutable workload data entered inventory: changed=%v inventory=%+v err=%v", changed, inventory, err)
	}
}

// TestWorkspaceInventoryDeletionCheckpoints observes each real irreversible
// unlink boundary through the immutable outside journal without resuming Remove.
func TestWorkspaceInventoryDeletionCheckpoints(t *testing.T) {
	for _, stage := range []string{"journal", "data", "source", "fresh", "owner", "parent"} {
		t.Run(stage, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			authority := workspaceRemoveAuthority(t, fixture, &source)
			failed := false
			fixture.store.syncFile = func(file *os.File) error {
				_, parentErr := os.Lstat(fixture.parentPath())
				_, dataErr := os.Lstat(filepath.Join(fixture.parentPath(), "data"))
				_, sourceErr := os.Lstat(filepath.Join(fixture.parentPath(), "source.json"))
				_, freshErr := os.Lstat(filepath.Join(fixture.parentPath(), "fresh.json"))
				_, ownerErr := os.Lstat(filepath.Join(fixture.parentPath(), "owner.json"))
				match := stage == "journal" && file.Name() == deletionName(fixture.request) ||
					stage == "data" && errors.Is(dataErr, os.ErrNotExist) && sourceErr == nil ||
					stage == "source" && errors.Is(sourceErr, os.ErrNotExist) && freshErr == nil ||
					stage == "fresh" && errors.Is(freshErr, os.ErrNotExist) && ownerErr == nil ||
					stage == "owner" && errors.Is(ownerErr, os.ErrNotExist) && parentErr == nil ||
					stage == "parent" && errors.Is(parentErr, os.ErrNotExist)
				if !failed && match {
					failed = true
					return errors.New("inventory deletion checkpoint")
				}
				return file.Sync()
			}
			requireWorkspaceRemoveFailure(t, fixture, &source, authority)
			if !failed {
				t.Fatal("deletion checkpoint not reached")
			}
			if err := fixture.store.Close(); err != nil {
				t.Fatal(err)
			}
			fixture.store = openWorkspaceRemoveStore(t, fixture.root)
			inventory, err := discoverInventoryWithoutEffects(t, fixture)
			if err != nil || len(inventory.Entries) != 1 {
				t.Fatalf("deletion inventory=%+v err=%v", inventory, err)
			}
			entry := inventory.Entries[0]
			want := SourceCleanupPartial
			if stage == "journal" {
				want = SourcePresent
			}
			if stage == "parent" {
				want = SourceRemoved
			}
			if entry.Request != fixture.request || entry.Cleanup == nil || *entry.Cleanup != authority || entry.Observation.Presence != want {
				t.Fatalf("checkpoint %s lost original deletion identity: %+v", stage, entry)
			}
			if stage == "journal" && (entry.Observation.Source == nil || *entry.Observation.Source != source) {
				t.Fatalf("journal with remaining published source lost source evidence: %+v", entry)
			}
		})
	}
}

// TestWorkspaceInventoryLegacyAndUnconfirmedDeletion keeps owner/delete schema
// 1 compatibility and an originally nil source fence without manufacturing it.
func TestWorkspaceInventoryLegacyAndUnconfirmedDeletion(t *testing.T) {
	for _, state := range []string{"legacy-ready", "legacy-removed", "absent-removed", "unconfirmed-journal"} {
		t.Run(state, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			var source ownership.WorkspaceSourceAuthority
			if state != "absent-removed" {
				source = prepareWorkspaceTestSource(t, fixture)
			}
			if strings.HasPrefix(state, "legacy-") {
				parent, err := openChildDirectory(fixture.store.root, parentName(fixture.request))
				if err != nil {
					t.Fatal(err)
				}
				owner, err := fixture.store.loadOwner(parent, fixture.request)
				if err != nil {
					t.Fatal(err)
				}
				if err := parent.Close(); err != nil {
					t.Fatal(err)
				}
				owner.SchemaVersion, owner.Checksum = 1, ""
				owner.Checksum, err = recordChecksum(owner)
				if err != nil {
					t.Fatal(err)
				}
				writeWorkspaceTestJSON(t, filepath.Join(fixture.parentPath(), "owner.json"), owner)
				if err := os.Remove(filepath.Join(fixture.parentPath(), "fresh.json")); err != nil {
					t.Fatal(err)
				}
			}
			var cleanup *ownership.WorkspaceDeleteAuthority
			if state != "legacy-ready" {
				var expected *ownership.WorkspaceSourceAuthority
				if state == "legacy-removed" {
					expected = &source
				}
				authority := workspaceRemoveAuthority(t, fixture, expected)
				cleanup = &authority
				if state == "unconfirmed-journal" {
					fixture.store.syncFile = func(file *os.File) error {
						if file.Name() == deletionName(fixture.request) {
							return errors.New("keep original unconfirmed journal")
						}
						return file.Sync()
					}
					requireWorkspaceRemoveFailure(t, fixture, nil, authority)
				} else {
					requireWorkspaceRemoved(t, fixture, expected, authority)
				}
			}
			inventory, err := discoverInventoryWithoutEffects(t, fixture)
			if err != nil || len(inventory.Entries) != 1 {
				t.Fatalf("%s inventory=%+v err=%v", state, inventory, err)
			}
			entry := inventory.Entries[0]
			want := SourcePresent
			if strings.HasSuffix(state, "-removed") {
				want = SourceRemoved
			}
			if entry.Request != fixture.request || !reflect.DeepEqual(entry.Cleanup, cleanup) || entry.Observation.Presence != want {
				t.Fatalf("%s changed original request/fence: %+v", state, entry)
			}
			if state == "unconfirmed-journal" && (entry.Cleanup.SourceSHA256 != "" || entry.Observation.Source == nil || *entry.Observation.Source != source) {
				t.Fatalf("unconfirmed cleanup lost independently discovered source: %+v", entry)
			}
		})
	}
}

// TestWorkspaceInventoryRejectsLateTombstoneReplacement retains the identity
// of already-removed history even when a later live source returns valid facts.
func TestWorkspaceInventoryRejectsLateTombstoneReplacement(t *testing.T) {
	first, _, lastSource := inventoryOrderedSources(t)
	source := prepareWorkspaceTestSource(t, first)
	authority := workspaceRemoveAuthority(t, first, &source)
	requireWorkspaceRemoved(t, first, &source, authority)
	originalRead := first.store.readIdentity
	replaced := false
	first.store.readIdentity = func(file *os.File) (directoryIdentity, error) {
		identity, err := originalRead(file)
		if err == nil && !replaced && identity.Stable == lastSource.Data {
			replaced = true
			path := filepath.Join(first.root, deletionName(first.request))
			payload := readWorkspaceTestFile(t, path)
			if err := os.Rename(path, filepath.Join(t.TempDir(), "original-journal")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, payload, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return identity, err
	}
	inventory, err := first.store.DiscoverInventory(context.Background())
	if !replaced || err == nil || !reflect.DeepEqual(inventory, SourceInventory{}) {
		t.Fatalf("same-byte replacement tombstone accepted: replaced=%v inventory=%+v err=%v", replaced, inventory, err)
	}
}
