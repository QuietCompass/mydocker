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
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
)

// readWorkspaceFreshFixture reads actual private metadata, keeping fixture
// construction independent of the new production fresh parser and validator.
func readWorkspaceFreshFixture(t *testing.T, f workspaceStoreFixture) (ownerRecord, freshRecord) {
	t.Helper()
	var owner ownerRecord
	if err := json.Unmarshal(readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "owner.json")), &owner); err != nil {
		t.Fatal(err)
	}
	var fresh freshRecord
	if err := json.Unmarshal(readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "fresh.json")), &fresh); err != nil {
		t.Fatal(err)
	}
	return owner, fresh
}

// TestWorkspaceFreshPublicationOrderAndReplay checks actual owner/data/fresh
// synchronization before source publication and preserves immutable raw records.
func TestWorkspaceFreshPublicationOrderAndReplay(t *testing.T) {
	f := newWorkspaceStoreFixture(t)
	var events []string
	f.store.syncFile = func(file *os.File) error {
		events = append(events, file.Name())
		if file.Name() == "fresh.json" {
			owner, fresh := readWorkspaceFreshFixture(t, f)
			if owner.SchemaVersion != 2 || fresh.OwnerSHA256 != owner.Checksum || fresh.validate(owner) != nil {
				t.Fatal("fresh did not retain original owner intent")
			}
			var stat unix.Stat_t
			if err := unix.Stat(filepath.Join(f.parentPath(), "data"), &stat); err != nil || stat.Ino != fresh.Data.Inode {
				t.Fatal("fresh did not precede source for original data", err)
			}
		}
		if file.Name() == "source.json" {
			owner, fresh := readWorkspaceFreshFixture(t, f)
			if fresh.validate(owner) != nil {
				t.Fatal("source publication preceded original fresh record")
			}
		}
		return file.Sync()
	}
	source := prepareWorkspaceTestSource(t, f)
	first := map[string]int{}
	for i, event := range events {
		if _, exists := first[event]; !exists {
			first[event] = i + 1
		}
	}
	if first["owner.json"] == 0 || !(first["owner.json"] < first["data"] && first["data"] < first["fresh.json"] && first["fresh.json"] < first["source.json"]) {
		t.Fatalf("durability boundaries out of order: %v", events)
	}
	owner, fresh := readWorkspaceFreshFixture(t, f)
	if fresh.Data != source.Data || fresh.InitialUID != uint32(os.Geteuid()) || fresh.InitialGID != uint32(os.Getegid()) || fresh.InitialMode != unix.S_IFDIR|0o700 || owner.SchemaVersion != 2 {
		t.Fatal("fresh identity or initial ownership differs")
	}
	raw := readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "fresh.json"))
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	f.store = openWorkspaceTestStore(t, f.root)
	if got := prepareWorkspaceTestSource(t, f); got != source || !bytes.Equal(raw, readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "fresh.json"))) {
		t.Fatal("replay changed original source or fresh bytes")
	}
}

// TestWorkspaceFreshPersistenceErrors distinguishes complete retryable original
// records from actual truncated/closed writes, with no published source on error.
func TestWorkspaceFreshPersistenceErrors(t *testing.T) {
	for _, kind := range []string{"sync", "close", "partial"} {
		t.Run(kind, func(t *testing.T) {
			f := newWorkspaceStoreFixture(t)
			fired := false
			f.store.syncFile = func(file *os.File) error {
				if file.Name() == "fresh.json" && !fired {
					fired = true
					switch kind {
					case "sync":
						return unix.EIO
					case "close":
						return file.Close()
					case "partial":
						if err := file.Truncate(5); err != nil {
							return err
						}
					}
				}
				return file.Sync()
			}
			if source, err := f.store.Prepare(context.Background(), f.request); err == nil || source != (ownership.WorkspaceSourceAuthority{}) || !fired {
				t.Fatalf("fresh failure published source: %+v %v fired=%v", source, err, fired)
			}
			if _, err := os.Lstat(filepath.Join(f.parentPath(), "source.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("fresh failure reached source publication", err)
			}
			retained := readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "fresh.json"))
			if err := f.store.Close(); err != nil {
				t.Fatal(err)
			}
			f.store = openWorkspaceTestStore(t, f.root)
			if kind == "partial" {
				before := workspaceRemoveTree(t, f.root)
				if _, err := f.store.Prepare(context.Background(), f.request); !errors.Is(err, ErrUnknown) {
					t.Fatal("partial fresh was adopted", err)
				}
				if !reflect.DeepEqual(before, workspaceRemoveTree(t, f.root)) {
					t.Fatal("partial fresh was repaired")
				}
			} else {
				prepareWorkspaceTestSource(t, f)
			}
			if !bytes.Equal(retained, readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "fresh.json"))) {
				t.Fatal("reopen changed original fresh record")
			}
		})
	}
}

// TestWorkspaceFreshRejectsChangedEvidence preserves source and data when a
// fresh digest, original identity, permissions or metadata pathname is changed.
func TestWorkspaceFreshRejectsChangedEvidence(t *testing.T) {
	for _, kind := range []string{"checksum", "owner", "generation", "filesystem", "parent", "mode", "symlink", "hardlink", "fifth-entry"} {
		t.Run(kind, func(t *testing.T) {
			f := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, f)
			_, fresh := readWorkspaceFreshFixture(t, f)
			path := filepath.Join(f.parentPath(), "fresh.json")
			switch kind {
			case "checksum":
				fresh.Checksum = strings.Repeat("f", 64)
			case "owner":
				fresh.OwnerSHA256 = strings.Repeat("f", 64)
			case "generation":
				fresh.Data.Generation++
			case "filesystem":
				fresh.FilesystemUUID = strings.Repeat("ab", 16)
			case "parent":
				fresh.Parent = fresh.Data
			case "mode":
				fresh.InitialMode = unix.S_IFDIR | 0o755
			case "symlink":
				retained := filepath.Join(filepath.Dir(f.root), "retained-fresh")
				if err := os.Rename(path, retained); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(retained, path); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, filepath.Join(filepath.Dir(f.root), "retained-fresh")); err != nil {
					t.Fatal(err)
				}
			case "fifth-entry":
				if err := os.WriteFile(filepath.Join(f.parentPath(), "foreign"), []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "symlink" && kind != "hardlink" && kind != "fifth-entry" {
				if kind != "checksum" {
					fresh.Checksum = ""
					var err error
					fresh.Checksum, err = recordChecksum(fresh)
					if err != nil {
						t.Fatal(err)
					}
				}
				writeWorkspaceTestJSON(t, path, fresh)
			}
			before := workspaceRemoveTree(t, filepath.Dir(f.root))
			if got, err := f.store.Prepare(context.Background(), f.request); err == nil || got != (ownership.WorkspaceSourceAuthority{}) {
				t.Fatal("changed fresh was published", err)
			}
			if file, err := f.store.OpenSource(context.Background(), f.request, source); err == nil || file != nil {
				if file != nil {
					_ = file.Close()
				}
				t.Fatal("changed fresh was opened", err)
			}
			if _, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request, Expected: &source}); err == nil {
				t.Fatal("changed fresh was discovered as owned")
			}
			requireWorkspaceRemoveFailure(t, f, &source, workspaceRemoveAuthority(t, f, &source))
			if !reflect.DeepEqual(before, workspaceRemoveTree(t, filepath.Dir(f.root))) {
				t.Fatal("changed evidence caused mutation")
			}
		})
	}
}

// removeFreshWireField removes exactly one canonical top-level field without
// reordering the remaining bytes, making missing-zero tests independent of key order.
func removeFreshWireField(t *testing.T, raw []byte, key string, null bool) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fragment := append([]byte(`"`+key+`":`), fields[key]...)
	if null {
		return bytes.Replace(raw, fragment, []byte(`"`+key+`":null`), 1)
	}
	if key == "checksum" {
		fragment = append([]byte(","), fragment...)
	} else {
		fragment = append(fragment, ',')
	}
	if !bytes.Contains(raw, fragment) {
		t.Fatal("canonical field fragment missing", key)
	}
	return bytes.Replace(raw, fragment, nil, 1)
}

// TestWorkspaceFreshWireRequiresExplicitOriginalFacts retains legitimate zero
// generation and root IDs, while rejecting every absent or null canonical field.
func TestWorkspaceFreshWireRequiresExplicitOriginalFacts(t *testing.T) {
	want := freshRecord{SchemaVersion: 1, OwnerSHA256: strings.Repeat("1", 64), FilesystemUUID: strings.Repeat("12", 16), StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 11, Generation: 0}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 12, Generation: 0}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 13, Generation: 0}, InitialUID: 0, InitialGID: 0, InitialMode: unix.S_IFDIR | 0o700}
	var err error
	want.Checksum, err = recordChecksum(want)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got freshRecord
	if err := json.Unmarshal(raw, &got); err != nil || got != want {
		t.Fatalf("explicit zero facts lost: %+v %v", got, err)
	}
	for _, key := range []string{"schema_version", "owner_sha256", "filesystem_uuid", "storage_root", "parent", "data", "initial_uid", "initial_gid", "initial_mode", "checksum"} {
		for _, null := range []bool{false, true} {
			t.Run(key+map[bool]string{false: "-absent", true: "-null"}[null], func(t *testing.T) {
				var decoded freshRecord
				if err := json.Unmarshal(removeFreshWireField(t, raw, key, null), &decoded); err == nil {
					t.Fatal("incomplete fresh record decoded")
				}
			})
		}
	}
}

// legacyWorkspaceSourceFixture reproduces the previous owner1/source1 private
// format without any fresh member; it represents old published data, not migration.
func legacyWorkspaceSourceFixture(t *testing.T) (workspaceStoreFixture, ownership.WorkspaceSourceAuthority) {
	t.Helper()
	f := newWorkspaceRemoveFixture(t)
	source := prepareWorkspaceTestSource(t, f)
	owner, _ := readWorkspaceFreshFixture(t, f)
	owner.SchemaVersion, owner.Checksum = 1, ""
	var err error
	owner.Checksum, err = recordChecksum(owner)
	if err != nil {
		t.Fatal(err)
	}
	writeWorkspaceTestJSON(t, filepath.Join(f.parentPath(), "owner.json"), owner)
	if err := os.Remove(filepath.Join(f.parentPath(), "fresh.json")); err != nil {
		t.Fatal(err)
	}
	return f, source
}

// TestWorkspaceFreshLegacyPublishedWireRemainsUnchanged reopens historical
// source1, then uses delete1 with its original field order and no fresh vocabulary.
func TestWorkspaceFreshLegacyPublishedWireRemainsUnchanged(t *testing.T) {
	f, source := legacyWorkspaceSourceFixture(t)
	before := workspaceRemoveTree(t, f.root)
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	f.store = openWorkspaceRemoveStore(t, f.root)
	if got := prepareWorkspaceTestSource(t, f); got != source {
		t.Fatal("legacy source changed")
	}
	if err := f.store.Inspect(context.Background(), f.request, source); err != nil {
		t.Fatal(err)
	}
	if observed, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request, Expected: &source}); err != nil || observed.Presence != SourcePresent {
		t.Fatal("legacy published source was not recognized", err)
	}
	if !reflect.DeepEqual(before, workspaceRemoveTree(t, f.root)) {
		t.Fatal("legacy source was silently upgraded")
	}
	authority := workspaceRemoveAuthority(t, f, &source)
	proof := requireWorkspaceRemoved(t, f, &source, authority)
	raw := readWorkspaceTestFile(t, filepath.Join(f.root, deletionName(f.request)))
	var journal deleteRecord
	if err := json.Unmarshal(raw, &journal); err != nil || journal.SchemaVersion != 1 || journal.Fresh != nil || bytes.Contains(raw, []byte(`"fresh"`)) {
		t.Fatal("legacy delete wire gained fresh fields", err)
	}
	oldWire := struct {
		SchemaVersion  uint32                               `json:"schema_version"`
		Request        Request                              `json:"request"`
		Authority      ownership.WorkspaceDeleteAuthority   `json:"authority"`
		FilesystemUUID string                               `json:"filesystem_uuid"`
		StorageRoot    ownership.WorkspaceDirectoryIdentity `json:"storage_root"`
		Parent         *ownerRecord                         `json:"parent,omitempty"`
		Source         *ownership.WorkspaceSourceAuthority  `json:"source,omitempty"`
		PartialData    *partialDataRecord                   `json:"partial_data,omitempty"`
		Checksum       string                               `json:"checksum"`
	}{journal.SchemaVersion, journal.Request, journal.Authority, journal.FilesystemUUID, journal.StorageRoot, journal.Parent, journal.Source, journal.PartialData, journal.Checksum}
	oldRaw, err := json.Marshal(oldWire)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), oldRaw) {
		t.Fatal("historical declaration-order wire changed", err)
	}
	if got := requireWorkspaceRemoved(t, f, &source, authority); got != proof || !bytes.Equal(raw, readWorkspaceTestFile(t, filepath.Join(f.root, deletionName(f.request)))) {
		t.Fatal("legacy deletion replay rewrote authority")
	}
	for _, value := range []string{"null", "{}"} {
		altered := bytes.Replace(oldRaw, []byte(`"schema_version":1,`), []byte(`"schema_version":1,"fresh":`+value+`,`), 1)
		var decoded deleteRecord
		if err := json.Unmarshal(altered, &decoded); err == nil {
			t.Fatal("legacy schema accepted new fresh vocabulary", value)
		}
	}
}

// TestWorkspaceFreshLegacyOwnerOnlyCanCancelWithoutMigration keeps an old
// owner-only create observable and cancellable, but never creates new legacy data.
func TestWorkspaceFreshLegacyOwnerOnlyCanCancelWithoutMigration(t *testing.T) {
	f, _ := legacyWorkspaceSourceFixture(t)
	for _, name := range []string{"source.json", "data"} {
		if err := os.Remove(filepath.Join(f.parentPath(), name)); err != nil {
			t.Fatal(err)
		}
	}
	before := workspaceRemoveTree(t, f.root)
	if got, err := f.store.Prepare(context.Background(), f.request); !errors.Is(err, ErrUnknown) || got != (ownership.WorkspaceSourceAuthority{}) {
		t.Fatal("legacy owner was silently migrated", err)
	}
	if observed, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request}); err != nil || observed.Presence != SourceOwnedPartial {
		t.Fatal("legacy owner-only observation failed", err)
	}
	if !reflect.DeepEqual(before, workspaceRemoveTree(t, f.root)) {
		t.Fatal("legacy owner-only read created data or fresh")
	}
	requireWorkspaceRemoved(t, f, nil, workspaceRemoveAuthority(t, f, nil))
}

// TestWorkspaceFreshUnpublishedOriginalCannotBeReplaced preserves a valid fresh
// record when its original empty data is missing or replaced before publication.
func TestWorkspaceFreshUnpublishedOriginalCannotBeReplaced(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(map[bool]string{false: "absent", true: "replacement"}[replacement], func(t *testing.T) {
			f := newWorkspaceRemoveFixture(t)
			prepareWorkspaceTestSource(t, f)
			if err := os.Remove(filepath.Join(f.parentPath(), "source.json")); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(f.parentPath(), "data")
			if err := os.Rename(path, filepath.Join(filepath.Dir(f.root), "retained-original-data")); err != nil {
				t.Fatal(err)
			}
			if replacement {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			before := workspaceRemoveTree(t, filepath.Dir(f.root))
			if got, err := f.store.Prepare(context.Background(), f.request); !errors.Is(err, ErrUnknown) || got != (ownership.WorkspaceSourceAuthority{}) {
				t.Fatal("fresh original was replaced", err)
			}
			if _, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request}); !errors.Is(err, ErrUnknown) {
				t.Fatal("missing/replaced original discovered", err)
			}
			requireWorkspaceRemoveFailure(t, f, nil, workspaceRemoveAuthority(t, f, nil))
			if !reflect.DeepEqual(before, workspaceRemoveTree(t, filepath.Dir(f.root))) {
				t.Fatal("original or replacement data was changed")
			}
		})
	}
}

// TestWorkspaceFreshDeleteRequiresOriginalCrossLinks refuses damaged retained
// fresh authority even when an outer journal checksum has been recomputed.
func TestWorkspaceFreshDeleteRequiresOriginalCrossLinks(t *testing.T) {
	for _, kind := range []string{"missing", "wrong-generation", "wrong-owner", "legacy-parent", "null"} {
		t.Run(kind, func(t *testing.T) {
			f := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, f)
			authority := workspaceRemoveAuthority(t, f, &source)
			f.store.syncFile = func(file *os.File) error {
				if file.Name() == deletionName(f.request) {
					return unix.EIO
				}
				return file.Sync()
			}
			requireWorkspaceRemoveFailure(t, f, &source, authority)
			path := filepath.Join(f.root, deletionName(f.request))
			var record deleteRecord
			if err := json.Unmarshal(readWorkspaceTestFile(t, path), &record); err != nil || record.Fresh == nil || record.SchemaVersion != 2 {
				t.Fatal("original fresh was not retained", err)
			}
			switch kind {
			case "missing":
				record.Fresh = nil
			case "wrong-generation":
				record.Fresh.Data.Generation++
			case "wrong-owner":
				record.Fresh.OwnerSHA256 = strings.Repeat("f", 64)
			case "legacy-parent":
				record.Parent.SchemaVersion = 1
				record.Parent.Checksum = ""
				record.Parent.Checksum, _ = recordChecksum(*record.Parent)
			}
			if record.Fresh != nil {
				record.Fresh.Checksum = ""
				record.Fresh.Checksum, _ = recordChecksum(*record.Fresh)
			}
			record.Checksum = ""
			record.Checksum, _ = recordChecksum(record)
			writeWorkspaceTestJSON(t, path, record)
			if kind == "null" {
				raw := readWorkspaceTestFile(t, path)
				freshRaw, err := json.Marshal(record.Fresh)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, bytes.Replace(raw, freshRaw, []byte("null"), 1), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f.store.syncFile = func(file *os.File) error { return file.Sync() }
			before := workspaceRemoveTree(t, f.root)
			requireWorkspaceRemoveFailure(t, f, &source, authority)
			if _, err := discoverWorkspaceWithoutEffects(t, f, SourceDiscoveryRequest{Request: f.request, Expected: &source, Cleanup: &authority}); err == nil {
				t.Fatal("damaged delete graph was accepted")
			}
			if !reflect.DeepEqual(before, workspaceRemoveTree(t, f.root)) {
				t.Fatal("damaged delete graph changed data")
			}
		})
	}
}

// TestWorkspaceFreshLayoutRejectsBeyondAllowedPrefix constructs the observed
// allowed prefix independently, so the old fixed four-entry sampler would miss
// the fifth name deterministically regardless of filesystem directory ordering.
func TestWorkspaceFreshLayoutRejectsBeyondAllowedPrefix(t *testing.T) {
	path := t.TempDir()
	for _, name := range []string{"one", "two", "three", "four", "five"} {
		if err := os.WriteFile(filepath.Join(path, name), []byte("retain"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	observed, err := file.Readdirnames(5)
	if err != nil || len(observed) != 5 {
		t.Fatal("fixture did not contain five names", err)
	}
	if err := requireLayout(file, observed[:4]...); err == nil {
		t.Fatal("fifth undeclared entry was hidden by allowed prefix")
	}
	if err := requireLayout(file, observed...); err != nil {
		t.Fatal("complete vocabulary was rejected", err)
	}
}
