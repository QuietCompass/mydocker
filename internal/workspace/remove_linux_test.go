//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
)

// workspaceRemoveDirectoryIdentity retains the store fixture's real inode
// facts and reads the actual mount ID needed by the production no-follow walk.
func workspaceRemoveDirectoryIdentity(file *os.File) (directoryIdentity, error) {
	identity, err := workspaceTestDirectoryIdentity(file)
	if err != nil {
		return identity, err
	}
	var stat unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &stat); err != nil {
		return identity, err
	}
	if stat.Mask&unix.STATX_MNT_ID == 0 || stat.Mnt_id == 0 {
		return identity, errors.New("ordinary removal fixture requires statx mount identity")
	}
	identity.MountID = stat.Mnt_id
	return identity, nil
}

// openWorkspaceRemoveStore uses real directory fsync and statx without ext4
// ioctls; every descriptor remains owned by this temporary fixture.
func openWorkspaceRemoveStore(t *testing.T, root string) *FileStore {
	t.Helper()
	store, err := newFileStore(root, workspaceRemoveDirectoryIdentity, func(file *os.File) error { return file.Sync() })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close removal fixture: %v", err)
		}
	})
	return store
}

// newWorkspaceRemoveFixture reuses the non-root storage fixture and replaces
// only its injected identity reader before any Workspace data is prepared.
func newWorkspaceRemoveFixture(t *testing.T) workspaceStoreFixture {
	t.Helper()
	fixture := newWorkspaceStoreFixture(t)
	if err := fixture.store.Close(); err != nil {
		t.Fatal(err)
	}
	fixture.store = openWorkspaceRemoveStore(t, fixture.root)
	return fixture
}

// workspaceRemoveAuthority models a durable lease-free coordinator fence;
// nil source is reserved for canceling unconfirmed creation in these fixtures.
func workspaceRemoveAuthority(t *testing.T, fixture workspaceStoreFixture, source *ownership.WorkspaceSourceAuthority) ownership.WorkspaceDeleteAuthority {
	t.Helper()
	authority := ownership.WorkspaceDeleteAuthority{WorkspaceID: fixture.request.WorkspaceID, Owner: fixture.request.Owner,
		DeleteOperationID: "workspace-delete-fixture", StateRevision: 3}
	if source != nil {
		var err error
		authority.SourceSHA256, err = source.EvidenceDigest()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := authority.Validate(); err != nil {
		t.Fatal(err)
	}
	return authority
}

// requireWorkspaceRemoveFailure forbids usable absence proof on every error,
// including failures after some authorized unlink operations already occurred.
func requireWorkspaceRemoveFailure(t *testing.T, fixture workspaceStoreFixture, source *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) error {
	t.Helper()
	proof, err := fixture.store.Remove(context.Background(), fixture.request, source, authority)
	if err == nil || proof != (ownership.WorkspaceSourceAbsenceProof{}) {
		t.Fatalf("failed cleanup returned proof: %+v, %v", proof, err)
	}
	return err
}

// requireWorkspaceRemoved verifies both exact proof authority and fresh
// pathname absence while requiring the outside tombstone to remain readable.
func requireWorkspaceRemoved(t *testing.T, fixture workspaceStoreFixture, source *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) ownership.WorkspaceSourceAbsenceProof {
	t.Helper()
	proof, err := fixture.store.Remove(context.Background(), fixture.request, source, authority)
	if err != nil || proof.Authority != authority {
		t.Fatalf("remove proof: %+v, %v", proof, err)
	}
	if err := proof.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(fixture.parentPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned parent remains: %v", err)
	}
	if len(readWorkspaceTestFile(t, filepath.Join(fixture.root, deletionName(fixture.request)))) == 0 {
		t.Fatal("successful cleanup lost its outside journal")
	}
	return proof
}

// workspaceRemoveTree captures names, modes, inodes and original bytes without
// following symlinks, allowing invalid-authority tests to prove no mutation.
func workspaceRemoveTree(t *testing.T, root string) map[string]string {
	t.Helper()
	result := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			return err
		}
		content := ""
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			content = string(data)
		} else if info.Mode()&os.ModeSymlink != 0 {
			content, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		result[relative] = fmt.Sprintf("%d:%d:%d:%d:%d:%s", stat.Ino, stat.Mode, stat.Uid, stat.Gid, stat.Nlink, content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// TestWorkspaceRemoveReplayRetainsTombstone deletes a multibatch tree while
// preserving symlink targets, unrelated storage and exact replay evidence.
func TestWorkspaceRemoveReplayRetainsTombstone(t *testing.T) {
	fixture := newWorkspaceRemoveFixture(t)
	source := prepareWorkspaceTestSource(t, fixture)
	authority := workspaceRemoveAuthority(t, fixture, &source)
	data := filepath.Join(fixture.parentPath(), "data")
	nested := filepath.Join(data, "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 300; index++ {
		if err := os.WriteFile(filepath.Join(nested, fmt.Sprintf("file-%03d", index)), []byte{byte(index), 0, 255}, 0600); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(filepath.Dir(fixture.root), "external")
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("outside bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(data, "directory-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "keep"), filepath.Join(data, "file-link")); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(fixture.root, "unrelated")
	if err := os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreign, "keep"), []byte("other owner bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	outsideBefore, foreignBefore := workspaceRemoveTree(t, outside), workspaceRemoveTree(t, foreign)
	proof := requireWorkspaceRemoved(t, fixture, &source, authority)
	journalPath := filepath.Join(fixture.root, deletionName(fixture.request))
	journal := readWorkspaceTestFile(t, journalPath)
	for _, reopen := range []bool{false, true} {
		if reopen {
			if err := fixture.store.Close(); err != nil {
				t.Fatal(err)
			}
			fixture.store = openWorkspaceRemoveStore(t, fixture.root)
		}
		if next := requireWorkspaceRemoved(t, fixture, &source, authority); next != proof {
			t.Fatal("same-fence replay changed absence proof")
		}
		if _, err := fixture.store.Prepare(context.Background(), fixture.request); !errors.Is(err, ErrConflict) {
			t.Fatalf("deleted owner was resurrected: %v", err)
		}
		if !bytes.Equal(journal, readWorkspaceTestFile(t, journalPath)) {
			t.Fatal("replay changed immutable outside tombstone")
		}
	}
	if !reflect.DeepEqual(outsideBefore, workspaceRemoveTree(t, outside)) || !reflect.DeepEqual(foreignBefore, workspaceRemoveTree(t, foreign)) {
		t.Fatal("removal followed symlink or changed unrelated storage")
	}
}

// TestWorkspaceRemoveRejectsInvalidAuthority requires validation before any
// journal, data or control mutation for wrong source and incomplete fences.
func TestWorkspaceRemoveRejectsInvalidAuthority(t *testing.T) {
	for _, mode := range []string{"workspace", "owner", "source", "digest", "operation", "revision", "nil-source"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			authority := workspaceRemoveAuthority(t, fixture, &source)
			expected := &source
			switch mode {
			case "workspace":
				authority.WorkspaceID = "workspace-other"
			case "owner":
				authority.Owner.Token = strings.Repeat("f", 64)
			case "source":
				source.Data.Generation++
			case "digest":
				authority.SourceSHA256 = strings.Repeat("f", 64)
			case "operation":
				authority.DeleteOperationID = ""
			case "revision":
				authority.StateRevision = 0
			case "nil-source":
				expected = nil
			}
			before := workspaceRemoveTree(t, fixture.root)
			requireWorkspaceRemoveFailure(t, fixture, expected, authority)
			if !reflect.DeepEqual(before, workspaceRemoveTree(t, fixture.root)) {
				t.Fatal("invalid authority mutated storage")
			}
		})
	}
}

// TestWorkspaceRemoveRejectsChangedJournalFence retains live data when a
// different valid delete operation or revision tries to reuse the first journal.
func TestWorkspaceRemoveRejectsChangedJournalFence(t *testing.T) {
	fixture := newWorkspaceRemoveFixture(t)
	source := prepareWorkspaceTestSource(t, fixture)
	authority := workspaceRemoveAuthority(t, fixture, &source)
	journalName := deletionName(fixture.request)
	fixture.store.syncFile = func(file *os.File) error {
		if file.Name() == journalName {
			return errors.New("injected initial journal sync uncertainty")
		}
		return file.Sync()
	}
	requireWorkspaceRemoveFailure(t, fixture, &source, authority)
	fixture.store.syncFile = func(file *os.File) error { return file.Sync() }
	before := workspaceRemoveTree(t, fixture.root)
	for _, mode := range []string{"operation", "revision"} {
		t.Run(mode, func(t *testing.T) {
			changed := authority
			if mode == "operation" {
				changed.DeleteOperationID = "workspace-delete-other"
			} else {
				changed.StateRevision++
			}
			requireWorkspaceRemoveFailure(t, fixture, &source, changed)
			if !reflect.DeepEqual(before, workspaceRemoveTree(t, fixture.root)) {
				t.Fatal("changed durable fence modified existing journal or source")
			}
		})
	}
	requireWorkspaceRemoved(t, fixture, &source, authority)
}

// TestWorkspaceRemoveResumesUnlinkSyncFailures exercises the outside journal
// after data, each control record and the parent itself have already disappeared.
func TestWorkspaceRemoveResumesUnlinkSyncFailures(t *testing.T) {
	for _, stage := range []string{"data", "source-control", "fresh-control", "owner-control", "parent"} {
		t.Run(stage, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			authority := workspaceRemoveAuthority(t, fixture, &source)
			failed := false
			fixture.store.syncFile = func(file *os.File) error {
				_, parentErr := os.Lstat(fixture.parentPath())
				_, dataErr := os.Lstat(filepath.Join(fixture.parentPath(), "data"))
				_, sourceErr := os.Lstat(filepath.Join(fixture.parentPath(), "source.json"))
				_, ownerErr := os.Lstat(filepath.Join(fixture.parentPath(), "owner.json"))
				_, freshErr := os.Lstat(filepath.Join(fixture.parentPath(), "fresh.json"))
				parentSync := file.Name() == parentName(fixture.request)
				match := stage == "data" && parentSync && errors.Is(dataErr, os.ErrNotExist) && sourceErr == nil ||
					stage == "source-control" && parentSync && errors.Is(sourceErr, os.ErrNotExist) && ownerErr == nil ||
					stage == "fresh-control" && parentSync && errors.Is(freshErr, os.ErrNotExist) && ownerErr == nil ||
					stage == "owner-control" && parentSync && parentErr == nil && errors.Is(ownerErr, os.ErrNotExist) ||
					stage == "parent" && file.Name() == fixture.root && errors.Is(parentErr, os.ErrNotExist)
				if !failed && match {
					failed = true
					return errors.New("injected post-unlink sync failure")
				}
				return file.Sync()
			}
			requireWorkspaceRemoveFailure(t, fixture, &source, authority)
			if !failed {
				t.Fatal("intended post-unlink failure was not reached")
			}
			journalPath := filepath.Join(fixture.root, deletionName(fixture.request))
			journal := readWorkspaceTestFile(t, journalPath)
			if err := fixture.store.Close(); err != nil {
				t.Fatal(err)
			}
			fixture.store = openWorkspaceRemoveStore(t, fixture.root)
			requireWorkspaceRemoved(t, fixture, &source, authority)
			if !bytes.Equal(journal, readWorkspaceTestFile(t, journalPath)) {
				t.Fatal("recovery replaced its original deletion authority")
			}
		})
	}
}

// TestWorkspaceRemoveCancelsUnconfirmedCreation handles original fresh or
// owner-only creation, refusing empty data without an actual fresh record.
func TestWorkspaceRemoveCancelsUnconfirmedCreation(t *testing.T) {
	for _, stage := range []string{"none", "owner-only", "unrecorded-data", "fresh-data", "prepared"} {
		t.Run(stage, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			if stage == "prepared" {
				prepareWorkspaceTestSource(t, fixture)
			} else if stage != "none" {
				target := "owner.json"
				if stage == "unrecorded-data" {
					target = "data"
				} else if stage == "fresh-data" {
					target = "fresh.json"
				}
				fixture.store.syncFile = func(file *os.File) error {
					if file.Name() == target {
						return errors.New("injected unfinished creation")
					}
					return file.Sync()
				}
				if _, err := fixture.store.Prepare(context.Background(), fixture.request); err == nil {
					t.Fatal("unfinished creation was accepted")
				}
				fixture.store.syncFile = func(file *os.File) error { return file.Sync() }
			}
			authority := workspaceRemoveAuthority(t, fixture, nil)
			if stage == "unrecorded-data" {
				before := workspaceRemoveTree(t, fixture.root)
				if err := requireWorkspaceRemoveFailure(t, fixture, nil, authority); !errors.Is(err, ErrUnknown) {
					t.Fatal("unrecorded data did not remain Unknown", err)
				}
				if !reflect.DeepEqual(before, workspaceRemoveTree(t, fixture.root)) {
					t.Fatal("unrecorded data was removed or journaled")
				}
				return
			}
			proof := requireWorkspaceRemoved(t, fixture, nil, authority)
			var record deleteRecord
			if err := json.Unmarshal(readWorkspaceTestFile(t, filepath.Join(fixture.root, deletionName(fixture.request))), &record); err != nil {
				t.Fatal(err)
			}
			if (record.Parent == nil) != (stage == "none") || (record.Source != nil) != (stage == "prepared") ||
				(record.PartialData != nil) != (stage == "fresh-data") ||
				(record.Fresh != nil) != (stage == "fresh-data" || stage == "prepared") {
				t.Fatalf("cancellation invented or lost prior authority: %+v", record)
			}
			if next := requireWorkspaceRemoved(t, fixture, nil, authority); next != proof {
				t.Fatal("cancellation replay changed proof")
			}
			if _, err := fixture.store.Prepare(context.Background(), fixture.request); !errors.Is(err, ErrConflict) {
				t.Fatalf("canceled owner resurrected: %v", err)
			}
		})
	}
}

// TestWorkspaceRemoveUnknownStoragePreservesBytes rejects missing or corrupt
// authority and foreign source/parent/data before writing a deletion journal.
func TestWorkspaceRemoveUnknownStoragePreservesBytes(t *testing.T) {
	for _, mode := range []string{"missing-owner", "owner-partial", "source-partial", "foreign-source", "foreign-parent", "foreign-data", "unknown-entry", "nonempty-partial"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			expected := &source
			parent := fixture.parentPath()
			switch mode {
			case "missing-owner":
				if err := os.Remove(filepath.Join(parent, "owner.json")); err != nil {
					t.Fatal(err)
				}
			case "owner-partial", "source-partial":
				name := "owner.json"
				if mode == "source-partial" {
					name = "source.json"
				}
				if err := os.WriteFile(filepath.Join(parent, name), []byte(`{"schema_version":`), 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign-source":
				record := preparedRecord{SchemaVersion: 1, Source: source}
				record.Source.Data.Generation++
				var err error
				record.Checksum, err = recordChecksum(record)
				if err != nil {
					t.Fatal(err)
				}
				writeWorkspaceTestJSON(t, filepath.Join(parent, "source.json"), record)
			case "foreign-parent", "foreign-data":
				path := parent
				var ownerBytes, sourceBytes []byte
				if mode == "foreign-parent" {
					ownerBytes = readWorkspaceTestFile(t, filepath.Join(parent, "owner.json"))
					sourceBytes = readWorkspaceTestFile(t, filepath.Join(parent, "source.json"))
				}
				if mode == "foreign-data" {
					path = filepath.Join(parent, "data")
				}
				retained := filepath.Join(filepath.Dir(fixture.root), "retained-foreign")
				if err := os.Rename(path, retained); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if mode == "foreign-parent" {
					if err := os.WriteFile(filepath.Join(parent, "owner.json"), ownerBytes, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(parent, "source.json"), sourceBytes, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(filepath.Join(retained, "data"), filepath.Join(parent, "data")); err != nil {
						t.Fatal(err)
					}
				}
			case "unknown-entry":
				if err := os.WriteFile(filepath.Join(parent, "foreign-control"), []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			case "nonempty-partial":
				expected = nil
				if err := os.Remove(filepath.Join(parent, "source.json")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(parent, "data", "keep"), []byte("unknown partial bytes"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			authority := workspaceRemoveAuthority(t, fixture, expected)
			before := workspaceRemoveTree(t, filepath.Dir(fixture.root))
			requireWorkspaceRemoveFailure(t, fixture, expected, authority)
			if !reflect.DeepEqual(before, workspaceRemoveTree(t, filepath.Dir(fixture.root))) {
				t.Fatal("unknown storage was mutated or journaled as owned")
			}
		})
	}
}

// TestWorkspaceRemoveRejectsNestedMountIdentity simulates an undeclared child
// mount through identity readback without creating any real mount or namespace.
func TestWorkspaceRemoveRejectsNestedMountIdentity(t *testing.T) {
	fixture := newWorkspaceRemoveFixture(t)
	source := prepareWorkspaceTestSource(t, fixture)
	nested := filepath.Join(fixture.parentPath(), "data", "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "keep"), []byte("foreign mount bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	before := workspaceRemoveTree(t, nested)
	observed := false
	fixture.store.readIdentity = func(file *os.File) (directoryIdentity, error) {
		identity, err := workspaceRemoveDirectoryIdentity(file)
		if err == nil && file.Name() == "nested" {
			observed = true
			identity.MountID++
		}
		return identity, err
	}
	requireWorkspaceRemoveFailure(t, fixture, &source, workspaceRemoveAuthority(t, fixture, &source))
	if !observed || !reflect.DeepEqual(before, workspaceRemoveTree(t, nested)) {
		t.Fatal("nested foreign mount was not rejected before changing its contents")
	}
}

// TestWorkspaceRemoveFinalProofFencesRootAndJournal permits no absence proof
// after a final-sync replacement of the root or a validly rechecksummed journal.
func TestWorkspaceRemoveFinalProofFencesRootAndJournal(t *testing.T) {
	for _, mode := range []string{"root", "journal"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newWorkspaceRemoveFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			authority := workspaceRemoveAuthority(t, fixture, &source)
			changed := false
			fixture.store.syncFile = func(file *os.File) error {
				_, parentErr := os.Lstat(fixture.parentPath())
				if !changed && file.Name() == fixture.root && errors.Is(parentErr, os.ErrNotExist) {
					changed = true
					if mode == "root" {
						if err := os.Rename(fixture.root, filepath.Join(filepath.Dir(fixture.root), "retired-root")); err != nil {
							return err
						}
						if err := os.Mkdir(fixture.root, 0700); err != nil {
							return err
						}
					} else {
						path := filepath.Join(fixture.root, deletionName(fixture.request))
						var record deleteRecord
						if err := json.Unmarshal(readWorkspaceTestFile(t, path), &record); err != nil {
							return err
						}
						record.Source.Data.Generation++
						record.Checksum = ""
						var err error
						record.Checksum, err = recordChecksum(record)
						if err != nil {
							return err
						}
						writeWorkspaceTestJSON(t, path, record)
					}
				}
				return file.Sync()
			}
			requireWorkspaceRemoveFailure(t, fixture, &source, authority)
			if !changed {
				t.Fatal("final proof replacement was not injected")
			}
		})
	}
}

// TestWorkspacePartialDataRequiresExplicitObservations preserves legitimate
// zero UID/GID/generation JSON facts without creating root-owned host objects.
func TestWorkspacePartialDataRequiresExplicitObservations(t *testing.T) {
	wanted := partialDataRecord{Identity: ownership.WorkspaceDirectoryIdentity{Inode: 71, Generation: 0}, UID: 0, GID: 0, Mode: unix.S_IFDIR | 0700}
	payload, err := json.Marshal(wanted)
	if err != nil {
		t.Fatal(err)
	}
	var decoded partialDataRecord
	if err := json.Unmarshal(payload, &decoded); err != nil || decoded != wanted {
		t.Fatalf("explicit root-owned partial facts lost: %+v, %v", decoded, err)
	}
	for _, key := range []string{"identity", "uid", "gid", "mode"} {
		for _, change := range []string{"missing", "null"} {
			t.Run(key+"-"+change, func(t *testing.T) {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(payload, &fields); err != nil {
					t.Fatal(err)
				}
				if change == "missing" {
					delete(fields, key)
				} else {
					fields[key] = json.RawMessage("null")
				}
				changed, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				var value partialDataRecord
				if err := json.Unmarshal(changed, &value); err == nil {
					t.Fatal("missing observation was filled from a Go zero value")
				}
			})
		}
	}
	for _, raw := range []string{
		`null`,
		strings.Replace(string(payload), `"generation":0`, `"generation":null`, 1),
		strings.Replace(string(payload), `,"generation":0`, ``, 1),
		strings.Replace(string(payload), `"uid":0`, `"uid":0,"uid":0`, 1),
		strings.Replace(string(payload), `"uid":0`, `"UID":0`, 1),
		strings.TrimSuffix(string(payload), "}") + `,"extra":0}`,
	} {
		var value partialDataRecord
		if err := json.Unmarshal([]byte(raw), &value); err == nil {
			t.Fatalf("ambiguous raw partial authority accepted: %s", raw)
		}
	}
}

// TestWorkspaceRemoveUnjournaledParentRemainsUnknown represents the crash
// window after mkdir but before durable owner authority; a path is not ownership.
func TestWorkspaceRemoveUnjournaledParentRemainsUnknown(t *testing.T) {
	fixture := newWorkspaceRemoveFixture(t)
	if err := os.Mkdir(fixture.parentPath(), 0700); err != nil {
		t.Fatal(err)
	}
	before := workspaceRemoveTree(t, fixture.root)
	if err := requireWorkspaceRemoveFailure(t, fixture, nil, workspaceRemoveAuthority(t, fixture, nil)); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unowned parent was not classified unknown: %v", err)
	}
	if _, err := fixture.store.Prepare(context.Background(), fixture.request); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unowned parent was adopted by Prepare: %v", err)
	}
	if !reflect.DeepEqual(before, workspaceRemoveTree(t, fixture.root)) {
		t.Fatal("unknown mkdir window acquired authority or lost its directory")
	}
}

// TestWorkspaceRemoveDepthBoundDoesNotClaimRetryProgress retains an over-depth
// single branch and the same journal across repeated calls and a store reopen.
func TestWorkspaceRemoveDepthBoundDoesNotClaimRetryProgress(t *testing.T) {
	fixture := newWorkspaceRemoveFixture(t)
	source := prepareWorkspaceTestSource(t, fixture)
	authority := workspaceRemoveAuthority(t, fixture, &source)
	dataPath := filepath.Join(fixture.parentPath(), "data")
	leaf := dataPath
	for depth := 0; depth < 257; depth++ {
		leaf = filepath.Join(leaf, "d")
		if err := os.Mkdir(leaf, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(leaf, "keep"), []byte("over-depth retained bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	before := workspaceRemoveTree(t, dataPath)
	var journal []byte
	for attempt := 0; attempt < 3; attempt++ {
		if attempt == 2 {
			if err := fixture.store.Close(); err != nil {
				t.Fatal(err)
			}
			fixture.store = openWorkspaceRemoveStore(t, fixture.root)
		}
		err := requireWorkspaceRemoveFailure(t, fixture, &source, authority)
		if !strings.Contains(err.Error(), "directory-depth bound") {
			t.Fatalf("fixture did not reach the intended depth guard: %v", err)
		}
		if !reflect.DeepEqual(before, workspaceRemoveTree(t, dataPath)) {
			t.Fatal("depth-limited retry changed the retained branch")
		}
		current := readWorkspaceTestFile(t, filepath.Join(fixture.root, deletionName(fixture.request)))
		if attempt == 0 {
			journal = current
		} else if !bytes.Equal(journal, current) {
			t.Fatal("depth-limited retry replaced its original journal")
		}
	}
}
