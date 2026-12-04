//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// workspaceStoreFixture owns ordinary temporary files and uses the current
// non-root identity; its synthetic filesystem facts never invoke ext4 ioctls.
type workspaceStoreFixture struct {
	root    string
	store   *FileStore
	request Request
}

// workspaceTestDirectoryIdentity retains real inode, ownership and mode facts
// while replacing only ext4-specific identity unavailable on arbitrary tempfs.
func workspaceTestDirectoryIdentity(file *os.File) (directoryIdentity, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return directoryIdentity{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Nlink == 0 {
		return directoryIdentity{}, errors.New("fixture descriptor is not a linked directory")
	}
	return directoryIdentity{
		FilesystemUUID: strings.Repeat("12", 16),
		Stable:         ownership.WorkspaceDirectoryIdentity{Inode: stat.Ino, Generation: 7},
		Device:         uint64(stat.Dev), MountID: 31,
		UID: stat.Uid, GID: stat.Gid, Mode: uint32(stat.Mode),
	}, nil
}

// openWorkspaceTestStore supplies real fsync and arranges idempotent cleanup
// for each independent store opened during replay or close tests.
func openWorkspaceTestStore(t *testing.T, root string) *FileStore {
	t.Helper()
	store, err := newFileStore(root, workspaceTestDirectoryIdentity, func(file *os.File) error { return file.Sync() })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close fixture store: %v", err)
		}
	})
	return store
}

// newWorkspaceStoreFixture creates only private ordinary directories and an
// independent Workspace owner; it never chowns to a different user or group.
func newWorkspaceStoreFixture(t *testing.T) workspaceStoreFixture {
	t.Helper()
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Skip("ordinary Workspace storage fixture requires non-root UID and GID")
	}
	root := filepath.Join(t.TempDir(), "storage")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := ownership.NewOwnerKey("workspace-create-fixture", operation.Target{Kind: operation.TargetWorkspace, ID: "workspace-fixture"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{WorkspaceID: "workspace-fixture", Owner: owner,
		Spec: domain.WorkspaceSpec{SandboxID: "sandbox-fixture", UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}}
	request.Fingerprint, err = sourceCreateFingerprint(request.WorkspaceID, request.Spec)
	if err != nil {
		t.Fatal(err)
	}
	return workspaceStoreFixture{root: root, store: openWorkspaceTestStore(t, root), request: request}
}

// parentPath returns the fixture's verified owner-token directory without
// exposing that implementation path as a public Workspace input.
func (fixture workspaceStoreFixture) parentPath() string {
	return filepath.Join(fixture.root, parentName(fixture.request))
}

// prepareWorkspaceTestSource obtains a successful source and checks its full
// public authority shape before a test injects failures or mutations.
func prepareWorkspaceTestSource(t *testing.T, fixture workspaceStoreFixture) ownership.WorkspaceSourceAuthority {
	t.Helper()
	source, err := fixture.store.Prepare(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Validate(); err != nil {
		t.Fatal(err)
	}
	return source
}

// readWorkspaceTestFile captures fixture bytes so rejection cannot silently
// repair, truncate or replace corrupt metadata or user data.
func readWorkspaceTestFile(t *testing.T, path string) []byte {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// writeWorkspaceTestJSON writes an explicitly prepared mutation, preserving
// the private metadata mode rather than hiding failure behind permissions.
func writeWorkspaceTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(payload, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

// TestWorkspaceStorePrepareReplayAndReopen verifies stable source identity and
// exact retained metadata across replay and a fresh store descriptor.
func TestWorkspaceStorePrepareReplayAndReopen(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	source := prepareWorkspaceTestSource(t, fixture)
	ownerBytes := readWorkspaceTestFile(t, filepath.Join(fixture.parentPath(), "owner.json"))
	sourceBytes := readWorkspaceTestFile(t, filepath.Join(fixture.parentPath(), "source.json"))
	for _, reopen := range []bool{false, true} {
		if reopen {
			if err := fixture.store.Close(); err != nil {
				t.Fatal(err)
			}
			fixture.store = openWorkspaceTestStore(t, fixture.root)
		}
		if got := prepareWorkspaceTestSource(t, fixture); got != source {
			t.Fatalf("replay changed source: %+v != %+v", got, source)
		}
		if err := fixture.store.Inspect(context.Background(), fixture.request, source); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ownerBytes, readWorkspaceTestFile(t, filepath.Join(fixture.parentPath(), "owner.json"))) ||
			!bytes.Equal(sourceBytes, readWorkspaceTestFile(t, filepath.Join(fixture.parentPath(), "source.json"))) {
			t.Fatal("replay changed immutable metadata bytes")
		}
	}
}

// TestWorkspaceStoreMutableDataPreservesSource permits content and directory
// chmod changes while keeping the same source authority and named data inode.
func TestWorkspaceStoreMutableDataPreservesSource(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	source := prepareWorkspaceTestSource(t, fixture)
	dataPath := filepath.Join(fixture.parentPath(), "data")
	if err := os.Mkdir(filepath.Join(dataPath, "project"), 0700); err != nil {
		t.Fatal(err)
	}
	payload := []byte{0, 255, '\n', 128}
	if err := os.WriteFile(filepath.Join(dataPath, "project", "changed"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("project/changed", filepath.Join(dataPath, "user-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataPath, 0750); err != nil {
		t.Fatal(err)
	}
	if got := prepareWorkspaceTestSource(t, fixture); got != source {
		t.Fatal("mutable data changed source authority")
	}
	data, err := fixture.store.OpenSource(context.Background(), fixture.request, source)
	if err != nil {
		t.Fatal(err)
	}
	identity, readErr := workspaceTestDirectoryIdentity(data)
	if err := errors.Join(readErr, data.Close()); err != nil {
		t.Fatal(err)
	}
	if identity.Stable != source.Data || identity.Mode != unix.S_IFDIR|0750 ||
		!bytes.Equal(payload, readWorkspaceTestFile(t, filepath.Join(dataPath, "project", "changed"))) {
		t.Fatal("replay changed data inode, permissions or bytes")
	}
}

// TestWorkspaceStoreRejectsUnsafeControl preserves corrupt, symlinked or
// undeclared artifacts instead of repairing them into a successful source.
func TestWorkspaceStoreRejectsUnsafeControl(t *testing.T) {
	for _, mode := range []string{"owner-partial", "source-partial", "source-checksum", "owner-symlink", "source-symlink", "source-hardlink", "unknown-entry"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newWorkspaceStoreFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			name := "source.json"
			if strings.HasPrefix(mode, "owner-") {
				name = "owner.json"
			}
			path := filepath.Join(fixture.parentPath(), name)
			switch mode {
			case "owner-partial", "source-partial":
				if err := os.WriteFile(path, []byte(`{"schema_version":`), 0600); err != nil {
					t.Fatal(err)
				}
			case "source-checksum":
				var record preparedRecord
				if err := json.Unmarshal(readWorkspaceTestFile(t, path), &record); err != nil {
					t.Fatal(err)
				}
				record.Checksum = strings.Repeat("f", 64)
				writeWorkspaceTestJSON(t, path, record)
			case "owner-symlink", "source-symlink":
				outside := filepath.Join(filepath.Dir(fixture.root), "retained-record")
				if err := os.Rename(path, outside); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, path); err != nil {
					t.Fatal(err)
				}
			case "source-hardlink":
				if err := os.Link(path, filepath.Join(filepath.Dir(fixture.root), "retained-record")); err != nil {
					t.Fatal(err)
				}
			case "unknown-entry":
				if err := os.WriteFile(filepath.Join(fixture.parentPath(), "foreign"), []byte("untouched"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := readWorkspaceTestFile(t, path)
			if _, err := fixture.store.Prepare(context.Background(), fixture.request); err == nil {
				t.Fatal("Prepare accepted unsafe control artifacts")
			}
			if data, err := fixture.store.OpenSource(context.Background(), fixture.request, source); err == nil || data != nil {
				if data != nil {
					_ = data.Close()
				}
				t.Fatalf("OpenSource accepted unsafe control: %v", err)
			}
			if !bytes.Equal(before, readWorkspaceTestFile(t, path)) {
				t.Fatal("rejection modified retained metadata")
			}
		})
	}
}

// TestWorkspaceStoreRejectsForeignAuthority prevents a re-signed request or
// different same-ID incarnation from borrowing the original source authority.
func TestWorkspaceStoreRejectsForeignAuthority(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	source := prepareWorkspaceTestSource(t, fixture)
	for _, mode := range []string{"sandbox", "new-owner", "source-generation"} {
		t.Run(mode, func(t *testing.T) {
			request, expected := fixture.request, source
			switch mode {
			case "sandbox":
				request.Spec.SandboxID = "sandbox-foreign"
				if _, err := fixture.store.Prepare(context.Background(), request); !errors.Is(err, ErrConflict) {
					t.Fatalf("changed original intent: %v", err)
				}
			case "new-owner":
				var err error
				request.Owner, err = ownership.NewOwnerKey("workspace-create-later", request.Owner.Target, domain.InitialGeneration)
				if err != nil {
					t.Fatal(err)
				}
			case "source-generation":
				expected.Data.Generation++
			}
			if data, err := fixture.store.OpenSource(context.Background(), request, expected); err == nil || data != nil {
				if data != nil {
					_ = data.Close()
				}
				t.Fatalf("foreign authority opened source: %v", err)
			}
		})
	}
	if got := prepareWorkspaceTestSource(t, fixture); got != source {
		t.Fatal("rejected foreign authority changed original source")
	}
}

// TestWorkspaceStoreFencesDirectoryReplacement rejects new inodes and
// symlinks at root, parent and data paths without modifying replacements.
func TestWorkspaceStoreFencesDirectoryReplacement(t *testing.T) {
	for _, mode := range []string{"root", "parent", "data", "data-symlink"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newWorkspaceStoreFixture(t)
			source := prepareWorkspaceTestSource(t, fixture)
			path := fixture.root
			if mode == "parent" {
				path = fixture.parentPath()
			} else if strings.HasPrefix(mode, "data") {
				path = filepath.Join(fixture.parentPath(), "data")
			}
			retired := filepath.Join(filepath.Dir(fixture.root), "retired")
			if err := os.Rename(path, retired); err != nil {
				t.Fatal(err)
			}
			if mode == "data-symlink" {
				if err := os.Symlink(retired, path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if data, err := fixture.store.OpenSource(context.Background(), fixture.request, source); err == nil || data != nil {
				if data != nil {
					_ = data.Close()
				}
				t.Fatalf("replacement source accepted: %v", err)
			}
			if _, err := fixture.store.Prepare(context.Background(), fixture.request); err == nil {
				t.Fatal("replacement directory adopted by replay")
			}
		})
	}
}

// TestWorkspaceStoreDurabilityFailureResumes retries complete original records,
// but preserves an unrecorded mkdir-to-fresh window as Unknown after reopen.
func TestWorkspaceStoreDurabilityFailureResumes(t *testing.T) {
	for _, target := range []string{"owner.json", "fresh.json", "source.json", "data", "root"} {
		t.Run(target, func(t *testing.T) {
			fixture := newWorkspaceStoreFixture(t)
			failed := false
			failure := errors.New("injected workspace sync failure")
			fixture.store.syncFile = func(file *os.File) error {
				if !failed && (file.Name() == target || target == "root" && file.Name() == fixture.root) {
					failed = true
					return failure
				}
				return file.Sync()
			}
			if _, err := fixture.store.Prepare(context.Background(), fixture.request); err == nil || !failed {
				t.Fatalf("sync failure not surfaced: %v, injected=%v", err, failed)
			}
			if err := fixture.store.Close(); err != nil {
				t.Fatal(err)
			}
			fixture.store = openWorkspaceTestStore(t, fixture.root)
			if target == "data" {
				before := workspaceRemoveTree(t, fixture.root)
				if source, err := fixture.store.Prepare(context.Background(), fixture.request); !errors.Is(err, ErrUnknown) || source != (ownership.WorkspaceSourceAuthority{}) {
					t.Fatalf("unrecorded data was adopted: %+v %v", source, err)
				}
				after, _ := json.Marshal(workspaceRemoveTree(t, fixture.root))
				wanted, _ := json.Marshal(before)
				if !bytes.Equal(wanted, after) {
					t.Fatal("unrecorded data rejection changed storage")
				}
				return
			}
			source := prepareWorkspaceTestSource(t, fixture)
			if err := fixture.store.Inspect(context.Background(), fixture.request, source); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestWorkspaceStorePartialRecordAfterFailureRemainsUnknown leaves truncated
// metadata and nonempty unpublished data untouched across a persistence reopen.
func TestWorkspaceStorePartialRecordAfterFailureRemainsUnknown(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	fixture.store.syncFile = func(file *os.File) error {
		if file.Name() == "source.json" {
			return errors.New("injected source durability uncertainty")
		}
		return file.Sync()
	}
	if _, err := fixture.store.Prepare(context.Background(), fixture.request); err == nil {
		t.Fatal("source sync failure was accepted")
	}
	path := filepath.Join(fixture.parentPath(), "source.json")
	partial := []byte(`{"schema_version":1,"source":`)
	if err := os.WriteFile(path, partial, 0600); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(fixture.parentPath(), "data", "preserve")
	if err := os.WriteFile(dataPath, []byte("user bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.Close(); err != nil {
		t.Fatal(err)
	}
	fixture.store = openWorkspaceTestStore(t, fixture.root)
	if _, err := fixture.store.Prepare(context.Background(), fixture.request); err == nil {
		t.Fatal("partial record was repaired or adopted")
	}
	if !bytes.Equal(partial, readWorkspaceTestFile(t, path)) || string(readWorkspaceTestFile(t, dataPath)) != "user bytes" {
		t.Fatal("partial recovery modified retained evidence")
	}
}

// TestWorkspaceStoreFinalReadbackRejectsSyncReplacement injects a different
// source or data after the initial proof, when earlier checks already succeeded.
func TestWorkspaceStoreFinalReadbackRejectsSyncReplacement(t *testing.T) {
	for _, kind := range []string{"data", "source"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newWorkspaceStoreFixture(t)
			original := prepareWorkspaceTestSource(t, fixture)
			changed := false
			fixture.store.syncFile = func(file *os.File) error {
				if file.Name() == "data" && !changed {
					changed = true
					if kind == "data" {
						path := filepath.Join(fixture.parentPath(), "data")
						if err := os.Rename(path, filepath.Join(filepath.Dir(fixture.root), "retired-data")); err != nil {
							return err
						}
						if err := os.Mkdir(path, 0700); err != nil {
							return err
						}
					} else {
						record := preparedRecord{SchemaVersion: 1, Source: original}
						record.Source.Data.Generation++
						var err error
						record.Checksum, err = recordChecksum(record)
						if err != nil {
							return err
						}
						replacement := filepath.Join(filepath.Dir(fixture.root), "replacement-source.json")
						writeWorkspaceTestJSON(t, replacement, record)
						if err := os.Rename(replacement, filepath.Join(fixture.parentPath(), "source.json")); err != nil {
							return err
						}
					}
				}
				return file.Sync()
			}
			if _, err := fixture.store.Prepare(context.Background(), fixture.request); !changed || !errors.Is(err, ErrUnknown) {
				t.Fatalf("late %s replacement was not fenced: %v, changed=%v", kind, err, changed)
			}
		})
	}
}

// TestWorkspaceStoreOpenSourceClosesRejectedData injects a named replacement
// after opening the original inode and requires both a nil result and closed FD.
func TestWorkspaceStoreOpenSourceClosesRejectedData(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	source := prepareWorkspaceTestSource(t, fixture)
	var held *os.File
	fixture.store.readIdentity = func(file *os.File) (directoryIdentity, error) {
		identity, err := workspaceTestDirectoryIdentity(file)
		if err == nil && held == nil && identity.Stable == source.Data {
			held = file
			path := filepath.Join(fixture.parentPath(), "data")
			if err := os.Rename(path, filepath.Join(filepath.Dir(fixture.root), "retired-data")); err != nil {
				return identity, err
			}
			if err := os.Mkdir(path, 0700); err != nil {
				return identity, err
			}
		}
		return identity, err
	}
	data, err := fixture.store.OpenSource(context.Background(), fixture.request, source)
	if err == nil || data != nil || held == nil {
		if data != nil {
			_ = data.Close()
		}
		t.Fatalf("late replacement returned a source: %v", err)
	}
	requireWorkspaceClosedFile(t, held)
}

// requireWorkspaceClosedFile requires an invalidated descriptor and the public
// closed-file Sync error on both Go 1.22 and newer Go; old Stat exposes a distinct
// internal poll error even for correctly closed files, so it is not the oracle.
func requireWorkspaceClosedFile(t *testing.T, file *os.File) {
	t.Helper()
	if file == nil || file.Fd() != ^uintptr(0) {
		t.Fatal("expected original file descriptor to be invalidated")
	}
	if err := file.Sync(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed file is not reported closed: %v", err)
	}
}

// TestWorkspaceRecordReadAllowsAtimeUpdate uses ordinary filesystem reads to
// ensure access-time updates do not masquerade as metadata replacement.
func TestWorkspaceRecordReadAllowsAtimeUpdate(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "record.json")
	if err := os.WriteFile(path, []byte("{\"value\":\"retained\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := os.Chtimes(path, now.Add(-72*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	var before, after unix.Stat_t
	if err := unix.Stat(path, &before); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Value string `json:"value"`
	}
	readErr := readRecord(parent, "record.json", &record)
	if err := errors.Join(readErr, parent.Close()); err != nil || record.Value != "retained" {
		t.Fatalf("legitimate metadata read rejected: %v, %+v", err, record)
	}
	if err := unix.Stat(path, &after); err != nil {
		t.Fatal(err)
	}
	if before.Atim == after.Atim {
		t.Skip("temporary filesystem did not update atime; noatime mount cannot exercise this readback")
	}
}

// TestWorkspaceRecordStatDistinguishesReadFromMutation pins the atime-only
// exception even on noatime hosts while preserving every mutation-sensitive fact.
func TestWorkspaceRecordStatDistinguishesReadFromMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var before unix.Stat_t
	if err := unix.Stat(path, &before); err != nil {
		t.Fatal(err)
	}
	read := before
	read.Atim.Sec++
	if !sameRecordStat(before, read) {
		t.Fatal("access-time-only update was classified as record mutation")
	}
	for _, mutation := range []struct {
		name   string
		change func(*unix.Stat_t)
	}{
		{"device", func(value *unix.Stat_t) { value.Dev++ }},
		{"inode", func(value *unix.Stat_t) { value.Ino++ }},
		{"mode", func(value *unix.Stat_t) { value.Mode ^= 0004 }},
		{"uid", func(value *unix.Stat_t) { value.Uid++ }},
		{"gid", func(value *unix.Stat_t) { value.Gid++ }},
		{"links", func(value *unix.Stat_t) { value.Nlink++ }},
		{"size", func(value *unix.Stat_t) { value.Size++ }},
		{"mtime", func(value *unix.Stat_t) { value.Mtim.Sec++ }},
		{"ctime", func(value *unix.Stat_t) { value.Ctim.Sec++ }},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			changed := read
			mutation.change(&changed)
			if sameRecordStat(before, changed) {
				t.Fatal("record mutation was hidden by an access-time update")
			}
		})
	}
}

// TestWorkspaceRecordSyncFencesPostOpenAbsence distinguishes a missing initial
// path from a record removed after its exact descriptor was already validated.
func TestWorkspaceRecordSyncFencesPostOpenAbsence(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "record.json")
	if err := os.WriteFile(path, []byte("{\"value\":\"retained\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := parent.Close(); err != nil {
			t.Error(err)
		}
	}()
	var record json.RawMessage
	if err := readRecord(parent, "absent.json", &record); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("initial absence changed classification: %v", err)
	}
	removed := false
	err = readRecordWithSync(parent, "record.json", &record, func(file *os.File) error {
		if file.Name() == "record.json" && !removed {
			removed = true
			if err := os.Remove(path); err != nil {
				return err
			}
		}
		return file.Sync()
	})
	if !removed || !errors.Is(err, ErrUnknown) || errors.Is(err, unix.ENOENT) {
		t.Fatalf("post-open disappearance became reusable absence: %v, removed=%v", err, removed)
	}
}

// TestWorkspaceStoreCloseAndEntryGuards proves exclusive writer ownership,
// idempotent close, and rejection before mutation for canceled/invalid requests.
func TestWorkspaceStoreCloseAndEntryGuards(t *testing.T) {
	fixture := newWorkspaceStoreFixture(t)
	other, err := newFileStore(fixture.root, workspaceTestDirectoryIdentity, func(file *os.File) error { return file.Sync() })
	if err == nil || other != nil {
		if other != nil {
			_ = other.Close()
		}
		t.Fatal("second writer acquired active storage root")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.store.Prepare(ctx, fixture.request); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled preparation: %v", err)
	}
	invalid := fixture.request
	invalid.Spec.UID = 0
	if _, err := fixture.store.Prepare(context.Background(), invalid); err == nil {
		t.Fatal("invalid root UID accepted")
	}
	names, err := os.ReadDir(fixture.root)
	if err != nil || len(names) != 0 {
		t.Fatalf("entry guard mutated storage: %v, %v", names, err)
	}
	if err := fixture.store.Close(); err != nil {
		t.Fatal(err)
	}
	unrelated, err := os.Open(fixture.root)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(unrelated.Sync(), unrelated.Close()); err != nil {
		t.Fatalf("duplicate close touched another descriptor: %v", err)
	}
	if _, err := fixture.store.Prepare(context.Background(), fixture.request); err == nil {
		t.Fatal("closed store performed preparation")
	}
}
