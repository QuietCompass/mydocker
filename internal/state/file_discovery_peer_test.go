package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fileDiscoveryPeerFixture creates a real state file and both original locks,
// then retains either current, compactable or explicitly legacy envelope bytes.
func fileDiscoveryPeerFixture(t *testing.T, profile string) (string, RetentionPolicy) {
	t.Helper()
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if profile == "retention" {
		for index := 0; index < 4; index++ {
			id := fmt.Sprintf("file-discovery-peer-%d", index)
			putTerminalOperationWithEvent(t, store, id, "sandbox-"+id)
		}
	} else {
		putTestOperation(t, store, testOperation("file-discovery-peer-active", "file-discovery-peer-sandbox"))
	}
	data := store.data.clone()
	closeFileStoreForTest(t, store)
	policy := DefaultRetentionPolicy()
	if profile == "retention" {
		policy = RetentionPolicy{TerminalOperationLimit: 1, OperationIdentityLimit: 8, EventLimit: 2}
	}
	if profile == "legacy" {
		payload := filePayloadFromMemory(data)
		payload.FirstEventSequence = 0
		payload.TerminalOperationSequences = nil
		payload.LastTerminalOperationSequence = 0
		payload.RetiredOperations = nil
		encoded, err := json.Marshal(struct {
			SchemaVersion uint32            `json:"schema_version"`
			Payload       legacyFilePayload `json:"payload"`
			PayloadSHA256 string            `json:"payload_sha256"`
		}{fileSchemaVersionV1, legacyFilePayloadFromCurrent(payload), digestFilePayloadForSchemaForTest(t, payload, fileSchemaVersionV1)})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, encoded, filePermission); err != nil {
			t.Fatal(err)
		}
	}
	return path, policy
}

// fileDiscoveryPeerBytes reads only a known ordinary test control and reports
// setup failures before callers compare immutable evidence across activation.
func fileDiscoveryPeerBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fileDiscoveryPeerLock checks both actual EX locks with independent kernel
// file descriptions; it neither creates a missing anchor nor initializes state.
func fileDiscoveryPeerLock(t *testing.T, path string, blocked bool) {
	t.Helper()
	for _, name := range []string{filepath.Dir(path), stateLockPath(path)} {
		file, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		closeErr := file.Close()
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		if blocked && !errors.Is(err, unix.EWOULDBLOCK) || !blocked && err != nil {
			t.Fatalf("actual state lock %q blocked=%v: %v", name, blocked, err)
		}
	}
}

// fileDiscoveryPeerReplace keeps the actual displaced inode outside the state
// directory and installs identical bytes on a new inode at the original name.
func fileDiscoveryPeerReplace(t *testing.T, path string) {
	t.Helper()
	raw := fileDiscoveryPeerBytes(t, path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(secureStateTestDir(t), "retained-original")
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Stat(path)
	if err != nil || os.SameFile(info, replacement) {
		t.Fatalf("fixture did not replace original inode: %v", err)
	}
}

// TestFileDiscoveryPeerProjectionIsFrozenBeforeActivation exercises real
// current, retention and legacy state. Read-only View exposes the exact future
// durable graph while original bytes remain intact and Update rejects callbacks.
func TestFileDiscoveryPeerProjectionIsFrozenBeforeActivation(t *testing.T) {
	for _, profile := range []string{"current", "retention", "legacy"} {
		t.Run(profile, func(t *testing.T) {
			path, policy := fileDiscoveryPeerFixture(t, profile)
			original := fileDiscoveryPeerBytes(t, path)
			files := defaultFilePrimitives()
			effects := 0
			write, syncFile, syncDirectory, rename := files.writeFile, files.syncFile, files.syncDirectory, files.renameAt
			files.writeFile = func(file *os.File, raw []byte) error { effects++; return write(file, raw) }
			files.syncFile = func(file *os.File) error { effects++; return syncFile(file) }
			files.syncDirectory = func(file *os.File) error { effects++; return syncDirectory(file) }
			files.renameAt = func(file *os.File, from, to string) error { effects++; return rename(file, from, to) }
			store, err := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, policy, files)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			lock, directory := store.lockHandle, store.directoryHandle
			fileDiscoveryPeerLock(t, path, true)
			operations, events := 1, 0
			if profile == "retention" {
				events = 2
			}
			assertFileStoreSnapshot(t, store, operations, events)
			called := false
			if err := store.Update(context.Background(), func(Tx) error { called = true; return nil }); !errors.Is(err, ErrFileStoreNotActivated) || called {
				t.Fatalf("discovery granted a writable callback: err=%v called=%v", err, called)
			}
			if effects != 0 || !bytes.Equal(original, fileDiscoveryPeerBytes(t, path)) {
				t.Fatal("state discovery wrote or synchronized before activation")
			}
			projected, err := encodeFileData(store.data)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.ActivateDiscovered(context.Background()); err != nil {
				t.Fatal(err)
			}
			if store.lockHandle != lock || store.directoryHandle != directory {
				t.Fatal("activation reopened an original lock or directory descriptor")
			}
			fileDiscoveryPeerLock(t, path, true)
			activated, err := encodeFileData(store.data)
			if err != nil || !bytes.Equal(projected, activated) || !bytes.Equal(projected, fileDiscoveryPeerBytes(t, path)) {
				t.Fatalf("activation changed the already observed projected graph: %v", err)
			}
			if effects == 0 {
				t.Fatal("activation did not cross any durability boundary")
			}
			before := effects
			if err := store.ActivateDiscovered(context.Background()); err != nil || effects != before {
				t.Fatalf("exact activation retry repeated storage effects: %v", err)
			}
			putTestOperation(t, store, testOperation("file-discovery-peer-after", "file-discovery-peer-after-sandbox"))
			closeFileStoreForTest(t, store)
			if lock.Fd() != ^uintptr(0) || directory.Fd() != ^uintptr(0) {
				t.Fatal("Close leaked an original transferred lock")
			}
			fileDiscoveryPeerLock(t, path, false)
		})
	}
}

// TestFileDiscoveryPeerChangedOriginalCannotReachFirstSync keeps syntactically
// valid state while swapping a state/lock inode or changing only JSON whitespace;
// activation must consume the opener before any synchronization or replacement.
func TestFileDiscoveryPeerChangedOriginalCannotReachFirstSync(t *testing.T) {
	for _, mutation := range []string{"state-inode", "state-bytes", "lock-inode"} {
		t.Run(mutation, func(t *testing.T) {
			path, policy := fileDiscoveryPeerFixture(t, "current")
			files := defaultFilePrimitives()
			effects := 0
			files.syncFile = func(*os.File) error { effects++; return nil }
			files.syncDirectory = func(*os.File) error { effects++; return nil }
			files.writeFile = func(*os.File, []byte) error { effects++; return nil }
			files.renameAt = func(*os.File, string, string) error { effects++; return nil }
			store, err := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, policy, files)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			lock, directory := store.lockHandle, store.directoryHandle
			switch mutation {
			case "state-inode":
				fileDiscoveryPeerReplace(t, path)
			case "state-bytes":
				if err := os.WriteFile(path, append(fileDiscoveryPeerBytes(t, path), '\n'), filePermission); err != nil {
					t.Fatal(err)
				}
			case "lock-inode":
				fileDiscoveryPeerReplace(t, stateLockPath(path))
			}
			changed := fileDiscoveryPeerBytes(t, path)
			if err := store.ActivateDiscovered(context.Background()); err == nil || effects != 0 {
				t.Fatalf("changed original reached activation effects: %s effects=%d err=%v", mutation, effects, err)
			}
			if !bytes.Equal(changed, fileDiscoveryPeerBytes(t, path)) || lock.Fd() != ^uintptr(0) || directory.Fd() != ^uintptr(0) {
				t.Fatal("failed activation changed evidence or retained its original locks")
			}
			called := false
			if err := store.View(context.Background(), func(Reader) error { called = true; return nil }); err == nil || called {
				t.Fatal("failed activation left the original handle reusable")
			}
		})
	}
}

// TestFileDiscoveryPeerLateEffectCallbacksKeepOriginalState swaps a real state
// inode from durability/Close callbacks, including before a migration rename and
// after its directory Sync. Replacements must not become an activation baseline.
func TestFileDiscoveryPeerLateEffectCallbacksKeepOriginalState(t *testing.T) {
	for _, stage := range []string{"original-sync", "directory-sync", "original-close", "migration-temp-close", "migration-directory-sync"} {
		t.Run(stage, func(t *testing.T) {
			profile := "current"
			if strings.HasPrefix(stage, "migration-") {
				profile = "legacy"
			}
			path, policy := fileDiscoveryPeerFixture(t, profile)
			files := defaultFilePrimitives()
			enabled, fired, renames := false, false, 0
			var replacement os.FileInfo
			mutate := func() {
				fileDiscoveryPeerReplace(t, path)
				var err error
				replacement, err = os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				fired = true
			}
			syncFile, syncDirectory, closeFile, rename := files.syncFile, files.syncDirectory, files.closeFile, files.renameAt
			files.syncFile = func(file *os.File) error {
				err := syncFile(file)
				if enabled && !fired && stage == "original-sync" && file.Name() == path {
					mutate()
				}
				return err
			}
			files.syncDirectory = func(file *os.File) error {
				err := syncDirectory(file)
				if enabled && !fired && file.Name() == filepath.Dir(path) && (stage == "directory-sync" || stage == "migration-directory-sync") {
					mutate()
				}
				return err
			}
			files.closeFile = func(file *os.File) error {
				err := closeFile(file)
				isTemporary := strings.HasPrefix(filepath.Base(file.Name()), ".state.json.tmp-")
				if enabled && !fired && (stage == "original-close" && file.Name() == path || stage == "migration-temp-close" && isTemporary) {
					mutate()
				}
				return err
			}
			files.renameAt = func(file *os.File, from, to string) error { renames++; return rename(file, from, to) }
			store, err := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, policy, files)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			lock, directory := store.lockHandle, store.directoryHandle
			enabled = true
			err = store.ActivateDiscovered(context.Background())
			if !fired || err == nil {
				t.Fatalf("late %s callback returned an activated store: fired=%v err=%v", stage, fired, err)
			}
			actual, statErr := os.Stat(path)
			if statErr != nil || !os.SameFile(actual, replacement) {
				t.Fatalf("activation overwrote the callback's replacement inode: %v", statErr)
			}
			if stage == "migration-temp-close" && renames != 0 {
				t.Fatal("lost pre-rename original still authorized migration rename")
			}
			if stage == "migration-directory-sync" && !errors.Is(err, ErrDurabilityUncertain) {
				t.Fatalf("post-rename failure lost durability uncertainty: %v", err)
			}
			if lock.Fd() != ^uintptr(0) || directory.Fd() != ^uintptr(0) {
				t.Fatal("late failure leaked original state locks")
			}
		})
	}
}

// TestFileDiscoveryPeerFailedMigrationPreservesReplacedTemporary checks actual
// cleanup after an effect callback loses the creator's temporary inode. Equal
// projected bytes on a replacement cannot authorize deferred name-only unlink.
func TestFileDiscoveryPeerFailedMigrationPreservesReplacedTemporary(t *testing.T) {
	for _, stage := range []string{"write", "sync", "close", "rename"} {
		t.Run(stage, func(t *testing.T) {
			path, policy := fileDiscoveryPeerFixture(t, "legacy")
			original := fileDiscoveryPeerBytes(t, path)
			files := defaultFilePrimitives()
			want := errors.New("injected migration callback failed after temporary replacement")
			var replacedPath string
			var replacedInfo os.FileInfo
			mutate := func(name string) {
				fileDiscoveryPeerReplace(t, name)
				replacedPath = name
				var err error
				replacedInfo, err = os.Stat(name)
				if err != nil {
					t.Fatal(err)
				}
			}
			write, syncFile, closeFile, rename := files.writeFile, files.syncFile, files.closeFile, files.renameAt
			files.writeFile = func(file *os.File, raw []byte) error {
				if err := write(file, raw); err != nil {
					return err
				}
				if stage == "write" && replacedPath == "" {
					mutate(file.Name())
					return want
				}
				return nil
			}
			files.syncFile = func(file *os.File) error {
				if err := syncFile(file); err != nil {
					return err
				}
				if stage == "sync" && replacedPath == "" && strings.HasPrefix(filepath.Base(file.Name()), ".state.json.tmp-") {
					mutate(file.Name())
					return want
				}
				return nil
			}
			files.closeFile = func(file *os.File) error {
				if err := closeFile(file); err != nil {
					return err
				}
				if stage == "close" && replacedPath == "" && strings.HasPrefix(filepath.Base(file.Name()), ".state.json.tmp-") {
					mutate(file.Name())
					return want
				}
				return nil
			}
			files.renameAt = func(directory *os.File, from, to string) error {
				if stage == "rename" && replacedPath == "" {
					mutate(filepath.Join(directory.Name(), from))
					return want
				}
				return rename(directory, from, to)
			}
			store, err := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, policy, files)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			err = store.ActivateDiscovered(context.Background())
			if replacedPath == "" || !errors.Is(err, want) {
				t.Fatalf("fixture did not reach the failed %s callback: replaced=%q err=%v", stage, replacedPath, err)
			}
			actual, statErr := os.Stat(replacedPath)
			if statErr != nil || !os.SameFile(replacedInfo, actual) {
				t.Fatalf("failed activation removed or replaced the foreign temporary inode: stage=%s stat=%v", stage, statErr)
			}
			if !bytes.Equal(original, fileDiscoveryPeerBytes(t, path)) {
				t.Fatal("failed migration changed the original durable envelope")
			}
		})
	}
}

// TestFileDiscoveryPeerMigrationRejectsUnreportedTemporaryMutation ensures a
// successful primitive result cannot replace the creator's original temporary
// inode or exact projected bytes with new evidence before migration publication.
func TestFileDiscoveryPeerMigrationRejectsUnreportedTemporaryMutation(t *testing.T) {
	for _, stage := range []string{"write-inode", "sync-inode", "close-inode", "sync-bytes"} {
		t.Run(stage, func(t *testing.T) {
			path, policy := fileDiscoveryPeerFixture(t, "legacy")
			original := fileDiscoveryPeerBytes(t, path)
			files := defaultFilePrimitives()
			var changedPath string
			var changedInfo os.FileInfo
			var changedRaw []byte
			var temporary *os.File
			renamed := 0
			mutate := func(file *os.File) {
				changedPath = file.Name()
				if strings.HasSuffix(stage, "inode") {
					fileDiscoveryPeerReplace(t, changedPath)
				} else if err := os.WriteFile(changedPath, append(fileDiscoveryPeerBytes(t, changedPath), '\n'), filePermission); err != nil {
					t.Fatal(err)
				}
				var err error
				changedInfo, err = os.Stat(changedPath)
				if err != nil {
					t.Fatal(err)
				}
				changedRaw = fileDiscoveryPeerBytes(t, changedPath)
			}
			write, syncFile, closeFile, rename := files.writeFile, files.syncFile, files.closeFile, files.renameAt
			files.writeFile = func(file *os.File, raw []byte) error {
				temporary = file
				if err := write(file, raw); err != nil {
					return err
				}
				if stage == "write-inode" {
					mutate(file)
				}
				return nil
			}
			files.syncFile = func(file *os.File) error {
				if err := syncFile(file); err != nil {
					return err
				}
				if file == temporary && strings.HasPrefix(stage, "sync-") {
					mutate(file)
				}
				return nil
			}
			files.closeFile = func(file *os.File) error {
				err := closeFile(file)
				if file == temporary && changedPath == "" && stage == "close-inode" {
					mutate(file)
				}
				return err
			}
			files.renameAt = func(directory *os.File, from, to string) error {
				renamed++
				return rename(directory, from, to)
			}
			store, err := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, policy, files)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			if err := store.ActivateDiscovered(context.Background()); err == nil || changedPath == "" || renamed != 0 {
				t.Fatalf("unreported temporary mutation reached publication: stage=%s changed=%q renames=%d err=%v", stage, changedPath, renamed, err)
			}
			actual, statErr := os.Stat(changedPath)
			if statErr != nil || !os.SameFile(actual, changedInfo) || !bytes.Equal(changedRaw, fileDiscoveryPeerBytes(t, changedPath)) {
				t.Fatalf("failed migration modified the changed temporary evidence: %v", statErr)
			}
			if !bytes.Equal(original, fileDiscoveryPeerBytes(t, path)) || temporary.Fd() != ^uintptr(0) {
				t.Fatal("failed migration modified original state or leaked its temporary descriptor")
			}
		})
	}
}

// TestFileDiscoveryPeerMigrationFinalWitnessCloseKeepsPublishedEvidence
// mutates state or the original lock from the last duplicate-temporary Close,
// after publication and directory Sync. The terminal native fence must reject
// the change, preserve evidence and consume all startup-owned descriptors.
func TestFileDiscoveryPeerMigrationFinalWitnessCloseKeepsPublishedEvidence(t *testing.T) {
	for _, mutation := range []string{"state-inode", "state-bytes", "lock-inode"} {
		t.Run(mutation, func(t *testing.T) {
			path, policy := fileDiscoveryPeerFixture(t, "legacy")
			files := defaultFilePrimitives()
			var temporary, witness *os.File
			var changedPath string
			var changedInfo os.FileInfo
			var changedRaw []byte
			temporaryCloses, renames := 0, 0
			write, closeFile, rename := files.writeFile, files.closeFile, files.renameAt
			files.writeFile = func(file *os.File, raw []byte) error { temporary = file; return write(file, raw) }
			files.closeFile = func(file *os.File) error {
				err := closeFile(file)
				if strings.HasPrefix(filepath.Base(file.Name()), ".state.json.tmp-") {
					temporaryCloses++
					if temporaryCloses == 2 {
						witness, changedPath = file, path
						if mutation == "lock-inode" {
							changedPath = stateLockPath(path)
						}
						if strings.HasSuffix(mutation, "inode") {
							fileDiscoveryPeerReplace(t, changedPath)
						} else if err := os.WriteFile(changedPath, append(fileDiscoveryPeerBytes(t, changedPath), '\n'), filePermission); err != nil {
							t.Fatal(err)
						}
						var statErr error
						changedInfo, statErr = os.Stat(changedPath)
						if statErr != nil {
							t.Fatal(statErr)
						}
						changedRaw = fileDiscoveryPeerBytes(t, changedPath)
					}
				}
				return err
			}
			files.renameAt = func(directory *os.File, from, to string) error { renames++; return rename(directory, from, to) }
			store, err := openFileStoreForStartupWithRetentionAndPrimitives(context.Background(), path, policy, files)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			lock, directory := store.lockHandle, store.directoryHandle
			err = store.ActivateDiscovered(context.Background())
			if !errors.Is(err, ErrDurabilityUncertain) || changedPath == "" || renames != 1 || witness == temporary {
				t.Fatalf("late witness mutation was accepted or fixture missed final Close: err=%v changed=%q renames=%d closes=%d", err, changedPath, renames, temporaryCloses)
			}
			actual, statErr := os.Stat(changedPath)
			if statErr != nil || !os.SameFile(actual, changedInfo) || !bytes.Equal(changedRaw, fileDiscoveryPeerBytes(t, changedPath)) {
				t.Fatalf("failed activation changed final callback evidence: %v", statErr)
			}
			for _, file := range []*os.File{temporary, witness, lock, directory} {
				if file == nil || file.Fd() != ^uintptr(0) {
					t.Fatal("late final Close failure left a startup-owned descriptor open")
				}
			}
		})
	}
}
