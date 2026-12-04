package state

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// startupCommitPeerFixture holds real caller-owned directory and anchor locks
// while a fresh startup commit owns only its unpublished temporary descriptors.
type startupCommitPeerFixture struct {
	path      string
	directory *os.File
	lock      *os.File
	raw       []byte
}

// newStartupCommitPeerFixture creates a private empty destination with both
// native writer locks, keeping their lifetime independent from the commit helper.
func newStartupCommitPeerFixture(t *testing.T) startupCommitPeerFixture {
	t.Helper()
	path := filepath.Join(secureStateTestDir(t), "state.json")
	files := defaultFilePrimitives()
	lock, err := acquireStateFileLock(stateLockPath(path), path, files)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := openLockedStateDirectory(filepath.Dir(path), path, files)
	if err != nil {
		_ = releaseStateFileLock(lock)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := releaseLockedStateDirectory(directory); err != nil {
			t.Errorf("release caller directory: %v", err)
		}
		if err := releaseStateFileLock(lock); err != nil {
			t.Errorf("release caller state lock: %v", err)
		}
	})
	raw, err := encodeFileData(newMemoryData())
	if err != nil {
		t.Fatal(err)
	}
	return startupCommitPeerFixture{path: path, directory: directory, lock: lock, raw: raw}
}

// verifyAnchors checks the original caller-owned inode bindings without
// requiring state absence after the helper has successfully published a file.
func (fixture startupCommitPeerFixture) verifyAnchors() error {
	files := defaultFilePrimitives()
	return errors.Join(
		validatePathMatchesHandle(filepath.Dir(fixture.path), fixture.directory, files),
		validatePathMatchesHandle(stateLockPath(fixture.path), fixture.lock, files),
	)
}

// verifyBefore makes original target absence an explicit part of the caller's
// frozen fresh-state graph; a new valid file is still foreign to that graph.
func (fixture startupCommitPeerFixture) verifyBefore() error {
	if err := fixture.verifyAnchors(); err != nil {
		return err
	}
	var named unix.Stat_t
	if err := unix.Fstatat(int(fixture.directory.Fd()), filepath.Base(fixture.path), &named, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.Join(ErrInvalidRecord, err)
	}
	return nil
}

// runStartupCommitPeer calls the production helper with its real original
// directory and explicit read-only verification callbacks, never reopening it.
func runStartupCommitPeer(ctx context.Context, fixture startupCommitPeerFixture, files filePrimitives) (fileIdentity, bool, error) {
	return replaceStartupStateFile(ctx, fixture.directory, filepath.Base(fixture.path), fixture.path, fixture.raw, files, fixture.verifyBefore, fixture.verifyAnchors)
}

// assertStartupCommitPeerBorrowed proves helper success or failure preserved
// both caller handles and their actual exclusive locks against separate opens.
func assertStartupCommitPeerBorrowed(t *testing.T, fixture startupCommitPeerFixture) {
	t.Helper()
	if err := fixture.verifyAnchors(); err != nil {
		t.Fatalf("commit changed borrowed handles: %v", err)
	}
	for _, path := range []string{filepath.Dir(fixture.path), stateLockPath(fixture.path)} {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		lockErr := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		closeErr := file.Close()
		if !errors.Is(lockErr, unix.EWOULDBLOCK) || closeErr != nil {
			t.Fatalf("borrowed lock no longer held for %q: lock=%v close=%v", path, lockErr, closeErr)
		}
	}
}

// assertStartupCommitPeerTemporary requires a failed unpublished candidate to
// remain byte-exact on disk while its original owned descriptor is closed.
func assertStartupCommitPeerTemporary(t *testing.T, file *os.File, raw []byte) {
	t.Helper()
	if file == nil || !strings.Contains(filepath.Base(file.Name()), ".state.json.tmp-") {
		t.Fatal("commit did not expose its own state temporary descriptor")
	}
	if _, err := file.Stat(); err == nil || file.Fd() != ^uintptr(0) {
		t.Fatalf("commit leaked its temporary descriptor: %v", err)
	}
	current, err := os.ReadFile(file.Name())
	if err != nil || !bytes.Equal(current, raw) {
		t.Fatalf("commit removed or changed failed temporary: read=%v equal=%v", err, bytes.Equal(current, raw))
	}
}

// trackStartupCommitPeerCloses observes the existing primitive after fault
// installation, including the duplicate witness that survives temp Close.
func trackStartupCommitPeerCloses(files *filePrimitives) *[]*os.File {
	var closed []*os.File
	closeFile := files.closeFile
	files.closeFile = func(file *os.File) error {
		closed = append(closed, file)
		return closeFile(file)
	}
	return &closed
}

// assertStartupCommitPeerClosed requires every expected owned descriptor to
// be closed exactly once; neither borrowed lock nor directory may enter cleanup.
func assertStartupCommitPeerClosed(t *testing.T, fixture startupCommitPeerFixture, files []*os.File, want int) {
	t.Helper()
	if len(files) != want {
		t.Fatalf("owned descriptor closes=%d; want %d", len(files), want)
	}
	seen := make(map[*os.File]bool)
	for _, file := range files {
		if file == fixture.directory || file == fixture.lock || seen[file] {
			t.Fatal("cleanup closed a borrowed descriptor or repeated an owned close")
		}
		seen[file] = true
		if _, err := file.Stat(); err == nil || file.Fd() != ^uintptr(0) {
			t.Fatalf("owned descriptor remained open after cleanup: %v", err)
		}
	}
}

// TestStartupCommitPeerFreshTargetAppearingInCallbackIsPreserved covers late
// destination creation after each write/sync/temp-close boundary. Valid state
// and arbitrary foreign bytes must both survive without publication or unlink.
func TestStartupCommitPeerFreshTargetAppearingInCallbackIsPreserved(t *testing.T) {
	for _, stage := range []string{"write", "sync", "close"} {
		for _, valid := range []bool{false, true} {
			profile := "arbitrary"
			if valid {
				profile = "valid-state"
			}
			t.Run(stage+"/"+profile, func(t *testing.T) {
				fixture := newStartupCommitPeerFixture(t)
				foreign := []byte("foreign state bytes must be preserved\n")
				if valid {
					foreign = append(append([]byte(nil), fixture.raw...), '\n')
				}
				var temporary *os.File
				var foreignInfo os.FileInfo
				created := false
				createForeign := func() {
					if created {
						t.Fatal("injection callback repeated destination creation")
					}
					created = true
					file, err := os.OpenFile(fixture.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePermission)
					if err != nil {
						t.Fatal(err)
					}
					if err := writeEntireFile(file, foreign); err != nil {
						_ = file.Close()
						t.Fatal(err)
					}
					foreignInfo, err = file.Stat()
					closeErr := file.Close()
					if err != nil || closeErr != nil {
						t.Fatalf("foreign target setup: %v, %v", err, closeErr)
					}
				}
				files := defaultFilePrimitives()
				write, syncFile, closeFile := files.writeFile, files.syncFile, files.closeFile
				unlinks, overwrites := 0, 0
				files.removeAt = func(*os.File, string) error { unlinks++; return errors.New("unexpected startup unlink") }
				files.renameAt = func(*os.File, string, string) error {
					overwrites++
					return errors.New("fresh startup used replacing rename")
				}
				files.writeFile = func(file *os.File, raw []byte) error {
					temporary = file
					if err := write(file, raw); err != nil {
						return err
					}
					if stage == "write" {
						createForeign()
					}
					return nil
				}
				files.syncFile = func(file *os.File) error {
					if err := syncFile(file); err != nil {
						return err
					}
					if file == temporary && stage == "sync" {
						createForeign()
					}
					return nil
				}
				files.closeFile = func(file *os.File) error {
					err := closeFile(file)
					if file == temporary && stage == "close" {
						createForeign()
					}
					return err
				}
				closed := trackStartupCommitPeerCloses(&files)
				_, renamed, err := runStartupCommitPeer(context.Background(), fixture, files)
				if err == nil || renamed || !created || unlinks != 0 || overwrites != 0 {
					t.Fatalf("fresh collision: renamed=%v injected=%v unlinks=%d replacing_rename=%d error=%v", renamed, created, unlinks, overwrites, err)
				}
				current, readErr := os.ReadFile(fixture.path)
				info, statErr := os.Stat(fixture.path)
				if readErr != nil || statErr != nil || !bytes.Equal(current, foreign) || !os.SameFile(info, foreignInfo) {
					t.Fatalf("foreign destination replaced: read=%v stat=%v bytes_equal=%v", readErr, statErr, bytes.Equal(current, foreign))
				}
				assertStartupCommitPeerTemporary(t, temporary, fixture.raw)
				wantCloses := 1
				if stage == "close" {
					wantCloses = 2
				}
				assertStartupCommitPeerClosed(t, fixture, *closed, wantCloses)
				assertStartupCommitPeerBorrowed(t, fixture)
			})
		}
	}
}

// TestStartupCommitPeerFailedEffectsRetainTemporary verifies an ordinary
// write, sync or temp-close failure preserves the created candidate, closes
// its owned FD, and leaves the borrowed directory and lock usable and held.
func TestStartupCommitPeerFailedEffectsRetainTemporary(t *testing.T) {
	for _, stage := range []string{"write", "sync", "close"} {
		t.Run(stage, func(t *testing.T) {
			fixture := newStartupCommitPeerFixture(t)
			files := defaultFilePrimitives()
			write, syncFile, closeFile := files.writeFile, files.syncFile, files.closeFile
			fault := errors.New("injected startup " + stage + " failure")
			var temporary *os.File
			unlinks := 0
			files.removeAt = func(*os.File, string) error { unlinks++; return errors.New("unexpected startup unlink") }
			files.writeFile = func(file *os.File, raw []byte) error {
				temporary = file
				if err := write(file, raw); err != nil {
					return err
				}
				if stage == "write" {
					return fault
				}
				return nil
			}
			files.syncFile = func(file *os.File) error {
				if err := syncFile(file); err != nil {
					return err
				}
				if file == temporary && stage == "sync" {
					return fault
				}
				return nil
			}
			files.closeFile = func(file *os.File) error {
				err := closeFile(file)
				if file == temporary && stage == "close" {
					return errors.Join(err, fault)
				}
				return err
			}
			closed := trackStartupCommitPeerCloses(&files)
			_, renamed, err := runStartupCommitPeer(context.Background(), fixture, files)
			if !errors.Is(err, fault) || renamed || unlinks != 0 {
				t.Fatalf("startup effect failure: renamed=%v unlinks=%d error=%v", renamed, unlinks, err)
			}
			if _, err := os.Stat(fixture.path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed commit published a destination: %v", err)
			}
			assertStartupCommitPeerTemporary(t, temporary, fixture.raw)
			wantCloses := 1
			if stage == "close" {
				wantCloses = 2
			}
			assertStartupCommitPeerClosed(t, fixture, *closed, wantCloses)
			assertStartupCommitPeerBorrowed(t, fixture)
		})
	}
}

// TestStartupCommitPeerFreshPublishUsesHeldDirectoryWithoutReplacingRename
// proves successful initialization uses the supplied directory FD, publishes
// the exact candidate inode, closes its temp handle, and avoids the overwrite seam.
func TestStartupCommitPeerFreshPublishUsesHeldDirectoryWithoutReplacingRename(t *testing.T) {
	fixture := newStartupCommitPeerFixture(t)
	files := defaultFilePrimitives()
	write, syncDirectory := files.writeFile, files.syncDirectory
	var temporary *os.File
	var temporaryInfo os.FileInfo
	files.writeFile = func(file *os.File, raw []byte) error {
		temporary = file
		var err error
		temporaryInfo, err = file.Stat()
		if err != nil {
			return err
		}
		return write(file, raw)
	}
	syncs, overwrites, unlinks := 0, 0, 0
	files.syncDirectory = func(file *os.File) error {
		if file != fixture.directory {
			t.Fatal("startup commit replaced the borrowed directory handle")
		}
		syncs++
		return syncDirectory(file)
	}
	files.renameAt = func(*os.File, string, string) error {
		overwrites++
		return errors.New("fresh startup used replacing rename")
	}
	files.removeAt = func(*os.File, string) error { unlinks++; return errors.New("unexpected startup unlink") }
	closed := trackStartupCommitPeerCloses(&files)
	identity, renamed, err := runStartupCommitPeer(context.Background(), fixture, files)
	if err != nil || !renamed || syncs == 0 || overwrites != 0 || unlinks != 0 {
		t.Fatalf("fresh publish: renamed=%v syncs=%d replacing_rename=%d unlinks=%d error=%v", renamed, syncs, overwrites, unlinks, err)
	}
	info, err := os.Stat(fixture.path)
	if err != nil {
		t.Fatal(err)
	}
	wantIdentity, err := identityFromFileInfo(fixture.path, info)
	if err != nil || identity != wantIdentity || !os.SameFile(info, temporaryInfo) {
		t.Fatalf("published inode differs from exact prepared file: error=%v identity=%+v want=%+v", err, identity, wantIdentity)
	}
	raw, err := os.ReadFile(fixture.path)
	if err != nil || !bytes.Equal(raw, fixture.raw) {
		t.Fatalf("published bytes: error=%v equal=%v", err, bytes.Equal(raw, fixture.raw))
	}
	if _, err := temporary.Stat(); err == nil || temporary.Fd() != ^uintptr(0) {
		t.Fatalf("successful commit leaked original temporary FD: %v", err)
	}
	if _, err := os.Stat(temporary.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful rename left temporary pathname: %v", err)
	}
	assertStartupCommitPeerClosed(t, fixture, *closed, 2)
	assertStartupCommitPeerBorrowed(t, fixture)
}

// TestStartupCommitPeerNoReplaceClosesFinalAbsenceCheckGap creates a foreign
// destination in the final anchor callback after target absence was verified.
// Only the actual kernel no-replace rename can preserve that late target.
func TestStartupCommitPeerNoReplaceClosesFinalAbsenceCheckGap(t *testing.T) {
	fixture := newStartupCommitPeerFixture(t)
	files := defaultFilePrimitives()
	write := files.writeFile
	var temporary *os.File
	files.writeFile = func(file *os.File, raw []byte) error { temporary = file; return write(file, raw) }
	unlinks, overwrites := 0, 0
	files.removeAt = func(*os.File, string) error { unlinks++; return errors.New("unexpected startup unlink") }
	files.renameAt = func(*os.File, string, string) error {
		overwrites++
		return errors.New("fresh startup used replacing rename")
	}
	closed := trackStartupCommitPeerCloses(&files)
	foreign := []byte("late target after the last original-absence callback\n")
	var foreignInfo os.FileInfo
	injected := false
	anchors := func() error {
		if err := fixture.verifyAnchors(); err != nil {
			return err
		}
		if !injected && temporary != nil && temporary.Fd() == ^uintptr(0) {
			injected = true
			file, err := os.OpenFile(fixture.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePermission)
			if err != nil {
				return err
			}
			if err := writeEntireFile(file, foreign); err != nil {
				return errors.Join(err, file.Close())
			}
			foreignInfo, err = file.Stat()
			return errors.Join(err, file.Close())
		}
		return nil
	}
	_, renamed, err := replaceStartupStateFile(context.Background(), fixture.directory, filepath.Base(fixture.path), fixture.path, fixture.raw, files, fixture.verifyBefore, anchors)
	if !errors.Is(err, unix.EEXIST) || renamed || !injected || unlinks != 0 || overwrites != 0 {
		t.Fatalf("final no-replace gate: renamed=%v injected=%v unlinks=%d replacing_rename=%d error=%v", renamed, injected, unlinks, overwrites, err)
	}
	raw, readErr := os.ReadFile(fixture.path)
	info, statErr := os.Stat(fixture.path)
	if readErr != nil || statErr != nil || !bytes.Equal(raw, foreign) || !os.SameFile(info, foreignInfo) {
		t.Fatalf("late target was replaced: read=%v stat=%v equal=%v", readErr, statErr, bytes.Equal(raw, foreign))
	}
	assertStartupCommitPeerTemporary(t, temporary, fixture.raw)
	assertStartupCommitPeerClosed(t, fixture, *closed, 2)
	assertStartupCommitPeerBorrowed(t, fixture)
}
