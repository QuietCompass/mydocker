//go:build linux

package shim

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
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

var errAnchorFault = errors.New("injected anchor syscall failure")

// anchorTestOps retains actual ordinary temporary-directory IO while mapping
// only the test user's ownership to root. It never performs privileged changes.
type anchorTestOps struct {
	linuxWallTimeAnchorOps
	calls              []string
	fail               string
	failAt             int
	hits               int
	hook               func(string)
	shortIO            bool
	readInterrupt      bool
	writeInterrupt     bool
	afterRenameFailure bool
	statChange         func(*unix.Stat_t)
}

// step records syscall ordering and permits a deterministic single fault.
func (ops *anchorTestOps) step(name string) error {
	ops.calls = append(ops.calls, name)
	if ops.hook != nil {
		ops.hook(name)
	}
	if name == ops.fail {
		ops.hits++
		if ops.hits == ops.failAt {
			return errAnchorFault
		}
	}
	return nil
}

// anchorFDKind classifies a real ordinary test descriptor without namespace IO.
func anchorFDKind(fd int) string {
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFDIR {
		return "dir"
	}
	return "file"
}

// mapStat injects root credentials for this user's fixture only, preserving all
// real inode, device, mode, link and timestamp observations.
func (ops *anchorTestOps) mapStat(stat unix.Stat_t) unix.Stat_t {
	if stat.Uid == uint32(os.Geteuid()) {
		stat.Uid = 0
	}
	if stat.Gid == uint32(os.Getegid()) {
		stat.Gid = 0
	}
	if ops.statChange != nil {
		ops.statChange(&stat)
	}
	return stat
}

// Stat injects held-descriptor failure or metadata drift independently.
func (ops *anchorTestOps) Stat(fd int) (unix.Stat_t, error) {
	if err := ops.step("stat." + anchorFDKind(fd)); err != nil {
		return unix.Stat_t{}, err
	}
	stat, err := ops.linuxWallTimeAnchorOps.Stat(fd)
	return ops.mapStat(stat), err
}

// StatAt retains real nofollow name readback under the fixture directory.
func (ops *anchorTestOps) StatAt(fd int, name string) (unix.Stat_t, error) {
	if err := ops.step("statat." + name); err != nil {
		return unix.Stat_t{}, err
	}
	stat, err := ops.linuxWallTimeAnchorOps.StatAt(fd, name)
	return ops.mapStat(stat), err
}

// Open records actual fixed names and flags, refusing any accidental path escape.
func (ops *anchorTestOps) Open(fd int, name string, flags int, mode uint32) (int, error) {
	if name != "." && name != WallTimeAnchorFilename && name != wallTimeAnchorPending {
		return -1, errors.New("unexpected anchor path")
	}
	if flags&unix.O_CLOEXEC == 0 || flags&unix.O_NOFOLLOW == 0 {
		return -1, errors.New("unsafe anchor open flags")
	}
	if err := ops.step("open." + name); err != nil {
		return -1, err
	}
	return ops.linuxWallTimeAnchorOps.Open(fd, name, flags, mode)
}

// Read exercises ordinary short reads and Linux-style interrupted negative counts.
func (ops *anchorTestOps) Read(fd int, data []byte) (int, error) {
	if err := ops.step("read"); err != nil {
		return -1, err
	}
	if ops.readInterrupt {
		ops.readInterrupt = false
		return -1, unix.EINTR
	}
	if ops.shortIO && len(data) > 31 {
		data = data[:31]
	}
	return ops.linuxWallTimeAnchorOps.Read(fd, data)
}

// Write preserves actual partial data when later deterministic stages fail.
func (ops *anchorTestOps) Write(fd int, data []byte) (int, error) {
	if err := ops.step("write"); err != nil {
		return -1, err
	}
	if ops.writeInterrupt {
		ops.writeInterrupt = false
		return -1, unix.EINTR
	}
	if ops.shortIO && len(data) > 31 {
		data = data[:31]
	}
	return ops.linuxWallTimeAnchorOps.Write(fd, data)
}

// Chmod is observable and applies only to the fresh exclusive pending file.
func (ops *anchorTestOps) Chmod(fd int, mode uint32) error {
	if err := ops.step("chmod"); err != nil {
		return err
	}
	return ops.linuxWallTimeAnchorOps.Chmod(fd, mode)
}

// Sync distinguishes pending-file durability from each parent-directory boundary.
func (ops *anchorTestOps) Sync(fd int) error {
	if err := ops.step("sync." + anchorFDKind(fd)); err != nil {
		return err
	}
	return ops.linuxWallTimeAnchorOps.Sync(fd)
}

// Close really releases test FDs before reporting uncertainty, matching Linux's
// rule that an error return must not cause a second close of the same number.
func (ops *anchorTestOps) Close(fd int) error {
	err := ops.step("close." + anchorFDKind(fd))
	return errors.Join(err, ops.linuxWallTimeAnchorOps.Close(fd))
}

// Lock injects acquisition/unlock errors without any process lifecycle operation.
func (ops *anchorTestOps) Lock(fd int, flags int) error {
	name := "lock"
	if flags == unix.LOCK_UN {
		name = "unlock"
	}
	err := ops.step(name)
	if err != nil && flags != unix.LOCK_UN {
		return err
	}
	return errors.Join(err, ops.linuxWallTimeAnchorOps.Lock(fd, flags))
}

// RenameNoReplace can model a successful publication with a lost acknowledgement.
func (ops *anchorTestOps) RenameNoReplace(fd int, oldName, newName string) error {
	if err := ops.step("rename"); err != nil {
		return err
	}
	if err := ops.linuxWallTimeAnchorOps.RenameNoReplace(fd, oldName, newName); err != nil {
		return err
	}
	if ops.afterRenameFailure {
		return errAnchorFault
	}
	return nil
}

// anchorStoreFixture opens only a private ordinary test directory and gives
// cleanup ownership to testing; real ext4/ns/cgroup prerequisites are not used.
func anchorStoreFixture(t *testing.T, ops *anchorTestOps) (*FileWallTimeAnchorStore, *os.File, string) {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directory.Close() })
	store, err := newFileWallTimeAnchorStore(directory, wallTimeAnchorBindingFixture(t), ops)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, directory, path
}

// TestWallTimeAnchorStoreDurableRetryAndRetainedDirectory proves first-origin
// immutability across ordinary reopen, all relative names, short IO and EINTR.
func TestWallTimeAnchorStoreDurableRetryAndRetainedDirectory(t *testing.T) {
	ctx := context.Background()
	ops := &anchorTestOps{shortIO: true, readInterrupt: true, writeInterrupt: true}
	store, directory, path := anchorStoreFixture(t, ops)
	if _, found, err := store.Load(ctx); err != nil || found {
		t.Fatalf("fresh: %v %v", found, err)
	}
	ops.calls = nil
	record, err := store.Commit(ctx, 123)
	if err != nil {
		t.Fatal(err)
	}
	var ordered []string
	for _, call := range ops.calls {
		if strings.HasPrefix(call, "sync.") || call == "rename" || call == "chmod" || call == "open.deadline.pending" {
			ordered = append(ordered, call)
		}
	}
	want := []string{"open.deadline.pending", "chmod", "sync.dir", "sync.file", "rename", "sync.dir", "sync.file", "sync.dir"}
	if !reflect.DeepEqual(ordered, want) {
		t.Fatalf("durability order %v", ordered)
	}
	before, _ := os.ReadFile(filepath.Join(path, WallTimeAnchorFilename))
	info, _ := os.Stat(filepath.Join(path, WallTimeAnchorFilename))
	if info.Mode().Perm() != 0600 {
		t.Fatal("anchor not canonical private mode")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = newFileWallTimeAnchorStore(directory, wallTimeAnchorBindingFixture(t), &anchorTestOps{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	got, err := store.Commit(ctx, 900000000000)
	if err != nil || got != record {
		t.Fatalf("retry reset clock: %+v %v", got, err)
	}
	after, _ := os.ReadFile(filepath.Join(path, WallTimeAnchorFilename))
	if !bytes.Equal(before, after) {
		t.Fatal("retry rewrote anchor")
	}
	// Renaming the held directory and replacing the old path cannot redirect IO.
	moved := path + "-retained"
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(moved)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	got, found, err := store.Load(ctx)
	if err != nil || !found || got != record {
		t.Fatalf("retained: %v", err)
	}
	if _, err := os.Stat(filepath.Join(path, WallTimeAnchorFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("path fallback touched replacement")
	}
	if err := directory.Close(); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.Load(ctx); err != nil || !found {
		t.Fatalf("borrowed close invalidated owned FD: %v", err)
	}
}

// TestWallTimeAnchorStoreFaultsPreservePublication checks every mutating stage
// and each acknowledgement failure, preserving all created bytes for recovery.
func TestWallTimeAnchorStoreFaultsPreservePublication(t *testing.T) {
	for _, fault := range []struct {
		name           string
		at             int
		pending, final bool
	}{
		{"open.deadline.pending", 1, false, false}, {"chmod", 1, true, false},
		{"sync.dir", 1, true, false}, {"write", 1, true, false}, {"sync.file", 1, true, false},
		{"rename", 1, true, false}, {"sync.dir", 2, false, true}, {"close.file", 1, false, true},
		{"sync.file", 2, false, true}, {"sync.dir", 3, false, true}, {"close.file", 2, false, true}, {"unlock", 1, false, true},
	} {
		t.Run(fmt.Sprintf("%s-%d", fault.name, fault.at), func(t *testing.T) {
			ops := &anchorTestOps{}
			store, directory, path := anchorStoreFixture(t, ops)
			ops.fail, ops.failAt = fault.name, fault.at
			got, err := store.Commit(context.Background(), 17)
			if !errors.Is(err, errAnchorFault) || got != (WallTimeAnchorRecord{}) {
				t.Fatalf("fault returned data: %+v %v", got, err)
			}
			_, pe := os.Lstat(filepath.Join(path, wallTimeAnchorPending))
			_, fe := os.Lstat(filepath.Join(path, WallTimeAnchorFilename))
			if (pe == nil) != fault.pending || (fe == nil) != fault.final {
				t.Fatalf("residue pending=%v final=%v", pe, fe)
			}
			before, _ := os.ReadFile(filepath.Join(path, WallTimeAnchorFilename))
			_ = store.Close()
			reopened, err := newFileWallTimeAnchorStore(directory, wallTimeAnchorBindingFixture(t), &anchorTestOps{})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			actual, found, err := reopened.Load(context.Background())
			if fault.pending && (!errors.Is(err, ErrWallTimeAnchorCorrupt) || found) {
				t.Fatalf("pending repaired: %v", err)
			}
			if fault.final && (err != nil || !found || actual.StartBoottimeNS != 17) {
				t.Fatalf("published recovery: %+v %v", actual, err)
			}
			after, _ := os.ReadFile(filepath.Join(path, WallTimeAnchorFilename))
			if !bytes.Equal(before, after) {
				t.Fatal("recovery rewrote original")
			}
		})
	}
	// A lost successful rename acknowledgement retains the actual final object.
	ops := &anchorTestOps{afterRenameFailure: true}
	store, directory, _ := anchorStoreFixture(t, ops)
	if _, err := store.Commit(context.Background(), 89); !errors.Is(err, errAnchorFault) {
		t.Fatal(err)
	}
	_ = store.Close()
	reopen, err := newFileWallTimeAnchorStore(directory, wallTimeAnchorBindingFixture(t), &anchorTestOps{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopen.Close()
	got, err := reopen.Commit(context.Background(), 123456)
	if err != nil || got.StartBoottimeNS != 89 {
		t.Fatalf("lost ack reset time: %+v %v", got, err)
	}
}

// TestWallTimeAnchorStoreRejectsUnsafeAndPartial never repairs existing names,
// modes, hardlinks, oversized documents, corrupt checksums or foreign bindings.
func TestWallTimeAnchorStoreRejectsUnsafeAndPartial(t *testing.T) {
	for _, kind := range []string{"empty", "partial", "oversize", "symlink", "hardlink", "directory", "fifo", "mode", "pending", "pending-with-final", "foreign", "crossboot"} {
		t.Run(kind, func(t *testing.T) {
			store, _, path := anchorStoreFixture(t, &anchorTestOps{})
			record, _ := NewWallTimeAnchorRecord(wallTimeAnchorBindingFixture(t), 23)
			payload, _ := json.Marshal(record)
			name := filepath.Join(path, WallTimeAnchorFilename)
			switch kind {
			case "empty":
				payload = nil
			case "partial":
				payload = payload[:55]
			case "oversize":
				payload = bytes.Repeat([]byte("x"), MaxWallTimeAnchorBytes+1)
			case "foreign":
				record.Binding.AttemptID += "-foreign"
				record.ChecksumSHA256, _ = wallTimeAnchorChecksum(record)
				payload, _ = json.Marshal(record)
			case "crossboot":
				record.Binding.Clock.BootID = "21111111-2222-3333-4444-555555555555"
				record.ChecksumSHA256, _ = wallTimeAnchorChecksum(record)
				payload, _ = json.Marshal(record)
			}
			switch kind {
			case "symlink":
				if err := os.Symlink("missing", name); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(name, 0700); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(name, 0600); err != nil {
					t.Fatal(err)
				}
			case "pending":
				if err := os.WriteFile(filepath.Join(path, wallTimeAnchorPending), payload, 0600); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.WriteFile(name, payload, 0600); err != nil {
					t.Fatal(err)
				}
				if kind == "mode" {
					if err := os.Chmod(name, 0640); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "hardlink" {
					if err := os.Link(name, filepath.Join(path, "extra")); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "pending-with-final" {
					if err := os.WriteFile(filepath.Join(path, wallTimeAnchorPending), payload, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, _ := os.Lstat(name)
			if got, found, err := store.Load(context.Background()); err == nil || found || got != (WallTimeAnchorRecord{}) {
				t.Fatalf("unsafe load: %+v %v", got, err)
			}
			if got, err := store.Commit(context.Background(), 900); err == nil || got != (WallTimeAnchorRecord{}) {
				t.Fatalf("unsafe commit: %+v %v", got, err)
			}
			after, _ := os.Lstat(name)
			if before != nil && (after == nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size()) {
				t.Fatal("unsafe artifact was changed")
			}
		})
	}
}

// TestWallTimeAnchorStoreCancelAndClose rejects early and late cancellation,
// keeps a pending consumed gate, and propagates original/duplicate FD failures.
func TestWallTimeAnchorStoreCancelAndClose(t *testing.T) {
	for _, stage := range []string{"early", "write", "rename", "close.file", "unlock"} {
		t.Run(stage, func(t *testing.T) {
			ops := &anchorTestOps{}
			store, _, path := anchorStoreFixture(t, ops)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if stage == "early" {
				cancel()
			} else {
				ops.hook = func(name string) {
					if name == stage {
						cancel()
					}
				}
			}
			if got, err := store.Commit(ctx, 4); !errors.Is(err, context.Canceled) || got != (WallTimeAnchorRecord{}) {
				t.Fatalf("cancel: %+v %v", got, err)
			}
			entries, _ := os.ReadDir(path)
			if stage == "early" && len(entries) != 0 {
				t.Fatal("early cancel mutated directory")
			}
		})
	}
	ops := &anchorTestOps{}
	store, directory, _ := anchorStoreFixture(t, ops)
	ops.fail, ops.failAt = "close.dir", 1
	if err := store.Close(); !errors.Is(err, errAnchorFault) {
		t.Fatalf("close loss: %v", err)
	}
	if err := store.Close(); !errors.Is(err, errAnchorFault) {
		t.Fatal("second close lost uncertainty")
	}
	if _, _, err := store.Load(context.Background()); err == nil {
		t.Fatal("closed store used")
	}
	if _, err := directory.Stat(); err != nil {
		t.Fatal("owned duplicate closed borrowed descriptor")
	}
}

// TestWallTimeAnchorStoreIdentityAndLocks tests independent open descriptions,
// named-file replacement, root metadata and cancellation without timing thresholds.
func TestWallTimeAnchorStoreIdentityAndLocks(t *testing.T) {
	ctx := context.Background()
	ops := &anchorTestOps{}
	store, directory, path := anchorStoreFixture(t, ops)
	second, err := newFileWallTimeAnchorStore(directory, wallTimeAnchorBindingFixture(t), &anchorTestOps{})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := store.enter(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := second.Load(ctx); err == nil {
		t.Fatal("same borrowed FD did not exclude independent store")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := store.Load(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := store.leave(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(ctx, 2); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*unix.Stat_t){func(s *unix.Stat_t) { s.Uid = 123 }, func(s *unix.Stat_t) { s.Gid = 123 }, func(s *unix.Stat_t) {
		if s.Mode&unix.S_IFMT == unix.S_IFDIR {
			s.Mode = unix.S_IFDIR | 0755
		}
	}, func(s *unix.Stat_t) { s.Ino++ }} {
		ops.statChange = mutate
		if _, _, err := store.Load(ctx); err == nil {
			t.Fatal("metadata drift accepted")
		}
		ops.statChange = nil
	}
	ops.hook = func(name string) {
		if name == "read" {
			ops.hook = nil
			original := filepath.Join(path, WallTimeAnchorFilename)
			data, e := os.ReadFile(original)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.Rename(original, original+".retained"); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(original, data, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	if _, _, err := store.Load(ctx); err == nil {
		t.Fatal("same-byte foreign replacement accepted")
	}
}

// TestWallTimeAnchorStoreReadFailuresNeverReturnEvidence independently faults
// every read/sync/close boundary after a real durable record already exists.
func TestWallTimeAnchorStoreReadFailuresNeverReturnEvidence(t *testing.T) {
	for _, fault := range []struct {
		name string
		at   int
	}{
		{"lock", 1}, {"stat.dir", 1}, {"statat.deadline.pending", 1},
		{"open.deadline.json", 1}, {"stat.file", 1}, {"statat.deadline.json", 1},
		{"read", 1}, {"sync.file", 1}, {"sync.dir", 1}, {"close.file", 1}, {"unlock", 1},
	} {
		t.Run(fault.name, func(t *testing.T) {
			ops := &anchorTestOps{}
			store, _, path := anchorStoreFixture(t, ops)
			if _, err := store.Commit(context.Background(), 67); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(path, WallTimeAnchorFilename))
			if err != nil {
				t.Fatal(err)
			}
			ops.fail, ops.failAt, ops.hits = fault.name, fault.at, 0
			got, found, err := store.Load(context.Background())
			if !errors.Is(err, errAnchorFault) || found || got != (WallTimeAnchorRecord{}) {
				t.Fatalf("read fault leaked evidence: %+v %v %v", got, found, err)
			}
			after, err := os.ReadFile(filepath.Join(path, WallTimeAnchorFilename))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("failed read rewrote artifact")
			}
		})
	}
	// Cancellation during close is too late to interrupt fsync but must still
	// prevent a successful observation from being returned to the caller.
	ops := &anchorTestOps{}
	store, _, _ := anchorStoreFixture(t, ops)
	if _, err := store.Commit(context.Background(), 5); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ops.hook = func(name string) {
		if name == "close.file" {
			cancel()
		}
	}
	if got, found, err := store.Load(ctx); !errors.Is(err, context.Canceled) || found || got != (WallTimeAnchorRecord{}) {
		t.Fatalf("late cancel leaked evidence: %+v %v", got, err)
	}
}

// TestWallTimeAnchorStoreConstructorRejectsDescriptors verifies the borrowed
// FD contract without reading host namespaces or changing ownership privileges.
func TestWallTimeAnchorStoreConstructorRejectsDescriptors(t *testing.T) {
	binding := wallTimeAnchorBindingFixture(t)
	if _, err := newFileWallTimeAnchorStore(nil, binding, &anchorTestOps{}); err == nil {
		t.Fatal("nil directory accepted")
	}
	path := t.TempDir()
	file, err := os.Create(filepath.Join(path, "regular"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := newFileWallTimeAnchorStore(file, binding, &anchorTestOps{}); err == nil {
		t.Fatal("regular parent accepted")
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := newFileWallTimeAnchorStore(directory, binding, &anchorTestOps{}); err == nil {
		t.Fatal("permissive parent accepted")
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []bool{true, false} {
		ops := &anchorTestOps{statChange: func(stat *unix.Stat_t) {
			if uid {
				stat.Uid = 123
			} else {
				stat.Gid = 123
			}
		}}
		if _, err := newFileWallTimeAnchorStore(directory, binding, ops); err == nil {
			t.Fatal("foreign parent accepted")
		}
	}
	// If verification fails after retaining the duplicate, its close error is
	// joined with that verification failure; the original FD remains usable.
	ops := &anchorTestOps{fail: "close.dir", failAt: 1}
	count := 0
	ops.hook = func(name string) {
		if name == "stat.dir" {
			count++
			if count == 3 {
				ops.statChange = func(stat *unix.Stat_t) { stat.Ino++ }
			}
		}
	}
	if _, err := newFileWallTimeAnchorStore(directory, binding, ops); !errors.Is(err, ErrUnsafeArtifact) || !errors.Is(err, errAnchorFault) {
		t.Fatalf("constructor close failure lost: %v", err)
	}
	if _, err := directory.Stat(); err != nil {
		t.Fatal("constructor closed borrowed FD")
	}
}

// TestWallTimeAnchorStoreNoReplaceRace preserves an independently published
// final name and this call's pending bytes instead of replacing either origin.
func TestWallTimeAnchorStoreNoReplaceRace(t *testing.T) {
	ops := &anchorTestOps{}
	store, _, path := anchorStoreFixture(t, ops)
	foreign, _ := NewWallTimeAnchorRecord(wallTimeAnchorBindingFixture(t), 900)
	payload, _ := json.Marshal(foreign)
	ops.hook = func(name string) {
		if name == "rename" {
			if err := os.WriteFile(filepath.Join(path, WallTimeAnchorFilename), payload, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, err := store.Commit(context.Background(), 1); !errors.Is(err, unix.EEXIST) || got != (WallTimeAnchorRecord{}) {
		t.Fatalf("clobbered racing destination: %+v %v", got, err)
	}
	actual, err := os.ReadFile(filepath.Join(path, WallTimeAnchorFilename))
	if err != nil || !bytes.Equal(actual, payload) {
		t.Fatal("foreign destination changed")
	}
	if _, err := os.Stat(filepath.Join(path, wallTimeAnchorPending)); err != nil {
		t.Fatal("pending failure evidence removed")
	}
	if _, _, err := store.Load(context.Background()); err == nil {
		t.Fatal("uncertain publication became usable")
	}
}

// TestWallTimeAnchorStoreConcurrentCommit elects one durable origin for queued
// calls on the same store, with no millisecond timing assumptions or workloads.
func TestWallTimeAnchorStoreConcurrentCommit(t *testing.T) {
	store, _, _ := anchorStoreFixture(t, &anchorTestOps{})
	start := make(chan struct{})
	type answer struct {
		record WallTimeAnchorRecord
		err    error
	}
	answers := make(chan answer, 8)
	var waiting sync.WaitGroup
	for i := int64(0); i < 8; i++ {
		waiting.Add(1)
		go func(t0 int64) {
			defer waiting.Done()
			<-start
			record, err := store.Commit(context.Background(), t0)
			answers <- answer{record, err}
		}(i)
	}
	close(start)
	waiting.Wait()
	close(answers)
	var first WallTimeAnchorRecord
	for result := range answers {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if first.SchemaVersion == 0 {
			first = result.record
		}
		if result.record != first {
			t.Fatal("concurrent retry reset original deadline")
		}
	}
}

// TestWallTimeAnchorCommitFreshSameClockCompetition proves fresh authorization
// is atomic and independent of clock equality, including separate store objects
// sharing one borrowed FD and an existing record after ordinary reopen.
func TestWallTimeAnchorCommitFreshSameClockCompetition(t *testing.T) {
	store, directory, _ := anchorStoreFixture(t, &anchorTestOps{})
	start := make(chan struct{})
	type answer struct {
		record  WallTimeAnchorRecord
		created bool
		err     error
	}
	answers := make(chan answer, 8)
	var waiting sync.WaitGroup
	for i := 0; i < 8; i++ {
		waiting.Add(1)
		go func() {
			defer waiting.Done()
			<-start
			record, created, err := store.CommitFresh(context.Background(), 0)
			answers <- answer{record, created, err}
		}()
	}
	close(start)
	waiting.Wait()
	close(answers)
	var first WallTimeAnchorRecord
	fresh := 0
	for result := range answers {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if first.SchemaVersion == 0 {
			first = result.record
		}
		if result.record != first {
			t.Fatal("same-clock competition changed original")
		}
		if result.created {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatalf("same t0 produced %d fresh authorizations", fresh)
	}
	other, err := newFileWallTimeAnchorStore(directory, wallTimeAnchorBindingFixture(t), &anchorTestOps{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for _, t0 := range []int64{0, 99999999} {
		got, created, err := other.CommitFresh(context.Background(), t0)
		if err != nil || created || got != first {
			t.Fatalf("existing replay became fresh: %+v %v %v", got, created, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	got, created, err := other.CommitFresh(context.Background(), 0)
	if err != nil || created || got != first {
		t.Fatalf("original store close reset authorization: %+v %v", got, err)
	}
}

// TestWallTimeAnchorCommitFreshFailedAcknowledgement withholds fresh authority
// after published-file/parent-sync/close/unlock or late-cancellation failures.
// A subsequent process can read the original record but never claim it fresh.
func TestWallTimeAnchorCommitFreshFailedAcknowledgement(t *testing.T) {
	for _, stage := range []string{"sync.dir", "close.file", "unlock", "cancel.close.file", "cancel.unlock", "lost.rename"} {
		t.Run(stage, func(t *testing.T) {
			ops := &anchorTestOps{}
			store, directory, _ := anchorStoreFixture(t, ops)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch stage {
			case "sync.dir":
				ops.fail, ops.failAt = "sync.dir", 2
			case "close.file", "unlock":
				ops.fail, ops.failAt = stage, 1
			case "lost.rename":
				ops.afterRenameFailure = true
			default:
				ops.hook = func(name string) {
					if name == strings.TrimPrefix(stage, "cancel.") {
						cancel()
					}
				}
			}
			got, created, err := store.CommitFresh(ctx, 5)
			if err == nil || created || got != (WallTimeAnchorRecord{}) {
				t.Fatalf("failed acknowledgement authorized fork: %+v %v %v", got, created, err)
			}
			_ = store.Close()
			reopen, err := newFileWallTimeAnchorStore(directory, wallTimeAnchorBindingFixture(t), &anchorTestOps{})
			if err != nil {
				t.Fatal(err)
			}
			defer reopen.Close()
			got, created, err = reopen.CommitFresh(context.Background(), 5)
			if err != nil || created || got.StartBoottimeNS != 5 {
				t.Fatalf("recovered record was fresh: %+v %v %v", got, created, err)
			}
		})
	}
}

// TestWallTimeAnchorCommitFreshIndependentAbsentRace models two controllers
// that both loaded absence. Only the locked first publication receives fresh
// authority; a competing same-clock call and its later replay never do.
func TestWallTimeAnchorCommitFreshIndependentAbsentRace(t *testing.T) {
	ops := &anchorTestOps{}
	store, directory, _ := anchorStoreFixture(t, ops)
	other, err := newFileWallTimeAnchorStore(directory, wallTimeAnchorBindingFixture(t), &anchorTestOps{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx := context.Background()
	for _, current := range []*FileWallTimeAnchorStore{store, other} {
		if _, found, err := current.Load(ctx); err != nil || found {
			t.Fatalf("initial absence: %v %v", found, err)
		}
	}
	entered, release := make(chan struct{}), make(chan struct{})
	ops.hook = func(name string) {
		if name == "write" {
			close(entered)
			<-release
		}
	}
	type answer struct {
		record  WallTimeAnchorRecord
		created bool
		err     error
	}
	result := make(chan answer, 1)
	go func() { record, created, err := store.CommitFresh(ctx, 0); result <- answer{record, created, err} }()
	<-entered
	got, created, err := other.CommitFresh(ctx, 0)
	close(release)
	first := <-result
	if err == nil || created || got != (WallTimeAnchorRecord{}) {
		t.Fatalf("competing call escaped lock: %+v %v %v", got, created, err)
	}
	if first.err != nil || !first.created {
		t.Fatalf("first publication: %+v", first)
	}
	got, created, err = other.CommitFresh(ctx, 0)
	if err != nil || created || got != first.record {
		t.Fatalf("stale absence authorized new fork: %+v %v %v", got, created, err)
	}
}
