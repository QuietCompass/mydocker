//go:build linux && amd64

package storagequota

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/operation"
)

// managerFixture uses real private metadata files/flock and injects every quota
// and ext4 identity read; ordinary tests never call a real quota or inode ioctl.
type managerFixture struct {
	t           *testing.T
	path        string
	config      ManagerConfig
	kernel      *fakeQuotaKernel
	records     map[uint32][72]byte
	files       journalIO
	readAdjust  func(*directoryIdentity)
	epochAdjust func(*quotaMountEpoch)
	manager     *Manager
}

// newManagerFixture creates only an ordinary temporary directory and a fake
// ext4 root identity, including a high-bit project range and stable generation.
func newManagerFixture(t *testing.T) *managerFixture {
	t.Helper()
	kernel, file := newFakeQuotaKernel(t)
	if err := os.Chmod(file.Name(), 0o700); err != nil {
		t.Fatal(err)
	}
	f := &managerFixture{t: t, path: file.Name(), config: ManagerConfig{ManagerID: strings.Repeat("ab", 32), FirstProjectID: 0x80000007, LastProjectID: 0x80000009}, kernel: kernel, records: make(map[uint32][72]byte), files: nativeJournalIO()}
	t.Cleanup(func() {
		if f.manager != nil {
			if err := f.manager.Close(); err != nil {
				t.Errorf("manager cleanup close: %v", err)
			}
		}
	})
	return f
}

// open injects stable ext4 identity over real directory stat and keeps the
// quota fake bound to the manager-owned FD rather than its path-verification FDs.
func (f *managerFixture) open(initialize bool) (*Manager, error) {
	return f.openMode(initialize, false)
}

// openMode retains the same real file/lock fixture while selecting the fresh
// operator path separately from the existing recovery-capable initializer.
func (f *managerFixture) openMode(initialize, freshOnly bool) (*Manager, error) {
	first := true
	read := func(file *os.File) (directoryIdentity, error) {
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			return directoryIdentity{}, err
		}
		if first {
			f.kernel.fd = int(file.Fd())
			first = false
		}
		identity := directoryIdentity{FilesystemUUID: strings.Repeat("12", 16), Inode: 2, Generation: 123, Device: uint64(stat.Dev), MountID: 567, UID: stat.Uid, GID: stat.Gid, Mode: uint32(stat.Mode)}
		if f.readAdjust != nil {
			f.readAdjust(&identity)
		}
		return identity, nil
	}
	abi := f.kernel.abi()
	abi.quota = func(fd int, cmd, id uint32, payload []byte) (uintptr, error) {
		project := cmd == 0x80000702 || cmd == 0x80000802
		if project {
			record, ok := f.records[id]
			if !ok {
				record[64] = 63
			}
			f.kernel.record = record
			f.kernel.id = id
		}
		result, err := f.kernel.quotaCall(fd, cmd, id, payload)
		if project {
			f.records[id] = f.kernel.record
		}
		return result, err
	}
	readEpoch := func(file *os.File) (quotaMountEpoch, error) {
		identity, err := read(file)
		if err != nil {
			return quotaMountEpoch{}, err
		}
		epoch := quotaMountEpoch{BootID: "abcdef01-2345-6789-abcd-ef0123456789", Device: identity.Device, MountID: identity.MountID, UniqueMountID: 0x8000000000000001}
		if f.epochAdjust != nil {
			f.epochAdjust(&epoch)
		}
		return epoch, nil
	}
	var original *os.File
	if freshOnly {
		var err error
		original, err = openQuotaRoot(f.path)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err := original.Close(); err != nil {
				f.t.Errorf("close preflight root: %v", err)
			}
		}()
	}
	m, err := openManagerModeWithOps(context.Background(), f.path, f.config, initialize, original, read, readEpoch, abi, f.files)
	if err == nil {
		f.manager = m
	}
	return m, err
}

// initialize opens the fresh fixture and fails the test on setup errors.
func (f *managerFixture) initialize() *Manager {
	f.t.Helper()
	m, err := f.open(true)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

// intent constructs a valid lifecycle owner and fingerprint for either storage
// scope; it does not use a project ID or derive ownership from empty quota usage.
func (f *managerFixture) intent(suffix string, scope Scope) AllocationIntent {
	f.t.Helper()
	kind := operation.TargetWorkspace
	attempt := ""
	if scope == AttemptUpperWork {
		kind = operation.TargetContainer
		attempt = "attempt-" + suffix
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(map[string]string{"request": suffix})
	if err != nil {
		f.t.Fatal(err)
	}
	intent := AllocationIntent{OperationID: operation.OperationID("operation-" + suffix), Target: operation.Target{Kind: kind, ID: "resource-" + suffix}, Generation: 1, RequestFingerprint: fingerprint, SandboxID: "sandbox-one", AttemptID: attempt, Policy: mustPolicy(f.t, scope, Limits{AllocatedBytes: 16777216, Inodes: 128})}
	intent.OwnerToken, err = intent.ownerDigest()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := intent.Validate(); err != nil {
		f.t.Fatal(err)
	}
	return intent
}

// countKernel checks concrete fixed command events, excluding unrelated config
// reads so reservation can prove it made no GETQUOTA/SETQUOTA allocation effects.
func (f *managerFixture) countKernel(command uint32) int {
	count := 0
	want := fmt.Sprintf("quota:%08x", command)
	for _, event := range f.kernel.events {
		if event == want {
			count++
		}
	}
	return count
}

// TestManagerReservationPrepareReopenAndNoReset checks durable original IDs,
// complete manager binding, prepared replay with live usage and no silent repair.
func TestManagerReservationPrepareReopenAndNoReset(t *testing.T) {
	f := newManagerFixture(t)
	if _, err := f.open(false); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("open missing manager: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.path, journalName)); !os.IsNotExist(err) {
		t.Fatal("Open created an allocator")
	}
	m := f.initialize()
	intent := f.intent("first", WorkspaceData)
	r, err := m.Reserve(context.Background(), intent)
	if err != nil {
		t.Fatal(err)
	}
	if r.ProjectID != f.config.FirstProjectID || r.Intent != intent || r.Config != f.config || r.Root.Inode != 2 {
		t.Fatalf("reservation binding %+v", r)
	}
	if f.countKernel(0x80000702) != 0 || f.countKernel(0x80000802) != 0 {
		t.Fatal("reservation queried or changed quota before preparing limits")
	}
	replay, err := m.Reserve(context.Background(), intent)
	if err != nil || replay != r {
		t.Fatalf("reserve replay %+v %v", replay, err)
	}
	changed := intent
	changed.Policy.Inodes++
	if _, err := m.Reserve(context.Background(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed request reused operation: %v", err)
	}
	if _, err := m.PrepareLimits(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if f.countKernel(0x80000802) != 1 {
		t.Fatal("expected one exact SETQUOTA")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = f.open(false)
	if err != nil {
		t.Fatal(err)
	}
	record := f.records[r.ProjectID]
	binary.LittleEndian.PutUint64(record[16:24], 65536)
	binary.LittleEndian.PutUint64(record[40:48], 17)
	f.records[r.ProjectID] = record
	observed, err := m.PrepareLimits(context.Background(), r)
	if err != nil || observed.ChargedBytes != 65536 || observed.ChargedInodes != 17 || f.countKernel(0x80000802) != 1 {
		t.Fatalf("reopen replay reset usage: %+v %v", observed, err)
	}
	clear(record[:64])
	f.records[r.ProjectID] = record
	if _, err := m.PrepareLimits(context.Background(), r); err == nil || f.countKernel(0x80000802) != 1 {
		t.Fatalf("reopen repaired externally cleared limits: %v", err)
	}
	for _, mutate := range []func(*Reservation){func(r *Reservation) { r.Config.ManagerID = strings.Repeat("cd", 32) }, func(r *Reservation) { r.Root.Generation++ }, func(r *Reservation) { r.ProjectID++ }, func(r *Reservation) { r.Intent.RequestFingerprint.SHA256 = strings.Repeat("1", 64) }} {
		foreign := r
		mutate(&foreign)
		if _, err := m.PrepareLimits(context.Background(), foreign); err == nil {
			t.Fatal("foreign reservation accepted")
		}
	}
}

// TestManagerUniqueLockFiniteRangeAndIndependentSnapshots checks the real
// advisory lock, serialized ID exhaustion and nonaliasing metadata copies.
func TestManagerUniqueLockFiniteRangeAndIndependentSnapshots(t *testing.T) {
	f := newManagerFixture(t)
	m := f.initialize()
	if _, err := f.open(false); !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("second manager acquired same inode lock: %v", err)
	}
	// A failed second open must not leave the fake pointing to its now-closed FD.
	f.kernel.fd = int(m.root.Fd())
	for i := 0; i < 3; i++ {
		r, err := m.Reserve(context.Background(), f.intent(fmt.Sprint(i), AttemptUpperWork))
		if err != nil || r.ProjectID != f.config.FirstProjectID+uint32(i) {
			t.Fatalf("allocation %d: %+v %v", i, r, err)
		}
	}
	if _, err := m.Reserve(context.Background(), f.intent("overflow", WorkspaceData)); !errors.Is(err, ErrExhausted) {
		t.Fatalf("range not exhausted: %v", err)
	}
	entries, err := m.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	entries[0].Intent.Policy.Inodes++
	again, err := m.List(context.Background())
	if err != nil || again[0].Intent.Policy.Inodes != 128 {
		t.Fatal("list alias changed durable intent")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = f.open(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reserve(context.Background(), f.intent("overflow-reopen", WorkspaceData)); !errors.Is(err, ErrExhausted) {
		t.Fatal("reopen recycled project IDs", err)
	}
}

// TestManagerConcurrentReservationSerializesIDs verifies one real journal writer
// under goroutine concurrency without running concurrent native quota operations.
func TestManagerConcurrentReservationSerializesIDs(t *testing.T) {
	f := newManagerFixture(t)
	f.config.LastProjectID = f.config.FirstProjectID + 15
	m := f.initialize()
	intents := make([]AllocationIntent, 16)
	for i := range intents {
		intents[i] = f.intent(fmt.Sprint(i), WorkspaceData)
	}
	results := make(chan Reservation, 16)
	failures := make(chan error, 16)
	var wg sync.WaitGroup
	for _, intent := range intents {
		intent := intent
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := m.Reserve(context.Background(), intent)
			if err != nil {
				failures <- err
			} else {
				results <- r
			}
		}()
	}
	wg.Wait()
	close(results)
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	seen := map[uint32]bool{}
	for r := range results {
		if seen[r.ProjectID] {
			t.Fatal("duplicate project ID")
		}
		seen[r.ProjectID] = true
	}
	if len(seen) != 16 {
		t.Fatalf("got %d IDs", len(seen))
	}
	if f.countKernel(0x80000702) != 0 {
		t.Fatal("reservation concurrency caused kernel record allocation")
	}
}

// TestManagerMutationFailuresRetainOriginalReservation covers complete pending
// documents on either side of rename, failed sync/close and unrecoverable partial
// bytes. Every error fences the old instance before another ID can be consumed.
func TestManagerMutationFailuresRetainOriginalReservation(t *testing.T) {
	for _, fault := range []string{"partial-write", "full-write-error", "next-sync", "next-close", "rename-before", "rename-after", "root-sync-after-rename"} {
		t.Run(fault, func(t *testing.T) {
			f := newManagerFixture(t)
			m := f.initialize()
			base := nativeJournalIO()
			fired := false
			renamed := false
			m.files.write = func(file *os.File, payload []byte) (int, error) {
				if !fired && fault == "partial-write" {
					fired = true
					n, err := base.write(file, payload[:len(payload)/2])
					return n, errors.Join(err, unix.EIO)
				}
				n, err := base.write(file, payload)
				if !fired && fault == "full-write-error" {
					fired = true
					return n, errors.Join(err, unix.EIO)
				}
				return n, err
			}
			m.files.sync = func(file *os.File) error {
				if !fired && ((fault == "next-sync" && file.Name() == nextJournalName) || (fault == "root-sync-after-rename" && renamed && file == m.root)) {
					fired = true
					return unix.EIO
				}
				return base.sync(file)
			}
			m.files.close = func(file *os.File) error {
				err := base.close(file)
				if !fired && fault == "next-close" && file.Name() == nextJournalName {
					fired = true
					return errors.Join(err, unix.EIO)
				}
				return err
			}
			m.files.rename = func(root *os.File, initial bool) error {
				if !fired && fault == "rename-before" {
					fired = true
					return unix.EIO
				}
				err := base.rename(root, initial)
				if err == nil {
					renamed = true
				}
				if !fired && fault == "rename-after" {
					fired = true
					return errors.Join(err, unix.EIO)
				}
				return err
			}
			intent := f.intent("failure", WorkspaceData)
			got, err := m.Reserve(context.Background(), intent)
			if !fired || !errors.Is(err, ErrReopenRequired) || got != (Reservation{}) {
				t.Fatalf("fault not fenced: fired=%v result=%+v err=%v", fired, got, err)
			}
			if _, err := m.Reserve(context.Background(), f.intent("different", WorkspaceData)); !errors.Is(err, ErrReopenRequired) {
				t.Fatalf("continued with stale next ID: %v", err)
			}
			if f.countKernel(0x80000702) != 0 || f.countKernel(0x80000802) != 0 {
				t.Fatal("quota action preceded durable reservation")
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			m, err = f.open(false)
			if fault == "partial-write" {
				if err == nil {
					t.Fatal("partial unknown successor silently removed")
				}
				if _, err := os.Stat(filepath.Join(f.path, nextJournalName)); err != nil {
					t.Fatal("partial successor was lost", err)
				}
				return
			}
			if err != nil {
				t.Fatal("complete original successor did not recover", err)
			}
			replay, err := m.Reserve(context.Background(), intent)
			if err != nil || replay.ProjectID != f.config.FirstProjectID {
				t.Fatalf("recovery reassigned operation: %+v %v", replay, err)
			}
			next, err := m.Reserve(context.Background(), f.intent("after-recovery", WorkspaceData))
			if err != nil || next.ProjectID != f.config.FirstProjectID+1 {
				t.Fatalf("lost consumed ID: %+v %v", next, err)
			}
		})
	}
}

// TestManagerPreparedPersistenceFailureDoesNotRepeatKernelSet preserves the
// original reserved checkpoint when limits succeed but metadata commit fails.
func TestManagerPreparedPersistenceFailureDoesNotRepeatKernelSet(t *testing.T) {
	f := newManagerFixture(t)
	m := f.initialize()
	r, err := m.Reserve(context.Background(), f.intent("prepare-failure", AttemptUpperWork))
	if err != nil {
		t.Fatal(err)
	}
	m.files.rename = func(*os.File, bool) error { return unix.EIO }
	if got, err := m.PrepareLimits(context.Background(), r); !errors.Is(err, ErrReopenRequired) || got != (LimitObservation{}) {
		t.Fatalf("prepare failure published authority: %+v %v", got, err)
	}
	if f.countKernel(0x80000802) != 1 {
		t.Fatal("expected initial limit write")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = f.open(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareLimits(context.Background(), r); err != nil || f.countKernel(0x80000802) != 1 {
		t.Fatalf("recovery repeated SET: %v", err)
	}
}

// TestManagerRejectsForeignRootsAndLostHistory checks configured root binding,
// private modes, missing metadata beside old data and symlink/foreign file forms.
func TestManagerRejectsForeignRootsAndLostHistory(t *testing.T) {
	for _, kind := range []string{"subdir-inode", "mode", "uuid", "generation", "manager-id", "range", "missing-head-with-data", "symlink-head", "hardlink-head", "corrupt-head"} {
		t.Run(kind, func(t *testing.T) {
			f := newManagerFixture(t)
			m := f.initialize()
			if _, err := m.Reserve(context.Background(), f.intent("old", WorkspaceData)); err != nil {
				t.Fatal(err)
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			head := filepath.Join(f.path, journalName)
			switch kind {
			case "subdir-inode":
				f.readAdjust = func(id *directoryIdentity) { id.Inode = 9 }
			case "mode":
				if err := os.Chmod(f.path, 0o755); err != nil {
					t.Fatal(err)
				}
			case "uuid":
				f.readAdjust = func(id *directoryIdentity) { id.FilesystemUUID = strings.Repeat("34", 16) }
			case "generation":
				f.readAdjust = func(id *directoryIdentity) { id.Generation++ }
			case "manager-id":
				f.config.ManagerID = strings.Repeat("cd", 32)
			case "range":
				f.config.LastProjectID++
			case "missing-head-with-data":
				if err := os.Remove(head); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(f.path, "old-data"), 0o700); err != nil {
					t.Fatal(err)
				}
			case "symlink-head":
				if err := os.Rename(head, head+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(head+".old", head); err != nil {
					t.Fatal(err)
				}
			case "hardlink-head":
				if err := os.Link(head, head+".other"); err != nil {
					t.Fatal(err)
				}
			case "corrupt-head":
				if err := os.WriteFile(head, []byte("{broken"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.open(true); err == nil {
				t.Fatal("foreign/missing manager authority accepted")
			}
		})
	}
}
