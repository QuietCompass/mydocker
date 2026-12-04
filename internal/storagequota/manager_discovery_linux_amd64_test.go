//go:build linux && amd64

package storagequota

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
)

// discoveryTestOpen reuses a real fixture ledger and exclusively fake ext4/quota
// reads, rebinding the fake kernel to the new discovery-owned root descriptor.
// Its source manager is closed before opening; no native kernel adapter is used.
func discoveryTestOpen(t *testing.T, f *managerFixture, source *Manager, ctx context.Context, files journalIO) (*ManagerDiscovery, error) {
	t.Helper()
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	first := true
	read := func(file *os.File) (directoryIdentity, error) {
		if first {
			f.kernel.fd = int(file.Fd())
			first = false
		}
		return source.readIdentity(file)
	}
	abi := source.abi
	quota := abi.quota
	abi.quota = func(fd int, cmd, id uint32, payload []byte) (uintptr, error) {
		if cmd == quotaGetRecord || cmd == quotaSetRecord || cmd == quotaSync {
			t.Errorf("discovery/activation accessed project quota %#x", cmd)
			return 0, unix.EPERM
		}
		return quota(fd, cmd, id, payload)
	}
	ioctl := abi.ioctl
	abi.ioctl = func(fd int, cmd uint32, payload []byte) (uintptr, error) {
		if cmd != getProjectAttrs {
			t.Error("discovery/activation changed project attributes")
			return 0, unix.EPERM
		}
		return ioctl(fd, cmd, payload)
	}
	abi.fsync = func(int) error { t.Error("discovery/activation kernel fsync"); return unix.EPERM }
	abi.syncfs = func(int) error { t.Error("discovery/activation syncfs"); return unix.EPERM }
	return discoverManagerWithOps(ctx, f.path, f.config, read, source.readEpoch, abi, files)
}

// discoveryTestJournal writes canonical fixture bytes through ordinary files;
// it is used only to construct precise pending or foreign recovery inventories.
func discoveryTestJournal(t *testing.T, path string, journal allocationJournal) {
	t.Helper()
	payload, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(payload, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// discoveryTestEffects records persistent actions independently of read calls;
// the same adapter remains active when activation is explicitly authorized.
func discoveryTestEffects(events *[]string) journalIO {
	ops := nativeJournalIO()
	write, syncFile, rename := ops.write, ops.sync, ops.rename
	ops.write = func(file *os.File, payload []byte) (int, error) {
		*events = append(*events, "write:"+file.Name())
		return write(file, payload)
	}
	ops.sync = func(file *os.File) error { *events = append(*events, "sync:"+file.Name()); return syncFile(file) }
	ops.rename = func(root *os.File, initial bool) error {
		*events = append(*events, fmt.Sprintf("rename:%t", initial))
		return rename(root, initial)
	}
	return ops
}

// TestManagerDiscoveryHeadGateAndOwnershipTransfer proves the no-write gate,
// retained exclusive root flock, immutable List copy and usable Manager handoff.
func TestManagerDiscoveryHeadGateAndOwnershipTransfer(t *testing.T) {
	f := newManagerFixture(t)
	source := f.initialize()
	r, err := source.Reserve(context.Background(), f.intent("original", WorkspaceData))
	if err != nil {
		t.Fatal(err)
	}
	want := append([]Allocation{}, source.journal.Allocations...)
	head, err := os.ReadFile(filepath.Join(f.path, journalName))
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	d, err := discoveryTestOpen(t, f, source, context.Background(), discoveryTestEffects(&events))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	root := d.state.manager.root
	got, err := d.List(context.Background())
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("list: %+v %v", got, err)
	}
	got[0].Intent.OwnerToken = strings.Repeat("ff", 32)
	again, err := d.List(context.Background())
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Fatalf("returned list mutated discovery: %+v %v", again, err)
	}
	if len(events) != 0 {
		t.Fatalf("read-only gate had effects: %v", events)
	}
	other, err := os.Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	lockErr := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if closeErr := other.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if lockErr == nil {
		t.Fatal("discovery did not retain filesystem flock")
	}
	copyHandle := *d
	m, err := d.Activate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	if m.root != root || len(events) == 0 {
		t.Fatal("activation did not transfer original root after durable effects")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := copyHandle.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := root.Stat(); err != nil {
		t.Fatal("old discovery closed active manager FD")
	}
	if _, err := copyHandle.Activate(context.Background()); !errors.Is(err, ErrReopenRequired) {
		t.Fatalf("discovery activated twice: %v", err)
	}
	if _, err := d.List(context.Background()); !errors.Is(err, ErrReopenRequired) {
		t.Fatalf("old discovery still readable: %v", err)
	}
	if got, err := m.InspectAllocation(context.Background(), r); err != nil || got != want[0] {
		t.Fatalf("activated manager unusable: %+v %v", got, err)
	}
	if _, err := m.Reserve(context.Background(), f.intent("later", WorkspaceData)); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(head, mustReadDiscoveryBytes(t, filepath.Join(f.path, journalName))) {
		t.Fatal("real Manager never persisted a later reservation")
	}
}

// mustReadDiscoveryBytes captures only ordinary fixture files for byte-for-byte
// no-effect and original-successor assertions; it never normalizes bad records.
func mustReadDiscoveryBytes(t *testing.T, path string) []byte {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// TestManagerDiscoveryPendingOriginalPromotion keeps a full legitimate pending
// successor visible without promoting it until Activate, including initial next.
func TestManagerDiscoveryPendingOriginalPromotion(t *testing.T) {
	for _, initial := range []bool{false, true} {
		t.Run(fmt.Sprint(initial), func(t *testing.T) {
			f := newManagerFixture(t)
			source := f.initialize()
			var want allocationJournal
			if initial {
				want = source.journal
				if err := os.Rename(filepath.Join(f.path, journalName), filepath.Join(f.path, nextJournalName)); err != nil {
					t.Fatal(err)
				}
			} else {
				source.files.rename = func(*os.File, bool) error { return unix.EIO }
				if _, err := source.Reserve(context.Background(), f.intent("pending", AttemptUpperWork)); err == nil {
					t.Fatal("pending fixture did not stop before rename")
				}
				var err error
				want, err = readJournal(source.root, nextJournalName, nativeJournalIO(), false)
				if err != nil {
					t.Fatal(err)
				}
			}
			raw := mustReadDiscoveryBytes(t, filepath.Join(f.path, nextJournalName))
			var before unix.Stat_t
			if err := unix.Stat(filepath.Join(f.path, nextJournalName), &before); err != nil {
				t.Fatal(err)
			}
			var events []string
			d, err := discoveryTestOpen(t, f, source, context.Background(), discoveryTestEffects(&events))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			})
			got, err := d.List(context.Background())
			if err != nil || !reflect.DeepEqual(got, want.Allocations) || len(events) != 0 {
				t.Fatalf("pending read promoted or lost graph: %+v %v events=%v", got, err, events)
			}
			if !bytes.Equal(raw, mustReadDiscoveryBytes(t, filepath.Join(f.path, nextJournalName))) {
				t.Fatal("discovery changed pending bytes")
			}
			m, err := d.Activate(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := m.Close(); err != nil {
					t.Error(err)
				}
			})
			if m.journal.Checksum != want.Checksum || !bytes.Equal(raw, mustReadDiscoveryBytes(t, filepath.Join(f.path, journalName))) {
				t.Fatal("activation chose different next")
			}
			var after unix.Stat_t
			if err := unix.Stat(filepath.Join(f.path, journalName), &after); err != nil {
				t.Fatal(err)
			}
			if before.Dev != after.Dev || before.Ino != after.Ino {
				t.Fatal("activation copied rather than promoted original next")
			}
			if _, err := os.Lstat(filepath.Join(f.path, nextJournalName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("pending slot remains: %v", err)
			}
		})
	}
}

// TestManagerDiscoveryInvalidInventoryHasNoEffects validates every original
// slot and its binding before sync, including valid foreign next and old schema.
func TestManagerDiscoveryInvalidInventoryHasNoEffects(t *testing.T) {
	for _, fault := range []string{"empty", "marker-only", "head-without-owner", "bad-owner", "bad-head", "bad-next", "foreign-head", "foreign-next", "orphan-next", "old-schema", "epoch"} {
		t.Run(fault, func(t *testing.T) {
			f := newManagerFixture(t)
			source := f.initialize()
			switch fault {
			case "empty":
				for _, name := range []string{ownerMarkerName, journalName} {
					if err := os.Remove(filepath.Join(f.path, name)); err != nil {
						t.Fatal(err)
					}
				}
			case "marker-only":
				if err := os.Remove(filepath.Join(f.path, journalName)); err != nil {
					t.Fatal(err)
				}
			case "head-without-owner":
				if err := os.Remove(filepath.Join(f.path, ownerMarkerName)); err != nil {
					t.Fatal(err)
				}
			case "bad-owner", "bad-head", "bad-next":
				name := ownerMarkerName
				if fault == "bad-head" {
					name = journalName
				}
				if fault == "bad-next" {
					name = nextJournalName
				}
				if err := os.WriteFile(filepath.Join(f.path, name), []byte("{\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "foreign-head", "foreign-next":
				foreign := source.journal
				foreign.Config.ManagerID = strings.Repeat("cd", 32)
				var err error
				foreign, err = sealJournal(foreign)
				if err != nil {
					t.Fatal(err)
				}
				name := journalName
				if fault == "foreign-next" {
					name = nextJournalName
				}
				discoveryTestJournal(t, filepath.Join(f.path, name), foreign)
			case "orphan-next":
				if _, err := source.Reserve(context.Background(), f.intent("already-allocated", WorkspaceData)); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(f.path, journalName), filepath.Join(f.path, nextJournalName)); err != nil {
					t.Fatal(err)
				}
			case "old-schema":
				path := filepath.Join(f.path, ownerMarkerName)
				raw := mustReadDiscoveryBytes(t, path)
				raw = bytes.Replace(raw, []byte(`"schema_version":3`), []byte(`"schema_version":2`), 1)
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.UniqueMountID++ }
			}
			before := discoveryTestInventoryBytes(t, f.path)
			var events []string
			d, err := discoveryTestOpen(t, f, source, context.Background(), discoveryTestEffects(&events))
			if err == nil || d != nil || len(events) != 0 {
				t.Fatalf("invalid inventory had effects: d=%v err=%v events=%v", d, err, events)
			}
			if fault == "empty" && !errors.Is(err, ErrUninitialized) {
				t.Fatalf("empty history classification: %v", err)
			}
			if fault == "marker-only" && !errors.Is(err, ErrUnknown) {
				t.Fatalf("marker-only adopted: %v", err)
			}
			if !reflect.DeepEqual(before, discoveryTestInventoryBytes(t, f.path)) {
				t.Fatal("bad original inventory was repaired")
			}
		})
	}
}

// discoveryTestInventoryBytes preserves raw presence and contents of the three
// fixed slots without decoding, so tests cannot hide repairs through normalization.
func discoveryTestInventoryBytes(t *testing.T, path string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, name := range []string{ownerMarkerName, journalName, nextJournalName} {
		raw, err := os.ReadFile(filepath.Join(path, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		out[name] = string(raw)
	}
	return out
}

// discoveryTestPending leaves a genuine complete Reserve successor by failing
// the production rename, retaining source adapters for read-only rediscovery.
func discoveryTestPending(t *testing.T) (*managerFixture, *Manager) {
	t.Helper()
	f := newManagerFixture(t)
	source := f.initialize()
	source.files.rename = func(*os.File, bool) error { return unix.EIO }
	if _, err := source.Reserve(context.Background(), f.intent("pending", AttemptUpperWork)); err == nil {
		t.Fatal("fixture did not retain pending reservation")
	}
	return f, source
}

// TestManagerDiscoveryRejectsChangedGateInventory rejects same-byte inode swaps,
// new/missing or different valid successors, and configuration drift before sync.
// A failed Activate is consumed; putting old bytes back cannot reuse its handle.
func TestManagerDiscoveryRejectsChangedGateInventory(t *testing.T) {
	for _, fault := range []string{"same-bytes-owner", "same-bytes-head", "same-bytes-next", "remove-next", "new-next", "different-next", "config", "epoch"} {
		t.Run(fault, func(t *testing.T) {
			f, source := discoveryTestPending(t)
			if fault == "new-next" {
				if err := os.Remove(filepath.Join(f.path, nextJournalName)); err != nil {
					t.Fatal(err)
				}
			}
			var events []string
			d, err := discoveryTestOpen(t, f, source, context.Background(), discoveryTestEffects(&events))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			})
			switch fault {
			case "same-bytes-owner", "same-bytes-head", "same-bytes-next":
				name := ownerMarkerName
				if fault == "same-bytes-head" {
					name = journalName
				}
				if fault == "same-bytes-next" {
					name = nextJournalName
				}
				path := filepath.Join(f.path, name)
				raw := mustReadDiscoveryBytes(t, path)
				if err := os.Rename(path, filepath.Join(t.TempDir(), "original")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			case "remove-next":
				if err := os.Remove(filepath.Join(f.path, nextJournalName)); err != nil {
					t.Fatal(err)
				}
			case "new-next":
				discoveryTestJournal(t, filepath.Join(f.path, nextJournalName), d.state.inventory.head.journal)
			case "different-next":
				next := d.state.inventory.next.journal
				next.Allocations = append([]Allocation{}, next.Allocations...)
				next.Allocations[len(next.Allocations)-1].Intent = f.intent("different-valid-next", AttemptUpperWork)
				var err error
				next, err = sealJournal(next)
				if err != nil {
					t.Fatal(err)
				}
				if err := d.state.inventory.head.journal.successor(next); err != nil {
					t.Fatalf("replacement is not a valid alternate successor: %v", err)
				}
				discoveryTestJournal(t, filepath.Join(f.path, nextJournalName), next)
			case "config":
				d.state.manager.config.ManagerID = strings.Repeat("ef", 32)
			case "epoch":
				f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.BootID = "fedcba01-2345-6789-abcd-ef0123456789" }
			}
			before := discoveryTestInventoryBytes(t, f.path)
			got, err := d.List(context.Background())
			if err == nil || got != nil {
				t.Fatalf("changed inventory listed: %+v %v", got, err)
			}
			m, err := d.Activate(context.Background())
			if err == nil || m != nil || len(events) != 0 {
				t.Fatalf("changed inventory activated or synced: m=%v err=%v events=%v", m, err, events)
			}
			if _, err := d.Activate(context.Background()); !errors.Is(err, ErrReopenRequired) {
				t.Fatalf("failed activation reused discovery: %v", err)
			}
			if !reflect.DeepEqual(before, discoveryTestInventoryBytes(t, f.path)) {
				t.Fatal("pre-gate mismatch changed disk inventory")
			}
		})
	}
}

// TestManagerDiscoveryActivationFailuresConsumeHandle separates authorized
// sync/rename failures from discovery, preserves actual partial disk state and
// requires explicit rediscovery before recovering that now-current inventory.
func TestManagerDiscoveryActivationFailuresConsumeHandle(t *testing.T) {
	for _, fault := range []string{"sync-before", "sync-after", "rename-before", "rename-after", "record-close", "replacement-after-close"} {
		t.Run(fault, func(t *testing.T) {
			f, source := discoveryTestPending(t)
			var events []string
			ops := discoveryTestEffects(&events)
			armed, fired := false, false
			syncFile, rename, closeFile := ops.sync, ops.rename, ops.close
			ops.sync = func(file *os.File) error {
				if armed && !fired && (fault == "sync-before" || fault == "sync-after") {
					fired = true
					if fault == "sync-before" {
						return unix.EIO
					}
					return errors.Join(syncFile(file), unix.EIO)
				}
				return syncFile(file)
			}
			ops.rename = func(file *os.File, initial bool) error {
				if armed && !fired && (fault == "rename-before" || fault == "rename-after") {
					fired = true
					if fault == "rename-before" {
						return unix.EIO
					}
					return errors.Join(rename(file, initial), unix.EIO)
				}
				return rename(file, initial)
			}
			ops.close = func(file *os.File) error {
				err := closeFile(file)
				if armed && !fired && file.Name() == nextJournalName && (fault == "record-close" || fault == "replacement-after-close") {
					fired = true
					if fault == "record-close" {
						return errors.Join(err, unix.EIO)
					}
					path := filepath.Join(f.path, journalName)
					raw := mustReadDiscoveryBytes(t, path)
					if err := os.Rename(path, filepath.Join(t.TempDir(), "promoted-original")); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return err
			}
			d, err := discoveryTestOpen(t, f, source, context.Background(), ops)
			if err != nil {
				t.Fatal(err)
			}
			if len(events) != 0 {
				t.Fatalf("discovery reached effects: %v", events)
			}
			rootFD := int(d.state.manager.root.Fd())
			armed = true
			m, err := d.Activate(context.Background())
			if !fired || err == nil || m != nil {
				t.Fatalf("activation fault escaped: fired=%t m=%v err=%v", fired, m, err)
			}
			if _, err := unix.FcntlInt(uintptr(rootFD), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
				t.Fatalf("failed activation retained root lock FD: %v", err)
			}
			if _, err := d.Activate(context.Background()); !errors.Is(err, ErrReopenRequired) {
				t.Fatalf("activation fault did not consume discovery: %v", err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			next, err := discoveryTestOpen(t, f, source, context.Background(), nativeJournalIO())
			if err != nil {
				t.Fatalf("explicit rediscovery lost valid actual inventory: %v", err)
			}
			if err := next.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestManagerDiscoveryCancellationAndAbandonClosesWithoutEffects checks that
// cancellation never reaches sync and that abandoned copied handles cannot close
// a root FD subsequently owned by an independently opened discovery.
func TestManagerDiscoveryCancellationAndAbandonClosesWithoutEffects(t *testing.T) {
	for _, cancelActivation := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelActivation), func(t *testing.T) {
			f, source := discoveryTestPending(t)
			before := discoveryTestInventoryBytes(t, f.path)
			var events []string
			d, err := discoveryTestOpen(t, f, source, context.Background(), discoveryTestEffects(&events))
			if err != nil {
				t.Fatal(err)
			}
			copyHandle := *d
			if cancelActivation {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				if m, err := d.Activate(ctx); !errors.Is(err, context.Canceled) || m != nil {
					t.Fatalf("canceled activation: %v %v", m, err)
				}
			} else if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if len(events) != 0 || !reflect.DeepEqual(before, discoveryTestInventoryBytes(t, f.path)) {
				t.Fatal("abandoned discovery changed persistent state")
			}
			next, err := discoveryTestOpen(t, f, source, context.Background(), nativeJournalIO())
			if err != nil {
				t.Fatal(err)
			}
			if err := copyHandle.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := next.List(context.Background()); err != nil {
				t.Fatalf("old Close damaged new root owner: %v", err)
			}
			if err := next.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestManagerDiscoveryReadAndCloseFailuresRemainUnknown ensures failed opened
// record cleanup preserves errno and is never reclassified as empty history.
// Every owned control/root descriptor is attempted even after an earlier failure.
func TestManagerDiscoveryReadAndCloseFailuresRemainUnknown(t *testing.T) {
	for _, fault := range []string{"root-close", "bad-next-record-close", "abandon-close"} {
		t.Run(fault, func(t *testing.T) {
			f, source := discoveryTestPending(t)
			if fault == "bad-next-record-close" {
				if err := os.WriteFile(filepath.Join(f.path, nextJournalName), []byte("{\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := source.Close(); err != nil {
				t.Fatal(err)
			}
			var events []string
			ops := discoveryTestEffects(&events)
			closeFile := ops.close
			closed := map[string]int{}
			armed := fault != "abandon-close"
			ops.close = func(file *os.File) error {
				err := closeFile(file)
				closed[file.Name()]++
				if armed && ((fault == "root-close" && file.Name() == f.path) || (fault != "root-close" && file.Name() == ownerMarkerName)) {
					return errors.Join(err, unix.ENOENT)
				}
				return err
			}
			d, err := discoveryTestOpen(t, f, source, context.Background(), ops)
			if fault == "abandon-close" {
				if err != nil {
					t.Fatal(err)
				}
				armed = true
				err = d.Close()
				if again := d.Close(); again != nil {
					t.Fatalf("repeat Close repeated error/effect: %v", again)
				}
			} else if d != nil || err == nil {
				t.Fatalf("failed read returned discovery: %v %v", d, err)
			}
			if !errors.Is(err, unix.ENOENT) || errors.Is(err, ErrUninitialized) || len(events) != 0 {
				t.Fatalf("Close failure lost or caused effects: %v %v", err, events)
			}
			if fault != "root-close" && (closed[ownerMarkerName] == 0 || closed[journalName] == 0 || closed[nextJournalName] == 0) {
				t.Fatalf("did not close all original records: %+v", closed)
			}
			if closed[f.path] == 0 {
				t.Fatal("original root was not closed")
			}
		})
	}
}

// TestManagerDiscoverySyncUsesPinnedOriginal prevents a path replacement in the
// first authorized sync hook from selecting the new inode for synchronization or
// continuing to pending promotion; only the retained original FD may be synced.
func TestManagerDiscoverySyncUsesPinnedOriginal(t *testing.T) {
	f, source := discoveryTestPending(t)
	var events []string
	ops := discoveryTestEffects(&events)
	syncFile := ops.sync
	fired := false
	var original uint64
	ops.sync = func(file *os.File) error {
		if !fired && file.Name() == ownerMarkerName {
			fired = true
			var stat unix.Stat_t
			if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
				t.Fatal(err)
			}
			if stat.Ino != original {
				t.Fatal("sync selected a nonoriginal descriptor")
			}
			path := filepath.Join(f.path, ownerMarkerName)
			raw := mustReadDiscoveryBytes(t, path)
			if err := os.Rename(path, filepath.Join(t.TempDir(), "original-owner")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			var named unix.Stat_t
			if err := unix.Stat(path, &named); err != nil {
				t.Fatal(err)
			}
			if named.Ino == original {
				t.Fatal("fixture replacement did not change inode")
			}
		}
		return syncFile(file)
	}
	d, err := discoveryTestOpen(t, f, source, context.Background(), ops)
	if err != nil {
		t.Fatal(err)
	}
	original = d.state.inventory.owner.stat.Ino
	if m, err := d.Activate(context.Background()); !fired || err == nil || m != nil {
		t.Fatalf("replacement during sync escaped: fired=%t m=%v err=%v", fired, m, err)
	}
	if len(events) != 1 || events[0] != "sync:"+ownerMarkerName {
		t.Fatalf("activation continued beyond original sync: %v", events)
	}
	if _, err := os.Stat(filepath.Join(f.path, nextJournalName)); err != nil {
		t.Fatalf("original next was promoted despite mismatch: %v", err)
	}
}
