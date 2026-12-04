//go:build linux

package filesystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/storagequota"
)

// quotaAcquisitionTestIO keeps real file, inode and durability behavior while
// supplying stable native mount/boot observations without host kernel probes.
func quotaAcquisitionTestIO() quotaAcquisitionIO {
	ops := nativeQuotaAcquisitionIO()
	ops.identity = func(file *os.File) (quotaAcquisitionRoot, error) {
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			return quotaAcquisitionRoot{}, err
		}
		if stat.Mode != unix.S_IFDIR|0700 || stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) {
			return quotaAcquisitionRoot{}, errors.New("fixture root is not private")
		}
		return quotaAcquisitionRoot{Device: uint64(stat.Dev), Inode: stat.Ino, Mount: 11, UniqueMount: 12, NamespaceDevice: 13, NamespaceInode: 14, UID: stat.Uid, GID: stat.Gid, Boot: "abcdef01-2345-6789-abcd-ef0123456789"}, nil
	}
	return ops
}

// newQuotaAcquisitionsFixture owns an ordinary private temporary journal and
// closes every original after its Provider test; no quota/native calls occur.
func newQuotaAcquisitionsFixture(t *testing.T) *QuotaAcquisitions {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := openQuotaAcquisitions(path, true, quotaAcquisitionTestIO())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if store.root != nil {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	return store
}

// reserveOnlyFixture reaches the real EnsureSnapshot cancellation boundary by
// canceling context after a successful fresh Reserve, before Snapshot entry.
func reserveOnlyFixture(t *testing.T) (*providerFixture, *quotaAllocatorFixture, *quotaSnapshotFixture, *quotaMountFixture, *quotaGuardFixture) {
	t.Helper()
	f, allocator, snapshots, mounts, guard := newQuotaProviderFixture(t)
	snapshots.hideInventory = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	allocator.afterReserve = cancel
	if _, err := f.provider.EnsureSnapshot(ctx, guard.original.Request); !errors.Is(err, context.Canceled) {
		t.Fatal("did not stop at original reserve-only boundary", err)
	}
	if len(snapshots.prepared) != 0 {
		t.Fatal("canceled request entered Snapshot")
	}
	store := f.provider.quota.Acquisitions
	if len(store.held) != 3 || store.held[2].record.Stage != "reserved" {
		t.Fatal("missing durable positive reserve-only original")
	}
	return f, allocator, snapshots, mounts, guard
}

// TestReserveOnlyCancellationUsesRealProviderFreeze checks live rollback guard,
// actual provider/mount locks and durable intent before invoking Retire once.
func TestReserveOnlyCancellationUsesRealProviderFreeze(t *testing.T) {
	f, allocator, snapshots, mounts, guard := reserveOnlyFixture(t)
	store := f.provider.quota.Acquisitions
	allocator.retireHook = func() {
		if f.provider.quotaLifecycle.TryRLock() {
			f.provider.quotaLifecycle.RUnlock()
			t.Error("retirement lacked provider writer freeze")
		}
		if mounts.freeze.TryLock() {
			mounts.freeze.Unlock()
			t.Error("retirement lacked original mount freeze")
		}
		if store.held[len(store.held)-1].record.Stage != "cancel-prepared" {
			t.Error("retirement preceded durable cancellation")
		}
	}
	cancel := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
	result, err := f.provider.CancelSnapshotWithGuard(context.Background(), cancel, guard)
	if err != nil || result.Validate() != nil || result.Disposition != providerapi.CleanupRemoved || allocator.retireCalls != 1 || len(snapshots.prepared) != 0 || snapshots.removals != 0 || !mounts.lease.closed {
		t.Fatal("reserve-only cancellation failed", result, err)
	}
	if store.held[len(store.held)-1].record.Stage != "retired" {
		t.Fatal("retirement missing after successful lease close")
	}
	if _, err := f.provider.CancelSnapshotWithGuard(context.Background(), cancel, guard); err == nil || allocator.retireCalls != 1 {
		t.Fatal("retired response replay invented fresh absence")
	}
	if _, err := f.provider.EnsureSnapshot(context.Background(), guard.original.Request); err == nil || len(allocator.calls) != 1 {
		t.Fatal("retired owner reacquired allocation")
	}
}

// TestReserveOnlyRejectsMissingAndChangedAuthority prevents empty receipt sets,
// changed guard state, unknown allocation and direct cleanup from releasing IDs.
func TestReserveOnlyRejectsMissingAndChangedAuthority(t *testing.T) {
	for _, fault := range []string{"nil-guard", "empty-prefix", "changed-cause", "guard-drift", "snapshot-present", "limits-prepared", "source", "mount", "unguarded", "root-replaced", "record-replaced"} {
		t.Run(fault, func(t *testing.T) {
			f, allocator, snapshots, mounts, guard := reserveOnlyFixture(t)
			cancel := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
			var live providerapi.SnapshotCleanupGuard = guard
			switch fault {
			case "nil-guard":
				live = nil
			case "empty-prefix":
				guard.original.Fence.Receipts = [3]ownership.Receipt{}
			case "changed-cause":
				guard.original.Fence.RollbackCause.Message = "different original"
			case "guard-drift":
				guard.hook = func(calls int) {
					if calls > 1 {
						guard.err = errors.New("guard revoked")
					}
				}
			case "snapshot-present":
				snapshots.hideInventory = false
			case "limits-prepared":
				allocator.allocationState = storagequota.AllocationLimitsPrepared
			case "source":
				f.provider.sources[sourceID(cancel.Request.Owner)] = sourceBinding{}
			case "mount":
				mounts.err = errors.New("unknown host mount")
			case "unguarded":
				if _, err := f.provider.CancelSnapshot(context.Background(), cancel); err == nil {
					t.Fatal("unguarded cancellation admitted")
				}
				if _, err := f.provider.RemoveSnapshot(context.Background(), providerapi.OwnedReceiptRequest{}); err == nil {
					t.Fatal("unguarded removal admitted")
				}
				return
			case "root-replaced":
				store := f.provider.quota.Acquisitions
				if err := os.Rename(store.path, store.path+"-original"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.RemoveAll(store.path + "-original"); err != nil {
						t.Error(err)
					}
				})
				if err := os.Mkdir(store.path, 0700); err != nil {
					t.Fatal(err)
				}
			case "record-replaced":
				store := f.provider.quota.Acquisitions
				path := filepath.Join(store.path, quotaAcquisitionName(2))
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if result, err := f.provider.CancelSnapshotWithGuard(context.Background(), cancel, live); err == nil || result != (providerapi.CleanupObservation{}) || allocator.retireCalls != 0 {
				t.Fatal("uncertain authority retired", result, err, allocator.retireCalls)
			}
		})
	}
}

// TestAcquisitionDurabilityAndCloseFaultsNeverComplete preserves every failed
// append/response/close prefix, never upgrading its later absence to authority.
func TestAcquisitionDurabilityAndCloseFaultsNeverComplete(t *testing.T) {
	for _, fault := range []string{"birth-write", "birth-sync", "birth-close", "reserve-response", "reserved-write", "entered-write", "cancel-write", "retire-response", "lease-close", "retired-write"} {
		t.Run(fault, func(t *testing.T) {
			f, allocator, snapshots, mounts, guard := newQuotaProviderFixture(t)
			snapshots.hideInventory = true
			store := f.provider.quota.Acquisitions
			ops := store.ops
			ctx, cancelContext := context.WithCancel(context.Background())
			defer cancelContext()
			if fault != "entered-write" {
				allocator.afterReserve = cancelContext
			}
			if fault == "reserve-response" {
				allocator.reserveErr = errors.New("Reserve response lost")
			}
			stage := map[string]string{"birth-write": "birth", "birth-sync": "birth", "birth-close": "birth", "reserved-write": "reserved", "entered-write": "entered", "cancel-write": "cancel-prepared", "retired-write": "retired"}[fault]
			writerName := ""
			store.ops.write = func(file *os.File, raw []byte) (int, error) {
				var record quotaAcquisitionRecord
				if err := json.Unmarshal(raw, &record); err != nil {
					return 0, err
				}
				if record.Stage == stage {
					writerName = file.Name()
					if strings.HasSuffix(fault, "write") {
						return 0, errors.New("injected partial write")
					}
				}
				return ops.write(file, raw)
			}
			store.ops.sync = func(file *os.File) error {
				if fault == "birth-sync" && file.Name() == writerName {
					return errors.New("injected fsync response loss")
				}
				return ops.sync(file)
			}
			store.ops.close = func(file *os.File) error {
				err := ops.close(file)
				if fault == "birth-close" && file.Name() == writerName {
					return errors.Join(err, errors.New("injected writer Close response loss"))
				}
				return err
			}
			if _, err := f.provider.EnsureSnapshot(ctx, guard.original.Request); err == nil {
				t.Fatal("injected failure unexpectedly created Snapshot")
			}
			if fault == "retire-response" {
				allocator.retireErr = errors.New("Retire response lost")
			}
			if fault == "lease-close" {
				mounts.failClose = true
			}
			request := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
			if result, err := f.provider.CancelSnapshotWithGuard(context.Background(), request, guard); err == nil || result != (providerapi.CleanupObservation{}) {
				t.Fatal("uncertainty produced completed cleanup", result, err)
			}
			calls := allocator.retireCalls
			if _, err := f.provider.CancelSnapshotWithGuard(context.Background(), request, guard); err == nil || calls != allocator.retireCalls {
				t.Fatal("uncertain retirement retried")
			}
			for _, held := range store.held {
				if held.record.Stage == "retired" {
					t.Fatal("failure published completed retirement")
				}
			}
			store.ops = ops
		})
	}
}

// TestAcquisitionReopenAndForeignControlsAreReadOnly rejects reinitialization,
// cross-boot adoption, unknown files and FIFO controls before reading payloads.
func TestAcquisitionReopenAndForeignControlsAreReadOnly(t *testing.T) {
	for _, fault := range []string{"complete", "fifo", "missing-birth", "boot", "version", "unknown-file"} {
		t.Run(fault, func(t *testing.T) {
			f, _, _, _, guard := reserveOnlyFixture(t)
			store := f.provider.quota.Acquisitions
			path := store.path
			if _, err := openQuotaAcquisitions(path, true, quotaAcquisitionTestIO()); err == nil {
				t.Fatal("concurrent store lock succeeded")
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			ops := quotaAcquisitionTestIO()
			switch fault {
			case "fifo":
				name := filepath.Join(path, quotaAcquisitionName(2))
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(name, 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-birth":
				if err := os.Remove(filepath.Join(path, quotaAcquisitionName(1))); err != nil {
					t.Fatal(err)
				}
			case "boot":
				original := ops.identity
				ops.identity = func(f *os.File) (quotaAcquisitionRoot, error) {
					id, err := original(f)
					id.Boot = "11111111-2222-3333-4444-555555555555"
					return id, err
				}
			case "version":
				name := filepath.Join(path, quotaAcquisitionName(0))
				raw, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				raw = bytes.Replace(raw, []byte(`"schema_version":1`), []byte(`"schema_version":2`), 1)
				if err := os.WriteFile(name, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "unknown-file":
				if err := os.WriteFile(filepath.Join(path, "foreign"), []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			reopened, err := openQuotaAcquisitions(path, false, ops)
			if fault != "complete" {
				if err == nil {
					_ = reopened.Close()
					t.Fatal("unknown controls adopted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := reopened.Close(); err != nil {
					t.Error(err)
				}
			}()
			if count, digest, err := reopened.Inspect(); err != nil || count != 3 || digest == "" {
				t.Fatal("readonly original missing", count, digest, err)
			}
			if err := reopened.acquisitionCheck(context.Background()); err == nil {
				t.Fatal("reopened original activated")
			}
			if _, err := openQuotaAcquisitions(path, true, ops); err == nil {
				t.Fatal("existing root initialized")
			}
			if _, err := f.provider.EnsureSnapshot(context.Background(), guard.original.Request); err == nil {
				t.Fatal("closed store reached Reserve")
			}
		})
	}
}

// TestAcquisitionCloseConsumesDescriptorsOnce remembers a failed original close
// without retrying its potentially reused numeric descriptor on later Close.
func TestAcquisitionCloseConsumesDescriptorsOnce(t *testing.T) {
	store := newQuotaAcquisitionsFixture(t)
	original := store.ops.close
	calls := 0
	store.ops.close = func(file *os.File) error {
		calls++
		return errors.Join(original(file), errors.New("close response lost"))
	}
	first := store.Close()
	count := calls
	if first == nil || store.Close() == nil || calls != count || count != 2 {
		t.Fatal("Close retried original descriptor", calls, count)
	}
}

// TestAcquisitionConcurrentEnsureAndRecoveryRejectReplay serializes duplicate
// requests and ensures a reserve-only inventory cannot look like an empty graph.
func TestAcquisitionConcurrentEnsureAndRecoveryRejectReplay(t *testing.T) {
	f, allocator, snapshots, _, guard := newQuotaProviderFixture(t)
	snapshots.hideInventory = true
	start := make(chan struct{})
	var workers sync.WaitGroup
	for i := 0; i < 2; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			_, _ = f.provider.EnsureSnapshot(context.Background(), guard.original.Request)
		}()
	}
	close(start)
	workers.Wait()
	if len(allocator.calls) != 1 || len(snapshots.prepared) != 1 {
		t.Fatal("same owner entered more than once")
	}
	if _, err := f.provider.Discover(context.Background()); err == nil {
		t.Fatal("private acquisition adopted as empty graph")
	}
	if _, err := f.provider.Recover(context.Background()); err == nil {
		t.Fatal("private acquisition recovered automatically")
	}
	if !reflect.DeepEqual(f.provider.quota.Acquisitions.held[3].record.Stage, "entered") {
		t.Fatal("entry gate lost")
	}
}

// TestAcquisitionBindsAllocatorBeforeBirth proves the private control filesystem
// is separate before any Reserve call and retains the original on binding drift.
func TestAcquisitionBindsAllocatorBeforeBirth(t *testing.T) {
	for _, fault := range []string{"same-filesystem", "boot", "binding-after-birth"} {
		t.Run(fault, func(t *testing.T) {
			f, allocator, snapshots, _, guard := newQuotaProviderFixture(t)
			snapshots.hideInventory = true
			store := f.provider.quota.Acquisitions
			switch fault {
			case "same-filesystem":
				allocator.reservation.Epoch.Device = store.identity.Device
			case "boot":
				allocator.reservation.Epoch.BootID = "11111111-2222-3333-4444-555555555555"
			case "binding-after-birth":
				write := store.ops.write
				store.ops.write = func(file *os.File, raw []byte) (int, error) {
					var record quotaAcquisitionRecord
					if err := json.Unmarshal(raw, &record); err != nil {
						return 0, err
					}
					if record.Stage == "birth" {
						allocator.reservation.Epoch.UniqueMountID++
					}
					return write(file, raw)
				}
			}
			if _, err := f.provider.EnsureSnapshot(context.Background(), guard.original.Request); err == nil || len(allocator.calls) != 0 || len(snapshots.prepared) != 0 {
				t.Fatal("allocator binding drift reached a new reservation", err)
			}
			want := 1
			if fault == "binding-after-birth" {
				want = 2
			}
			if len(store.held) != want {
				t.Fatal("unexpected birth boundary", len(store.held), want)
			}
		})
	}
}

// TestAcquisitionDiscoveryRechecksConcurrentBirth prevents an empty Snapshot
// inventory from hiding a creator that passed the first acquisition inspection.
func TestAcquisitionDiscoveryRechecksConcurrentBirth(t *testing.T) {
	f, allocator, snapshots, _, guard := newQuotaProviderFixture(t)
	snapshots.hideInventory = true
	snapshots.inventoryHook = func() {
		if _, err := f.provider.EnsureSnapshot(context.Background(), guard.original.Request); err == nil {
			t.Error("expected fixture creator interruption")
		}
	}
	if _, err := f.provider.Discover(context.Background()); err == nil || len(allocator.calls) != 1 {
		t.Fatal("discovery ignored concurrent acquisition", err)
	}
	fresh, _, _, _, _ := newQuotaProviderFixture(t)
	if _, err := fresh.provider.Recover(context.Background()); err == nil {
		t.Fatal("empty quota graph granted activation")
	}
}

// TestAcquisitionVerifyCloseLossPermanentlyFencesReserved preserves uncertainty
// when an ordinary verification FD close reports lost response before retirement.
func TestAcquisitionVerifyCloseLossPermanentlyFencesReserved(t *testing.T) {
	f, allocator, _, _, guard := reserveOnlyFixture(t)
	store := f.provider.quota.Acquisitions
	original := store.ops.close
	failed := false
	store.ops.close = func(file *os.File) error {
		err := original(file)
		if !failed && strings.HasPrefix(file.Name(), "verify-") {
			failed = true
			return errors.Join(err, errors.New("verification Close response lost"))
		}
		return err
	}
	request := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
	if _, err := f.provider.CancelSnapshotWithGuard(context.Background(), request, guard); err == nil || !failed {
		t.Fatal("verification close loss admitted cancellation")
	}
	store.ops.close = original
	if _, err := f.provider.CancelSnapshotWithGuard(context.Background(), request, guard); err == nil || allocator.retireCalls != 0 {
		t.Fatal("reserved instance recovered itself after Close loss")
	}
}

// TestAcquisitionRejectsUnsafeAncestorsAndBootSyntax keeps temporary-file tests
// inside private leaves while rejecting writable ancestors and malformed UUIDs.
func TestAcquisitionRejectsUnsafeAncestorsAndBootSyntax(t *testing.T) {
	for _, value := range []string{"", "00000000-0000-0000-0000-000000000000", "ABCDEF01-2345-6789-abcd-ef0123456789", "abcdef01_2345-6789-abcd-ef0123456789", "abcdef01-2345-6789-abcd-ef0123456789\n", "abcdef01-2345-6789-abcd-ef012345678z"} {
		if quotaAcquisitionBootID(value) {
			t.Fatal("malformed boot accepted", value)
		}
	}
	if !quotaAcquisitionBootID("abcdef01-2345-6789-abcd-ef0123456789") {
		t.Fatal("canonical boot rejected")
	}
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(parent, 0700); err != nil {
			t.Error(err)
		}
	}()
	if store, err := openQuotaAcquisitions(root, true, quotaAcquisitionTestIO()); err == nil {
		_ = store.Close()
		t.Fatal("writable ancestor admitted")
	}
}

// TestReserveOnlyDependencyUnknownPermanentlyFencesInstance covers dependency
// read/Close errors before cancel-prepared. Restoring the dependency cannot let
// the same live reserved original reach a second observation or retirement.
func TestReserveOnlyDependencyUnknownPermanentlyFencesInstance(t *testing.T) {
	for _, point := range []string{"allocator-inspect", "mount-verify", "snapshot-inventory"} {
		t.Run(point, func(t *testing.T) {
			f, allocator, snapshots, mounts, guard := reserveOnlyFixture(t)
			unknown := errors.New("dependency temporary original Close response lost")
			switch point {
			case "allocator-inspect":
				allocator.inspectErr = unknown
			case "mount-verify":
				mounts.verifyErr = unknown
			case "snapshot-inventory":
				snapshots.inventoryErr = unknown
			}
			request := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
			result, err := f.provider.CancelSnapshotWithGuard(context.Background(), request, guard)
			if !errors.Is(err, unknown) || result != (providerapi.CleanupObservation{}) || allocator.retireCalls != 0 || !f.provider.quota.Acquisitions.tainted {
				t.Fatal("dependency unknown did not consume live cancellation", result, err)
			}
			if mounts.lease == nil || !mounts.lease.closed {
				t.Fatal("unknown dependency leaked acquired mount freeze")
			}
			inspects, inventories, guards := allocator.inspectCalls, snapshots.inventoryCalls, guard.calls
			allocator.inspectErr, mounts.verifyErr, snapshots.inventoryErr = nil, nil, nil
			result, err = f.provider.CancelSnapshotWithGuard(context.Background(), request, guard)
			if err == nil || result != (providerapi.CleanupObservation{}) || allocator.retireCalls != 0 || allocator.inspectCalls != inspects || snapshots.inventoryCalls != inventories || guard.calls != guards {
				t.Fatal("unknown dependency was retried", result, err)
			}
			if last, _ := f.provider.quota.Acquisitions.latest(request.Request.Owner.Token); last.Stage != "reserved" {
				t.Fatal("unknown read published speculative cleanup")
			}
		})
	}
}

// TestReserveOnlyMountLeaseMustMatchBirthNamespace rejects a stable but unrelated
// namespace even when owner, boot, target and all nonzero-shape checks match.
func TestReserveOnlyMountLeaseMustMatchBirthNamespace(t *testing.T) {
	for _, field := range []string{"device", "inode"} {
		t.Run(field, func(t *testing.T) {
			f, allocator, _, mounts, guard := reserveOnlyFixture(t)
			if field == "device" {
				mounts.namespaceDevice++
			} else {
				mounts.namespaceInode++
			}
			request := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
			if result, err := f.provider.CancelSnapshotWithGuard(context.Background(), request, guard); err == nil || result != (providerapi.CleanupObservation{}) || allocator.retireCalls != 0 || !f.provider.quota.Acquisitions.tainted {
				t.Fatal("foreign mount namespace retired original allocation", result, err)
			}
		})
	}
}

// TestReserveOnlyMismatchedRequestDoesNotAcquireVerification distinguishes a bad
// caller request from uncertainty while verifying the actual retained original.
func TestReserveOnlyMismatchedRequestDoesNotAcquireVerification(t *testing.T) {
	f, allocator, _, _, guard := reserveOnlyFixture(t)
	wrong := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
	wrong.Request.ImageDigest = "sha256:" + strings.Repeat("f", 64)
	if wrong.Validate() != nil {
		t.Fatal("fixture must remain structurally valid")
	}
	if _, err := f.provider.CancelSnapshotWithGuard(context.Background(), wrong, guard); err == nil || f.provider.quota.Acquisitions.tainted || allocator.retireCalls != 0 || guard.calls != 0 {
		t.Fatal("wrong request entered original verification", err)
	}
	correct := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
	if result, err := f.provider.CancelSnapshotWithGuard(context.Background(), correct, guard); err != nil || result.Validate() != nil || allocator.retireCalls != 1 {
		t.Fatal("correct original was consumed by mismatched request", result, err)
	}
}
