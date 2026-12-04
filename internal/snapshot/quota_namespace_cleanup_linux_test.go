//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/operation"
	"mydocker/internal/storagequota"
)

// namespaceCleanupTestFence models a real held upstream mutex. It is used only
// to test Snapshot's contract; native fixed-owner authority is tested in slim.
type namespaceCleanupTestFence struct {
	mu                      sync.Mutex
	store                   *FileSnapshotter
	prepared                QuotaNamespaceExposure
	complete                QuotaNamespaceCompletion
	refs                    QuotaNamespaceRelease
	held                    bool
	verifyError, closeError error
	verifies, acquires      int
}

// AcquireNamespace locks before local Snapshot locks and binds exact originals.
func (f *namespaceCleanupTestFence) AcquireNamespace(ctx context.Context, request QuotaCleanupRequest, prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion) (QuotaNamespaceCleanupLease, error) {
	f.mu.Lock()
	f.acquires++
	f.held = true
	if !reflect.DeepEqual(prepared, f.prepared) || complete != f.complete || request != f.refs.Request {
		f.held = false
		f.mu.Unlock()
		return nil, ErrConflict
	}
	return f, nil
}

// Verify requires both actual locks and injects dependency-read uncertainty.
func (f *namespaceCleanupTestFence) Verify(ctx context.Context) (QuotaNamespaceRelease, error) {
	if !f.held || f.mu.TryLock() {
		if f.held {
			f.mu.Unlock()
		}
		return QuotaNamespaceRelease{}, ErrConflict
	}
	if f.store.lifecycle.TryRLock() {
		f.store.lifecycle.RUnlock()
		return QuotaNamespaceRelease{}, ErrConflict
	}
	f.verifies++
	return f.refs, errors.Join(ctx.Err(), f.verifyError)
}

// Close verifies Snapshot released its inner lock before releasing the outer one.
func (f *namespaceCleanupTestFence) Close() error {
	if !f.held {
		return errors.New("test lease double close")
	}
	f.held = false
	f.mu.Unlock()
	if !f.store.lifecycle.TryRLock() {
		return errors.Join(f.closeError, errors.New("lease closed under local lock"))
	}
	f.store.lifecycle.RUnlock()
	return f.closeError
}

// newNamespaceCleanupFixture creates a real fresh source and completed v2 journal
// using syscall-free namespace and quota observations, then binds a test fence.
func newNamespaceCleanupFixture(t *testing.T) (*quotaCreatorFixture, *quotaPublishedManager, QuotaCleanupRequest, *namespaceCleanupTestFence) {
	t.Helper()
	f, ops, owner, observed, bare := namespaceSourceFixture(t)
	calls := 0
	complete, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
		return source.consume(context.Background(), namespaceSourceSession(source, observed), owner, "/target", bare, namespaceSourceTestEffect(t, source, &calls, nil))
	}, ops)
	if err != nil {
		t.Fatal(err)
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	request := QuotaCleanupRequest{Preparation: f.request, OperationID: "namespace-delete", Type: operation.TypeDelete, Fingerprint: f.request.Reservation.Intent.RequestFingerprint}
	fence := &namespaceCleanupTestFence{store: f.snapshotter, prepared: *cloneNamespaceExposure(control.Quota.NamespacePrepared), complete: complete, refs: QuotaNamespaceRelease{SchemaVersion: 1, Request: request, BootID: f.request.Reservation.Epoch.BootID, PreparedSHA256: control.Quota.NamespacePrepared.Checksum, CompleteSHA256: complete.Checksum, OwnerBirthSHA256: strings.Repeat("a", 64), ChildClosedSHA256: strings.Repeat("b", 64), ReleasedSHA256: strings.Repeat("c", 64)}}
	return f, f.snapshotter.quotaManager.(*quotaPublishedManager), request, fence
}

// TestNamespaceQuotaCleanupActualPrefix verifies real reverse payload deletion,
// every data FD Close before Retire, permanent tombstones and no replay/reopen.
func TestNamespaceQuotaCleanupActualPrefix(t *testing.T) {
	f, m, request, fence := newNamespaceCleanupFixture(t)
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	stage, _ := f.snapshotter.stablePaths(control)
	for _, name := range []string{"upper", "work"} {
		if err := os.Mkdir(filepath.Join(stage, name, "nested"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stage, name, "nested", "payload"), []byte("charged"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	authority, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence)
	if err != nil || authority.Validate() != nil || m.retireCalls != 1 {
		t.Fatal(authority, m.retireCalls, err)
	}
	inventory, err := f.snapshotter.QuotaInventory(context.Background())
	if err != nil || len(inventory.Entries) != 1 || inventory.Entries[0].NamespaceRetired == nil || inventory.Entries[0].StagingPresent || inventory.Entries[0].Publication != nil {
		t.Fatal(inventory, err)
	}
	before := recoveryTree(t, f.snapshotter.intentRoot)
	if _, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence); err == nil || m.retireCalls != 1 {
		t.Fatal("same-instance replay", err)
	}
	if err := f.snapshotter.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileSnapshotterWithQuota(filepath.Dir(f.snapshotter.intentRoot), f.snapshotter.chains, m)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.RemoveNamespaceQuota(context.Background(), request, fence); err == nil || m.retireCalls != 1 {
		t.Fatal("reopened owner adopted", err)
	}
	if !reflect.DeepEqual(before, recoveryTree(t, reopened.intentRoot)) {
		t.Fatal("refused reopen changed originals")
	}
}

// TestNamespaceQuotaCleanupUnknownNeverReplays retains all partial effects after
// each write/unlink/sync/FD/lease/retirement response loss and consumes admission.
func TestNamespaceQuotaCleanupUnknownNeverReplays(t *testing.T) {
	for _, fault := range []string{"verify", "delete-write", "delete-response", "payload-unlink", "work-unlink", "upper-unlink", "parent-unlink", "sync", "data-close", "removed-response", "retire", "retired-response", "lease-close"} {
		t.Run(fault, func(t *testing.T) {
			f, m, request, fence := newNamespaceCleanupFixture(t)
			failure := errors.New("childless cleanup response lost")
			control, _ := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			stage, _ := f.snapshotter.stablePaths(control)
			if err := os.WriteFile(filepath.Join(stage, "work", "payload"), []byte("owned"), 0600); err != nil {
				t.Fatal(err)
			}
			f.snapshotter.stableWriteFn = func(path string, value any) error {
				base := filepath.Base(path)
				if fault == "delete-write" && base == "namespace-delete.json" {
					return failure
				}
				if err := writeExclusiveJSON(path, value); err != nil {
					return err
				}
				if fault == "delete-response" && base == "namespace-delete.json" || fault == "removed-response" && base == "namespace-removed.json" || fault == "retired-response" && base == "namespace-retired.json" {
					return failure
				}
				return nil
			}
			ops := f.snapshotter.deleteOperations()
			originalUnlink := ops.unlink
			originalDirectorySync := f.snapshotter.syncDirectoryFn
			syncFired := false
			f.snapshotter.syncDirectoryFn = func(path string) error {
				err := originalDirectorySync(path)
				if fault == "sync" && path == control.Directory {
					if _, present := os.Stat(filepath.Join(path, "namespace-delete.json")); present == nil {
						syncFired = true
						return errors.Join(err, failure)
					}
				}
				return err
			}
			originalClose := ops.close
			ops.unlink = func(fd int, name string, flags int) error {
				if err := originalUnlink(fd, name, flags); err != nil {
					return err
				}
				if fault == "payload-unlink" && name == "payload" || fault == "work-unlink" && name == "work" || fault == "upper-unlink" && name == "upper" || fault == "parent-unlink" && name == filepath.Base(stage) {
					return failure
				}
				return nil
			}
			ops.close = func(file *os.File) error {
				err := originalClose(file)
				if fault == "data-close" {
					return errors.Join(err, failure)
				}
				return err
			}
			f.snapshotter.stableDeleteOps = &ops
			if fault == "verify" {
				fence.verifyError = failure
			}
			if fault == "lease-close" {
				fence.closeError = failure
			}
			if fault == "retire" {
				m.retireError = failure
			}
			authority, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence)
			if err == nil || authority != (storagequota.RetirementAuthority{}) {
				t.Fatal("unknown cleanup succeeded", authority, err)
			}
			if fault == "sync" && !syncFired {
				t.Fatal("sync fault never reached actual control durability")
			}
			retired := m.retireCalls
			before := recoveryTree(t, f.snapshotter.intentRoot)
			fence.verifyError = nil
			fence.closeError = nil
			m.retireError = nil
			f.snapshotter.stableWriteFn = nil
			f.snapshotter.stableDeleteOps = nil
			f.snapshotter.syncDirectoryFn = originalDirectorySync
			if _, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence); err == nil || m.retireCalls != retired {
				t.Fatal("unknown cleanup retried", err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, f.snapshotter.intentRoot)) {
				t.Fatal("refusal changed controls")
			}
		})
	}
}

// TestNamespaceQuotaCleanupRefusesForeignEvidence leaves untouched graphs for
// wrong operations, wrong completion, changed release boot and cross-protocol use.
func TestNamespaceQuotaCleanupRefusesForeignEvidence(t *testing.T) {
	for _, fault := range []string{"wrong-request", "completion", "boot", "missing-owner", "reopened"} {
		t.Run(fault, func(t *testing.T) {
			f, m, request, fence := newNamespaceCleanupFixture(t)
			switch fault {
			case "wrong-request":
				request.Preparation.Key = "foreign"
			case "completion":
				fence.complete.Checksum = strings.Repeat("d", 64)
			case "boot":
				fence.refs.BootID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
			case "missing-owner":
				fence.refs.OwnerBirthSHA256 = ""
			case "reopened":
				f.snapshotter.namespaceBorn = nil
			}
			if _, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence); err == nil || m.retireCalls != 0 {
				t.Fatal("foreign cleanup accepted", err)
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil || control.Quota.NamespaceDelete != nil {
				t.Fatal("foreign cleanup wrote intent", err)
			}
		})
	}
}

// TestNamespaceQuotaCleanupConcurrentSingleAttempt races identical callers;
// exactly one retains both lifecycle locks and may delete/retire the source.
func TestNamespaceQuotaCleanupConcurrentSingleAttempt(t *testing.T) {
	f, m, request, fence := newNamespaceCleanupFixture(t)
	results := make(chan error, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			_, err := f.snapshotter.RemoveNamespaceQuota(context.Background(), request, fence)
			results <- err
		}()
	}
	close(start)
	a, b := <-results, <-results
	if (a == nil) == (b == nil) || m.retireCalls != 1 {
		t.Fatal("concurrent cleanup effects", a, b, m.retireCalls)
	}
}

// TestNamespaceQuotaCleanupNeverUsesLazyDeletion validates the only accepted
// namespace graph layout and rejects historical publication or writable modes.
func TestNamespaceQuotaCleanupNeverUsesLazyDeletion(t *testing.T) {
	f, _, _, _ := newNamespaceCleanupFixture(t)
	control, _ := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	graph, err := namespaceCleanupGraph(control)
	if err != nil || graph.Layout != storagequota.CleanupNamespaceOverlayV1 {
		t.Fatal(graph, err)
	}
	graph.UpperMode = 0755
	if err := graph.ValidateFor(f.request.Reservation); err == nil {
		t.Fatal("namespace mode widened")
	}
	if err := unix.Access(f.snapshotter.intentRoot, unix.R_OK); err != nil {
		t.Fatal(err)
	}
}
