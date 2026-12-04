//go:build linux

package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/bundle"
	mountapi "mydocker/internal/mount"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
)

// quotaAllocatorFixture captures the exact original request and deliberately
// models only allocator output; no quota syscall is invoked in these tests.
type quotaAllocatorFixture struct {
	reservation     storagequota.Reservation
	calls           []storagequota.AllocationIntent
	corrupt         bool
	afterReserve    func()
	reserveErr      error
	allocationState storagequota.AllocationState
	retireErr       error
	inspectErr      error
	inspectCalls    int
	retireCalls     int
	retireHook      func()
}

// ObserveOriginal supplies the fixture's original incarnation before birth.
func (allocator *quotaAllocatorFixture) ObserveOriginal(context.Context) (storagequota.ManagerOriginal, error) {
	return storagequota.ManagerOriginal{SchemaVersion: 1, Config: allocator.reservation.Config, Root: allocator.reservation.Root, Epoch: allocator.reservation.Epoch}, nil
}

// ReserveFresh returns the independently configured original or a substituted
// policy, allowing the provider to reject corruption before Snapshot effects.
func (allocator *quotaAllocatorFixture) ReserveFresh(_ context.Context, intent storagequota.AllocationIntent, original storagequota.ManagerOriginal) (storagequota.Reservation, error) {
	if !original.Matches(allocator.reservation) {
		return storagequota.Reservation{}, errors.New("fixture allocator original changed")
	}
	allocator.calls = append(allocator.calls, intent)
	value := allocator.reservation
	if allocator.corrupt {
		value.Intent.RequestFingerprint.SHA256 = strings.Repeat("f", 64)
	}
	if allocator.afterReserve != nil {
		allocator.afterReserve()
	}
	return value, allocator.reserveErr
}

// InspectAllocation supplies ordinary state counterexamples without kernel I/O.
func (allocator *quotaAllocatorFixture) InspectAllocation(_ context.Context, reservation storagequota.Reservation) (storagequota.Allocation, error) {
	allocator.inspectCalls++
	if allocator.inspectErr != nil {
		return storagequota.Allocation{}, allocator.inspectErr
	}
	stage := allocator.allocationState
	if stage == "" {
		stage = storagequota.AllocationReserved
	}
	return storagequota.Allocation{ProjectID: reservation.ProjectID, Intent: reservation.Intent, State: stage}, nil
}

// RetireReserved records only test invocation; real manager tests verify durable effects.
func (allocator *quotaAllocatorFixture) RetireReserved(_ context.Context, reservation storagequota.Reservation, proof storagequota.RetirementProof) (storagequota.RetirementAuthority, error) {
	allocator.retireCalls++
	if allocator.retireHook != nil {
		allocator.retireHook()
	}
	return storagequota.RetirementAuthority{SchemaVersion: 1, Reservation: reservation, Retirement: storagequota.RetirementCheckpoint{FromState: storagequota.AllocationReserved, Proof: proof}}, allocator.retireErr
}

// quotaGuardFixture is a test-only guard. Separate engine tests prove that the
// production implementation reads the Store and retains its actual target lock.
type quotaGuardFixture struct {
	original providerapi.SnapshotRollbackState
	err      error
	calls    int
	hook     func(int)
}

// Verify returns the unchanged fixture original unless a deterministic boundary
// revokes it; it never grants a real runtime lifecycle capability.
func (guard *quotaGuardFixture) Verify(context.Context) (providerapi.SnapshotRollbackState, error) {
	guard.calls++
	if guard.hook != nil {
		guard.hook(guard.calls)
	}
	return guard.original, guard.err
}

// quotaMountFixture retains an actual mutex in addition to the existing fake
// mount store, so the production provider fence must close its acquisition lease.
type quotaMountFixture struct {
	*fakeMountManager
	freeze          sync.Mutex
	lease           *quotaMountLeaseFixture
	err             error
	failClose       bool
	verifyErr       error
	namespaceDevice uint64
	namespaceInode  uint64
}

// AcquireQuotaAbsence models only already-absent host state and holds a real
// lock until Close, with a retained exact owner/target/boot observation.
func (mounts *quotaMountFixture) AcquireQuotaAbsence(_ context.Context, owner ownership.OwnerKey, target, boot string) (mountapi.QuotaAbsenceLease, error) {
	if mounts.err != nil {
		return nil, mounts.err
	}
	mounts.freeze.Lock()
	mounts.lease = &quotaMountLeaseFixture{parent: mounts, evidence: mountapi.QuotaAbsenceEvidence{Owner: owner, TargetID: target, BootID: boot, NamespaceDevice: mounts.namespaceDevice, NamespaceInode: mounts.namespaceInode}}
	return mounts.lease, nil
}

// quotaMountLeaseFixture serializes borrowed verification with idempotent close.
type quotaMountLeaseFixture struct {
	parent   *quotaMountFixture
	evidence mountapi.QuotaAbsenceEvidence
	closed   bool
	verifies int
}

// Verify rejects reuse after release and checks that the freeze is actually held.
func (lease *quotaMountLeaseFixture) Verify(ctx context.Context) (mountapi.QuotaAbsenceEvidence, error) {
	if lease.closed {
		return mountapi.QuotaAbsenceEvidence{}, errors.New("fixture lease closed")
	}
	if err := ctx.Err(); err != nil {
		return mountapi.QuotaAbsenceEvidence{}, err
	}
	if lease.parent.freeze.TryLock() {
		lease.parent.freeze.Unlock()
		return mountapi.QuotaAbsenceEvidence{}, errors.New("fixture freeze is not held")
	}
	lease.verifies++
	if lease.parent.verifyErr != nil {
		return mountapi.QuotaAbsenceEvidence{}, lease.parent.verifyErr
	}
	return lease.evidence, nil
}

// Close releases the test acquisition freeze once while preserving injected
// release errors, which production cleanup must not report as success.
func (lease *quotaMountLeaseFixture) Close() error {
	if !lease.closed {
		lease.closed = true
		lease.parent.freeze.Unlock()
	}
	if lease.parent.failClose {
		return errors.New("mount lease close failed")
	}
	return nil
}

// quotaSnapshotFixture models pending reserved creation but delegates lifecycle
// exclusion to the real provider fence; snapshot package tests cover real payload
// deletion and allocator retirement with ordinary temporary files separately.
type quotaSnapshotFixture struct {
	*fakeSnapshotter
	owner           *Provider
	entry           snapshot.QuotaInventoryEntry
	prepared        []snapshot.QuotaRequest
	removals        int
	failAfterRetire bool
	resultCorrupt   bool
	verifyHook      func(snapshot.QuotaCleanupLease)
	hideInventory   bool
	inventoryHook   func()
	inventoryErr    error
	inventoryCalls  int
}

// PrepareExposureTrackedQuota captures input before a deterministic creator failure;
// this verifies reservation provenance without inventing a published Snapshot.
func (backend *quotaSnapshotFixture) PrepareExposureTrackedQuota(_ context.Context, request snapshot.QuotaRequest) (snapshot.Snapshot, error) {
	backend.prepared = append(backend.prepared, request)
	return snapshot.Snapshot{}, errors.New("creator interrupted after original reservation")
}

// RecordQuotaMountExposure is unused by the pending-prefix fixture; mount and
// Snapshot suites independently verify the durable exposure transition.
func (backend *quotaSnapshotFixture) RecordQuotaMountExposure(context.Context, snapshot.QuotaPublicationOriginal) error {
	return nil
}

// QuotaInventory retains one complete creator request instead of treating
// missing data as allocation absence; the backend controls only test originals.
func (backend *quotaSnapshotFixture) QuotaInventory(context.Context) (snapshot.QuotaInventory, error) {
	backend.inventoryCalls++
	if backend.inventoryErr != nil {
		return snapshot.QuotaInventory{}, backend.inventoryErr
	}
	if backend.inventoryHook != nil {
		hook := backend.inventoryHook
		backend.inventoryHook = nil
		hook()
	}
	if backend.hideInventory {
		return snapshot.QuotaInventory{SchemaVersion: 1, EvidenceSHA256: strings.Repeat("a", 64)}, nil
	}
	return snapshot.QuotaInventory{SchemaVersion: 1, Entries: []snapshot.QuotaInventoryEntry{backend.entry.Clone()}, EvidenceSHA256: strings.Repeat("a", 64)}, nil
}

// RemovePublishedQuota verifies the real cross-component lease, then models
// only retirement and optional response loss. It never deletes host files.
func (backend *quotaSnapshotFixture) RemovePublishedQuota(ctx context.Context, request snapshot.QuotaCleanupRequest, fence snapshot.QuotaCleanupFence) (result storagequota.RetirementAuthority, resultErr error) {
	backend.removals++
	lease, err := fence.Acquire(ctx, request, backend.entry.Publication)
	if err != nil {
		return result, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, lease.Close())
		if resultErr != nil {
			result = storagequota.RetirementAuthority{}
		}
	}()
	if backend.owner.quotaLifecycle.TryRLock() {
		backend.owner.quotaLifecycle.RUnlock()
		return result, errors.New("provider acquisition was not frozen")
	}
	first, err := lease.Verify(ctx)
	if err != nil {
		return result, err
	}
	if backend.verifyHook != nil {
		backend.verifyHook(lease)
	}
	second, err := lease.Verify(ctx)
	if err != nil || first != second {
		return result, errors.Join(errors.New("reference evidence drifted"), err)
	}
	digest, err := ownership.EvidenceDigest(first)
	if err != nil {
		return result, err
	}
	proof := storagequota.RetirementProof{SchemaVersion: 1, CleanupOperationID: request.OperationID, CleanupOperationType: request.Type, CleanupTarget: request.Preparation.Reservation.Intent.Target, CleanupFingerprint: request.Fingerprint, ReferencesReleasedSHA256: digest, DirectoriesRemovedSHA256: strings.Repeat("b", 64)}
	result = storagequota.RetirementAuthority{SchemaVersion: 1, Reservation: request.Preparation.Reservation, Retirement: storagequota.RetirementCheckpoint{FromState: storagequota.AllocationReserved, Proof: proof}}
	if backend.resultCorrupt {
		result.Reservation.ProjectID++
	}
	delete(backend.entries, request.Preparation.Key)
	if backend.failAfterRetire {
		return storagequota.RetirementAuthority{}, errors.New("retirement response lost")
	}
	return result, nil
}

// newQuotaProviderFixture opts into the real constructor and composes synthetic
// kernel dependencies with actual provider locks and the original request shape.
func newQuotaProviderFixture(t *testing.T) (*providerFixture, *quotaAllocatorFixture, *quotaSnapshotFixture, *quotaMountFixture, *quotaGuardFixture) {
	t.Helper()
	f := newProviderFixture(t)
	cancel := cancellationCallRequest(t, f)
	request := cancel.Request
	policy, err := storagequota.Resolve(storagequota.AttemptUpperWork, storagequota.Limits{AllocatedBytes: storagequota.MinAllocatedBytes, Inodes: storagequota.MinInodes})
	if err != nil {
		t.Fatal(err)
	}
	reservation := storagequota.Reservation{SchemaVersion: 3, Config: storagequota.ManagerConfig{ManagerID: strings.Repeat("d", 64), FirstProjectID: 100, LastProjectID: 101}, Root: storagequota.FilesystemRootIdentity{FilesystemUUID: strings.Repeat("e", 32), Inode: 2}, ProjectID: 100, Intent: storagequota.AllocationIntent{OperationID: request.Owner.OperationID, Target: request.Owner.Target, Generation: uint64(request.Owner.Generation), OwnerToken: request.Owner.Token, RequestFingerprint: request.CreateBinding.RequestFingerprint, SandboxID: string(request.SandboxID), AttemptID: string(request.AttemptID), Policy: policy}}
	reservation.Epoch.BootID = "abcdef01-2345-6789-abcd-ef0123456789"
	reservation.Epoch.Device, reservation.Epoch.MountID, reservation.Epoch.UniqueMountID = 7, 8, 9
	allocator := &quotaAllocatorFixture{reservation: reservation}
	snapshots := &quotaSnapshotFixture{fakeSnapshotter: f.snapshots, entry: snapshot.QuotaInventoryEntry{IntentSchemaVersion: 4, Request: snapshot.QuotaRequest{Key: request.Owner.Token, ParentChainID: f.image.ChainID, AttemptID: request.AttemptID, Reservation: reservation}, Allocation: storagequota.Allocation{ProjectID: reservation.ProjectID, Intent: reservation.Intent, State: storagequota.AllocationReserved}}}

	origin := snapshot.QuotaExposureOrigin{SchemaVersion: 1, IntentChecksum: strings.Repeat("f", 64), Reservation: reservation, Control: snapshot.DirectoryIdentity{Name: ".", Device: reservation.Epoch.Device, Inode: 90}}
	origin.Checksum = quotaFixtureChecksum(t, origin)
	if err != nil {
		t.Fatal(err)
	}
	head := snapshot.QuotaExposureHead{SchemaVersion: 1, OriginSHA256: origin.Checksum, State: "never_exposed"}
	head.Checksum = quotaFixtureChecksum(t, head)
	if err != nil {
		t.Fatal(err)
	}
	snapshots.entry.IntentChecksum, snapshots.entry.ExposureOrigin, snapshots.entry.ExposureHead = origin.IntentChecksum, &origin, &head
	acquisitions := newQuotaAcquisitionsFixture(t)
	mounts := &quotaMountFixture{fakeMountManager: f.mounts, namespaceDevice: acquisitions.identity.NamespaceDevice, namespaceInode: acquisitions.identity.NamespaceInode}
	provider, err := NewProviderWithQuota(f.images, f.blobs, snapshots, mounts, f.bundles, QuotaConfig{Allocator: allocator, Policy: policy, Acquisitions: acquisitions})
	if err != nil {
		t.Fatal(err)
	}
	f.provider, snapshots.owner = provider, provider
	guard := &quotaGuardFixture{original: providerapi.SnapshotRollbackState{Request: request, Fence: cancel.Fence}}
	if err := guard.original.Validate(); err != nil {
		t.Fatal(err)
	}
	return f, allocator, snapshots, mounts, guard
}

// TestQuotaProviderCreationUsesIndependentOriginal binds Reserve and creator
// input to engine provenance and refuses to enable bundle/init execution.
func TestQuotaProviderCreationUsesIndependentOriginal(t *testing.T) {
	f, allocator, snapshots, _, guard := newQuotaProviderFixture(t)
	snapshots.hideInventory = true
	if _, err := f.provider.EnsureSnapshot(context.Background(), guard.original.Request); err == nil {
		t.Fatal("expected injected creator interruption")
	}
	if len(allocator.calls) != 1 || allocator.calls[0] != allocator.reservation.Intent || len(snapshots.prepared) != 1 || snapshots.prepared[0] != snapshots.entry.Request {
		t.Fatal("reservation or creator input changed original")
	}
	if _, err := f.provider.EnsureBundle(context.Background(), providerapi.BundleRequest{}); err == nil {
		t.Fatal("incomplete quota runtime admitted bundle")
	}
	if len(f.bundles.bundles) != 0 {
		t.Fatal("runtime rejection published bundle")
	}
	allocator.corrupt = true
	if _, err := f.provider.EnsureSnapshot(context.Background(), guard.original.Request); err == nil || len(snapshots.prepared) != 1 {
		t.Fatal("changed reservation reached creator")
	}
}

// TestQuotaProviderPrefixCleanupHoldsActualAcquisitionLocks checks a real
// provider fence, deterministic response-loss replay and release on every return.
func TestQuotaProviderPrefixCleanupHoldsActualAcquisitionLocks(t *testing.T) {
	f, _, snapshots, mounts, guard := newQuotaProviderFixture(t)
	cancel := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
	snapshots.failAfterRetire = true
	if result, err := f.provider.CancelSnapshotWithGuard(context.Background(), cancel, guard); err == nil || result != (providerapi.CleanupObservation{}) {
		t.Fatal("lost response completed cleanup")
	}
	if mounts.lease == nil || !mounts.lease.closed {
		t.Fatal("failed cleanup leaked acquisition lease")
	}
	if !f.provider.quotaLifecycle.TryLock() {
		t.Fatal("failed cleanup leaked provider lock")
	}
	f.provider.quotaLifecycle.Unlock()
	snapshots.failAfterRetire = false
	result, err := f.provider.CancelSnapshotWithGuard(context.Background(), cancel, guard)
	if err != nil || result.Validate() != nil || snapshots.removals != 2 || mounts.lease.verifies < 3 || !mounts.lease.closed {
		t.Fatalf("original cleanup replay failed: %+v %v", result, err)
	}
	if !f.provider.quotaLifecycle.TryLock() {
		t.Fatal("successful cleanup leaked provider lock")
	}
	f.provider.quotaLifecycle.Unlock()
}

// TestQuotaProviderNeverExposedPublicationUsesOriginalReceipt checks the four
// receipt prefix against complete v4 originals. Creator effects are modeled;
// the provider's receipt comparison, lock ordering and live fence are real.
func TestQuotaProviderNeverExposedPublicationUsesOriginalReceipt(t *testing.T) {
	for _, fault := range []bool{false, true} {
		t.Run(map[bool]string{false: "matching", true: "receipt_drift"}[fault], func(t *testing.T) {
			f, _, snapshots, mounts, guard := newQuotaProviderFixture(t)
			request := guard.original.Request
			value, err := snapshots.fakeSnapshotter.Prepare(context.Background(), request.Owner.Token, snapshots.entry.Request.ParentChainID, request.AttemptID)
			if err != nil {
				t.Fatal(err)
			}
			root := snapshot.RootAccessProof{Profile: snapshot.RootAccessProfile, Parent: snapshot.DirectoryIdentity{Name: ".", Device: 7, Inode: 10}, Upper: value.UpperIdentity, Work: value.WorkIdentity}
			binding := storagequota.DirectoryBinding{SchemaVersion: 1, ParentOwnerSHA256: snapshots.entry.IntentChecksum, FreshJournalSHA256: strings.Repeat("a", 64), Parent: storagequota.DirectoryIdentity{Inode: root.Parent.Inode}, Leaves: [2]storagequota.FreshDirectory{{Identity: storagequota.DirectoryIdentity{Inode: root.Upper.Inode}}, {Identity: storagequota.DirectoryIdentity{Inode: root.Work.Inode}}}}
			publication := snapshot.QuotaPublicationOriginal{SchemaVersion: 4, IntentChecksum: snapshots.entry.IntentChecksum, Authority: storagequota.DirectoryAuthority{SchemaVersion: 1, Reservation: snapshots.entry.Request.Reservation, Binding: binding}, RootAccess: root, ExposureOriginSHA256: snapshots.entry.ExposureOrigin.Checksum}
			publication.Checksum = quotaFixtureChecksum(t, publication)
			if err := publication.Validate(); err != nil {
				t.Fatal(err)
			}
			value.SchemaVersion, value.RootAccess, value.Quota = 4, &root, &publication
			snapshots.entries[request.Owner.Token] = value
			snapshots.entry.Publication, snapshots.entry.PublishedPresent = &publication, true
			receipt, err := newReceipt(request.Owner, ownership.KindSnapshot, snapshotLocalID, snapshotAttributes(request.Owner.Token, request.AttemptID, request.ImageDigest, value.ParentChainID), value)
			if err != nil {
				t.Fatal(err)
			}
			if fault {
				receipt.EvidenceSHA256 = strings.Repeat("e", 64)
			}
			guard.original.Snapshot = &receipt
			observed, err := f.provider.RemoveSnapshotWithGuard(context.Background(), providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: receipt}, guard)
			if fault {
				if err == nil || snapshots.removals != 0 || mounts.lease != nil {
					t.Fatal("changed receipt reached deletion")
				}
			} else if err != nil || observed.Validate() != nil || snapshots.removals != 1 || mounts.lease == nil || !mounts.lease.closed {
				t.Fatalf("never-exposed publication rollback: %v", err)
			}
		})
	}
}

// TestQuotaProviderCleanupRejectsReferencesAndDrift blocks retirement when
// original lifecycle, source, bundle, mount, returned authority or release fails.
func TestQuotaProviderCleanupRejectsReferencesAndDrift(t *testing.T) {
	for _, fault := range []string{"guard", "source", "bundle", "mount", "live_guard", "live_source", "close", "wrong_retirement", "wrong_chain", "wrong_attempt", "private_intent", "published_original", "lost_head", "exposed", "pending_next", "legacy"} {
		t.Run(fault, func(t *testing.T) {
			f, _, snapshots, mounts, guard := newQuotaProviderFixture(t)
			switch fault {
			case "guard":
				guard.err = errors.New("engine target scope ended")
			case "source":
				f.provider.sources[sourceID(f.owner)] = sourceBinding{}
			case "bundle":
				f.bundles.bundles[f.attemptID] = bundle.Bundle{}
			case "mount":
				mounts.err = errors.New("unproven mount absence")
			case "live_guard":
				snapshots.verifyHook = func(snapshot.QuotaCleanupLease) { guard.err = errors.New("original changed") }
			case "live_source":
				snapshots.verifyHook = func(snapshot.QuotaCleanupLease) { f.provider.sources[sourceID(f.owner)] = sourceBinding{} }
			case "close":
				mounts.failClose = true
			case "wrong_retirement":
				snapshots.resultCorrupt = true
			case "wrong_chain":
				snapshots.entry.Request.ParentChainID = "sha256:" + strings.Repeat("f", 64)
			case "wrong_attempt":
				snapshots.entry.Request.AttemptID = "different"
			case "private_intent":
				snapshots.entry.IntentSchemaVersion = 2
			case "lost_head":
				snapshots.entry.ExposureHead = nil
			case "exposed":
				head := snapshots.entry.ExposureHead
				head.State, head.Checksum = "exposed", ""
				head.Checksum = quotaFixtureChecksum(t, *head)
			case "pending_next":
				next := *snapshots.entry.ExposureHead
				next.State, next.Checksum = "exposed", ""
				next.Checksum = quotaFixtureChecksum(t, next)
				snapshots.entry.ExposureNext = &next
			case "legacy":
				snapshots.entry.IntentSchemaVersion = 3
			case "published_original":
				snapshots.entry.Publication = &snapshot.QuotaPublicationOriginal{}
			}
			cancel := providerapi.SnapshotCancelRequest{Request: guard.original.Request, Fence: guard.original.Fence}
			result, err := f.provider.CancelSnapshotWithGuard(context.Background(), cancel, guard)
			if err == nil || result != (providerapi.CleanupObservation{}) {
				t.Fatalf("unsafe %s cleanup: %+v %v", fault, result, err)
			}
			if !f.provider.quotaLifecycle.TryLock() {
				t.Fatal("failed fence leaked provider lock")
			}
			f.provider.quotaLifecycle.Unlock()
			if !mounts.freeze.TryLock() {
				t.Fatal("failed fence leaked mount lock")
			}
			mounts.freeze.Unlock()
		})
	}
}

// TestQuotaProviderConfigurationRejectsIncompleteCapabilities checks typed nil
// and unsupported scope before constructor initialization or allocation effects.
func TestQuotaProviderConfigurationRejectsIncompleteCapabilities(t *testing.T) {
	f, allocator, snapshots, mounts, _ := newQuotaProviderFixture(t)
	for _, config := range []QuotaConfig{{}, {Allocator: (*quotaAllocatorFixture)(nil), Policy: allocator.reservation.Intent.Policy}, {Allocator: allocator}} {
		if value, err := NewProviderWithQuota(f.images, f.blobs, snapshots, mounts, f.bundles, config); err == nil || value != nil {
			t.Fatal("incomplete quota dependencies accepted")
		}
	}
	if len(allocator.calls) != 0 {
		t.Fatal("constructor allocated quota")
	}
	if !reflect.DeepEqual(snapshots.entry.Request.Reservation, allocator.reservation) {
		t.Fatal("constructor modified original reservation")
	}
}

// quotaFixtureChecksum preserves Snapshot's ordered record encoding for these
// synthetic originals; ownership receipt digests use a different canonical form.
func quotaFixtureChecksum(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
