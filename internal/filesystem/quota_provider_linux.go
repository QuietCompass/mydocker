//go:build linux

package filesystem

import (
	"context"
	"errors"
	"reflect"
	"sync"

	"mydocker/internal/bundle"
	"mydocker/internal/content"
	mountapi "mydocker/internal/mount"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
)

// QuotaAllocator is implemented by the real filesystem Manager. Fresh reservation
// and retirement retain original engine provenance; Reserve alone is insufficient
// because an old same-intent allocation must never gain a later caller birth.
type QuotaAllocator interface {
	ObserveOriginal(context.Context) (storagequota.ManagerOriginal, error)
	ReserveFresh(context.Context, storagequota.AllocationIntent, storagequota.ManagerOriginal) (storagequota.Reservation, error)
	InspectAllocation(context.Context, storagequota.Reservation) (storagequota.Allocation, error)
	RetireReserved(context.Context, storagequota.Reservation, storagequota.RetirementProof) (storagequota.RetirementAuthority, error)
}

// QuotaConfig explicitly selects one internal fixed policy. It does not open a
// public resource field or grant runtime execution before the remaining guards.
// Acquisitions must be an explicitly initialized fresh store retained by this
// caller; missing legacy configuration and read-only reopen are rejected.
type QuotaConfig struct {
	Allocator    QuotaAllocator
	Policy       storagequota.Policy
	Acquisitions *QuotaAcquisitions
}

// quotaSnapshotter is the complete publication/retirement capability required
// in addition to ordinary discovery; its actual implementation is FileSnapshotter.
type quotaSnapshotter interface {
	PrepareExposureTrackedQuota(context.Context, snapshot.QuotaRequest) (snapshot.Snapshot, error)
	RecordQuotaMountExposure(context.Context, snapshot.QuotaPublicationOriginal) error
	RemovePublishedQuota(context.Context, snapshot.QuotaCleanupRequest, snapshot.QuotaCleanupFence) (storagequota.RetirementAuthority, error)
}

// quotaMountManager retains the real Manager acquisition mutex through cleanup.
type quotaMountManager interface {
	AcquireQuotaAbsence(context.Context, ownership.OwnerKey, string, string) (mountapi.QuotaAbsenceLease, error)
}

// nilQuotaDependency rejects typed nil injected capabilities before effects.
func nilQuotaDependency(value any) bool {
	if value == nil {
		return true
	}
	kind := reflect.ValueOf(value).Kind()
	return (kind == reflect.Pointer || kind == reflect.Interface || kind == reflect.Func || kind == reflect.Map || kind == reflect.Slice) && reflect.ValueOf(value).IsNil()
}

// NewProviderWithQuota opts into the real internal Snapshot/host-mount path.
// It retains the caller's allocator and rejects incomplete cleanup wiring;
// ordinary NewProvider continues to create exactly the old unbounded protocol.
// The concrete acquisition store can be attached once and is closed by its owner
// only after Provider calls have ended; no old quota format is migrated.
func NewProviderWithQuota(images ImageStore, blobs content.BlobReader, snapshots Snapshotter, mounts MountManager, bundles BundleBuilder, config QuotaConfig) (*Provider, error) {
	if nilQuotaDependency(images) || nilQuotaDependency(blobs) || nilQuotaDependency(bundles) {
		return nil, errors.New("filesystem quota requires usable image, blob and bundle dependencies")
	}
	if nilQuotaDependency(config.Allocator) || config.Policy.Validate() != nil || config.Policy.Scope != storagequota.AttemptUpperWork {
		return nil, errors.New("filesystem quota requires its allocator and fixed Attempt policy")
	}
	if _, ok := snapshots.(quotaSnapshotter); !ok || nilQuotaDependency(snapshots) {
		return nil, errors.New("filesystem quota requires publishable Snapshot implementation")
	}
	if _, ok := mounts.(quotaMountManager); !ok || nilQuotaDependency(mounts) {
		return nil, errors.New("filesystem quota requires live mount absence lease")
	}
	provider, err := NewProvider(images, blobs, snapshots, mounts, bundles)
	if err != nil {
		return nil, err
	}
	if config.Acquisitions == nil {
		return nil, errors.New("quota provider requires explicit acquisition journal initialization; legacy stores are not migrated")
	}
	config.Acquisitions.mu.Lock()
	defer config.Acquisitions.mu.Unlock()
	if err := config.Acquisitions.acquisitionCheck(context.Background()); err != nil {
		return nil, err
	}
	if config.Acquisitions.bound {
		return nil, errors.New("quota acquisition store already belongs to a provider")
	}
	config.Acquisitions.bound = true
	provider.quota = &config
	return provider, nil
}

// prepareConfiguredSnapshot leaves nil configuration byte-compatible and binds
// every explicit reservation to the independently persisted original create.
func (provider *Provider) prepareConfiguredSnapshot(ctx context.Context, request providerapi.SnapshotRequest, key, chain string) (snapshot.Snapshot, error) {
	if provider.quota == nil {
		return provider.snapshots.Prepare(ctx, key, chain, request.AttemptID)
	}
	reservation, err := provider.reserveSnapshotAcquisition(ctx, request, key, chain)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	return provider.snapshots.(quotaSnapshotter).PrepareExposureTrackedQuota(ctx, snapshot.QuotaRequest{Key: key, ParentChainID: chain, AttemptID: request.AttemptID, Reservation: reservation})
}

// SnapshotQuotaVerifier binds MountManager directly to the original Snapshot
// backend. It borrows no provider lock and cannot recursively call MountManager.
type SnapshotQuotaVerifier struct{ Snapshots Snapshotter }

// VerifyQuotaMount reopens the original publication with synchronized kernel
// quota readback and compares all mount sources before authorizing an effect.
func (verifier SnapshotQuotaVerifier) VerifyQuotaMount(ctx context.Context, spec mountapi.OverlaySpec) error {
	if nilQuotaDependency(verifier.Snapshots) || spec.Quota == nil || spec.Quota.Validate() != nil {
		return errors.New("quota mount lacks original Snapshot publication")
	}
	want, err := verifier.Snapshots.Mounts(ctx, spec.Quota.Authority.Reservation.Intent.OwnerToken)
	if err != nil {
		return err
	}
	if want.Quota == nil || *want.Quota != *spec.Quota || want.UpperDir != spec.UpperDir || want.WorkDir != spec.WorkDir || !reflect.DeepEqual(want.LowerDirs, spec.LowerDirs) {
		return errors.New("quota mount differs from original Snapshot sources")
	}
	return nil
}

// RecordQuotaMountExposure delegates the effect to the exact Snapshot creator
// after comparing all original mount sources. MountManager holds its own mutex;
// this path never borrows provider locks or reenters the mount manager.
func (verifier SnapshotQuotaVerifier) RecordQuotaMountExposure(ctx context.Context, spec mountapi.OverlaySpec) error {
	if err := verifier.VerifyQuotaMount(ctx, spec); err != nil {
		return err
	}
	recorder, ok := verifier.Snapshots.(quotaSnapshotter)
	if !ok || spec.Quota.SchemaVersion != 4 {
		return errors.New("quota Snapshot lacks v4 exposure creator")
	}
	if err := recorder.RecordQuotaMountExposure(ctx, *spec.Quota); err != nil {
		return err
	}
	return verifier.VerifyQuotaMount(ctx, spec)
}

// AdmitSnapshotRuntime refuses the first init effect for quota until namespace
// retention and execution-guard receipts exist. Legacy snapshots are unaffected.
func (provider *Provider) AdmitSnapshotRuntime(ctx context.Context, scope providerapi.OwnedReceiptRequest) error {
	if err := validateFilesystemScope(scope, ownership.KindSnapshot, snapshotLocalID); err != nil {
		return err
	}
	value, err := provider.snapshots.Get(ctx, scope.Receipt.Attributes["snapshot_key"])
	if err != nil {
		return err
	}
	if value.Quota != nil || provider.quota != nil {
		return errors.New("quota Attempt execution requires namespace retention and project-mutation guard wiring")
	}
	return nil
}

// CancelSnapshotWithGuard retains old cancellation for unconfigured providers;
// quota cancellation requires a live engine borrow and exact original request.
func (provider *Provider) CancelSnapshotWithGuard(ctx context.Context, cancel providerapi.SnapshotCancelRequest, guard providerapi.SnapshotCleanupGuard) (providerapi.CleanupObservation, error) {
	if provider.quota == nil {
		return provider.CancelSnapshot(ctx, cancel)
	}
	if err := cancel.Validate(); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	handled, observation, err := provider.cancelReservedAcquisition(ctx, cancel, guard)
	if handled {
		return observation, err
	}
	return provider.removeQuotaSnapshot(ctx, cancel.Request, nil, guard)
}

// RemoveSnapshotWithGuard authenticates the original receipt in a pre-init
// rollback. Published schema 3 still lacks required never-exposed authority and
// is rejected; this entry cannot authorize Delete or post-init cleanup.
func (provider *Provider) RemoveSnapshotWithGuard(ctx context.Context, scope providerapi.OwnedReceiptRequest, guard providerapi.SnapshotCleanupGuard) (providerapi.CleanupObservation, error) {
	if provider.quota == nil {
		return provider.RemoveSnapshot(ctx, scope)
	}
	if err := validateFilesystemScope(scope, ownership.KindSnapshot, snapshotLocalID); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if nilQuotaDependency(guard) {
		return providerapi.CleanupObservation{}, errors.New("quota cleanup requires live engine guard")
	}
	state, err := guard.Verify(ctx)
	if err != nil || state.Validate() != nil || state.Snapshot == nil || !reflect.DeepEqual(*state.Snapshot, scope.Receipt) || state.Request.Owner != scope.Owner {
		return providerapi.CleanupObservation{}, errors.Join(errors.New("quota rollback receipt differs from live store original"), err)
	}
	return provider.removeQuotaSnapshot(ctx, state.Request, &scope.Receipt, guard)
}

// removeQuotaSnapshot takes no local lock before Snapshot asks its fence to
// acquire. The fence then freezes provider access and mount acquisition in that
// order before Snapshot obtains its own locks and rechecks its originals.
func (provider *Provider) removeQuotaSnapshot(ctx context.Context, request providerapi.SnapshotRequest, receipt *ownership.Receipt, guard providerapi.SnapshotCleanupGuard) (providerapi.CleanupObservation, error) {
	if nilQuotaDependency(guard) {
		return providerapi.CleanupObservation{}, errors.New("quota cleanup requires live engine guard")
	}
	state, err := guard.Verify(ctx)
	if err != nil || state.Validate() != nil || !reflect.DeepEqual(state.Request, request) || !reflect.DeepEqual(state.Snapshot, receipt) {
		return providerapi.CleanupObservation{}, errors.Join(errors.New("quota cleanup request differs from live original"), err)
	}
	inventory, err := provider.snapshots.QuotaInventory(ctx)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if err := validateQuotaInventoryEnvelope(inventory); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	var entry *snapshot.QuotaInventoryEntry
	for _, value := range inventory.Entries {
		if value.Request.Key == request.Owner.Token {
			if entry != nil {
				return providerapi.CleanupObservation{}, errors.New("quota inventory contains duplicate Snapshot originals")
			}
			copy := value.Clone()
			entry = &copy
		}
	}
	if entry == nil {
		return providerapi.CleanupObservation{}, errors.New("quota rollback requires retained Snapshot creation originals")
	}
	if entry.IntentSchemaVersion != 4 || entry.ExposureOrigin == nil || entry.ExposureHead == nil || entry.ExposureNext != nil || !entry.ExposureHead.NeverExposed(*entry.ExposureOrigin) || entry.ExposureOrigin.IntentChecksum != entry.IntentChecksum || entry.ExposureOrigin.Reservation != entry.Request.Reservation {
		return providerapi.CleanupObservation{}, errors.New("quota Snapshot lacks the mandatory never-exposed original; global namespace reference cleanup is unavailable")
	}
	if entry.Publication != nil && (entry.Publication.Validate() != nil || entry.Publication.SchemaVersion != 4 || entry.Publication.ExposureOriginSHA256 != entry.ExposureOrigin.Checksum || entry.Publication.IntentChecksum != entry.IntentChecksum || entry.Publication.Authority.Reservation != entry.Request.Reservation) {
		return providerapi.CleanupObservation{}, errors.New("quota publication differs from the mandatory exposure origin")
	}
	if receipt != nil && (entry.Publication == nil || !reflect.DeepEqual(receipt.Attributes, snapshotAttributes(request.Owner.Token, request.AttemptID, request.ImageDigest, entry.Request.ParentChainID))) {
		return providerapi.CleanupObservation{}, errors.New("quota receipt differs from original publication")
	}

	if receipt != nil {
		observed, err := provider.InspectSnapshotForCleanup(ctx, providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: *receipt})
		if err != nil || observed.Presence == providerapi.PresenceUnknown || observed.Presence == providerapi.PresenceAbsent && entry.PublishedRetired == nil {
			return providerapi.CleanupObservation{}, errors.Join(errors.New("quota cleanup receipt lacks original published readback"), err)
		}
	}
	intent := entry.Request.Reservation.Intent
	if entry.IntentSchemaVersion != 4 || entry.Request.Validate() != nil || entry.Request.AttemptID != request.AttemptID || intent.Generation != uint64(request.Owner.Generation) || intent.OperationID != request.Owner.OperationID || intent.Target != request.Owner.Target || intent.OwnerToken != request.Owner.Token || intent.RequestFingerprint != request.CreateBinding.RequestFingerprint || intent.SandboxID != string(request.SandboxID) || intent.AttemptID != string(request.AttemptID) || intent.Policy != provider.quota.Policy {
		return providerapi.CleanupObservation{}, errors.New("quota inventory differs from original engine create")
	}
	image, _, err := provider.images.EnsureWithInventory(ctx, request.ImageDigest)
	if err != nil || image.Digest() != request.ImageDigest || image.ChainID != entry.Request.ParentChainID {
		return providerapi.CleanupObservation{}, errors.Join(errors.New("quota Snapshot chain differs from original image"), err)
	}
	cleanup := snapshot.QuotaCleanupRequest{Preparation: entry.Request, OperationID: request.Owner.OperationID, Type: operation.TypeCreate, Fingerprint: request.CreateBinding.RequestFingerprint}
	fence := &quotaProviderFence{provider: provider, guard: guard, original: state, cleanup: cleanup, publication: entry.Publication}
	retired, err := provider.snapshots.(quotaSnapshotter).RemovePublishedQuota(ctx, cleanup, fence)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	proof := retired.Retirement.Proof
	if retired.Validate() != nil || retired.Reservation != cleanup.Preparation.Reservation || proof.CleanupOperationID != cleanup.OperationID || proof.CleanupOperationType != cleanup.Type || proof.CleanupFingerprint != cleanup.Fingerprint {
		return providerapi.CleanupObservation{}, errors.New("quota cleanup returned a different or incomplete retirement")
	}
	if _, err := provider.snapshots.Get(ctx, request.Owner.Token); !errors.Is(err, snapshot.ErrNotFound) {
		return providerapi.CleanupObservation{}, errors.Join(errors.New("quota cleanup did not prove published data absent"), err)
	}
	before := providerapi.PresencePresent
	if entry.PublishedRetired != nil {
		before = providerapi.PresenceAbsent
	}
	return cleanupObservation(before), nil
}

// quotaProviderFence composes a borrowed authoritative engine freeze with two
// owned local freezes. It never converts arbitrary digests into release proof.
type quotaProviderFence struct {
	provider    *Provider
	guard       providerapi.SnapshotCleanupGuard
	original    providerapi.SnapshotRollbackState
	cleanup     snapshot.QuotaCleanupRequest
	publication *snapshot.QuotaPublicationOriginal
}

// Acquire drains provider readers and verifies a never-exposed v4 prefix. It
// holds host absence without unmounting: host unmount cannot release copies
// inherited by another Attempt namespace. Published schema 3 remains closed.
func (fence *quotaProviderFence) Acquire(ctx context.Context, request snapshot.QuotaCleanupRequest, publication *snapshot.QuotaPublicationOriginal) (snapshot.QuotaCleanupLease, error) {
	if request != fence.cleanup {
		return nil, errors.New("quota fence request changed")
	}
	if !reflect.DeepEqual(publication, fence.publication) {
		return nil, errors.New("quota cleanup publication changed before freeze")
	}
	current, err := fence.guard.Verify(ctx)
	if err != nil || !reflect.DeepEqual(current, fence.original) {
		return nil, errors.Join(errors.New("quota lifecycle changed before freeze"), err)
	}
	provider := fence.provider
	provider.quotaLifecycle.Lock()
	ok := false
	defer func() {
		if !ok {
			provider.quotaLifecycle.Unlock()
		}
	}()
	if err := provider.requireQuotaUnexposed(ctx, current); err != nil {
		return nil, err
	}
	mountLease, err := provider.mounts.(quotaMountManager).AcquireQuotaAbsence(ctx, current.Request.Owner, targetID(current.Request.Owner), request.Preparation.Reservation.Epoch.BootID)
	if err != nil {
		return nil, err
	}
	if nilQuotaDependency(mountLease) {
		return nil, errors.New("mount manager returned no live absence lease")
	}
	lease := &quotaProviderLease{fence: fence, mounts: mountLease}
	if _, err := lease.Verify(ctx); err != nil {
		return nil, errors.Join(err, mountLease.Close())
	}
	ok = true
	return lease, nil
}

// requireQuotaUnexposed checks the actual owner source registry and bundle
// store while their acquisition paths are excluded by the provider writer lock.
func (provider *Provider) requireQuotaUnexposed(ctx context.Context, original providerapi.SnapshotRollbackState) error {
	provider.sourceMu.RLock()
	_, exists := provider.sources[sourceID(original.Request.Owner)]
	provider.sourceMu.RUnlock()
	if exists {
		return errors.New("quota Snapshot still has a dynamic source binding")
	}
	if _, err := provider.bundles.Get(ctx, original.Request.AttemptID); !errors.Is(err, bundle.ErrNotFound) {
		return errors.Join(errors.New("quota Snapshot has a bundle or unknown bundle state"), err)
	}
	return nil
}

// quotaProviderLease retains provider and mount locks until Snapshot has closed
// every data FD. Its evidence is computed from real verified originals and the
// fixed no-init prefix, not caller-supplied release hashes.
type quotaProviderLease struct {
	mutex  sync.Mutex
	fence  *quotaProviderFence
	mounts mountapi.QuotaAbsenceLease
	closed bool
}

// Verify performs fresh store, bundle, source and mount readbacks while all
// acquisitions remain excluded. Stable evidence omits mutable diagnostic times.
func (lease *quotaProviderLease) Verify(ctx context.Context) (snapshot.QuotaReferenceEvidence, error) {
	lease.mutex.Lock()
	defer lease.mutex.Unlock()
	if lease.closed {
		return snapshot.QuotaReferenceEvidence{}, errors.New("quota provider lease closed")
	}
	fence := lease.fence
	current, err := fence.guard.Verify(ctx)
	if err != nil || !reflect.DeepEqual(current, fence.original) {
		return snapshot.QuotaReferenceEvidence{}, errors.Join(errors.New("quota lifecycle original changed under freeze"), err)
	}
	if err := fence.provider.requireQuotaUnexposed(ctx, current); err != nil {
		return snapshot.QuotaReferenceEvidence{}, err
	}
	mounts, err := lease.mounts.Verify(ctx)
	if err != nil {
		return snapshot.QuotaReferenceEvidence{}, err
	}
	if mounts.Owner != current.Request.Owner || mounts.TargetID != targetID(current.Request.Owner) || mounts.BootID != fence.cleanup.Preparation.Reservation.Epoch.BootID || mounts.NamespaceDevice == 0 || mounts.NamespaceInode == 0 {
		return snapshot.QuotaReferenceEvidence{}, errors.New("quota mount lease differs from original owner or epoch")
	}
	lifecycle, err := ownership.EvidenceDigest(struct {
		Request  providerapi.SnapshotRequest
		Cause    any
		Receipts [3]ownership.Receipt
		Snapshot *ownership.Receipt
	}{current.Request, current.Fence.RollbackCause, current.Fence.Receipts, current.Snapshot})
	if err != nil {
		return snapshot.QuotaReferenceEvidence{}, err
	}
	processes, err := ownership.EvidenceDigest(struct {
		Boundary string
		Original string
	}{"before_first_init_acquisition", lifecycle})
	if err != nil {
		return snapshot.QuotaReferenceEvidence{}, err
	}
	mountDigest, err := ownership.EvidenceDigest(mounts)
	if err != nil {
		return snapshot.QuotaReferenceEvidence{}, err
	}
	descriptors, err := ownership.EvidenceDigest(struct {
		Original                         string
		Sources, Bundles, InitNamespaces int
	}{lifecycle, 0, 0, 0})
	if err != nil {
		return snapshot.QuotaReferenceEvidence{}, err
	}
	leaseDigest, err := ownership.EvidenceDigest(struct {
		Original, Mounts string
		Freeze           string
	}{lifecycle, mountDigest, "engine_target/provider_writer/mount_manager/snapshot_lifecycle"})
	if err != nil {
		return snapshot.QuotaReferenceEvidence{}, err
	}
	publicationChecksum := ""
	if fence.publication != nil {
		publicationChecksum = fence.publication.Checksum
	}
	return snapshot.QuotaReferenceEvidence{SchemaVersion: 1, Request: fence.cleanup, PublicationChecksum: publicationChecksum, BootID: mounts.BootID, LifecycleSHA256: lifecycle, ProcessesSHA256: processes, MountsSHA256: mountDigest, DescriptorsSHA256: descriptors, LeasesSHA256: leaseDigest}, nil
}

// Close releases locks in reverse order after Snapshot unlocks and closes its
// FDs. Any mount release error is returned instead of a false cleanup success.
func (lease *quotaProviderLease) Close() error {
	lease.mutex.Lock()
	defer lease.mutex.Unlock()
	if lease.closed {
		return nil
	}
	lease.closed = true
	err := lease.mounts.Close()
	lease.fence.provider.quotaLifecycle.Unlock()
	return err
}
