//go:build linux

package filesystem

import (
	"context"
	"errors"
	"reflect"

	mountapi "mydocker/internal/mount"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
)

// requireNoQuotaSnapshot verifies the complete Snapshot inventory as well as
// ordinary lookup. Absence alone grants no retirement authority; only a held
// fresh acquisition record can prove that this caller never entered Snapshot.
func (provider *Provider) requireNoQuotaSnapshot(ctx context.Context, key string) error {
	inventory, err := provider.snapshots.QuotaInventory(ctx)
	if err != nil {
		return err
	}
	if err := validateQuotaInventoryEnvelope(inventory); err != nil {
		return err
	}
	for _, entry := range inventory.Entries {
		if entry.Request.Key == key || entry.Request.Reservation.Intent.OwnerToken == key {
			return errors.New("Snapshot key already has quota creation originals")
		}
	}
	if _, err := provider.snapshots.Get(ctx, key); !errors.Is(err, snapshot.ErrNotFound) {
		return errors.Join(errors.New("Snapshot key is present or unknown"), err)
	}
	return nil
}

// reserveSnapshotAcquisition runs under EnsureSnapshot's provider reader lock.
// It serializes births, requires the allocator's atomic fresh operation, and
// durably consumes the cancellation window before calling Snapshot. Any Reserve
// response loss remains unknown; later inventory cannot manufacture freshness.
func (provider *Provider) reserveSnapshotAcquisition(ctx context.Context, request providerapi.SnapshotRequest, key, chain string) (storagequota.Reservation, error) {
	store := provider.quota.Acquisitions
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.acquisitionCheck(ctx); err != nil {
		return storagequota.Reservation{}, err
	}
	if key != request.Owner.Token {
		return storagequota.Reservation{}, errors.New("acquisition key differs from original owner")
	}
	if _, exists := store.latest(key); exists {
		return storagequota.Reservation{}, errors.New("acquisition already exists; no activation or implicit retry")
	}
	if err := provider.requireNoQuotaSnapshot(ctx, key); err != nil {
		return storagequota.Reservation{}, err
	}
	original, err := provider.quota.Allocator.ObserveOriginal(ctx)
	if err != nil || original.Validate() != nil || original.Epoch.BootID != store.identity.Boot || original.Epoch.Device == store.identity.Device {
		return storagequota.Reservation{}, errors.Join(errors.New("acquisition requires original allocator on a separate filesystem in the same boot"), err)
	}
	record := quotaAcquisitionRecord{Version: 1, Stage: "birth", Root: store.identity, Request: request, Chain: chain, Policy: provider.quota.Policy, Allocator: original}
	if err := store.append(record); err != nil {
		return storagequota.Reservation{}, err
	}
	reservation, err := provider.quota.Allocator.ReserveFresh(ctx, quotaAcquisitionIntent(request, provider.quota.Policy), original)
	if err != nil {
		store.tainted = true
		return storagequota.Reservation{}, err
	}
	if !original.Matches(reservation) || reservation.Intent != quotaAcquisitionIntent(request, provider.quota.Policy) || reservation.Epoch.BootID != store.identity.Boot {
		store.tainted = true
		return storagequota.Reservation{}, errors.New("fresh allocator returned a different original reservation")
	}
	record.Stage, record.Reservation = "reserved", reservation
	if err := store.append(record); err != nil {
		return storagequota.Reservation{}, err
	}
	// A canceled request after the successful reservation is the intentionally
	// recoverable live window. Persistence errors are never treated this way.
	if err := ctx.Err(); err != nil {
		return storagequota.Reservation{}, err
	}
	record.Stage = "entered"
	if err := store.append(record); err != nil {
		return storagequota.Reservation{}, err
	}
	return reservation, nil
}

// cancelReservedAcquisition selects only the same live store's reserved window.
// Missing journals and entered Snapshots retain the existing v4 cleanup path;
// unknown, canceled and retired acquisitions never become automatic absence.
func (provider *Provider) cancelReservedAcquisition(ctx context.Context, cancel providerapi.SnapshotCancelRequest, guard providerapi.SnapshotCleanupGuard) (bool, providerapi.CleanupObservation, error) {
	store := provider.quota.Acquisitions
	store.mu.Lock()
	err := store.acquisitionCheck(ctx)
	record, exists := store.latest(cancel.Request.Owner.Token)
	store.mu.Unlock()
	if err != nil {
		return true, providerapi.CleanupObservation{}, err
	}
	if !exists || record.Stage == "entered" {
		return false, providerapi.CleanupObservation{}, nil
	}
	if record.Stage != "reserved" || !reflect.DeepEqual(record.Request, cancel.Request) || record.Policy != provider.quota.Policy || nilQuotaDependency(guard) {
		return true, providerapi.CleanupObservation{}, errors.New("reserve-only cancellation lacks original live unused authority")
	}
	observation, err := provider.retireReservedAcquisition(ctx, cancel, guard, record)
	return true, observation, err
}

// retireReservedAcquisition freezes provider acquisition before taking the
// journal lock, matching EnsureSnapshot's lock order. The engine target guard,
// actual source/bundle absence and original mount lease remain held through
// Retire. No cgroup-empty or namespace-destruction claim enters this proof.
func (provider *Provider) retireReservedAcquisition(ctx context.Context, cancel providerapi.SnapshotCancelRequest, guard providerapi.SnapshotCleanupGuard, original quotaAcquisitionRecord) (result providerapi.CleanupObservation, resultErr error) {
	provider.quotaLifecycle.Lock()
	defer provider.quotaLifecycle.Unlock()
	store := provider.quota.Acquisitions
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.acquisitionCheck(ctx); err != nil {
		return result, err
	}
	current, exists := store.latest(original.Request.Owner.Token)
	if !exists || original.Stage != "reserved" || !reflect.DeepEqual(current, original) || !reflect.DeepEqual(original.Request, cancel.Request) {
		return result, errors.New("acquisition changed before cancellation freeze")
	}
	// An exact live reserved original is now being verified for cleanup. Any
	// dependency error can include a lost temporary-FD Close response; without
	// a stronger classified contract it must permanently consume this instance.
	defer func() {
		if resultErr != nil {
			store.tainted = true
		}
	}()
	state, err := guard.Verify(ctx)
	if err != nil || state.Validate() != nil || state.Snapshot != nil || !reflect.DeepEqual(state.Request, cancel.Request) || !reflect.DeepEqual(state.Fence, cancel.Fence) {
		return result, errors.Join(errors.New("reserve-only cancellation differs from exact rollback prefix"), err)
	}
	if err := provider.requireQuotaUnexposed(ctx, state); err != nil {
		return result, err
	}
	lease, err := provider.mounts.(quotaMountManager).AcquireQuotaAbsence(ctx, state.Request.Owner, targetID(state.Request.Owner), original.Reservation.Epoch.BootID)
	if err != nil || nilQuotaDependency(lease) {
		if !nilQuotaDependency(lease) {
			closeErr := lease.Close()
			if closeErr != nil {
				store.tainted = true
			}
			err = errors.Join(err, closeErr)
		}
		return result, errors.Join(errors.New("reserve-only cancellation lacks mount freeze"), err)
	}
	defer func() {
		if lease != nil {
			closeErr := lease.Close()
			resultErr = errors.Join(resultErr, closeErr)
			if closeErr != nil {
				store.tainted = true
			}
		}
		if resultErr != nil {
			result = providerapi.CleanupObservation{}
		}
	}()
	mounts, err := provider.verifyReservedFreeze(ctx, guard, state, lease, original)
	if err != nil {
		return result, err
	}
	allocation, err := provider.quota.Allocator.InspectAllocation(ctx, original.Reservation)
	if err != nil || allocation.ProjectID != original.Reservation.ProjectID || allocation.Intent != original.Reservation.Intent || allocation.State != storagequota.AllocationReserved || allocation.Directories != (storagequota.DirectoryBinding{}) || allocation.Retirement != (storagequota.RetirementCheckpoint{}) {
		return result, errors.Join(errors.New("reserve-only allocation is not the unchanged unbound original"), err)
	}
	if err := provider.requireNoQuotaSnapshot(ctx, original.Request.Owner.Token); err != nil {
		return result, err
	}
	references, err := ownership.EvidenceDigest(struct {
		Original quotaAcquisitionRecord
		Rollback providerapi.SnapshotRollbackState
		Mounts   mountapi.QuotaAbsenceEvidence
		Boundary string
	}{original, state, mounts, "original_target_guard/provider_writer/mount_freeze/before_snapshot_entry"})
	if err != nil {
		return result, err
	}
	directories, err := ownership.EvidenceDigest(struct {
		Acquisition string
		Allocation  storagequota.Allocation
		Boundary    string
	}{original.Checksum, allocation, "Snapshot_never_entered_no_directory_graph"})
	if err != nil {
		return result, err
	}
	proof := storagequota.RetirementProof{SchemaVersion: 1, CleanupOperationID: original.Request.Owner.OperationID, CleanupOperationType: operation.TypeCreate, CleanupTarget: original.Request.Owner.Target, CleanupFingerprint: original.Request.CreateBinding.RequestFingerprint, ReferencesReleasedSHA256: references, DirectoriesRemovedSHA256: directories}
	record := original
	record.Stage = "cancel-prepared"
	record.Rollback = &state
	record.Proof = proof
	if err := store.append(record); err != nil {
		return result, err
	}
	after, err := provider.verifyReservedFreeze(ctx, guard, state, lease, original)
	if err != nil || after != mounts {
		return result, errors.Join(errors.New("reserve-only freeze changed before retirement"), err)
	}
	authority, err := provider.quota.Allocator.RetireReserved(ctx, original.Reservation, proof)
	if err != nil {
		return result, err
	}
	if authority.Validate() != nil || authority.Reservation != original.Reservation || authority.Retirement.FromState != storagequota.AllocationReserved || authority.Retirement.Proof != proof {
		return result, errors.New("reserve-only allocator returned incomplete retirement")
	}
	after, err = provider.verifyReservedFreeze(ctx, guard, state, lease, original)
	if err != nil || after != mounts {
		return result, errors.Join(errors.New("reserve-only freeze changed after retirement"), err)
	}
	closeErr := lease.Close()
	lease = nil
	if closeErr != nil {
		return result, closeErr
	}
	record.Stage, record.Retirement = "retired", authority
	if err := store.append(record); err != nil {
		return result, err
	}
	return cleanupObservation(providerapi.PresencePresent), nil
}

// verifyReservedFreeze rereads actual guard/source/bundle/mount originals without
// treating any serialized boolean or digest as reference-release authority.
func (provider *Provider) verifyReservedFreeze(ctx context.Context, guard providerapi.SnapshotCleanupGuard, state providerapi.SnapshotRollbackState, lease mountapi.QuotaAbsenceLease, original quotaAcquisitionRecord) (mountapi.QuotaAbsenceEvidence, error) {
	current, err := guard.Verify(ctx)
	if err != nil || !reflect.DeepEqual(current, state) || current.Validate() != nil || current.Snapshot != nil {
		return mountapi.QuotaAbsenceEvidence{}, errors.Join(errors.New("original rollback guard changed"), err)
	}
	if err := provider.requireQuotaUnexposed(ctx, current); err != nil {
		return mountapi.QuotaAbsenceEvidence{}, err
	}
	if err := provider.quota.Acquisitions.verify(); err != nil {
		return mountapi.QuotaAbsenceEvidence{}, err
	}
	mounts, err := lease.Verify(ctx)
	if err != nil || mounts.Owner != state.Request.Owner || mounts.TargetID != targetID(state.Request.Owner) || mounts.BootID != original.Reservation.Epoch.BootID || mounts.NamespaceDevice == 0 || mounts.NamespaceInode == 0 || mounts.NamespaceDevice != original.Root.NamespaceDevice || mounts.NamespaceInode != original.Root.NamespaceInode {
		return mountapi.QuotaAbsenceEvidence{}, errors.Join(errors.New("original mount absence lease changed"), err)
	}
	return mounts, nil
}
