//go:build linux && amd64

package snapshot

import (
	"context"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/storagequota"
)

// InspectActorQuota compares the original published checkpoint with the current
// directory graph and quota manager. A retired receipt also requires the actual
// staging tree to be absent and the original allocation to have reached retirement.
func (snapshotter *FileSnapshotter) InspectActorQuota(ctx context.Context, original QuotaNamespaceSourceCheckpoint, retired *storagequota.RetirementAuthority) (present bool, resultErr error) {
	if snapshotter == nil {
		return false, ErrConflict
	}
	if err := contextError(ctx); err != nil {
		return false, err
	}
	request := QuotaRequest{Key: original.Key, ParentChainID: original.ParentChainID, AttemptID: domain.AttemptID(original.Origin.Reservation.Intent.AttemptID), Reservation: original.Origin.Reservation}
	if err := request.Validate(); err != nil {
		return false, err
	}
	gate, err := snapshotter.beginSnapshotOperation()
	if err != nil {
		return false, err
	}
	defer finishSnapshotOperation(gate, &resultErr)
	if !snapshotter.lifecycle.TryRLock() {
		// Another original creator can be parked awaiting its Overlay request.
		return false, ErrPending
	}
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return false, err
	}
	control, err := snapshotter.readStableControl(ctx, original.Key)
	if err != nil {
		return false, err
	}
	if !namespaceQuotaIntent(control) || !quotaCreationRequestMatches(control, request) || control.Quota.NamespaceOrigin == nil || !reflect.DeepEqual(*control.Quota.NamespaceOrigin, original.Origin) || control.Quota.Prepared == nil || !reflect.DeepEqual(*control.Quota.Prepared, original.Prepared) {
		return false, ErrConflict
	}
	if retired == nil {
		if control.Quota.NamespaceDelete != nil {
			return false, ErrPending
		}
		err := snapshotter.validateQuotaCreationWithObserver(ctx, control, snapshotter.quotaManager)
		return err == nil, err
	}
	if retired.Validate() != nil || retired.Reservation != request.Reservation || control.Quota.NamespaceDelete == nil {
		return false, ErrConflict
	}
	count, err := snapshotter.withNamespaceCleanupPrefix(ctx, control, snapshotter.quotaManager, nil)
	if err != nil {
		return false, err
	}
	if count != 0 {
		return false, ErrConflict
	}
	allocation, err := inspectQuotaAllocationWithObserver(ctx, request.Reservation, snapshotter.quotaManager)
	if err != nil {
		return false, err
	}
	if allocation.State != storagequota.AllocationRetired || !reflect.DeepEqual(allocation.Retirement, retired.Retirement) {
		return false, ErrConflict
	}
	return false, nil
}
