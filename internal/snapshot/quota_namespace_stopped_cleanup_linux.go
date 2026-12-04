//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"

	"mydocker/internal/operation"
	"mydocker/internal/storagequota"
)

// QuotaStoppedNamespaceFence supplies the original lifecycle lease after the
// fresh gated child has exited, its original pin is gone and all FDs are closed.
type QuotaStoppedNamespaceFence interface {
	AcquireStoppedNamespace(context.Context, QuotaCleanupRequest, QuotaNamespaceSourceCheckpoint) (QuotaNamespaceCleanupLease, error)
}

// RemoveStoppedNamespaceQuota consumes only the original creator's returned
// stopped outcome and the actor's held closure. Restart and lost-close outcomes
// retain the allocation for diagnosis. Only an empty never-mounted graph can be
// removed, in reverse birth order, before the allocator checks zero usage.
func (snapshotter *FileSnapshotter) RemoveStoppedNamespaceQuota(ctx context.Context, request QuotaCleanupRequest, outcome error, fence QuotaStoppedNamespaceFence) (storagequota.RetirementAuthority, error) {
	var zero storagequota.RetirementAuthority
	stopped, ok := outcome.(*stoppedNamespacePreparation)
	if snapshotter == nil || contextError(ctx) != nil || request.Validate() != nil || request.Type != operation.TypeCreate || !ok || stopped == nil || stopped.source == nil || stopped.source.owner != snapshotter || !stopped.source.ClosedBeforeMount(outcome) || unavailableQuotaFence(fence) {
		return zero, ErrConflict
	}
	manager, ok := snapshotter.quotaManager.(QuotaRetirer)
	if !ok {
		return zero, errors.New("quota manager cannot retire the stopped allocation")
	}
	control, digest, err := snapshotter.captureStoppedNamespace(ctx, request, stopped)
	if err != nil {
		return zero, err
	}
	lease, err := fence.AcquireStoppedNamespace(ctx, request, stopped.checkpoint)
	return snapshotter.removeNamespaceQuotaUnderLease(ctx, request, control, digest, manager, lease, err, stopped)
}

// captureStoppedNamespace compares the exact durable creator prefix with its
// held stopped source under the snapshotter gate before acquiring a live lease.
func (snapshotter *FileSnapshotter) captureStoppedNamespace(ctx context.Context, request QuotaCleanupRequest, stopped *stoppedNamespacePreparation) (*stableControl, string, error) {
	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return nil, "", err
	}
	source := stopped.source
	source.mu.Lock()
	defer source.mu.Unlock()
	if stopped.cleanupAttempted || !source.stopBeforeMount || source.active || !source.consumed || source.stoppedCheckpoint != stopped.checkpoint || source.mounted != nil || source.completedExposure != nil || source.witness == nil || source.control == nil || source.control.Intent.SnapshotKey != request.Preparation.Key {
		return nil, "", ErrConflict
	}
	for _, file := range source.files {
		if file != nil {
			return nil, "", ErrConflict
		}
	}
	control, err := snapshotter.readStableControl(ctx, request.Preparation.Key)
	if err != nil {
		return nil, "", err
	}
	if !namespaceQuotaIntent(control) || control.Quota == nil || !quotaCreationRequestMatches(control, request.Preparation) || control.Quota.NamespacePrepared != nil || control.Quota.NamespaceComplete != nil || control.Quota.NamespaceDelete != nil || snapshotter.namespaceBorn[request.Preparation.Key] != "" || control.Directory != source.control.Directory {
		return nil, "", ErrConflict
	}
	if err := source.witness.verify(control); err != nil {
		return nil, "", err
	}
	return control, source.witness.digest, nil
}
