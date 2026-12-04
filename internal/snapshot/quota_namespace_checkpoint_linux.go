//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/isolation"
	"mydocker/internal/storagequota"
)

// QuotaNamespaceSourceCheckpoint is an observation of directory preparation
// while the fresh creator's synchronous callback still owns every source FD.
// It grants no mount authority, does not contain reopenable paths, and cannot
// recreate a source after the callback, process or original creator is lost.
type QuotaNamespaceSourceCheckpoint struct {
	SchemaVersion uint32                           `json:"schema_version"`
	Key           string                           `json:"key"`
	ParentChainID string                           `json:"parent_chain_id"`
	Origin        QuotaNamespaceOrigin             `json:"origin"`
	Prepared      QuotaPreparedOriginal            `json:"prepared"`
	Limits        storagequota.LimitObservation    `json:"limits"`
	HostNamespace isolation.MountNamespaceIdentity `json:"host_namespace"`
	Sources       [3]QuotaNamespaceFileIdentity    `json:"sources_lower_upper_work"`
}

// EvidenceChecksum identifies exactly the creator's canonical stopped-source
// checkpoint in release records. It grants no authority to reopen a source.
func (checkpoint QuotaNamespaceSourceCheckpoint) EvidenceChecksum() (string, error) {
	return checksumJSON(checkpoint)
}

// PreparationCheckpoint lets the filesystem actor durably acknowledge the
// real prepared source before its next Overlay request. The actor must remain
// inside this same callback; only Consume on this original object can mount.
// An observation error irreversibly consumes this source's effect admission.
func (source *QuotaNamespaceSource) PreparationCheckpoint(ctx context.Context) (result QuotaNamespaceSourceCheckpoint, resultErr error) {
	if source == nil {
		return result, ErrConflict
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	return source.preparationCheckpointLocked(ctx)
}

// preparationCheckpointLocked reads through the current creator's retained
// lower/upper/work objects while Consume and cancellation are serialized.
func (source *QuotaNamespaceSource) preparationCheckpointLocked(ctx context.Context) (result QuotaNamespaceSourceCheckpoint, resultErr error) {
	defer func() {
		if resultErr != nil {
			source.consumed = true
			result = QuotaNamespaceSourceCheckpoint{}
		}
	}()
	return source.readPreparationLocked(ctx)
}

// InspectPreparation reads the same open creator descriptors without consuming
// its mount or cancellation permission when observation cannot proceed.
func (source *QuotaNamespaceSource) InspectPreparation(ctx context.Context) (QuotaNamespaceSourceCheckpoint, error) {
	if source == nil {
		return QuotaNamespaceSourceCheckpoint{}, ErrConflict
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	return source.readPreparationLocked(ctx)
}

// readPreparationLocked verifies both the descriptor graph and the original
// creator control bytes without changing acquisition state.
func (source *QuotaNamespaceSource) readPreparationLocked(ctx context.Context) (result QuotaNamespaceSourceCheckpoint, resultErr error) {
	if contextError(ctx) != nil || !source.active || source.consumed || source.mounted != nil || source.owner == nil || source.control == nil || source.witness == nil {
		return result, ErrConflict
	}
	control := source.control
	if !namespaceQuotaIntent(control) || control.Quota == nil || control.Quota.Prepared == nil || control.Quota.NamespaceOrigin == nil || control.Quota.NamespacePrepared != nil || control.Quota.NamespaceComplete != nil {
		return result, ErrCorrupt
	}
	if err := source.verifyFiles(); err != nil {
		return result, err
	}
	if err := source.witness.verify(control); err != nil {
		return result, err
	}
	if source.limits.Reservation != control.Quota.Prepared.Authority.Reservation || source.limits.Reservation != *control.Intent.Quota {
		return result, errors.New("namespace prepared limits differ from original allocation")
	}
	result = QuotaNamespaceSourceCheckpoint{SchemaVersion: 1, Key: control.Intent.SnapshotKey, ParentChainID: control.Intent.ParentChainID, Origin: *control.Quota.NamespaceOrigin, Prepared: *control.Quota.Prepared, Limits: source.limits, HostNamespace: source.host, Sources: source.identities}
	return result, ctx.Err()
}

// StopBeforeMount consumes the live preparation after checking the exact
// checkpoint. The creator still owns its FDs until the outer callback returns.
func (source *QuotaNamespaceSource) StopBeforeMount(ctx context.Context, expected QuotaNamespaceSourceCheckpoint) error {
	if source == nil {
		return ErrConflict
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	actual, err := source.preparationCheckpointLocked(ctx)
	source.consumed = true
	if err != nil || !reflect.DeepEqual(actual, expected) {
		return errors.Join(ErrConflict, err)
	}
	source.stopBeforeMount = true
	source.stoppedCheckpoint = actual
	return nil
}

// stoppedNamespacePreparation is produced only after the original creator
// finishes file readback and closes its lower, upper, work and parent FDs.
type stoppedNamespacePreparation struct {
	source           *QuotaNamespaceSource
	checkpoint       QuotaNamespaceSourceCheckpoint
	cleanupAttempted bool
}

// Error describes a settled preparation that stopped before the mount effect.
func (*stoppedNamespacePreparation) Error() string {
	return "quota namespace source closed before mount"
}

// ClosedBeforeMount accepts only the creator's exact outcome for this live
// source. A late close error or a result from another creation cannot match.
func (source *QuotaNamespaceSource) ClosedBeforeMount(err error) bool {
	stopped, ok := err.(*stoppedNamespacePreparation)
	return ok && source != nil && stopped.source == source
}

// CompletedExposure returns detached observations for the caller holding this
// particular completed source. Only the creator publishes them after the final
// synchronized completion, restoration and descriptor closes.
func (source *QuotaNamespaceSource) CompletedExposure(complete QuotaNamespaceCompletion) (*QuotaNamespaceExposure, error) {
	if source == nil {
		return nil, ErrConflict
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	if source.active || !source.consumed || source.completedExposure == nil || source.mounted == nil || *source.mounted != complete.Mount || source.control.Quota.NamespaceComplete == nil || *source.control.Quota.NamespaceComplete != complete || source.completedExposure.Checksum != complete.PreparedSHA256 {
		return nil, ErrConflict
	}
	return cloneNamespaceExposure(source.completedExposure), nil
}
