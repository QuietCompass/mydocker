package snapshot

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"

	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/storagequota"
)

// quotaCancellationWitness pins the complete original control inode/byte set
// for one cancellation call. Only an explicitly created checkpoint extends it;
// a later read can never silently adopt a replaced pre-existing record.
type quotaCancellationWitness struct {
	digest string
}

// verify rejects any replaced original between separate observers, effects or
// durability checks within the same cancellation operation.
func (witness *quotaCancellationWitness) verify(control *stableControl) error {
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil || digest != witness.digest {
		return errors.Join(ErrCorrupt, errors.New("quota cancellation original controls changed"), err)
	}
	return nil
}

// write permits precisely one new canonical checkpoint while requiring every
// prior original inode and byte to survive the actual write and its callbacks.
func (witness *quotaCancellationWitness) write(snapshotter *FileSnapshotter, control *stableControl, name string, value any) error {
	if err := witness.verify(control); err != nil {
		return err
	}
	writeErr := snapshotter.writeStableRecord(filepath.Join(control.Directory, name), value)
	digest, err := stableRecoveryControlDigestExcept(control.Directory, name)
	if err != nil || digest != witness.digest {
		return errors.Join(ErrCorrupt, writeErr, err)
	}
	if writeErr != nil {
		return writeErr
	}
	witness.digest, err = stableRecoveryControlDigest(control.Directory)
	return err
}

// sync preserves the same operation-wide control witness across individual
// record and directory synchronizations instead of capturing a later baseline.
func (witness *quotaCancellationWitness) sync(ctx context.Context, snapshotter *FileSnapshotter, control *stableControl) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if err := witness.verify(control); err != nil {
		return err
	}
	names, err := recoveryDirectoryNames(control.Directory, maximumStableControlEntries, &control.Intent.Control)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := contextError(ctx); err != nil {
			return err
		}
		if err := witness.verify(control); err != nil {
			return err
		}
		if err := errors.Join(snapshotter.syncCreatorRecord(filepath.Join(control.Directory, name)), witness.verify(control)); err != nil {
			return err
		}
	}
	for _, path := range []string{control.Directory, snapshotter.intentRoot} {
		if err := contextError(ctx); err != nil {
			return err
		}
		if err := witness.verify(control); err != nil {
			return err
		}
		if err := errors.Join(snapshotter.syncCreatorDirectory(path), witness.verify(control)); err != nil {
			return err
		}
	}
	return errors.Join(snapshotter.verifyQuotaOriginals(ctx, control), witness.verify(control))
}

// QuotaCancelRequest binds the private preparation to the engine's original
// active rollback view. The trusted caller must supply that view; validation
// cannot authenticate fabricated values or authorize cleanup of published data.
type QuotaCancelRequest struct {
	Preparation  QuotaRequest                   `json:"preparation"`
	Cancellation provider.SnapshotCancelRequest `json:"cancellation"`
}

// Validate cross-checks the complete allocation identity against the original
// Container create, Sandbox, Attempt, owner generation and request fingerprint.
func (request QuotaCancelRequest) Validate() error {
	if err := request.Preparation.Validate(); err != nil {
		return err
	}
	if err := request.Cancellation.Validate(); err != nil {
		return err
	}
	original, intent := request.Cancellation.Request, request.Preparation.Reservation.Intent
	if original.Owner.OperationID != intent.OperationID || original.Owner.Target != intent.Target || uint64(original.Owner.Generation) != intent.Generation || string(original.SandboxID) != intent.SandboxID || string(original.AttemptID) != intent.AttemptID || original.CreateBinding.RequestFingerprint != intent.RequestFingerprint {
		return fmt.Errorf("%w: quota cancellation differs from its original allocation", ErrConflict)
	}
	return nil
}

// quotaDeleteRecord permanently fences this still-private incarnation before
// any rmdir. The original graph never shrinks as its live directory prefix does.
type quotaDeleteRecord struct {
	SchemaVersion  uint32                             `json:"schema_version"`
	IntentChecksum string                             `json:"intent_checksum"`
	Cancellation   provider.SnapshotCancelRequest     `json:"cancellation"`
	Graph          storagequota.CleanupDirectoryGraph `json:"graph"`
	Checksum       string                             `json:"checksum"`
}

// quotaRemovalEvidence records completion of the fixed private-staging rmdir
// protocol after all of this operation's data descriptors have been closed.
type quotaRemovalEvidence struct {
	SchemaVersion     uint32 `json:"schema_version"`
	DeleteChecksum    string `json:"delete_checksum"`
	RemovedBirthCount uint32 `json:"removed_birth_count"`
}

// quotaRemovedRecord binds completed directory removal to the exact proof sent
// to Retire. It is not a retired tombstone and never substitutes for readback.
type quotaRemovedRecord struct {
	Evidence quotaRemovalEvidence         `json:"evidence"`
	Proof    storagequota.RetirementProof `json:"proof"`
	Checksum string                       `json:"checksum"`
}

// quotaRetiredRecord retains the original manager's synchronized retirement
// checkpoint. Even a retry with this record must obtain fresh Retire readback.
type quotaRetiredRecord struct {
	SchemaVersion   uint32                           `json:"schema_version"`
	RemovedChecksum string                           `json:"removed_checksum"`
	Authority       storagequota.RetirementAuthority `json:"authority"`
	Checksum        string                           `json:"checksum"`
}

// quotaOriginalCleanupGraph derives only persisted births and the original
// ledger binding; unbound stages retain an explicitly empty ledger binding.
// The private-schema check preserves this protocol's never-published premise.
func quotaOriginalCleanupGraph(control *stableControl, from storagequota.AllocationState, binding storagequota.DirectoryBinding) (storagequota.CleanupDirectoryGraph, error) {
	if !privateQuotaIntent(control) || control.Quota == nil {
		return storagequota.CleanupDirectoryGraph{}, ErrCorrupt
	}
	graph := storagequota.CleanupDirectoryGraph{SchemaVersion: 1, Layout: storagequota.CleanupExternalControlsV1, FromState: from, Directories: binding}
	for index, fresh := range control.Quota.Fresh {
		if fresh == nil {
			continue
		}
		if err := validateQuotaFreshRecord(control, index, *fresh); err != nil {
			return graph, err
		}
		graph.BirthCount++
		if index == 0 {
			graph.Parent = fresh.Directory
		} else {
			graph.Leaves[index-1] = fresh.Directory
		}
	}
	if binding != (storagequota.DirectoryBinding{}) {
		want, err := quotaDirectoryBinding(control)
		if err != nil || binding != want {
			return graph, errors.Join(ErrCorrupt, err)
		}
	}
	if control.Quota.Prepared != nil && from != storagequota.AllocationDirectoriesPrepared {
		return graph, ErrCorrupt
	}
	return graph, graph.ValidateFor(*control.Intent.Quota)
}

// validateQuotaDeleteRecord checks the immutable protocol version, original
// rollback and complete original graph without observing replacement inodes;
// a different quota protocol cannot reuse this private cancellation record.
func validateQuotaDeleteRecord(control *stableControl, record quotaDeleteRecord) error {
	if !privateQuotaIntent(control) || control.Quota == nil {
		return ErrCorrupt
	}
	checksum := record.Checksum
	record.Checksum = ""
	want, err := checksumJSON(record)
	if err != nil || record.SchemaVersion != 1 || checksum != want || record.IntentChecksum != control.Intent.Checksum {
		return fmt.Errorf("%w: invalid quota delete original", ErrCorrupt)
	}
	request := QuotaCancelRequest{Preparation: QuotaRequest{Key: control.Intent.SnapshotKey, ParentChainID: control.Intent.ParentChainID, AttemptID: control.Intent.AttemptID, Reservation: *control.Intent.Quota}, Cancellation: record.Cancellation}
	if err := request.Validate(); err != nil {
		return errors.Join(ErrCorrupt, err)
	}
	graph, err := quotaOriginalCleanupGraph(control, record.Graph.FromState, record.Graph.Directories)
	if err != nil || graph != record.Graph {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// newQuotaRemovedRecord derives retirement digests from the retained delete
// original and explicit removal evidence, avoiding a self-referential checksum.
// Only the never-published protocol may derive released references this way.
func newQuotaRemovedRecord(control *stableControl) (quotaRemovedRecord, error) {
	if !privateQuotaIntent(control) || control.Quota == nil || control.Quota.Delete == nil {
		return quotaRemovedRecord{}, ErrCorrupt
	}
	deletion := control.Quota.Delete
	evidence := quotaRemovalEvidence{SchemaVersion: 1, DeleteChecksum: deletion.Checksum, RemovedBirthCount: deletion.Graph.BirthCount}
	digest, err := checksumJSON(evidence)
	if err != nil {
		return quotaRemovedRecord{}, err
	}
	create := deletion.Cancellation.Fence.CreateOperation
	proof := storagequota.RetirementProof{SchemaVersion: 1, CleanupOperationID: create.ID, CleanupOperationType: operation.TypeCreate, CleanupTarget: create.Target, CleanupFingerprint: create.Fingerprint, Directories: deletion.Graph.Directories, ReferencesReleasedSHA256: deletion.Checksum, DirectoriesRemovedSHA256: digest}
	if err := proof.ValidateFor(*control.Intent.Quota); err != nil {
		return quotaRemovedRecord{}, err
	}
	record := quotaRemovedRecord{Evidence: evidence, Proof: proof}
	record.Checksum, err = checksumJSON(record)
	return record, err
}

// readQuotaDeletionControls strictly decodes the fixed cancellation vocabulary;
// canonical JSON rejects missing fields and truncated fixed receipt arrays.
func readQuotaDeletionControls(control *stableControl) error {
	var deletion quotaDeleteRecord
	err := readStableJSON(filepath.Join(control.Directory, "quota-delete.json"), &deletion)
	if err == nil {
		if err := validateQuotaDeleteRecord(control, deletion); err != nil {
			return err
		}
		control.Quota.Delete = &deletion
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var removed quotaRemovedRecord
	err = readStableJSON(filepath.Join(control.Directory, "quota-removed.json"), &removed)
	if err == nil {
		if control.Quota.Delete == nil {
			return ErrCorrupt
		}
		want, err := newQuotaRemovedRecord(control)
		if err != nil || removed != want {
			return errors.Join(ErrCorrupt, err)
		}
		control.Quota.Removed = &removed
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var retired quotaRetiredRecord
	err = readStableJSON(filepath.Join(control.Directory, "quota-retired.json"), &retired)
	if err == nil {
		if control.Quota.Removed == nil {
			return ErrCorrupt
		}
		checksum := retired.Checksum
		retired.Checksum = ""
		want, err := checksumJSON(retired)
		expected := quotaRetirementAuthority(control)
		if err != nil || checksum != want || retired.SchemaVersion != 1 || retired.RemovedChecksum != control.Quota.Removed.Checksum || !reflect.DeepEqual(retired.Authority, expected) || retired.Authority.Validate() != nil {
			return errors.Join(ErrCorrupt, err)
		}
		retired.Checksum = checksum
		control.Quota.Retired = &retired
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// quotaRetirementAuthority projects the exact expected checkpoint from retained
// creator evidence; only a matching live Retire response grants completion.
func quotaRetirementAuthority(control *stableControl) storagequota.RetirementAuthority {
	return storagequota.RetirementAuthority{SchemaVersion: 1, Reservation: *control.Intent.Quota, Retirement: storagequota.RetirementCheckpoint{FromState: control.Quota.Delete.Graph.FromState, Proof: control.Quota.Removed.Proof}}
}
