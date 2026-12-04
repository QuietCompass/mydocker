//go:build linux

package filesystem

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/snapshot"
	"mydocker/internal/state"
)

// CaptureRecoverySnapshot joins actual private Snapshot originals to the
// engine's single-View records before any host recovery. Current public state
// has no storage policy or publication binding, so even a matching private
// incarnation cannot be adopted. Empty quota graphs retain their full legacy
// inventory digest across later host callbacks instead of taking a new baseline.
func (provider *Provider) CaptureRecoverySnapshot(ctx context.Context, containers []state.ContainerAttemptRecord, operations []state.OperationRecord) (func(context.Context) error, error) {
	report, err := provider.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if err := validateQuotaRecoveryRecords(report.Quota, containers, operations); err != nil {
		return nil, err
	}
	original := report.Quota.Clone()
	return func(ctx context.Context) error {
		current, err := provider.Discover(ctx)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current.Quota, original) {
			return errors.New("original Snapshot inventory changed after engine recovery capture")
		}
		return requireUnboundedRecovery(current.Quota)
	}, nil
}

// validateQuotaRecoveryRecords rejects orphan or crossed private incarnations
// using existing immutable create originals. Matching IDs are never sufficient
// authorization: the final gate still rejects absent public storage policy.
// No quota mutation, state checkpoint or recovery callback is available here.
func validateQuotaRecoveryRecords(inventory snapshot.QuotaInventory, containers []state.ContainerAttemptRecord, operations []state.OperationRecord) error {
	if err := validateQuotaInventoryEnvelope(inventory); err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, entry := range inventory.Entries {
		request := entry.Request
		if err := request.Validate(); err != nil {
			return fmt.Errorf("private quota Snapshot request: %w", err)
		}
		if seen[request.Key] {
			return errors.New("duplicate private quota Snapshot owner")
		}
		seen[request.Key] = true
		intent := request.Reservation.Intent
		if entry.Allocation.ProjectID != request.Reservation.ProjectID || entry.Allocation.Intent != intent {
			return errors.New("private quota Snapshot allocation conflicts with its original reservation")
		}
		var retained *state.ContainerAttemptRecord
		for index := range containers {
			if string(containers[index].ContainerAttempt.Container.ID) == intent.Target.ID {
				if retained != nil {
					return errors.New("duplicate Container in quota recovery graph")
				}
				retained = &containers[index]
			}
		}
		if retained == nil {
			return errors.New("orphan private quota Snapshot has no original Container")
		}
		var create *state.OperationRecord
		for index := range operations {
			if operations[index].Operation.ID == intent.OperationID {
				if create != nil {
					return errors.New("duplicate create operation in quota recovery graph")
				}
				create = &operations[index]
			}
		}
		if create == nil {
			return errors.New("orphan private quota Snapshot has no original create operation")
		}
		pair := retained.ContainerAttempt
		owner, err := ownership.NewOwnerKey(create.Operation.ID, create.Operation.Target, pair.Container.Status.Generation)
		if err != nil || create.Operation.Type != operation.TypeCreate || owner.Token != request.Key ||
			create.Operation.Fingerprint != intent.RequestFingerprint || create.Operation.Target != intent.Target ||
			string(pair.Container.SandboxID) != intent.SandboxID || pair.Attempt.ID != request.AttemptID ||
			uint64(pair.Container.Status.Generation) != intent.Generation || pair.Container.Spec.ImageDigest == "" {
			return errors.Join(errors.New("private quota Snapshot conflicts with its original Container create"), err)
		}
		binding, err := state.NewContainerCreateBinding(pair, create.Operation.ID, create.Operation.Fingerprint)
		if err != nil || retained.CreateBinding == nil || binding != *retained.CreateBinding {
			return errors.Join(errors.New("private quota Snapshot lost its independently persisted create binding"), err)
		}
	}
	return requireUnboundedRecovery(inventory)
}

// validateQuotaInventoryEnvelope rejects an omitted or malformed complete
// observation; an absent capability must never look like an empty quota graph.
func validateQuotaInventoryEnvelope(inventory snapshot.QuotaInventory) error {
	if inventory.SchemaVersion != 1 {
		return errors.New("Snapshot quota inventory requires complete schema 1")
	}
	return domain.ValidateSHA256Digest("snapshot_quota_inventory", "sha256:"+inventory.EvidenceSHA256)
}

// requireUnboundedRecovery preserves current public state semantics. Private
// quota preparation and retirement are not public lifecycle authority, even
// when the current data paths are absent or allocator usage happens to be zero.
func requireUnboundedRecovery(inventory snapshot.QuotaInventory) error {
	if err := validateQuotaInventoryEnvelope(inventory); err != nil {
		return err
	}
	if len(inventory.Entries) != 0 {
		return errors.New("private quota Snapshot has no public storage policy or publication binding; recovery is unavailable")
	}
	return nil
}
