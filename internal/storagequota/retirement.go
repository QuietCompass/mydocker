package storagequota

import (
	"fmt"

	"mydocker/internal/operation"
)

// RetirementProof binds the creator's already-validated cleanup transaction and
// original directory graph. The two digests reference caller-owned durable
// evidence of released references and removed directories; they are not
// authentication and this manager cannot derive FD/lease absence from a path.
// Callers must validate those originals and quiesce all users before Retire.
// A create rollback retains its original fingerprint; a delete has its own.
type RetirementProof struct {
	SchemaVersion            uint32                       `json:"schema_version"`
	CleanupOperationID       operation.OperationID        `json:"cleanup_operation_id"`
	CleanupOperationType     operation.Type               `json:"cleanup_operation_type"`
	CleanupTarget            operation.Target             `json:"cleanup_target"`
	CleanupFingerprint       operation.RequestFingerprint `json:"cleanup_fingerprint"`
	Directories              DirectoryBinding             `json:"directories"`
	ReferencesReleasedSHA256 string                       `json:"references_released_sha256"`
	DirectoriesRemovedSHA256 string                       `json:"directories_removed_sha256"`
}

// ValidateFor checks the complete immutable create and cleanup bindings. Exact
// ledger lookup and original directory equality are additionally required by
// Retire; this method does not validate the caller's lifecycle evidence files.
func (proof RetirementProof) ValidateFor(reservation Reservation) error {
	if err := reservation.Validate(); err != nil {
		return err
	}
	return proof.validate(reservation.Intent, reservation.Root.Inode)
}

// validate keeps both cleanup forms acyclic with domain and rejects unbound
// digests or graph shapes before any quota operation or journal transition.
func (proof RetirementProof) validate(intent AllocationIntent, rootInode uint64) error {
	if proof.SchemaVersion != 1 || !canonicalHex(proof.ReferencesReleasedSHA256, 32, true) || !canonicalHex(proof.DirectoriesRemovedSHA256, 32, true) {
		return fmt.Errorf("%w: retirement requires complete caller cleanup evidence", ErrConflict)
	}
	if err := proof.CleanupOperationID.Validate(); err != nil {
		return err
	}
	if err := proof.CleanupFingerprint.Validate(); err != nil {
		return err
	}
	if proof.CleanupTarget != intent.Target {
		return fmt.Errorf("%w: retirement cleanup target differs", ErrConflict)
	}
	switch proof.CleanupOperationType {
	case operation.TypeCreate:
		if proof.CleanupOperationID != intent.OperationID || proof.CleanupFingerprint != intent.RequestFingerprint {
			return fmt.Errorf("%w: retirement rollback differs from original create", ErrConflict)
		}
	case operation.TypeDelete:
		if proof.CleanupOperationID == intent.OperationID {
			return fmt.Errorf("%w: retirement delete reuses original create operation", ErrConflict)
		}
	default:
		return fmt.Errorf("%w: retirement requires original create rollback or delete", ErrConflict)
	}
	if proof.Directories != (DirectoryBinding{}) {
		return proof.Directories.validate(intent.Policy.Scope, rootInode)
	}
	return nil
}

// RetirementCheckpoint permanently retains the exact preparation boundary and
// caller cleanup evidence. Its zero value is mandatory before retirement.
type RetirementCheckpoint struct {
	FromState AllocationState `json:"from_state"`
	Proof     RetirementProof `json:"proof"`
}

// RetirementAuthority is returned only after the tombstone is durable and the
// same filesystem currently reports zero limits and usage. It never authorizes
// project-ID reuse or removal of the allocation journal or original evidence.
type RetirementAuthority struct {
	SchemaVersion uint32               `json:"schema_version"`
	Reservation   Reservation          `json:"reservation"`
	Retirement    RetirementCheckpoint `json:"retirement"`
}

// Validate checks retained authority shape; a deserialized value is historical
// evidence only and callers need Retire again for current synchronized readback.
func (authority RetirementAuthority) Validate() error {
	if authority.SchemaVersion != 1 {
		return fmt.Errorf("%w: unsupported retirement authority", ErrConflict)
	}
	if err := authority.Retirement.Proof.ValidateFor(authority.Reservation); err != nil {
		return err
	}
	record := Allocation{ProjectID: authority.Reservation.ProjectID, Intent: authority.Reservation.Intent, State: AllocationRetired, Directories: authority.Retirement.Proof.Directories, Retirement: authority.Retirement}
	_, _, err := allocationRetirementOrigin(record)
	return err
}

// allocationPreparationSteps enumerates only active preparation states; using
// this whitelist prevents later protocol states from acquiring old authority.
func allocationPreparationSteps(state AllocationState) (uint64, bool) {
	switch state {
	case AllocationReserved:
		return 0, true
	case AllocationLimitsPrepared:
		return 1, true
	case AllocationDirectoriesBound:
		return 2, true
	case AllocationDirectoriesPrepared:
		return 3, true
	default:
		return 0, false
	}
}

// allocationRetirementOrigin verifies the retained checkpoint and computes the
// exact number of forward journal transitions without erasing the original graph.
func allocationRetirementOrigin(record Allocation) (AllocationState, uint64, error) {
	if steps, ok := allocationPreparationSteps(record.State); ok {
		if record.Retirement != (RetirementCheckpoint{}) {
			return "", 0, fmt.Errorf("%w: active allocation contains retirement evidence", ErrUnknown)
		}
		return record.State, steps, nil
	}
	if record.State != AllocationRetiring && record.State != AllocationRetired {
		return "", 0, fmt.Errorf("%w: unknown allocation state", ErrUnknown)
	}
	steps, ok := allocationPreparationSteps(record.Retirement.FromState)
	if !ok || record.Retirement.Proof.Directories != record.Directories {
		return "", 0, fmt.Errorf("%w: retirement changed its original preparation graph", ErrUnknown)
	}
	if err := record.Retirement.Proof.validate(record.Intent, 2); err != nil {
		return "", 0, err
	}
	if (record.Retirement.FromState == AllocationReserved || record.Retirement.FromState == AllocationLimitsPrepared) && record.Directories != (DirectoryBinding{}) {
		return "", 0, fmt.Errorf("%w: retirement contains premature directory authority", ErrUnknown)
	}
	if record.Retirement.FromState == AllocationDirectoriesBound || record.Retirement.FromState == AllocationDirectoriesPrepared {
		if err := record.Directories.validate(record.Intent.Policy.Scope, 2); err != nil {
			return "", 0, err
		}
	}
	if record.State == AllocationRetired {
		steps++
	}
	return record.Retirement.FromState, steps + 1, nil
}

// allocationSuccessor permits one irreversible retirement step and otherwise
// preserves the existing preparation transitions. Proof and directory bindings
// cannot change after the first retirement checkpoint, even on exact retries.
func allocationSuccessor(before, after Allocation) bool {
	if _, ok := allocationPreparationSteps(before.State); ok && after.State == AllocationRetiring {
		return after.Directories == before.Directories && after.Retirement.FromState == before.State
	}
	if before.State == AllocationRetiring {
		return after.State == AllocationRetired && before.Directories == after.Directories && before.Retirement == after.Retirement
	}
	return before.Retirement == after.Retirement && allocationPreparationSuccessor(before, after)
}
