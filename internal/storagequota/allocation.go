package storagequota

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"mydocker/internal/operation"
)

const (
	// MaxProjects bounds a manager's retained, never-reused allocation identities.
	MaxProjects             = 65536
	allocationSchema uint32 = 3
)

var (
	// ErrUnknown reports incomplete or unverifiable persistent allocation authority.
	ErrUnknown = errors.New("project allocation authority is unknown")
	// ErrConflict reports reuse of an operation or manager binding with different intent.
	ErrConflict = errors.New("project allocation intent conflicts")
	// ErrExhausted reports the explicit finite project ID range being consumed.
	ErrExhausted = errors.New("project allocation range exhausted")
	// ErrUninitialized requires explicit initialization instead of creating a new ledger on reopen.
	ErrUninitialized = errors.New("project manager has not been initialized")
	// ErrReopenRequired fences an instance after persistence may have partially changed.
	ErrReopenRequired = errors.New("project manager must be reopened after uncertain persistence")
)

// LimitObservation is a current quota readback, not a baseline-capacity check or
// proof of directory/lease absence; ext4 charged bytes may include reservations.
type LimitObservation struct {
	Reservation   Reservation
	ChargedBytes  uint64
	ChargedInodes uint64
}

// ManagerConfig is operator-controlled identity and an exclusive filesystem-wide
// project range. The same values must be supplied on reopen; no ID is recycled.
type ManagerConfig struct {
	ManagerID      string `json:"manager_id"`
	FirstProjectID uint32 `json:"first_project_id"`
	LastProjectID  uint32 `json:"last_project_id"`
}

// Validate requires a nonzero opaque manager identity and a bounded nonreserved
// range; it does not prove the operator actually owns this filesystem/range.
func (config ManagerConfig) Validate() error {
	if !canonicalHex(config.ManagerID, 32, true) || !validAllocationID(config.FirstProjectID) || !validAllocationID(config.LastProjectID) || config.LastProjectID < config.FirstProjectID || uint64(config.LastProjectID)-uint64(config.FirstProjectID)+1 > MaxProjects {
		return errors.New("project manager requires a canonical nonzero identity and at most 65536 nonreserved IDs")
	}
	return nil
}

// AllocationIntent repeats the full original create binding without importing
// domain/ownership (domain will depend on storage policy). OwnerToken uses the
// same operation/target/generation encoding as ownership.OwnerKey; callers must
// also validate their enclosing lifecycle transaction before invoking a manager.
type AllocationIntent struct {
	OperationID        operation.OperationID        `json:"operation_id"`
	Target             operation.Target             `json:"target"`
	Generation         uint64                       `json:"generation"`
	OwnerToken         string                       `json:"owner_token"`
	RequestFingerprint operation.RequestFingerprint `json:"request_fingerprint"`
	SandboxID          string                       `json:"sandbox_id"`
	AttemptID          string                       `json:"attempt_id"`
	Policy             Policy                       `json:"policy"`
}

// Validate binds storage to a complete Workspace or Container create and exact
// policy; this internal value is never accepted directly from the public API.
func (intent AllocationIntent) Validate() error {
	if err := intent.OperationID.Validate(); err != nil {
		return err
	}
	if err := intent.Target.Validate(); err != nil {
		return err
	}
	if err := intent.RequestFingerprint.Validate(); err != nil {
		return err
	}
	if err := intent.Policy.Validate(); err != nil {
		return err
	}
	if err := (operation.Target{Kind: operation.TargetSandbox, ID: intent.SandboxID}).Validate(); err != nil {
		return err
	}
	if intent.Generation != 1 {
		return errors.New("storage allocation requires the initial immutable create generation")
	}
	switch intent.Policy.Scope {
	case WorkspaceData:
		if intent.Target.Kind != operation.TargetWorkspace || intent.AttemptID != "" {
			return errors.New("Workspace quota must bind an independent Workspace create")
		}
	case AttemptUpperWork:
		if intent.Target.Kind != operation.TargetContainer {
			return errors.New("Attempt quota must bind its Container create")
		}
		if err := (operation.Target{Kind: operation.TargetAttempt, ID: intent.AttemptID}).Validate(); err != nil {
			return err
		}
	default:
		return errors.New("unsupported allocation scope")
	}
	want, err := intent.ownerDigest()
	if err != nil {
		return err
	}
	if intent.OwnerToken != want {
		return errors.New("storage owner token differs from original create identity")
	}
	return nil
}

// ownerDigest reproduces the existing owner wire order using a uint64 generation
// so the low-level package stays acyclic when domain imports storagequota.
func (intent AllocationIntent) ownerDigest() (string, error) {
	return digestJSON(struct {
		OperationID operation.OperationID `json:"operation_id"`
		Target      operation.Target      `json:"target"`
		Generation  uint64                `json:"generation"`
	}{intent.OperationID, intent.Target, intent.Generation})
}

// AllocationState describes the manager's local preparation and retirement progress.
// LimitsPrepared does not assert that directories, mounts or execution are ready.
type AllocationState string

const (
	// AllocationReserved means the original project ID is durable before GETQUOTA.
	AllocationReserved AllocationState = "reserved"
	// AllocationLimitsPrepared means exact hard limits were read back and synchronized.
	AllocationLimitsPrepared AllocationState = "limits_prepared"
	// AllocationDirectoriesBound pins the original fresh-leaf graph before any label change.
	AllocationDirectoriesBound AllocationState = "directories_bound"
	// AllocationDirectoriesPrepared records complete label and quota baseline readback.
	AllocationDirectoriesPrepared AllocationState = "directories_prepared"
	// AllocationRetiring permanently consumes preparation authority before clearing limits.
	AllocationRetiring AllocationState = "retiring"
	// AllocationRetired retains the original identity after synchronized zero readback.
	AllocationRetired AllocationState = "retired"
)

// Allocation records one immutable intent and never-reused ID within a manager.
// It is a reservation/readback checkpoint, not Workspace/snapshot publication authority.
type Allocation struct {
	ProjectID   uint32               `json:"project_id"`
	Intent      AllocationIntent     `json:"intent"`
	State       AllocationState      `json:"state"`
	Directories DirectoryBinding     `json:"directories"`
	Retirement  RetirementCheckpoint `json:"retirement"`
}

// FilesystemRootIdentity pins the filesystem root independently of live mount/device
// numbers. The journal also retains the original boot and unique mount identity.
type FilesystemRootIdentity struct {
	FilesystemUUID string `json:"filesystem_uuid"`
	Inode          uint64 `json:"inode"`
	Generation     uint32 `json:"generation"`
}

// quotaMountEpoch prevents a new manager instance from silently adopting another
// boot or mount. Cross-boot/rebind recovery needs a separate validated protocol.
type quotaMountEpoch struct {
	BootID        string `json:"boot_id"`
	Device        uint64 `json:"device"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
}

// Reservation binds an allocation to its exact manager and filesystem root;
// passing a project ID or policy hash alone cannot authorize a manager operation.
type Reservation struct {
	SchemaVersion uint32                 `json:"schema_version"`
	Config        ManagerConfig          `json:"config"`
	Root          FilesystemRootIdentity `json:"root"`
	Epoch         quotaMountEpoch        `json:"epoch"`
	ProjectID     uint32                 `json:"project_id"`
	Intent        AllocationIntent       `json:"intent"`
}

// ManagerOriginal is a read-only observation of the held allocator incarnation.
// It carries no reservation or mutation authority; ReserveFresh compares it
// again under the original Manager lock before appending any allocation.
type ManagerOriginal struct {
	SchemaVersion uint32                 `json:"schema_version"`
	Config        ManagerConfig          `json:"config"`
	Root          FilesystemRootIdentity `json:"root"`
	Epoch         quotaMountEpoch        `json:"epoch"`
}

// Validate rejects incomplete originals before the caller persists its birth.
func (original ManagerOriginal) Validate() error {
	if original.SchemaVersion != 1 || original.Config.Validate() != nil || original.Root.Inode != 2 || !canonicalHex(original.Root.FilesystemUUID, 16, true) || !canonicalBootID(original.Epoch.BootID) || original.Epoch.Device == 0 || original.Epoch.MountID == 0 || original.Epoch.UniqueMountID == 0 {
		return errors.New("allocator original is incomplete or unsupported")
	}
	return nil
}

// Matches requires every retained allocator field in the actual reservation.
func (original ManagerOriginal) Matches(reservation Reservation) bool {
	return original.Validate() == nil && reservation.Validate() == nil && original.Config == reservation.Config && original.Root == reservation.Root && original.Epoch == reservation.Epoch
}

// Validate checks complete immutable reservation shape without claiming that a
// particular manager has persisted it; mutation callers also require exact lookup.
func (reservation Reservation) Validate() error {
	if err := reservation.Config.Validate(); err != nil {
		return err
	}
	if err := reservation.Intent.Validate(); err != nil {
		return err
	}
	if reservation.SchemaVersion != allocationSchema || reservation.Root.Inode != 2 || !canonicalHex(reservation.Root.FilesystemUUID, 16, true) || !canonicalBootID(reservation.Epoch.BootID) || reservation.Epoch.Device == 0 || reservation.Epoch.MountID == 0 || reservation.Epoch.UniqueMountID == 0 || reservation.ProjectID < reservation.Config.FirstProjectID || reservation.ProjectID > reservation.Config.LastProjectID {
		return errors.New("quota reservation identity is incomplete or unsupported")
	}
	return nil
}

// allocationJournal is a bounded canonical snapshot with a linked atomic successor.
// Dense project order means deleting an entry cannot silently enable ID reuse.
type allocationJournal struct {
	SchemaVersion  uint32                 `json:"schema_version"`
	Config         ManagerConfig          `json:"config"`
	Root           FilesystemRootIdentity `json:"root"`
	Epoch          quotaMountEpoch        `json:"epoch"`
	Revision       uint64                 `json:"revision"`
	ParentChecksum string                 `json:"parent_checksum"`
	NextProjectID  uint64                 `json:"next_project_id"`
	Allocations    []Allocation           `json:"allocations"`
	Checksum       string                 `json:"checksum"`
}

// validate verifies the entire bounded identity graph before publishing any
// loaded record. A checksum alone does not prove valid transitions or ownership.
func (journal allocationJournal) validate() error {
	if journal.SchemaVersion != allocationSchema {
		return fmt.Errorf("%w: unknown allocator schema", ErrUnknown)
	}
	if err := journal.Config.Validate(); err != nil {
		return err
	}
	if !canonicalHex(journal.Root.FilesystemUUID, 16, true) || journal.Root.Inode != 2 {
		return fmt.Errorf("%w: allocator requires a complete ext4 filesystem root", ErrUnknown)
	}
	if !canonicalBootID(journal.Epoch.BootID) || journal.Epoch.Device == 0 || journal.Epoch.MountID == 0 || journal.Epoch.UniqueMountID == 0 {
		return fmt.Errorf("%w: allocator boot/mount epoch is incomplete", ErrUnknown)
	}
	if journal.Allocations == nil || len(journal.Allocations) > MaxProjects || uint64(len(journal.Allocations)) > uint64(journal.Config.LastProjectID)-uint64(journal.Config.FirstProjectID)+1 {
		return fmt.Errorf("%w: allocation count exceeds range or is null", ErrUnknown)
	}
	if journal.NextProjectID != uint64(journal.Config.FirstProjectID)+uint64(len(journal.Allocations)) {
		return fmt.Errorf("%w: non-dense allocation sequence", ErrUnknown)
	}
	seen := make(map[operation.OperationID]bool, len(journal.Allocations))
	boundInodes := make(map[uint64]bool)
	cleanupOperations := make(map[operation.OperationID]bool)
	ready := uint64(0)
	for i, record := range journal.Allocations {
		if record.ProjectID != journal.Config.FirstProjectID+uint32(i) || seen[record.Intent.OperationID] {
			return fmt.Errorf("%w: duplicated operation or project ID", ErrUnknown)
		}
		seen[record.Intent.OperationID] = true
		if err := record.Intent.Validate(); err != nil {
			return err
		}
		state, steps, err := allocationRetirementOrigin(record)
		if err != nil {
			return err
		}
		ready += steps
		if (record.State == AllocationRetiring || record.State == AllocationRetired) && record.Retirement.Proof.CleanupOperationType == operation.TypeDelete {
			id := record.Retirement.Proof.CleanupOperationID
			if cleanupOperations[id] {
				return fmt.Errorf("%w: retirement operations are shared across allocations", ErrUnknown)
			}
			cleanupOperations[id] = true
		}
		switch state {
		case AllocationReserved, AllocationLimitsPrepared:
			if record.Directories != (DirectoryBinding{}) {
				return fmt.Errorf("%w: allocation contains premature directory authority", ErrUnknown)
			}
		case AllocationDirectoriesBound, AllocationDirectoriesPrepared:
			if err := record.Directories.validate(record.Intent.Policy.Scope, journal.Root.Inode); err != nil {
				return err
			}
			// Retired identities remain recorded, but their deleted inode numbers
			// may legitimately be reused by a later, independently owned tree.
			if record.State != AllocationRetired {
				inodes := []uint64{record.Directories.Parent.Inode, record.Directories.Leaves[0].Identity.Inode}
				if directoryCount(record.Intent.Policy.Scope) == 2 {
					inodes = append(inodes, record.Directories.Leaves[1].Identity.Inode)
				}
				for _, inode := range inodes {
					if boundInodes[inode] {
						return fmt.Errorf("%w: allocations share an active directory inode", ErrUnknown)
					}
					boundInodes[inode] = true
				}
			}
		}
	}
	for id := range cleanupOperations {
		if seen[id] {
			return fmt.Errorf("%w: retirement delete reused an original create operation", ErrUnknown)
		}
	}
	if journal.Revision != 1+uint64(len(journal.Allocations))+ready {
		return fmt.Errorf("%w: allocator revision does not match transitions", ErrUnknown)
	}
	if (journal.Revision == 1 && journal.ParentChecksum != "") || (journal.Revision != 1 && !canonicalHex(journal.ParentChecksum, 32, false)) {
		return fmt.Errorf("%w: allocator predecessor checksum is invalid", ErrUnknown)
	}
	got := journal.Checksum
	journal.Checksum = ""
	want, err := digestJSON(journal)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w: allocator checksum differs", ErrUnknown)
	}
	return nil
}

// successor permits exactly one append or forward preparation/retirement transition,
// preventing a retained next file from replacing arbitrary history after a crash.
func (journal allocationJournal) successor(next allocationJournal) error {
	if err := journal.validate(); err != nil {
		return err
	}
	if err := next.validate(); err != nil {
		return err
	}
	if next.Config != journal.Config || next.Root != journal.Root || next.Epoch != journal.Epoch || next.Revision != journal.Revision+1 || next.ParentChecksum != journal.Checksum {
		return fmt.Errorf("%w: allocator successor binding differs", ErrUnknown)
	}
	if len(next.Allocations) == len(journal.Allocations)+1 {
		for i, record := range journal.Allocations {
			if next.Allocations[i] != record {
				return fmt.Errorf("%w: allocator successor changed prior identity", ErrUnknown)
			}
		}
		if next.Allocations[len(journal.Allocations)].State != AllocationReserved {
			return fmt.Errorf("%w: new allocation skipped durable reservation", ErrUnknown)
		}
		return nil
	}
	if len(next.Allocations) != len(journal.Allocations) {
		return fmt.Errorf("%w: allocator removed retained IDs", ErrUnknown)
	}
	changed := 0
	for i, before := range journal.Allocations {
		after := next.Allocations[i]
		if before == after {
			continue
		}
		changed++
		if before.ProjectID != after.ProjectID || before.Intent != after.Intent || !allocationSuccessor(before, after) {
			return fmt.Errorf("%w: illegal allocation transition", ErrUnknown)
		}
	}
	if changed != 1 {
		return fmt.Errorf("%w: successor must contain exactly one transition", ErrUnknown)
	}
	return nil
}

// allocationPreparationSuccessor keeps each durable preparation boundary single
// step and prevents original directory evidence from changing after first binding.
func allocationPreparationSuccessor(before, after Allocation) bool {
	switch before.State {
	case AllocationReserved:
		return after.State == AllocationLimitsPrepared && before.Directories == after.Directories
	case AllocationLimitsPrepared:
		return after.State == AllocationDirectoriesBound
	case AllocationDirectoriesBound:
		return after.State == AllocationDirectoriesPrepared && before.Directories == after.Directories
	default:
		return false
	}
}

// sealJournal checksums immutable typed fields; callers still validate the
// complete graph and persist the bytes before any quota action.
func sealJournal(journal allocationJournal) (allocationJournal, error) {
	journal.Checksum = ""
	digest, err := digestJSON(journal)
	if err != nil {
		return allocationJournal{}, err
	}
	journal.Checksum = digest
	if err := journal.validate(); err != nil {
		return allocationJournal{}, err
	}
	return journal, nil
}

// digestJSON hashes declaration-order JSON used by manager/owner bindings.
func digestJSON(value any) (string, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// canonicalHex rejects shortened, mixed-case or optionally all-zero identities.
func canonicalHex(value string, size int, nonzero bool) bool {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != size || hex.EncodeToString(raw) != value {
		return false
	}
	if nonzero {
		any := byte(0)
		for _, b := range raw {
			any |= b
		}
		return any != 0
	}
	return true
}

// validAllocationID is architecture-independent policy for persisted project IDs.
func validAllocationID(id uint32) bool { return id != 0 && id != ^uint32(0) }

// canonicalBootID accepts only a complete lowercase kernel boot UUID, excluding
// empty or all-zero values without inventing cross-boot identity from timestamps.
func canonicalBootID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	return canonicalHex(value[:8]+value[9:13]+value[14:18]+value[19:23]+value[24:], 16, true)
}
