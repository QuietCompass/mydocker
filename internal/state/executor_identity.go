package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// ExecutorIdentityLease permanently reserves a host UID and GID for one original
// Sandbox incarnation. Deletion, restart and unknown effects never recycle it.
// It records admission intent, not proof of kernel credentials or confinement.
type ExecutorIdentityLease struct {
	SchemaVersion SchemaVersion      `json:"schema_version"`
	ID            string             `json:"id"`
	SandboxOwner  ownership.OwnerKey `json:"sandbox_owner"`
	UID           uint32             `json:"uid"`
	GID           uint32             `json:"gid"`
}

// NewExecutorIdentityLease derives a stable lease identity for atomic admission;
// callers must separately authorize the numbers against the node's managed pool.
func NewExecutorIdentityLease(owner ownership.OwnerKey, uid, gid uint32) (ExecutorIdentityLease, error) {
	lease := ExecutorIdentityLease{SchemaVersion: SchemaVersionV1, SandboxOwner: owner, UID: uid, GID: gid}
	id, err := executorIdentityLeaseID(lease)
	if err != nil {
		return ExecutorIdentityLease{}, err
	}
	lease.ID = id
	if err := lease.Validate(); err != nil {
		return ExecutorIdentityLease{}, err
	}
	return lease, nil
}

// executorIdentityLeaseID hashes complete immutable intent without treating the
// resulting identifier as kernel authority or permitting caller-selected tokens.
func executorIdentityLeaseID(lease ExecutorIdentityLease) (string, error) {
	if err := lease.SandboxOwner.Validate(); err != nil {
		return "", err
	}
	if lease.SandboxOwner.Target.Kind != operation.TargetSandbox {
		return "", fmt.Errorf("executor identity requires Sandbox owner: %w", ErrInvalidRecord)
	}
	if err := (domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: lease.UID, GID: lease.GID}).Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(struct {
		Owner ownership.OwnerKey `json:"sandbox_owner"`
		UID   uint32             `json:"uid"`
		GID   uint32             `json:"gid"`
	}{lease.SandboxOwner, lease.UID, lease.GID})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "executor-identity-" + hex.EncodeToString(sum[:]), nil
}

// Validate rejects altered owners, root identities and noncanonical lease IDs.
func (lease ExecutorIdentityLease) Validate() error {
	if err := validateSchema(lease.SchemaVersion); err != nil {
		return err
	}
	expected, err := executorIdentityLeaseID(lease)
	if err != nil {
		return err
	}
	if lease.ID != expected {
		return fmt.Errorf("executor identity lease digest differs: %w", ErrInvalidRecord)
	}
	return nil
}

// GetExecutorIdentityLease reads immutable reservation history, including leases
// whose Sandbox metadata has been deleted; no absence proof releases an identity.
func (v *memoryView) GetExecutorIdentityLease(id string) (ExecutorIdentityLease, error) {
	if err := v.ensureOpen(); err != nil {
		return ExecutorIdentityLease{}, err
	}
	lease, ok := v.data.executorIdentityLeases[id]
	if !ok {
		return ExecutorIdentityLease{}, ErrNotFound
	}
	return lease, nil
}

// ListExecutorIdentityLeases returns deterministic permanent reservations and
// never borrows store maps or derives availability from live process scans.
func (v *memoryView) ListExecutorIdentityLeases() ([]ExecutorIdentityLease, error) {
	if err := v.ensureOpen(); err != nil {
		return nil, err
	}
	result := make([]ExecutorIdentityLease, 0, len(v.data.executorIdentityLeases))
	for _, lease := range v.data.executorIdentityLeases {
		result = append(result, lease)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

// ReserveExecutorIdentityLease atomically creates or exactly retries an immutable
// reservation for the current Ready Sandbox owner. UID and GID collisions remain
// conflicts after deletion or unknown cleanup; there is deliberately no release.
func (v *memoryView) ReserveExecutorIdentityLease(lease ExecutorIdentityLease) error {
	if err := v.ensureWritable(); err != nil {
		return err
	}
	if err := lease.Validate(); err != nil {
		return err
	}
	owner, err := executorSandboxOwner(v.data.sandboxes[domain.SandboxID(lease.SandboxOwner.Target.ID)])
	if err != nil {
		return err
	}
	if owner != lease.SandboxOwner {
		return fmt.Errorf("executor identity Sandbox incarnation differs: %w", ErrInvalidRecord)
	}
	if old, exists := v.data.executorIdentityLeases[lease.ID]; exists {
		if old != lease {
			return fmt.Errorf("executor identity immutable reservation changed: %w", ErrInvalidRecord)
		}
		return nil
	}
	for _, old := range v.data.executorIdentityLeases {
		if old.UID == lease.UID || old.GID == lease.GID || old.SandboxOwner == lease.SandboxOwner {
			return fmt.Errorf("executor identity is already reserved: %w", ErrExecutorIdentityConflict)
		}
	}
	v.data.executorIdentityLeases[lease.ID] = lease
	return nil
}

// executorSandboxOwner requires a complete consistent existing Sandbox inventory
// before identity admission; an ID or generation alone cannot authorize reuse.
func executorSandboxOwner(record SandboxRecord) (ownership.OwnerKey, error) {
	if record.Revision == 0 || record.Sandbox.Status.Phase != domain.SandboxReady || len(record.HostResources) == 0 {
		return ownership.OwnerKey{}, fmt.Errorf("executor identity requires owned Ready Sandbox: %w", ErrInvalidRecord)
	}
	owner := record.HostResources[0].Owner
	if err := owner.Validate(); err != nil {
		return ownership.OwnerKey{}, err
	}
	if owner.Target != (operation.Target{Kind: operation.TargetSandbox, ID: string(record.Sandbox.ID)}) || owner.Generation != record.Sandbox.Status.Generation {
		return ownership.OwnerKey{}, fmt.Errorf("executor Sandbox owner differs: %w", ErrInvalidRecord)
	}
	for _, receipt := range record.HostResources {
		if receipt.Owner != owner || !receipt.Adopted {
			return ownership.OwnerKey{}, fmt.Errorf("executor Sandbox inventory differs: %w", ErrInvalidRecord)
		}
	}
	return owner, nil
}

// ExecutorSandboxOwner exposes the checked incarnation to engine catalog
// resolution; ReserveExecutorIdentityLease repeats this check within the commit.
func ExecutorSandboxOwner(record SandboxRecord) (ownership.OwnerKey, error) {
	return executorSandboxOwner(record)
}

// validateExecutorIdentityLeases rejects duplicate numeric identities even when
// their former Sandbox is absent; stale or missing processes never free a lease.
func (data memoryData) validateExecutorIdentityLeases() error {
	if data.executorIdentityLeases == nil {
		return fmt.Errorf("missing executor identity collection: %w", ErrInvariantViolation)
	}
	uids, gids := map[uint32]string{}, map[uint32]string{}
	owners := map[ownership.OwnerKey]string{}
	for id, lease := range data.executorIdentityLeases {
		if err := lease.Validate(); err != nil {
			return err
		}
		if id != lease.ID {
			return fmt.Errorf("executor identity key differs: %w", ErrInvariantViolation)
		}
		if uids[lease.UID] != "" || gids[lease.GID] != "" || owners[lease.SandboxOwner] != "" {
			return fmt.Errorf("duplicate executor identity reservation: %w", ErrInvariantViolation)
		}
		uids[lease.UID], gids[lease.GID], owners[lease.SandboxOwner] = id, id, id
	}
	return nil
}
