package state

import (
	"fmt"

	"mydocker/internal/domain"
)

// validateExecutorIdentityExclusion applies permanent numeric reservations to
// every retained Attempt and Workspace at atomic commit and file reopen. It does
// not derive live authority from terminal history, a replay response or a PID.
func (data memoryData) validateExecutorIdentityExclusion() error {
	uids, gids := make(map[uint32]ExecutorIdentityLease), make(map[uint32]ExecutorIdentityLease)
	for _, lease := range data.executorIdentityLeases {
		uids[lease.UID], gids[lease.GID] = lease, lease
	}
	for _, pair := range data.containerAttempts {
		security := pair.ContainerAttempt.Container.Spec.Process.Security
		if pair.ExecutorBinding != nil || security == nil {
			continue
		}
		_, uidReserved := uids[security.UID]
		_, gidReserved := gids[security.GID]
		if uidReserved || gidReserved {
			return fmt.Errorf("non-Executor Attempt uses a permanently reserved identity: %w", ErrExecutorIdentityConflict)
		}
	}
	for _, record := range data.workspaces {
		spec := record.Workspace.Spec
		for _, lease := range []ExecutorIdentityLease{uids[spec.UID], gids[spec.GID]} {
			if lease.ID == "" {
				continue
			}
			if spec.UID != lease.UID || spec.GID != lease.GID || !data.executorWorkspaceOwnsLease(spec.SandboxID, lease) {
				return fmt.Errorf("Workspace uses another Executor incarnation's identity: %w", ErrExecutorIdentityConflict)
			}
		}
	}
	return nil
}

// executorWorkspaceOwnsLease requires the full original Sandbox owner, allowing
// its Workspace during stop/cleanup without granting a same-ID replacement the
// lease. Workspace graph validation prevents deletion of its owning Sandbox.
func (data memoryData) executorWorkspaceOwnsLease(id domain.SandboxID, lease ExecutorIdentityLease) bool {
	if string(id) != lease.SandboxOwner.Target.ID {
		return false
	}
	record, ok := data.sandboxes[id]
	if !ok || record.Revision == 0 || record.Sandbox.ID != id || record.Sandbox.Status.Generation != lease.SandboxOwner.Generation || len(record.HostResources) == 0 {
		return false
	}
	for _, receipt := range record.HostResources {
		if receipt.Owner != lease.SandboxOwner || !receipt.Adopted {
			return false
		}
	}
	return true
}
