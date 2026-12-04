//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// verifyWorkspaceCleanup requires the physical inverse for exactly this
// creator's completed cancellation or the same actor-owned public delete.
func (a *storageActorAttempt) verifyWorkspaceCleanup(r providerapi.WorkspaceCleanupRequest) error {
	if !reflect.DeepEqual(a.workspacePin, &r.Pin) || a.child == nil || a.inputs == nil || a.inputs.group == nil || !a.child.closed || a.child.anchor == nil || !a.child.anchor.Released() {
		return errors.New("Workspace cleanup lacks original pin, cgroup or PID1 reap")
	}
	if a.retirement != nil {
		if a.retirement.cleanup.OperationID != r.Intent.OperationID || (!a.retirement.pivot.Closed && !(a.retirement.beforeFinalize && a.cancelFence != nil && r.MountIntent == nil)) {
			return errors.New("Workspace cleanup differs from original retirement")
		}
	} else if a.cancelFence == nil || r.Intent.OperationID != a.birth.Owner.OperationID {
		return errors.New("Workspace cleanup lacks original retirement or cancellation")
	}
	if a.workspaceMount != nil && (r.MountIntent == nil || *r.MountIntent != a.workspaceMount.Intent) {
		return errors.New("Workspace cleanup changed the original mount")
	}
	return nil
}

// RemoveMount uses only the original, solely reaped PID1 and its empty
// cgroup. It reads the actual target in the pinned, reverse-pivoted view.
func (s *storageActorServer) RemoveMount(ctx context.Context, r providerapi.WorkspaceCleanupRequest) (ownership.WorkspaceMountAbsenceProof, error) {
	if err := r.Validate(); err != nil {
		return ownership.WorkspaceMountAbsenceProof{}, err
	}
	return withWorkspaceActorRequest(ctx, s, r.Pin.Plan, func(a *storageActorAttempt) (ownership.WorkspaceMountAbsenceProof, error) {
		if err := a.verifyWorkspaceCleanup(r); err != nil {
			return ownership.WorkspaceMountAbsenceProof{}, err
		}
		return withWorkspaceActorData(ctx, s, a, r.Pin.Plan, func(scoped context.Context) (ownership.WorkspaceMountAbsenceProof, error) {
			id := a.inputs.groupID
			if err := s.VerifyWorkspaceAttemptQuiescent(scoped, r.Pin.Plan, providerapi.WorkspaceCgroupIdentity{Device: id.Device, Inode: id.Inode, MountID: id.MountID}); err != nil {
				return ownership.WorkspaceMountAbsenceProof{}, err
			}
			return s.workspaceAttachments.RemoveMount(scoped, r)
		})
	})
}

// RemovePin consumes the actual nsfs mount and closes the original quota data
// loan only after fresh mount and pin proofs agree with the durable cleanup.
func (s *storageActorServer) RemovePin(ctx context.Context, r providerapi.WorkspaceUnpinRequest) (ownership.WorkspacePinAbsenceProof, error) {
	var zero ownership.WorkspacePinAbsenceProof
	if err := r.Validate(); err != nil {
		return zero, err
	}
	return withWorkspaceActorRequest(ctx, s, r.Cleanup.Pin.Plan, func(a *storageActorAttempt) (ownership.WorkspacePinAbsenceProof, error) {
		if err := a.verifyWorkspaceCleanup(r.Cleanup); err != nil {
			return zero, err
		}
		proof, err := withWorkspaceActorData(ctx, s, a, r.Cleanup.Pin.Plan, func(scoped context.Context) (ownership.WorkspacePinAbsenceProof, error) {
			mount, err := s.workspaceAttachments.RemoveMount(scoped, r.Cleanup)
			if err != nil || mount != r.MountAbsent {
				return zero, errors.Join(errors.New("Workspace unpin lacks original mount absence"), err)
			}
			return s.workspaceAttachments.RemovePin(scoped, r)
		})
		if err != nil {
			return zero, err
		}
		if a.workspacePinAbsent != nil && *a.workspacePinAbsent != proof {
			return zero, errors.New("Workspace pin absence changed")
		}
		if a.workspaceData == nil {
			return zero, errors.New("Workspace original data loan was never issued")
		}
		err = a.workspaceData.CloseAfterReap(ctx, func(context.Context, ownership.WorkspaceAttachmentBinding) (ownership.WorkspaceAttachmentCleanupIntent, ownership.WorkspaceMountAbsenceProof, ownership.WorkspacePinAbsenceProof, error) {
			if err := a.inputs.verify(ctx, 0); err != nil {
				return ownership.WorkspaceAttachmentCleanupIntent{}, ownership.WorkspaceMountAbsenceProof{}, zero, err
			}
			return r.Cleanup.Intent, r.MountAbsent, proof, nil
		})
		if err != nil {
			return zero, err
		}
		a.rawPin.mu.Lock()
		a.rawPin.workspacePeer = nil
		a.rawPin.mu.Unlock()
		a.workspacePinAbsent = &proof
		return proof, nil
	})
}
