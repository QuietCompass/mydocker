//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

type workspaceSealObservation struct {
	Seal  *storageActorWorkspaceSeal `json:"seal,omitempty"`
	Error string                     `json:"error,omitempty"`
}

// matchRecoveryWorkspace compares the signed create and Bundle receipt to this
// same-view lease. Only completed attachment or fully released deletion can
// enter actor recovery, including when the stable source has since been deleted.
func matchRecoveryWorkspace(born domain.ContainerAttempt, create, cleanup state.OperationRecord, removed bool, lease *state.WorkspaceAttachmentRecord) (string, error) {
	if create.IOIntent != nil {
		if err := create.IOIntent.Validate(); err != nil {
			return "", err
		}
		var binding *ownership.WorkspaceAttachmentBinding
		if lease != nil {
			original := lease.Binding()
			binding = &original
		}
		if err := create.IOIntent.ValidateActorWorkspaceBinding(binding); err != nil {
			return "", err
		}
	}
	spec := born.Container.Spec.Workspace
	if spec == nil {
		if lease != nil {
			return "", errors.New("unexpected Workspace lease on plain Executor")
		}
		if len(create.Receipts) > 9 {
			return "", provider.ValidateWorkspaceBundleBinding(nil, create.Receipts[9])
		}
		return "", nil
	}
	if lease == nil || lease.Validate() != nil || lease.Revision == 0 || !lease.EffectsStarted || lease.Source.SchemaVersion != 2 || lease.Kernel == nil || lease.Kernel.PinIntent == nil || lease.Kernel.MountIntent == nil || lease.Pin == nil || lease.Mount == nil || len(create.Receipts) < 11 {
		return "", errors.New("Workspace recovery lacks completed original attachment")
	}
	b := lease.Binding()
	if b.WorkspaceID != spec.WorkspaceID || b.Mode != spec.Mode || b.Owner.OperationID != create.Operation.ID || b.Fingerprint != create.Operation.Fingerprint || b.ContainerID != born.Container.ID {
		return "", errors.New("Workspace recovery lease changed original immutable create")
	}
	if err := b.ValidateFor(create.Receipts[9].Owner, born.Container.SandboxID, born.Attempt.ID, born.Container.Spec.ImageDigest, born.Container.Spec.Process); err != nil {
		return "", err
	}
	if err := provider.ValidateWorkspaceBundleBinding(&b, create.Receipts[9]); err != nil {
		return "", err
	}
	k := lease.Kernel
	if removed {
		if lease.State != state.WorkspaceLeaseReleased || k.CleanupIntent == nil || k.MountAbsent == nil || k.PinAbsent == nil || k.CleanupIntent.OperationID != cleanup.Operation.ID || lease.Release == nil || lease.Release.OperationID != cleanup.Operation.ID {
			return "", errors.New("deleted Executor lacks original completed Workspace cleanup")
		}
	} else if lease.State != state.WorkspaceLeaseAttached || k.CleanupIntent != nil || k.MountAbsent != nil || k.PinAbsent != nil || lease.Release != nil {
		return "", errors.New("live Executor has incomplete or releasing Workspace lease")
	}
	return b.EvidenceDigest()
}

// observeRecoveryWorkspace matches the same actor's pin, mount, Bundle, PID1
// seal and original holder to the state lease under its retained Attempt lock.
// For deleted Attempts it instead rechecks closure journals, actual absence at
// the original pin root and the original source's still-live or retired state.
func (a *storageActorAttempt) observeRecoveryWorkspace(ctx context.Context, s *storageActorServer, c storageActorRecoveryClaim) (string, error) {
	lease := c.Workspace
	if lease == nil {
		if a.birth.WorkspaceIntent != nil || a.workspaceSeal != nil || a.workspaceData != nil || a.workspacePin != nil || a.workspacePinReceipt != nil || a.workspaceMount != nil || a.workspaceMountReceipt != nil || a.workspacePinAbsent != nil {
			return "", errors.New("unknown original Workspace objects on plain Executor")
		}
		return "", nil
	}
	if lease.Validate() != nil || a.birth.WorkspaceIntent == nil || s.workspaceSources == nil || s.workspaceAttachments == nil || a.workspaceData == nil || a.workspacePin == nil || a.workspacePinReceipt == nil || a.workspaceMount == nil || a.workspaceMountReceipt == nil || a.workspaceSeal == nil || a.finalObservation.Rootfs.Workspace == nil || lease.Kernel == nil {
		return "", errors.New("actor lost original Workspace mount, pin, holder or seal")
	}
	binding := lease.Binding()
	if binding != a.workspacePin.Plan.Binding || binding.Owner != a.birth.Owner || binding.Fingerprint != a.birth.CreateBinding.RequestFingerprint || binding.SandboxID != a.birth.SandboxID || binding.AttemptID != a.birth.AttemptID || binding.WorkspaceID != a.birth.WorkspaceIntent.WorkspaceID || binding.Mode != a.birth.WorkspaceIntent.Mode {
		return "", errors.New("Workspace actor and Store original binding differ")
	}
	pin, mount := a.workspacePin, a.workspaceMount
	if err := provider.ValidateWorkspaceBundleBinding(&binding, a.bundleResult.Receipt); err != nil {
		return "", err
	}
	digest, err := binding.EvidenceDigest()
	if err != nil || pin.Validate() != nil || mount.Validate() != nil || !reflect.DeepEqual(mount.Pin, *pin) || !reflect.DeepEqual(mount.Rootfs, a.finalReceipt) || !reflect.DeepEqual(lease.Kernel.PinIntent, &pin.Intent) || !reflect.DeepEqual(lease.Kernel.MountIntent, &mount.Intent) || !reflect.DeepEqual(lease.Pin, a.workspacePinReceipt) || !reflect.DeepEqual(lease.Mount, a.workspaceMountReceipt) || !reflect.DeepEqual(mount.PinReceipt, *a.workspacePinReceipt) || a.workspaceSeal.Projection.BindingSHA256 != digest || a.workspaceSeal.Projection.Tree.Validate() != nil || a.workspaceSeal.Row == "" {
		return "", errors.Join(errors.New("Workspace kernel journal differs from held original"), err)
	}
	if c.Phase == domain.AttemptAbsent {
		if a.retirement == nil || !a.retirement.pivot.Closed || a.child == nil || a.child.anchor == nil || !a.child.closed || !a.child.anchor.Released() || lease.State != state.WorkspaceLeaseReleased || lease.Kernel.CleanupIntent == nil || lease.Kernel.CleanupIntent.OperationID != c.DeleteID || lease.Kernel.MountAbsent == nil || lease.Kernel.PinAbsent == nil || !reflect.DeepEqual(a.workspacePinAbsent, lease.Kernel.PinAbsent) {
			return "", errors.New("incomplete original Workspace closure")
		}
		if err = a.workspaceData.VerifyClosed(ctx, *lease); err != nil {
			return "", err
		}
		if err = s.workspaceAttachments.VerifyExecutorUnpin(ctx, *pin, *lease); err != nil {
			return "", err
		}
	} else {
		if lease.State != state.WorkspaceLeaseAttached || lease.Release != nil || lease.Kernel.CleanupIntent != nil || a.workspacePinAbsent != nil {
			return "", errors.New("actor Workspace is not fully attached")
		}
		if err = a.verifyWorkspaceMountLocked(ctx, s); err != nil {
			return "", err
		}
		frame, err := a.child.exchange(ctx, "read-workspace-seal", "workspace-seal-read", nil)
		if err != nil {
			return "", err
		}
		var response workspaceSealObservation
		if err = decodeStorageActorAction(frame.Payload, &response); err != nil || response.Error != "" || !reflect.DeepEqual(response.Seal, a.workspaceSeal) {
			return "", errors.Join(errors.New("PID1 Workspace readback differs from its original seal"), err)
		}

	}
	return storageActorRecoveryHash(struct {
		Lease state.WorkspaceAttachmentRecord
		Seal  storageActorWorkspaceSeal
	}{*lease, *a.workspaceSeal})
}
