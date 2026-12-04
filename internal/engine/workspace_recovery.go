package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// workspaceRetainedMountRequest carries already authorized mount provenance
// into read-only backend recovery; it never synthesizes a missing PID1 ACK.
func workspaceRetainedMountRequest(lease state.WorkspaceAttachmentRecord, create state.OperationRecord) (provider.WorkspaceMountObservationRequest, error) {
	if lease.Kernel == nil || lease.Kernel.PinIntent == nil || lease.Kernel.MountIntent == nil || lease.Pin == nil {
		return provider.WorkspaceMountObservationRequest{}, errors.New("Workspace has no durable mount authority")
	}
	plan, err := workspacePinPlan(lease, create)
	if err != nil {
		return provider.WorkspaceMountObservationRequest{}, err
	}
	root, err := receiptByKind(create.Receipts, ownership.KindRootfsMount)
	if err != nil {
		return provider.WorkspaceMountObservationRequest{}, err
	}
	root, err = ownership.WorkspaceAcquisitionReceipt(root)
	if err != nil {
		return provider.WorkspaceMountObservationRequest{}, err
	}
	request := provider.WorkspaceMountObservationRequest{Pin: provider.WorkspacePinRequest{Plan: plan, Intent: *lease.Kernel.PinIntent}, PinReceipt: lease.Pin.Clone(), Intent: *lease.Kernel.MountIntent, Rootfs: root}
	return request, request.Validate()
}

// verifyWorkspaceStart independently rechecks the mounted exclusive lease
// before the one-shot workload gate can open; old Attempts keep their old path.
func (engine *Engine) verifyWorkspaceStart(ctx context.Context, containerID domain.ContainerID) error {
	pair, err := engine.lifecycle.GetContainer(ctx, containerID)
	if err != nil {
		return err
	}
	if pair.Container.Spec.Workspace == nil {
		return nil
	}
	lease, create, err := engine.workspaceAttachment(ctx, pair)
	if err != nil {
		return err
	}
	if lease.State != state.WorkspaceLeaseAttached || lease.Mount == nil || lease.Kernel == nil || lease.Kernel.CleanupIntent != nil {
		return errors.New("Workspace start requires its exact attached lease")
	}
	backend, err := engine.workspaceBackendFor(pair)
	if err != nil {
		return err
	}
	request, err := workspaceRetainedMountRequest(lease, create)
	if err != nil {
		return err
	}
	pin, err := backend.InspectPin(ctx, request.Pin.Clone())
	if err != nil {
		return err
	}
	if err := validateWorkspaceObservedReceipt(pin, *lease.Pin); err != nil {
		return err
	}
	mount, err := backend.InspectRetainedMount(ctx, request)
	if err != nil {
		return err
	}
	return validateWorkspaceObservedReceipt(mount, *lease.Mount)
}

// discoverWorkspaceAttachments extends the same immutable discovery snapshot
// with independent kernel lease observations before any recovery mutation.
// Uncheckpointed effects may be rediscovered later, but a retained receipt or
// durable absence proof must never contradict current kernel readback.
func (engine *Engine) discoverWorkspaceAttachments(ctx context.Context, snapshot recoverySnapshot, plan *RecoveryPlan) error {
	creates := make(map[operation.OperationID]state.OperationRecord, len(snapshot.operations))
	for _, create := range snapshot.operations {
		creates[create.Operation.ID] = create
	}
	for _, lease := range snapshot.workspaceAttachments {
		if err := lease.Validate(); err != nil {
			return err
		}
		if !lease.EffectsStarted {
			continue
		}
		if lease.Kernel == nil {
			workspaceDiscoveryIssue(plan, lease, ownership.KindWorkspaceNamespacePin, provider.PresenceUnknown, "legacy Workspace effects have no recoverable kernel authority", nil)
			continue
		}
		if lease.State == state.WorkspaceLeaseReleased {
			continue
		}
		create, ok := creates[lease.Owner.OperationID]
		if !ok || create.Operation.Target != lease.Owner.Target || create.Operation.Fingerprint != lease.Fingerprint {
			return errors.New("Workspace recovery lost original create binding")
		}
		backend, err := engine.workspaceRecoveryBackend(snapshot, lease, create)
		if err != nil {
			return err
		}
		pinPlan, err := workspacePinPlan(lease, create)
		if err != nil {
			return err
		}
		pinRequest := provider.WorkspacePinRequest{Plan: pinPlan, Intent: *lease.Kernel.PinIntent}
		pin, err := backend.InspectPin(ctx, pinRequest.Clone())
		if err != nil {
			return fmt.Errorf("discover Workspace pin %q: %w", lease.AttemptID, err)
		}
		if err := workspaceDiscoveryObservation(plan, lease, ownership.KindWorkspaceNamespacePin, lease.Pin, lease.Kernel.PinAbsent != nil, pin); err != nil {
			return err
		}
		if lease.Kernel.MountIntent != nil {
			request, err := workspaceRetainedMountRequest(lease, create)
			if err != nil {
				return err
			}
			mount, err := backend.InspectRetainedMount(ctx, request)
			if err != nil {
				return fmt.Errorf("discover Workspace mount %q: %w", lease.AttemptID, err)
			}
			if err := workspaceDiscoveryObservation(plan, lease, ownership.KindWorkspaceMount, lease.Mount, lease.Kernel.MountAbsent != nil, mount); err != nil {
				return err
			}
		}
	}
	return nil
}

// workspaceDiscoveryObservation distinguishes legitimate pre-checkpoint
// absence from missing acquired resources and contradictory cleanup proof.
func workspaceDiscoveryObservation(plan *RecoveryPlan, lease state.WorkspaceAttachmentRecord, kind ownership.Kind, expected *ownership.Receipt, absent bool, observed provider.WorkspaceKernelObservation) error {
	if observed.Presence != provider.PresencePresent && observed.Presence != provider.PresenceAbsent && observed.Presence != provider.PresenceUnknown {
		return errors.New("invalid Workspace discovery presence")
	}
	if observed.Presence == provider.PresencePresent {
		if observed.Receipt == nil {
			return errors.New("Workspace presence lacks exact receipt")
		}
		if err := observed.Receipt.Validate(); err != nil {
			return err
		}
		candidate := lease.Clone()
		if kind == ownership.KindWorkspaceNamespacePin {
			candidate.Pin = receiptPointer(*observed.Receipt)
		} else {
			candidate.Mount = receiptPointer(*observed.Receipt)
		}
		if err := candidate.Validate(); err != nil {
			return err
		}
		if absent || (expected != nil && !reflect.DeepEqual(*observed.Receipt, *expected)) {
			workspaceDiscoveryIssue(plan, lease, kind, provider.PresenceUnknown, "Workspace readback contradicts retained authority", expected)
		}
	} else {
		if observed.Receipt != nil {
			return errors.New("Workspace non-presence contains a receipt")
		}
		if observed.Presence == provider.PresenceUnknown || (!absent && expected != nil) {
			workspaceDiscoveryIssue(plan, lease, kind, observed.Presence, "Workspace retained resource is absent or unobservable", expected)
		}
	}
	return nil
}

// workspaceDiscoveryIssue keeps exact owner/Attempt context for recovery
// conditions without adding Workspace receipts to the legacy acquisition list.
func workspaceDiscoveryIssue(plan *RecoveryPlan, lease state.WorkspaceAttachmentRecord, kind ownership.Kind, presence provider.Presence, reason string, receipt *ownership.Receipt) {
	var copy *ownership.Receipt
	if receipt != nil {
		copy = receiptPointer(*receipt)
	}
	plan.Issues = append(plan.Issues, RecoveryIssue{Target: lease.Owner.Target, Kind: kind, Presence: presence, Reason: reason, Receipt: copy, AttemptID: lease.AttemptID})
}
