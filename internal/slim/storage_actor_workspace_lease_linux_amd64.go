//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// workspaceAttachmentResponse dispatches only to the original actor's complete
// attachment implementation. The provider methods own their own lock order.
func (s *storageActorServer) workspaceAttachmentResponse(action string, raw json.RawMessage, nonce string) (any, error) {
	backend, ok := any(s).(provider.WorkspaceAttachmentProvider)
	if action == "workspace-lease-available" {
		return workspaceActorResult(s.ctx, raw, nonce, func(context.Context, struct{}) (bool, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.unknown != nil {
				return false, s.unknown
			}
			if !ok || s.workspaceSources == nil || s.workspaceAttachments == nil {
				return false, nil
			}
			if err := s.workspaceAttachments.VerifyPinRoot(s.ctx); err != nil {
				return false, err
			}
			return true, nil
		})
	}
	if !ok || s.workspaceSources == nil || s.workspaceAttachments == nil {
		return nil, errors.New("actor Workspace attachment owner unavailable")
	}
	switch action {
	case "workspace-lease-plan-pin":
		return workspaceActorResult(s.ctx, raw, nonce, backend.PlanPin)
	case "workspace-lease-ensure-pin":
		return workspaceActorResult(s.ctx, raw, nonce, backend.EnsurePin)
	case "workspace-lease-inspect-pin":
		return workspaceActorResult(s.ctx, raw, nonce, backend.InspectPin)
	case "workspace-lease-ensure-mount":
		return workspaceActorResult(s.ctx, raw, nonce, backend.EnsureMount)
	case "workspace-lease-inspect-mount":
		return workspaceActorResult(s.ctx, raw, nonce, backend.InspectMount)
	case "workspace-lease-inspect-retained-mount":
		return workspaceActorResult(s.ctx, raw, nonce, backend.InspectRetainedMount)
	case "workspace-lease-remove-mount":
		return workspaceActorResult(s.ctx, raw, nonce, backend.RemoveMount)
	case "workspace-lease-remove-pin":
		return workspaceActorResult(s.ctx, raw, nonce, backend.RemovePin)
	default:
		return nil, errors.New("unsupported Workspace lease action")
	}
}

// RequireWorkspaceAttachment verifies that the authenticated actor actually has
// the complete source and kernel owner installed before a public create begins.
func (c *StorageActorClient) RequireWorkspaceAttachment(ctx context.Context) error {
	ok, err := workspaceActorCall[bool](ctx, c, "workspace-lease-available", struct{}{})
	if err != nil || !ok {
		return errors.Join(errors.New("original Workspace actor is unavailable"), err)
	}
	return nil
}

// validateActorLeaseObservation never promotes missing evidence into absence.
func validateActorLeaseObservation(v provider.WorkspaceKernelObservation, pin provider.WorkspacePinRequest, kind ownership.Kind) error {
	switch v.Presence {
	case provider.PresencePresent:
		if v.Receipt != nil {
			return provider.ValidateWorkspaceKernelReceipt(*v.Receipt, pin, kind)
		}
	case provider.PresenceAbsent, provider.PresenceUnknown:
		if v.Receipt == nil {
			return nil
		}
	}
	return errors.New("actor Workspace observation is inconsistent")
}

// PlanPin checks the live namespace plan against the complete original binding and birth receipts.
func (c *StorageActorClient) PlanPin(ctx context.Context, r provider.WorkspacePinPlanRequest) (ownership.WorkspacePinIntent, error) {
	var zero ownership.WorkspacePinIntent
	if err := r.Validate(); err != nil {
		return zero, err
	}
	reply, err := workspaceActorCall[ownership.WorkspacePinIntent](ctx, c, "workspace-lease-plan-pin", r)
	if err != nil {
		return zero, err
	}
	if err = (provider.WorkspacePinRequest{Plan: r, Intent: reply}).Validate(); err != nil {
		return zero, err
	}
	return reply, nil
}

// EnsurePin returns the original acquired namespace pin on exact replay.
func (c *StorageActorClient) EnsurePin(ctx context.Context, r provider.WorkspacePinRequest) (ownership.Receipt, error) {
	var zero ownership.Receipt
	if err := r.Validate(); err != nil {
		return zero, err
	}
	reply, err := workspaceActorCall[ownership.Receipt](ctx, c, "workspace-lease-ensure-pin", r)
	if err != nil {
		return zero, err
	}
	if err = provider.ValidateWorkspaceKernelReceipt(reply, r, ownership.KindWorkspaceNamespacePin); err != nil {
		return zero, err
	}
	return reply, nil
}

// InspectPin observes the original held namespace without acquiring it.
func (c *StorageActorClient) InspectPin(ctx context.Context, r provider.WorkspacePinRequest) (provider.WorkspaceKernelObservation, error) {
	var zero provider.WorkspaceKernelObservation
	if err := r.Validate(); err != nil {
		return zero, err
	}
	reply, err := workspaceActorCall[provider.WorkspaceKernelObservation](ctx, c, "workspace-lease-inspect-pin", r)
	if err != nil {
		return zero, err
	}
	if err = validateActorLeaseObservation(reply, r, ownership.KindWorkspaceNamespacePin); err != nil {
		return zero, err
	}
	return reply, nil
}

// EnsureMount returns a receipt only for the authorized pin and source mount.
func (c *StorageActorClient) EnsureMount(ctx context.Context, r provider.WorkspaceMountRequest) (ownership.Receipt, error) {
	var zero ownership.Receipt
	if err := r.Validate(); err != nil {
		return zero, err
	}
	reply, err := workspaceActorCall[ownership.Receipt](ctx, c, "workspace-lease-ensure-mount", r)
	if err != nil {
		return zero, err
	}
	if err = provider.ValidateWorkspaceKernelReceipt(reply, r.Pin, ownership.KindWorkspaceMount); err != nil {
		return zero, err
	}
	return reply, nil
}

// InspectMount verifies the independently held mount against its original pin.
func (c *StorageActorClient) InspectMount(ctx context.Context, r provider.WorkspaceMountRequest) (provider.WorkspaceKernelObservation, error) {
	var zero provider.WorkspaceKernelObservation
	if err := r.Validate(); err != nil {
		return zero, err
	}
	reply, err := workspaceActorCall[provider.WorkspaceKernelObservation](ctx, c, "workspace-lease-inspect-mount", r)
	if err != nil {
		return zero, err
	}
	if err = validateActorLeaseObservation(reply, r.Pin, ownership.KindWorkspaceMount); err != nil {
		return zero, err
	}
	return reply, nil
}

// InspectRetainedMount observes the retained same-actor mount during recovery.
func (c *StorageActorClient) InspectRetainedMount(ctx context.Context, r provider.WorkspaceMountObservationRequest) (provider.WorkspaceKernelObservation, error) {
	var zero provider.WorkspaceKernelObservation
	if err := r.Validate(); err != nil {
		return zero, err
	}
	reply, err := workspaceActorCall[provider.WorkspaceKernelObservation](ctx, c, "workspace-lease-inspect-retained-mount", r)
	if err != nil {
		return zero, err
	}
	if err = validateActorLeaseObservation(reply, r.Pin, ownership.KindWorkspaceMount); err != nil {
		return zero, err
	}
	return reply, nil
}

// RemoveMount binds mount removal to the already-durable cleanup decision.
func (c *StorageActorClient) RemoveMount(ctx context.Context, r provider.WorkspaceCleanupRequest) (ownership.WorkspaceMountAbsenceProof, error) {
	var zero ownership.WorkspaceMountAbsenceProof
	if err := r.Validate(); err != nil {
		return zero, err
	}
	reply, err := workspaceActorCall[ownership.WorkspaceMountAbsenceProof](ctx, c, "workspace-lease-remove-mount", r)
	if err != nil {
		return zero, err
	}
	if err = (provider.WorkspaceUnpinRequest{Cleanup: r, MountAbsent: reply}).Validate(); err != nil {
		return zero, err
	}
	return reply, nil
}

// RemovePin binds the final pin absence to the original source, pin and committed mount absence.
func (c *StorageActorClient) RemovePin(ctx context.Context, r provider.WorkspaceUnpinRequest) (ownership.WorkspacePinAbsenceProof, error) {
	var zero ownership.WorkspacePinAbsenceProof
	if err := r.Validate(); err != nil {
		return zero, err
	}
	reply, err := workspaceActorCall[ownership.WorkspacePinAbsenceProof](ctx, c, "workspace-lease-remove-pin", r)
	if err != nil {
		return zero, err
	}
	intent, _ := r.Cleanup.Intent.EvidenceDigest()
	mount, _ := r.MountAbsent.EvidenceDigest()
	source, _ := r.Cleanup.Pin.Plan.Binding.Source.EvidenceDigest()
	if reply.Validate() != nil || reply.CleanupIntentSHA256 != intent || reply.MountAbsenceSHA256 != mount || reply.SourceSHA256 != source || reply.PinKey != r.Cleanup.Pin.Intent.PinKey || reply.ObservationBootID != r.MountAbsent.ObservationBootID || reply.HostMountNamespace != r.MountAbsent.HostMountNamespace {
		return zero, errors.New("foreign actor Workspace pin absence")
	}
	return reply, nil
}
