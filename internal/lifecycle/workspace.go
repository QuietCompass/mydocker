package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
)

// WorkspaceCreateRequest binds persistent data creation to one client-generated operation identity.
type WorkspaceCreateRequest struct {
	OperationID operation.OperationID
	WorkspaceID domain.WorkspaceID
	Spec        domain.WorkspaceSpec
}

// WorkspaceConfirmCreateRequest supplies the exact backend readback for a previously persisted create intent.
type WorkspaceConfirmCreateRequest struct {
	OperationID operation.OperationID
	WorkspaceID domain.WorkspaceID
	Fingerprint operation.RequestFingerprint
	Source      ownership.WorkspaceSourceAuthority
}

// WorkspaceDeleteRequest requests explicit persistent-data removal, never implicit Attempt cleanup.
type WorkspaceDeleteRequest struct {
	OperationID operation.OperationID
	WorkspaceID domain.WorkspaceID
}

// WorkspaceConfirmDeleteRequest binds fresh backend absence to the unchanged lease-free deleting fence.
type WorkspaceConfirmDeleteRequest struct {
	Fingerprint operation.RequestFingerprint
	Proof       ownership.WorkspaceSourceAbsenceProof
}

// WorkspaceResult exposes internal lifecycle authority for backend wiring without adding a public API or capability.
type WorkspaceResult struct {
	Resolution      operation.Resolution
	Operation       operation.Operation
	Fingerprint     operation.RequestFingerprint
	Workspace       *state.WorkspaceRecord
	DeleteAuthority *ownership.WorkspaceDeleteAuthority
	Removed         bool
}

// Clone detaches all record, operation and authority data returned beyond a transaction boundary.
func (result WorkspaceResult) Clone() WorkspaceResult {
	clone := result
	clone.Operation = result.Operation.Clone()
	if result.Workspace != nil {
		record := result.Workspace.Clone()
		clone.Workspace = &record
	}
	if result.DeleteAuthority != nil {
		authority := *result.DeleteAuthority
		clone.DeleteAuthority = &authority
	}
	return clone
}

// workspaceResponse is the independent replay envelope; host source paths are never introduced into the domain model.
type workspaceResponse struct {
	Workspace *state.WorkspaceRecord                 `json:"workspace,omitempty"`
	Removed   bool                                   `json:"removed,omitempty"`
	Absence   *ownership.WorkspaceSourceAbsenceProof `json:"absence,omitempty"`
}

// workspaceCreateSemantic fixes the canonical immutable input shared by create retries and record provenance.
type workspaceCreateSemantic struct {
	WorkspaceID domain.WorkspaceID   `json:"workspace_id"`
	Spec        domain.WorkspaceSpec `json:"spec"`
}

// workspaceDeleteSemantic binds deletion to the public identity; the exact incarnation is fenced separately in the durable deleting record.
type workspaceDeleteSemantic struct {
	WorkspaceID domain.WorkspaceID `json:"workspace_id"`
}

// workspaceResultFromRecord decodes exact terminal replay without rediscovering a newer same-ID Workspace.
func workspaceResultFromRecord(resolution operation.Resolution, record state.OperationRecord) (WorkspaceResult, error) {
	if err := state.ValidateWorkspaceOperationReplay(record); err != nil {
		return WorkspaceResult{}, err
	}
	if record.Operation.State == operation.StateFailed && record.Operation.Reason == operation.ReasonConflict && record.RollbackCause == nil {
		return WorkspaceResult{Resolution: resolution, Operation: record.Operation.Clone(), Fingerprint: record.Operation.Fingerprint}, nil
	}
	var response workspaceResponse
	if err := strictjson.Decode(record.Operation.Response, &response); err != nil {
		return WorkspaceResult{}, err
	}
	if response.Workspace != nil {
		if err := response.Workspace.Validate(); err != nil {
			return WorkspaceResult{}, err
		}
	}
	if response.Absence != nil {
		if err := response.Absence.Validate(); err != nil {
			return WorkspaceResult{}, err
		}
	}
	return (WorkspaceResult{Resolution: resolution, Operation: record.Operation.Clone(), Fingerprint: record.Operation.Fingerprint, Workspace: response.Workspace, Removed: response.Removed}).Clone(), nil
}

// finishWorkspaceResult exposes stable conflict errors only after their transaction commits; completed original-create rollback remains a successful cleanup result with its original failed operation.
func finishWorkspaceResult(result WorkspaceResult, err error) (WorkspaceResult, error) {
	if err == nil && result.Operation.State == operation.StateFailed && result.Operation.Reason == operation.ReasonConflict && !result.Removed {
		err = replayedOperationError(result.Operation)
	}
	return result.Clone(), err
}

// putWorkspaceOperation persists the dedicated backend profile and never borrows the legacy Linux Attempt acquisition journal.
func putWorkspaceOperation(tx state.Tx, binding operation.Binding) (state.OperationRecord, error) {
	record, err := state.NewOperationRecordForProfile(newActiveOperation(binding, nil), state.HostProfileWorkspaceC1)
	if err != nil {
		return state.OperationRecord{}, err
	}
	return tx.PutOperation(record, 0)
}

// BeginWorkspaceCreate atomically reserves the Sandbox's sole persistent Workspace and exact create owner before any backend effect.
func (c *Coordinator) BeginWorkspaceCreate(ctx context.Context, request WorkspaceCreateRequest) (WorkspaceResult, error) {
	if err := request.WorkspaceID.Validate(); err != nil {
		return WorkspaceResult{}, err
	}
	if err := request.Spec.Validate(); err != nil {
		return WorkspaceResult{}, err
	}
	binding, err := bindingFor(request.OperationID, operation.TypeCreate, operation.Target{Kind: operation.TargetWorkspace, ID: string(request.WorkspaceID)}, workspaceCreateSemantic{request.WorkspaceID, request.Spec})
	if err != nil {
		return WorkspaceResult{}, err
	}
	var result WorkspaceResult
	err = c.store.Update(ctx, func(tx state.Tx) error {
		resolved, err := c.resolveWorkspaceOperation(tx, binding)
		if err != nil {
			return err
		}
		if resolved.Resolution == operation.ResolutionReplay {
			result, err = workspaceResultFromRecord(resolved.Resolution, *resolved.Record)
			return err
		}
		if resolved.Resolution == operation.ResolutionResume {
			record, err := tx.GetWorkspace(request.WorkspaceID)
			if err != nil {
				return err
			}
			result = WorkspaceResult{Resolution: resolved.Resolution, Operation: resolved.Record.Operation, Fingerprint: binding.Fingerprint, Workspace: &record}
			return nil
		}
		if existing, err := tx.GetWorkspace(request.WorkspaceID); err == nil {
			if existing.Workspace.Spec != request.Spec {
				return domain.NewError(domain.CodeAlreadyExists, "workspace_id", "has different immutable input")
			}
			if existing.Workspace.Phase != domain.WorkspaceReady {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.phase", "must be Ready for an identical no-op create")
			}
			response, _ := json.Marshal(workspaceResponse{Workspace: &existing})
			record, err := putWorkspaceOperation(tx, binding)
			if err != nil {
				return err
			}
			record, err = completeOperation(tx, record, operation.ResultNoop, response)
			if err != nil {
				return err
			}
			if err = c.workspaceEvent(tx, record, operation.ResultNoop, existing.Workspace.Generation, nil); err != nil {
				return err
			}
			result = WorkspaceResult{Resolution: operation.ResolutionNew, Operation: record.Operation, Fingerprint: binding.Fingerprint, Workspace: &existing}
			return nil
		} else if !errors.Is(err, state.ErrNotFound) {
			return err
		}
		sandbox, err := tx.GetSandbox(request.Spec.SandboxID)
		if err != nil {
			return err
		}
		if sandbox.Sandbox.Status.Phase != domain.SandboxReady {
			return domain.NewError(domain.CodeFailedPrecondition, "sandbox.phase", "must be Ready before Workspace creation")
		}
		workspaces, err := tx.ListWorkspaces(request.Spec.SandboxID)
		if err != nil {
			return err
		}
		if len(workspaces) != 0 {
			return domain.NewError(domain.CodeAlreadyExists, "sandbox.workspace", "already owns a Workspace")
		}
		op, err := putWorkspaceOperation(tx, binding)
		if err != nil {
			return err
		}
		owner, err := ownership.NewOwnerKey(request.OperationID, binding.Target, domain.InitialGeneration)
		if err != nil {
			return err
		}
		resolvedLimits, err := domain.ResolveResourceLimits(sandbox.Sandbox.Spec.Resources)
		if err != nil {
			return err
		}
		record, err := tx.PutWorkspace(state.WorkspaceRecord{SchemaVersion: state.SchemaVersionV1, Workspace: domain.Workspace{ID: request.WorkspaceID, Spec: request.Spec, Storage: storagepolicy.ClonePolicy(resolvedLimits.WorkspaceStorage), Generation: domain.InitialGeneration, Phase: domain.WorkspaceCreating}, Owner: owner, Fingerprint: binding.Fingerprint}, 0)
		if err != nil {
			return err
		}
		if err = c.workspaceEvent(tx, op, operation.ResultPending, record.Workspace.Generation, nil); err != nil {
			return err
		}
		result = WorkspaceResult{Resolution: operation.ResolutionNew, Operation: op.Operation, Fingerprint: binding.Fingerprint, Workspace: &record}
		return nil
	})
	return finishWorkspaceResult(result, err)
}

// ConfirmWorkspaceCreate publishes Ready only after the backend has returned source authority for this exact create owner and numeric identity.
func (c *Coordinator) ConfirmWorkspaceCreate(ctx context.Context, request WorkspaceConfirmCreateRequest) (WorkspaceResult, error) {
	if err := request.Source.Validate(); err != nil {
		return WorkspaceResult{}, err
	}
	binding, err := suppliedBinding(request.OperationID, operation.TypeCreate, operation.Target{Kind: operation.TargetWorkspace, ID: string(request.WorkspaceID)}, request.Fingerprint)
	if err != nil {
		return WorkspaceResult{}, err
	}
	var result WorkspaceResult
	err = c.store.Update(ctx, func(tx state.Tx) error {
		resolved, err := c.resolveWorkspaceOperation(tx, binding)
		if err != nil {
			return err
		}
		if resolved.Resolution == operation.ResolutionReplay {
			result, err = workspaceResultFromRecord(resolved.Resolution, *resolved.Record)
			if err == nil && (result.Workspace == nil || result.Workspace.Source == nil || *result.Workspace.Source != request.Source) {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.source", "differs from completed create")
			}
			return err
		}
		if resolved.Resolution != operation.ResolutionResume {
			return state.ErrNotFound
		}
		record, err := tx.GetWorkspace(request.WorkspaceID)
		if err != nil {
			return err
		}
		if record.Workspace.Phase != domain.WorkspaceCreating || record.Owner.OperationID != request.OperationID {
			return domain.NewError(domain.CodeFailedPrecondition, "workspace", "requires its original creating intent")
		}
		record.Workspace.Phase = domain.WorkspaceReady
		source := request.Source
		record.Source = &source
		record, err = tx.PutWorkspace(record, record.Revision)
		if err != nil {
			return err
		}
		response, err := json.Marshal(workspaceResponse{Workspace: &record})
		if err != nil {
			return err
		}
		op, err := completeOperation(tx, *resolved.Record, operation.ResultSucceeded, response)
		if err != nil {
			return err
		}
		if err = c.workspaceEvent(tx, op, operation.ResultSucceeded, record.Workspace.Generation, source); err != nil {
			return err
		}
		result = WorkspaceResult{Resolution: operation.ResolutionNew, Operation: op.Operation, Fingerprint: binding.Fingerprint, Workspace: &record}
		return nil
	})
	return finishWorkspaceResult(result, err)
}

// BeginWorkspaceDelete commits the lease-free deleting fence before issuing backend removal authority; retries return the same incarnation and revision.
func (c *Coordinator) BeginWorkspaceDelete(ctx context.Context, request WorkspaceDeleteRequest) (WorkspaceResult, error) {
	binding, err := bindingFor(request.OperationID, operation.TypeDelete, operation.Target{Kind: operation.TargetWorkspace, ID: string(request.WorkspaceID)}, workspaceDeleteSemantic{request.WorkspaceID})
	if err != nil {
		return WorkspaceResult{}, err
	}
	var result WorkspaceResult
	err = c.store.Update(ctx, func(tx state.Tx) error {
		resolved, err := c.resolveWorkspaceOperation(tx, binding)
		if err != nil {
			return err
		}
		if resolved.Resolution == operation.ResolutionReplay {
			result, err = workspaceResultFromRecord(resolved.Resolution, *resolved.Record)
			return err
		}
		record, err := tx.GetWorkspace(request.WorkspaceID)
		if err != nil {
			return err
		}
		leases, err := tx.ListWorkspaceAttachments()
		if err != nil {
			return err
		}
		for _, lease := range leases {
			if lease.WorkspaceID == request.WorkspaceID && lease.State != state.WorkspaceLeaseReleased {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.lease", "is still occupied")
			}
		}
		var op state.OperationRecord
		if resolved.Resolution == operation.ResolutionResume {
			op = *resolved.Record
			if record.Workspace.Phase != domain.WorkspaceDeleting {
				return state.ErrInvariantViolation
			}
		} else {
			op, err = putWorkspaceOperation(tx, binding)
			if err != nil {
				return err
			}
			record.Workspace.Phase = domain.WorkspaceDeleting
			record, err = tx.PutWorkspace(record, record.Revision)
			if err != nil {
				return err
			}
			if err = c.workspaceEvent(tx, op, operation.ResultPending, record.Workspace.Generation, nil); err != nil {
				return err
			}
		}
		authority, err := state.WorkspaceDeletionAuthority(record, request.OperationID)
		if err != nil {
			return err
		}
		result = WorkspaceResult{Resolution: resolved.Resolution, Operation: op.Operation, Fingerprint: binding.Fingerprint, Workspace: &record, DeleteAuthority: &authority}
		return nil
	})
	return finishWorkspaceResult(result, err)
}

// ConfirmWorkspaceDelete consumes fresh source absence bound to the still-current deleting revision; no host path or ordinary missing-record error authorizes data deletion.
func (c *Coordinator) ConfirmWorkspaceDelete(ctx context.Context, request WorkspaceConfirmDeleteRequest) (WorkspaceResult, error) {
	if err := request.Proof.Validate(); err != nil {
		return WorkspaceResult{}, err
	}
	authority := request.Proof.Authority
	binding, err := suppliedBinding(authority.DeleteOperationID, operation.TypeDelete, operation.Target{Kind: operation.TargetWorkspace, ID: string(authority.WorkspaceID)}, request.Fingerprint)
	if err != nil {
		return WorkspaceResult{}, err
	}
	var result WorkspaceResult
	err = c.store.Update(ctx, func(tx state.Tx) error {
		resolved, err := c.resolveWorkspaceOperation(tx, binding)
		if err != nil {
			return err
		}
		if resolved.Resolution == operation.ResolutionReplay {
			var wire workspaceResponse
			if err := strictjson.Decode(resolved.Record.Operation.Response, &wire); err != nil {
				return err
			}
			if wire.Absence == nil || *wire.Absence != request.Proof {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.absence", "differs from completed deletion")
			}
			result, err = workspaceResultFromRecord(resolved.Resolution, *resolved.Record)
			return err
		}
		if resolved.Resolution != operation.ResolutionResume {
			return state.ErrNotFound
		}
		record, err := tx.GetWorkspace(authority.WorkspaceID)
		if err != nil {
			return err
		}
		expected, err := state.WorkspaceDeletionAuthority(record, authority.DeleteOperationID)
		if err != nil {
			return err
		}
		if expected != authority {
			return domain.NewError(domain.CodeFailedPrecondition, "workspace.authority", "has changed")
		}
		if err = tx.DeleteWorkspace(authority.WorkspaceID, record.Revision, request.Proof); err != nil {
			return err
		}
		response, err := json.Marshal(workspaceResponse{Removed: true, Absence: &request.Proof})
		if err != nil {
			return err
		}
		op, err := completeOperation(tx, *resolved.Record, operation.ResultSucceeded, response)
		if err != nil {
			return err
		}
		if err = c.workspaceEvent(tx, op, operation.ResultSucceeded, record.Workspace.Generation, request.Proof); err != nil {
			return err
		}
		result = WorkspaceResult{Resolution: operation.ResolutionNew, Operation: op.Operation, Fingerprint: binding.Fingerprint, Removed: true}
		return nil
	})
	return finishWorkspaceResult(result, err)
}

// workspaceEvent records persist/complete boundaries using the existing operation clock and global sequence.
func (c *Coordinator) workspaceEvent(tx state.Tx, record state.OperationRecord, result operation.Result, generation domain.Generation, detail any) error {
	_, err := appendOperationEvent(tx, record.Operation, record.Operation.Stage, result, c.clock.Now(), nil, generation, generation, detail, record.Operation.Target)
	return err
}

// GetWorkspace is a read-only snapshot query and never calls a backend or reconciliation path.
func (c *Coordinator) GetWorkspace(ctx context.Context, id domain.WorkspaceID) (state.WorkspaceRecord, error) {
	var result state.WorkspaceRecord
	err := c.store.View(ctx, func(reader state.Reader) error { var err error; result, err = reader.GetWorkspace(id); return err })
	return result.Clone(), err
}

// ListWorkspaces returns deterministic read-only persistent-data records for a Sandbox, or all records for an empty filter.
func (c *Coordinator) ListWorkspaces(ctx context.Context, id domain.SandboxID) ([]state.WorkspaceRecord, error) {
	var result []state.WorkspaceRecord
	err := c.store.View(ctx, func(reader state.Reader) error { var err error; result, err = reader.ListWorkspaces(id); return err })
	return result, err
}

// reserveContainerWorkspace persists the exclusive lease in the exact transaction that publishes Container create identity and its fingerprint.
func reserveContainerWorkspace(tx state.Tx, pair state.ContainerAttemptRecord) error {
	spec := pair.ContainerAttempt.Container.Spec.Workspace
	if spec == nil {
		return nil
	}
	workspace, err := tx.GetWorkspace(spec.WorkspaceID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(workspace.Workspace.Storage, pair.ContainerAttempt.Container.Spec.Limits.WorkspaceStorage) {
		return domain.NewError(domain.CodeFailedPrecondition, "workspace.storage", "must match the independent original Sandbox budget")
	}
	security := pair.ContainerAttempt.Container.Spec.Process.Security
	if workspace.Workspace.Phase != domain.WorkspaceReady || workspace.Source == nil || workspace.Workspace.Spec.SandboxID != pair.ContainerAttempt.Container.SandboxID || security == nil || workspace.Workspace.Spec.UID != security.UID || workspace.Workspace.Spec.GID != security.GID {
		return domain.NewError(domain.CodeFailedPrecondition, "workspace", "must be Ready in this Sandbox with matching restricted UID/GID")
	}
	leases, err := tx.ListWorkspaceAttachments()
	if err != nil {
		return err
	}
	for _, lease := range leases {
		if lease.WorkspaceID == spec.WorkspaceID && lease.State != state.WorkspaceLeaseReleased {
			return domain.NewError(domain.CodeFailedPrecondition, "workspace.lease", "already has an exclusive reservation")
		}
	}
	if pair.CreateBinding == nil {
		return state.ErrInvariantViolation
	}
	owner, err := ownership.NewOwnerKey(pair.CreateBinding.CreateOperationID, operation.Target{Kind: operation.TargetContainer, ID: string(pair.ContainerAttempt.Container.ID)}, pair.ContainerAttempt.Container.Status.Generation)
	if err != nil {
		return err
	}
	_, err = tx.PutWorkspaceAttachment(state.WorkspaceAttachmentRecord{SchemaVersion: state.SchemaVersionV1, WorkspaceID: workspace.Workspace.ID, WorkspaceGeneration: workspace.Workspace.Generation, SandboxID: workspace.Workspace.Spec.SandboxID, ContainerID: pair.ContainerAttempt.Container.ID, AttemptID: pair.ContainerAttempt.Attempt.ID, Owner: owner, Fingerprint: pair.CreateBinding.RequestFingerprint, Source: *workspace.Source, Mode: spec.Mode, Target: domain.WorkspaceTarget, State: state.WorkspaceLeaseReserved}, 0)
	return err
}

// WorkspaceAttachmentUpdate supplies one CAS journal advance from the backend/engine without changing immutable reservation authority.
type WorkspaceAttachmentUpdate struct {
	Record           state.WorkspaceAttachmentRecord
	ExpectedRevision state.Revision
}

// CheckpointWorkspaceAttachment validates the original create or exact delete operation before appending acquisition and cleanup proof.
func (c *Coordinator) CheckpointWorkspaceAttachment(ctx context.Context, request WorkspaceAttachmentUpdate) (state.WorkspaceAttachmentRecord, error) {
	return c.checkpointWorkspaceAttachment(ctx, request, false)
}

// RediscoverWorkspaceAttachment records a backend's read-only recovery of previously authorized pin or mount effects after cleanup begins; it never resumes acquisition.
func (c *Coordinator) RediscoverWorkspaceAttachment(ctx context.Context, request WorkspaceAttachmentUpdate) (state.WorkspaceAttachmentRecord, error) {
	return c.checkpointWorkspaceAttachment(ctx, request, true)
}

// checkpointWorkspaceAttachment enforces exact active operation scope before selecting the mutation or observation-only store path.
func (c *Coordinator) checkpointWorkspaceAttachment(ctx context.Context, request WorkspaceAttachmentUpdate, observationOnly bool) (state.WorkspaceAttachmentRecord, error) {
	var result state.WorkspaceAttachmentRecord
	err := c.store.Update(ctx, func(tx state.Tx) error {
		current, err := tx.GetWorkspaceAttachment(request.Record.AttemptID)
		if err != nil {
			return err
		}
		pair, err := tx.GetContainerAttempt(current.ContainerID)
		if err != nil {
			return err
		}
		if pair.ContainerAttempt.Attempt.ID != current.AttemptID {
			return state.ErrInvariantViolation
		}
		if request.Record.State == state.WorkspaceLeaseReleasePending || request.Record.State == state.WorkspaceLeaseReleased {
			op, err := tx.ActiveOperation(current.Owner.Target)
			if err != nil {
				return err
			}
			if op.Operation.Type != operation.TypeDelete && !(op.Operation.Type == operation.TypeCreate && op.Operation.ID == current.Owner.OperationID && op.Operation.Stage == operation.StageRollback && op.RollbackCause != nil) {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.release", "requires original create rollback or exact Container delete")
			}
			if request.Record.Release != nil && request.Record.Release.OperationID != op.Operation.ID {
				return fmt.Errorf("workspace release operation differs: %w", state.ErrInvalidRecord)
			}
		} else {
			op, err := tx.GetOperation(current.Owner.OperationID)
			if err != nil {
				return err
			}
			if !op.Operation.State.Active() || op.Operation.Type != operation.TypeCreate || op.Operation.Stage == operation.StageRollback || op.RollbackCause != nil {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.attach", "requires active original create")
			}
		}
		if observationOnly {
			result, err = tx.ObserveWorkspaceAttachment(request.Record, request.ExpectedRevision)
		} else {
			result, err = tx.PutWorkspaceAttachment(request.Record, request.ExpectedRevision)
		}
		return err
	})
	return result.Clone(), err
}

// resolveWorkspaceOperation selects the dedicated data profile for idempotency without changing the coordinator's Attempt profile.
func (c *Coordinator) resolveWorkspaceOperation(tx state.Tx, binding operation.Binding) (resolvedOperation, error) {
	copy := *c
	copy.profile = state.HostProfileWorkspaceC1
	return copy.resolveOperation(tx, binding)
}

// WorkspaceCreateRollbackRequest preserves the first create failure and optionally binds a successfully prepared source whose Ready checkpoint did not commit.
type WorkspaceCreateRollbackRequest struct {
	OperationID    operation.OperationID
	WorkspaceID    domain.WorkspaceID
	Fingerprint    operation.RequestFingerprint
	Cause          rollback.Cause
	PreparedSource *ownership.WorkspaceSourceAuthority
}

// WorkspaceConfirmCreateRollbackRequest supplies exact source/staging absence for the original create operation, never a new deletion operation.
type WorkspaceConfirmCreateRollbackRequest struct {
	Fingerprint operation.RequestFingerprint
	Proof       ownership.WorkspaceSourceAbsenceProof
}

// BeginWorkspaceCreateRollback durably closes further acquisition under the original create operation and returns an exact backend cleanup fence even when source publication was incomplete.
func (c *Coordinator) BeginWorkspaceCreateRollback(ctx context.Context, request WorkspaceCreateRollbackRequest) (WorkspaceResult, error) {
	if err := request.Cause.Validate(); err != nil {
		return WorkspaceResult{}, err
	}
	if request.PreparedSource != nil {
		if err := request.PreparedSource.Validate(); err != nil {
			return WorkspaceResult{}, err
		}
	}
	binding, err := suppliedBinding(request.OperationID, operation.TypeCreate, operation.Target{Kind: operation.TargetWorkspace, ID: string(request.WorkspaceID)}, request.Fingerprint)
	if err != nil {
		return WorkspaceResult{}, err
	}
	var result WorkspaceResult
	err = c.store.Update(ctx, func(tx state.Tx) error {
		resolved, err := c.resolveWorkspaceOperation(tx, binding)
		if err != nil {
			return err
		}
		if resolved.Resolution == operation.ResolutionReplay {
			if resolved.Record.Operation.State != operation.StateFailed || resolved.Record.RollbackCause == nil || *resolved.Record.RollbackCause != request.Cause {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.rollback", "does not match original failed create")
			}
			var wire workspaceResponse
			if err := strictjson.Decode(resolved.Record.Operation.Response, &wire); err != nil {
				return err
			}
			expectedSource := ""
			if request.PreparedSource != nil {
				var err error
				expectedSource, err = request.PreparedSource.EvidenceDigest()
				if err != nil {
					return err
				}
			}
			if wire.Absence == nil || wire.Absence.Authority.SourceSHA256 != expectedSource {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.rollback", "prepared source differs from completed cleanup")
			}
			result, err = workspaceResultFromRecord(resolved.Resolution, *resolved.Record)
			return err
		}
		if resolved.Resolution != operation.ResolutionResume {
			return state.ErrNotFound
		}
		record, err := tx.GetWorkspace(request.WorkspaceID)
		if err != nil {
			return err
		}
		if record.Owner.OperationID != request.OperationID {
			return state.ErrInvariantViolation
		}
		op := resolved.Record.Clone()
		if op.Operation.Stage == operation.StageRollback {
			if op.RollbackCause == nil || *op.RollbackCause != request.Cause || !workspaceOptionalSourceEqual(record.Source, request.PreparedSource) {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.rollback", "cause or prepared source differs from first cleanup intent")
			}
		} else {
			if record.Workspace.Phase != domain.WorkspaceCreating || op.Operation.Stage != operation.StagePersistIntent {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.rollback", "requires original unconfirmed create")
			}
			cause := request.Cause.Clone()
			op.RollbackCause = &cause
			op.Operation.Stage = operation.StageRollback
			op, err = tx.PutOperation(op, op.Revision)
			if err != nil {
				return err
			}
			record.Workspace.Phase = domain.WorkspaceDeleting
			if request.PreparedSource != nil {
				source := *request.PreparedSource
				record.Source = &source
			}
			record, err = tx.PutWorkspace(record, record.Revision)
			if err != nil {
				return err
			}
			if err = c.workspaceEvent(tx, op, operation.ResultPending, record.Workspace.Generation, request.Cause); err != nil {
				return err
			}
		}
		authority, err := state.WorkspaceDeletionAuthority(record, request.OperationID)
		if err != nil {
			return err
		}
		result = WorkspaceResult{Resolution: resolved.Resolution, Operation: op.Operation, Fingerprint: binding.Fingerprint, Workspace: &record, DeleteAuthority: &authority}
		return nil
	})
	return finishWorkspaceResult(result, err)
}

// workspaceOptionalSourceEqual compares nil as an explicit unconfirmed-source state without acquiring new authority during cleanup replay.
func workspaceOptionalSourceEqual(left, right *ownership.WorkspaceSourceAuthority) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// ConfirmWorkspaceCreateRollback publishes a replayable failed create only after exact typed absence; failed or unavailable backend cleanup leaves the reservation intact.
func (c *Coordinator) ConfirmWorkspaceCreateRollback(ctx context.Context, request WorkspaceConfirmCreateRollbackRequest) (WorkspaceResult, error) {
	if err := request.Proof.Validate(); err != nil {
		return WorkspaceResult{}, err
	}
	authority := request.Proof.Authority
	binding, err := suppliedBinding(authority.DeleteOperationID, operation.TypeCreate, operation.Target{Kind: operation.TargetWorkspace, ID: string(authority.WorkspaceID)}, request.Fingerprint)
	if err != nil {
		return WorkspaceResult{}, err
	}
	var result WorkspaceResult
	err = c.store.Update(ctx, func(tx state.Tx) error {
		resolved, err := c.resolveWorkspaceOperation(tx, binding)
		if err != nil {
			return err
		}
		if resolved.Resolution == operation.ResolutionReplay {
			var wire workspaceResponse
			if err := strictjson.Decode(resolved.Record.Operation.Response, &wire); err != nil {
				return err
			}
			if resolved.Record.Operation.State != operation.StateFailed || wire.Absence == nil || *wire.Absence != request.Proof {
				return domain.NewError(domain.CodeFailedPrecondition, "workspace.rollback", "absence differs from original failed create")
			}
			result, err = workspaceResultFromRecord(resolved.Resolution, *resolved.Record)
			return err
		}
		if resolved.Resolution != operation.ResolutionResume {
			return state.ErrNotFound
		}
		op := resolved.Record.Clone()
		if op.Operation.Stage != operation.StageRollback || op.RollbackCause == nil {
			return domain.NewError(domain.CodeFailedPrecondition, "workspace.rollback", "requires persisted original failure and cleanup intent")
		}
		record, err := tx.GetWorkspace(authority.WorkspaceID)
		if err != nil {
			return err
		}
		if record.Owner.OperationID != authority.DeleteOperationID {
			return state.ErrInvariantViolation
		}
		expected, err := state.WorkspaceDeletionAuthority(record, authority.DeleteOperationID)
		if err != nil {
			return err
		}
		if expected != authority {
			return domain.NewError(domain.CodeFailedPrecondition, "workspace.authority", "has changed")
		}
		if err = tx.DeleteWorkspace(authority.WorkspaceID, record.Revision, request.Proof); err != nil {
			return err
		}
		response, err := json.Marshal(workspaceResponse{Removed: true, Absence: &request.Proof})
		if err != nil {
			return err
		}
		op, err = failOperation(tx, op, op.RollbackCause.Reason, response)
		if err != nil {
			return err
		}
		if err = c.workspaceEvent(tx, op, operation.ResultFailed, record.Workspace.Generation, request.Proof); err != nil {
			return err
		}
		result = WorkspaceResult{Resolution: operation.ResolutionNew, Operation: op.Operation, Fingerprint: binding.Fingerprint, Removed: true}
		return nil
	})
	return finishWorkspaceResult(result, err)
}

// WorkspaceAttachmentCleanupRequest identifies the exact active rollback/delete operation that closes further attachment acquisition.
type WorkspaceAttachmentCleanupRequest struct {
	OperationID operation.OperationID
	ContainerID domain.ContainerID
	AttemptID   domain.AttemptID
}

// BeginWorkspaceAttachmentCleanup atomically freezes the existing acquisition high-watermark; it never creates a pin, invents a missing legacy intent, or starts rollback implicitly.
func (c *Coordinator) BeginWorkspaceAttachmentCleanup(ctx context.Context, request WorkspaceAttachmentCleanupRequest) (state.WorkspaceAttachmentRecord, error) {
	if err := request.OperationID.Validate(); err != nil {
		return state.WorkspaceAttachmentRecord{}, err
	}
	if err := request.ContainerID.Validate(); err != nil {
		return state.WorkspaceAttachmentRecord{}, err
	}
	if err := request.AttemptID.Validate(); err != nil {
		return state.WorkspaceAttachmentRecord{}, err
	}
	var result state.WorkspaceAttachmentRecord
	err := c.store.Update(ctx, func(tx state.Tx) error {
		pair, err := tx.GetContainerAttempt(request.ContainerID)
		if err != nil {
			return err
		}
		if pair.ContainerAttempt.Attempt.ID != request.AttemptID {
			return state.ErrInvariantViolation
		}
		record, err := tx.GetWorkspaceAttachment(request.AttemptID)
		if err != nil {
			return err
		}
		if record.ContainerID != request.ContainerID {
			return state.ErrInvariantViolation
		}
		active, err := tx.ActiveOperation(record.Owner.Target)
		if err != nil {
			return err
		}
		if active.Operation.ID != request.OperationID {
			return errors.New("workspace cleanup operation is not active")
		}
		if active.Operation.Type != operation.TypeDelete && !(active.Operation.Type == operation.TypeCreate && active.Operation.ID == record.Owner.OperationID && active.Operation.Stage == operation.StageRollback && active.RollbackCause != nil) {
			return errors.New("workspace cleanup requires original rollback or exact delete")
		}
		if record.EffectsStarted && record.Kernel == nil {
			return state.ErrWorkspaceKernelUnknown
		}
		if record.State == state.WorkspaceLeaseReleasePending || record.State == state.WorkspaceLeaseReleased {
			if record.Kernel != nil && record.Kernel.CleanupIntent.OperationID != request.OperationID {
				return errors.New("workspace cleanup replay changed operation")
			}
			result = record
			return nil
		}
		previous := record.Revision
		record.State = state.WorkspaceLeaseReleasePending
		if record.Kernel != nil {
			binding, _ := record.BindingDigest()
			pinSHA, _ := record.Kernel.PinIntent.EvidenceDigest()
			mountSHA := ""
			if record.Kernel.MountIntent != nil {
				mountSHA, _ = record.Kernel.MountIntent.EvidenceDigest()
			}
			record.Kernel.CleanupIntent = &ownership.WorkspaceAttachmentCleanupIntent{SchemaVersion: 1, BindingSHA256: binding, Owner: record.Owner, AttemptID: record.AttemptID, OperationID: request.OperationID, StartRevision: uint64(previous), PinIntentSHA256: pinSHA, MountIntentSHA256: mountSHA}
		}
		result, err = tx.PutWorkspaceAttachment(record, previous)
		return err
	})
	return result.Clone(), err
}
