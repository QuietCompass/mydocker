//go:build linux

package workspace

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
)

// SourceStore is the independently owned source backend. Discovery is read-only;
// lifecycle state, attachment journals and public APIs never belong to it.
type SourceStore interface {
	Prepare(context.Context, Request) (ownership.WorkspaceSourceAuthority, error)
	Inspect(context.Context, Request, ownership.WorkspaceSourceAuthority) error
	Remove(context.Context, Request, *ownership.WorkspaceSourceAuthority, ownership.WorkspaceDeleteAuthority) (ownership.WorkspaceSourceAbsenceProof, error)
	Discover(context.Context, SourceDiscoveryRequest) (SourceDiscovery, error)
	DiscoverInventory(context.Context) (SourceInventory, error)
}

// CreateFailure retains the first durable create cause on both the initiating
// call and terminal replay; successful rollback is not successful data creation.
type CreateFailure struct {
	OperationID operation.OperationID
	Cause       rollback.Cause
}

// Error reports only the bounded original diagnostic and never replaces it with
// a later cleanup error, which callers receive separately through errors.Join.
func (failure *CreateFailure) Error() string {
	return fmt.Sprintf("workspace create %q failed: %s", failure.OperationID, failure.Cause.Message)
}

// Service serializes source operations and combines the exact same state store
// with its dedicated C1 coordinator. It does not own or close either dependency.
type Service struct {
	mu          sync.Mutex
	store       state.Store
	coordinator *lifecycle.Coordinator
	sources     SourceStore
	quota       QuotaSourceBackend
}

// NewService constructs a source-only coordinator without daemon dependencies
// or any state/backend mutation, rejecting nil and typed-nil dependencies.
func NewService(store state.Store, sources SourceStore) (*Service, error) {
	for _, dependency := range []any{store, sources} {
		if dependency == nil || reflect.ValueOf(dependency).Kind() == reflect.Pointer && reflect.ValueOf(dependency).IsNil() {
			return nil, errors.New("workspace service requires state and source stores")
		}
	}
	coordinator, err := lifecycle.NewCoordinatorForProfile(store, state.HostProfileWorkspaceC1)
	if err != nil {
		return nil, err
	}
	return &Service{store: store, coordinator: coordinator, sources: sources}, nil
}

// Get reads the persisted domain object through the same-store coordinator;
// queries never discover, prepare, reconcile or delete a source as a side effect.
func (service *Service) Get(ctx context.Context, id domain.WorkspaceID) (domain.Workspace, error) {
	record, err := service.coordinator.GetWorkspace(ctx, id)
	if err != nil {
		return domain.Workspace{}, err
	}
	return record.Workspace.Clone(), nil
}

// List returns detached domain objects in the store's deterministic order,
// optionally filtering by Sandbox, without exposing owner or source authority.
func (service *Service) List(ctx context.Context, sandboxID domain.SandboxID) ([]domain.Workspace, error) {
	records, err := service.coordinator.ListWorkspaces(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	workspaces := make([]domain.Workspace, 0, len(records))
	for _, record := range records {
		workspaces = append(workspaces, record.Workspace.Clone())
	}
	return workspaces, nil
}

// SourceRecoveryEntry binds one immutable state revision to one verified live
// observation; it never substitutes an observed source for the persisted fence.
type SourceRecoveryEntry struct {
	Record      state.WorkspaceRecord
	Observation SourceDiscovery
}

// SourceRecoveryPlan is the complete read-only source barrier. Occupied leases
// remain independent kernel-recovery work and are never inferred released here.
type SourceRecoveryPlan struct {
	Workspaces       []SourceRecoveryEntry
	ActiveOperations []state.OperationRecord
	Attachments      []state.WorkspaceAttachmentRecord
	SnapshotSHA256   string
	Inventory        SourceInventory
}

// SourceRecoveryReport records only resumed original operations, including
// completed failed-create cleanup; it makes no attachment or API readiness claim.
type SourceRecoveryReport struct {
	Plan    SourceRecoveryPlan
	Results []lifecycle.WorkspaceResult
}

// sourceStateSnapshot detaches the source-relevant graph in one store View and
// supplies a revision fence while any authorized backend effect is in progress.
type sourceStateSnapshot struct {
	Workspaces  []state.WorkspaceRecord
	Operations  []state.OperationRecord
	Attachments []state.WorkspaceAttachmentRecord
}

// readSourceState obtains all source records, C1 operations and lease journals
// from the same callback-scoped state version, excluding unrelated operations.
func readSourceState(reader state.Reader) (snapshot sourceStateSnapshot, err error) {
	snapshot.Workspaces, err = reader.ListWorkspaces("")
	if err != nil {
		return snapshot, err
	}
	snapshot.Attachments, err = reader.ListWorkspaceAttachments()
	if err != nil {
		return snapshot, err
	}
	ops, err := reader.ListOperations()
	if err != nil {
		return snapshot, err
	}
	snapshot.Operations = sourceOperations(ops)
	return snapshot, nil
}

// sourceOperations selects the same C1 graph for local discovery and the
// engine's wider snapshot, including wrong-profile Workspace targets for rejection.
func sourceOperations(ops []state.OperationRecord) []state.OperationRecord {
	var selected []state.OperationRecord
	for _, op := range ops {
		if op.HostProfile == state.HostProfileWorkspaceC1 || op.Operation.Target.Kind == operation.TargetWorkspace {
			selected = append(selected, op.Clone())
		}
	}
	return selected
}

// sourceRequest copies the durable original create fingerprint and identity;
// backend validation compares both, including during a different delete operation.
func sourceRequest(record state.WorkspaceRecord) Request {
	return Request{WorkspaceID: record.Workspace.ID, Storage: storagepolicy.ClonePolicy(record.Workspace.Storage), Spec: record.Workspace.Spec, Owner: record.Owner, Fingerprint: record.Fingerprint}
}

// Discover completes all source and legacy-unknown lease checks without state
// updates, Prepare, Remove, cleanup, namespace actions or registry publication.
func (service *Service) Discover(ctx context.Context) (SourceRecoveryPlan, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	return service.discover(ctx)
}

// VerifyRecoverySnapshot completes live source discovery and binds it to the
// engine's exact same-View graph before engine recovery can mutate or publish
// identities. Every lease, including historical Released entries, remains bound.
func (service *Service) VerifyRecoverySnapshot(ctx context.Context, workspaces []state.WorkspaceRecord, operations []state.OperationRecord, attachments []state.WorkspaceAttachmentRecord) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	plan, err := service.discover(ctx)
	if err != nil {
		return err
	}
	expected := sourceStateSnapshot{Workspaces: workspaces, Operations: sourceOperations(operations), Attachments: attachments}
	digest, err := ownership.EvidenceDigest(expected)
	if err != nil {
		return err
	}
	if digest != plan.SnapshotSHA256 {
		return fmt.Errorf("engine and source recovery snapshots differ: %w", state.ErrRevisionConflict)
	}
	return nil
}

// discover validates the detached metadata graph before any backend observation
// so one corrupt/unknown source prevents all later recovery mutations.
func (service *Service) discover(ctx context.Context) (plan SourceRecoveryPlan, err error) {
	var snapshot sourceStateSnapshot
	if err := service.store.View(ctx, func(reader state.Reader) error {
		var err error
		snapshot, err = readSourceState(reader)
		return err
	}); err != nil {
		return plan, err
	}
	active := make(map[domain.WorkspaceID]state.OperationRecord)
	for _, op := range snapshot.Operations {
		if err := state.ValidateWorkspaceOperationReplay(op); err != nil {
			return SourceRecoveryPlan{}, err
		}
		if !op.Operation.State.Active() {
			continue
		}
		id := domain.WorkspaceID(op.Operation.Target.ID)
		if _, duplicate := active[id]; duplicate || (op.Operation.Type != operation.TypeCreate && op.Operation.Type != operation.TypeDelete) {
			return SourceRecoveryPlan{}, state.ErrInvariantViolation
		}
		active[id] = op.Clone()
		plan.ActiveOperations = append(plan.ActiveOperations, op.Clone())
	}
	byID := make(map[domain.WorkspaceID]state.WorkspaceRecord)
	requests := make([]SourceDiscoveryRequest, 0, len(snapshot.Workspaces))
	for _, record := range snapshot.Workspaces {
		if err := record.Validate(); err != nil || record.Revision == 0 {
			return SourceRecoveryPlan{}, errors.Join(state.ErrInvalidRecord, err)
		}
		byID[record.Workspace.ID] = record
		request := SourceDiscoveryRequest{Request: sourceRequest(record), Expected: record.Source}
		op, hasActive := active[record.Workspace.ID]
		switch record.Workspace.Phase {
		case domain.WorkspaceReady:
			if hasActive {
				return SourceRecoveryPlan{}, state.ErrInvariantViolation
			}
		case domain.WorkspaceCreating:
			if !hasActive || op.Operation.Type != operation.TypeCreate || op.Operation.ID != record.Owner.OperationID || op.Operation.Fingerprint != record.Fingerprint || op.Operation.Stage != operation.StagePersistIntent || op.RollbackCause != nil {
				return SourceRecoveryPlan{}, state.ErrInvariantViolation
			}
		case domain.WorkspaceDeleting:
			if !hasActive {
				return SourceRecoveryPlan{}, state.ErrInvariantViolation
			}
			if op.Operation.Type == operation.TypeCreate && (op.Operation.ID != record.Owner.OperationID || op.Operation.Fingerprint != record.Fingerprint || op.Operation.Stage != operation.StageRollback || op.RollbackCause == nil) {
				return SourceRecoveryPlan{}, state.ErrInvariantViolation
			}
			authority, err := state.WorkspaceDeletionAuthority(record, op.Operation.ID)
			if err != nil {
				return SourceRecoveryPlan{}, err
			}
			request.Cleanup = &authority
		}
		requests = append(requests, request)
	}
	for id := range active {
		if _, present := byID[id]; !present {
			return SourceRecoveryPlan{}, state.ErrInvariantViolation
		}
	}
	for _, lease := range snapshot.Attachments {
		if err := lease.Validate(); err != nil {
			return SourceRecoveryPlan{}, err
		}
		if lease.EffectsStarted && lease.Kernel == nil {
			return SourceRecoveryPlan{}, state.ErrWorkspaceKernelUnknown
		}
		if lease.State == state.WorkspaceLeaseReleased {
			continue
		}
		record, exists := byID[lease.WorkspaceID]
		if !exists || record.Workspace.Phase != domain.WorkspaceReady || record.Source == nil || *record.Source != lease.Source || record.Workspace.Spec.SandboxID != lease.SandboxID {
			return SourceRecoveryPlan{}, state.ErrInvariantViolation
		}
		plan.Attachments = append(plan.Attachments, lease.Clone())
	}
	inventory, err := service.completeSourceInventory(ctx)
	if err != nil {
		return SourceRecoveryPlan{}, err
	}
	inventory = inventory.Clone()
	entries, err := validateServiceSourceInventory(inventory, requests)
	if err != nil {
		return SourceRecoveryPlan{}, err
	}
	for index, request := range requests {
		observed, err := service.discoverOne(ctx, request)
		if err != nil {
			return SourceRecoveryPlan{}, fmt.Errorf("discover workspace %q: %w", request.Request.WorkspaceID, err)
		}
		if err := validateSourceObservation(request, observed); err != nil {
			return SourceRecoveryPlan{}, err
		}
		if err := matchServiceSourceObservation(entries, request, observed); err != nil {
			return SourceRecoveryPlan{}, err
		}
		plan.Workspaces = append(plan.Workspaces, SourceRecoveryEntry{Record: snapshot.Workspaces[index].Clone(), Observation: observed.Clone()})
	}
	if err := service.verifySourceInventory(ctx, inventory); err != nil {
		return SourceRecoveryPlan{}, err
	}
	plan.Inventory = inventory
	plan.SnapshotSHA256, err = ownership.EvidenceDigest(snapshot)
	return plan, err
}

// validateSourceObservation prevents an injected backend from turning missing
// Ready data, unrecognized states or mismatched live source into cleanup authority.
func validateSourceObservation(request SourceDiscoveryRequest, observed SourceDiscovery) error {
	switch observed.Presence {
	case SourcePresent:
		if observed.Source == nil {
			return ErrUnknown
		}
		if err := (SourceDiscoveryRequest{Request: request.Request, Expected: observed.Source}).Validate(); err != nil {
			return err
		}
		if request.Expected != nil && *request.Expected != *observed.Source {
			return ErrConflict
		}
	case SourceAbsent:
		if observed.Source != nil || request.Expected != nil && request.Cleanup == nil {
			return ErrUnknown
		}
	case SourceOwnedPartial:
		if observed.Source != nil || request.Expected != nil {
			return ErrUnknown
		}
	case SourceRemoved, SourceCleanupPartial:
		if request.Cleanup == nil || observed.Source != nil {
			return ErrUnknown
		}
	default:
		return ErrUnknown
	}
	return nil
}

// withSourceFence binds both the global snapshot and the caller's exact active
// target to the read lock. A newer valid discovery cannot authorize an effect
// using an older Begin result; the effect must never enter the state store itself.
func (service *Service) withSourceFence(ctx context.Context, plan SourceRecoveryPlan, result lifecycle.WorkspaceResult, effect func(state.Reader, state.WorkspaceRecord, state.OperationRecord) error) error {
	return service.store.View(ctx, func(reader state.Reader) error {
		snapshot, err := readSourceState(reader)
		if err != nil {
			return err
		}
		digest, err := ownership.EvidenceDigest(snapshot)
		if err != nil {
			return err
		}
		if digest != plan.SnapshotSHA256 {
			return state.ErrRevisionConflict
		}
		if result.Workspace == nil || !result.Operation.State.Active() {
			return state.ErrInvariantViolation
		}
		current, err := reader.GetWorkspace(result.Workspace.Workspace.ID)
		if err != nil || !reflect.DeepEqual(current, *result.Workspace) {
			return errors.Join(state.ErrRevisionConflict, err)
		}
		op, err := reader.GetOperation(result.Operation.ID)
		if err != nil || !reflect.DeepEqual(op.Operation, result.Operation) {
			return errors.Join(state.ErrRevisionConflict, err)
		}
		if result.DeleteAuthority != nil {
			authority, err := state.WorkspaceDeletionAuthority(current, op.Operation.ID)
			if err != nil || authority != *result.DeleteAuthority {
				return errors.Join(state.ErrRevisionConflict, err)
			}
		} else if current.Workspace.Phase != domain.WorkspaceCreating || op.Operation.Stage != operation.StagePersistIntent || op.RollbackCause != nil {
			return state.ErrRevisionConflict
		}
		if err := service.verifySourceInventory(ctx, plan.Inventory); err != nil {
			return err
		}
		return effect(reader, current, op)
	})
}

// Create persists or resumes the original create, reports its original failed
// terminal replay, and never probes a newer incarnation for a historical replay.
func (service *Service) Create(ctx context.Context, request lifecycle.WorkspaceCreateRequest) (lifecycle.WorkspaceResult, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	return service.create(ctx, request)
}

// create advances one already validated operation through preparation and Ready
// publication, routing any preparation/confirmation failure through durable rollback.
func (service *Service) create(ctx context.Context, request lifecycle.WorkspaceCreateRequest) (lifecycle.WorkspaceResult, error) {
	if err := service.rejectUnwiredWorkspaceStorage(ctx, request); err != nil {
		return lifecycle.WorkspaceResult{}, err
	}
	if err := service.requestBarrier(ctx, request.OperationID); err != nil {
		return lifecycle.WorkspaceResult{}, err
	}
	result, err := service.coordinator.BeginWorkspaceCreate(ctx, request)
	if err != nil || !result.Operation.State.Active() {
		return service.createResult(ctx, result, err)
	}
	if result.Operation.Stage == operation.StageRollback {
		return service.resumeCreateRollback(ctx, result)
	}
	plan, err := service.discover(ctx)
	if err != nil {
		return result, err
	}
	var source ownership.WorkspaceSourceAuthority
	err = service.withSourceFence(ctx, plan, result, func(reader state.Reader, current state.WorkspaceRecord, op state.OperationRecord) error {
		if current.Workspace.Storage != nil {
			if service.quota == nil {
				return ErrUnknown
			}
			fence, err := quotaSourceFence(reader, current, op)
			if err != nil {
				return err
			}
			source, err = service.quota.PrepareQuotaSource(ctx, fence)
			return err
		}
		var err error
		source, err = service.sources.Prepare(ctx, sourceRequest(*result.Workspace))
		return err
	})
	if err == nil {
		confirmed, confirmErr := service.coordinator.ConfirmWorkspaceCreate(ctx, lifecycle.WorkspaceConfirmCreateRequest{OperationID: request.OperationID, WorkspaceID: request.WorkspaceID, Fingerprint: result.Fingerprint, Source: source})
		if confirmErr == nil {
			return confirmed, nil
		}
		err = confirmErr
	}
	if errors.Is(err, state.ErrRevisionConflict) {
		return result, err
	}
	return service.failCreate(ctx, result, source, err)
}

// failCreate durably saves the first failure before any Remove call. Caller
// cancellation cannot erase that cause and never starts cleanup on a canceled context.
func (service *Service) failCreate(ctx context.Context, result lifecycle.WorkspaceResult, prepared ownership.WorkspaceSourceAuthority, primary error) (lifecycle.WorkspaceResult, error) {
	cause, err := rollback.NewCause(operation.ReasonInternal, primary.Error())
	if err != nil {
		return result, errors.Join(primary, err)
	}
	var source *ownership.WorkspaceSourceAuthority
	if prepared.Validate() == nil && (SourceDiscoveryRequest{Request: sourceRequest(*result.Workspace), Expected: &prepared}).Validate() == nil {
		source = &prepared
	}
	rolling, err := service.coordinator.BeginWorkspaceCreateRollback(context.WithoutCancel(ctx), lifecycle.WorkspaceCreateRollbackRequest{OperationID: result.Operation.ID, WorkspaceID: result.Workspace.Workspace.ID, Fingerprint: result.Fingerprint, Cause: cause, PreparedSource: source})
	if err != nil {
		return result, errors.Join(primary, err)
	}
	if ctx.Err() != nil {
		return rolling, errors.Join(primary, ctx.Err())
	}
	completed, cleanupErr := service.remove(ctx, rolling, true)
	return service.createResult(ctx, completed, errors.Join(primary, cleanupErr))
}

// resumeCreateRollback reuses the persisted first cause and source fence instead
// of re-running Prepare or converting the cleanup into a new delete operation.
func (service *Service) resumeCreateRollback(ctx context.Context, result lifecycle.WorkspaceResult) (lifecycle.WorkspaceResult, error) {
	var op state.OperationRecord
	if err := service.store.View(ctx, func(reader state.Reader) error {
		var err error
		op, err = reader.GetOperation(result.Operation.ID)
		return err
	}); err != nil {
		return result, err
	}
	if op.RollbackCause == nil || result.Workspace == nil {
		return result, state.ErrInvariantViolation
	}
	rolling, err := service.coordinator.BeginWorkspaceCreateRollback(ctx, lifecycle.WorkspaceCreateRollbackRequest{OperationID: result.Operation.ID, WorkspaceID: result.Workspace.Workspace.ID, Fingerprint: result.Fingerprint, Cause: *op.RollbackCause, PreparedSource: result.Workspace.Source})
	if err != nil {
		return result, err
	}
	completed, err := service.remove(ctx, rolling, true)
	return service.createResult(ctx, completed, err)
}

// createResult preserves failed-create semantics across successful cleanup and
// terminal replay, while retaining any immediate backend, cancellation or CAS error.
func (service *Service) createResult(ctx context.Context, result lifecycle.WorkspaceResult, original error) (lifecycle.WorkspaceResult, error) {
	if result.Operation.State != operation.StateFailed || !result.Removed {
		return result.Clone(), original
	}
	var record state.OperationRecord
	err := service.store.View(context.WithoutCancel(ctx), func(reader state.Reader) error {
		var err error
		record, err = reader.GetOperation(result.Operation.ID)
		return err
	})
	if err != nil || record.RollbackCause == nil {
		return result.Clone(), errors.Join(original, state.ErrInvariantViolation, err)
	}
	return result.Clone(), errors.Join(original, &CreateFailure{OperationID: result.Operation.ID, Cause: record.RollbackCause.Clone()})
}

// Delete commits the lease-free deleting fence before touching source data;
// terminal replay never touches a newer same-ID Workspace or its data.
func (service *Service) Delete(ctx context.Context, request lifecycle.WorkspaceDeleteRequest) (lifecycle.WorkspaceResult, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	return service.delete(ctx, request)
}

// delete uses only lifecycle-issued authority and leaves failed cleanup active
// so a later retry can replay the same outside source deletion journal.
func (service *Service) delete(ctx context.Context, request lifecycle.WorkspaceDeleteRequest) (lifecycle.WorkspaceResult, error) {
	if err := service.requestBarrier(ctx, request.OperationID); err != nil {
		return lifecycle.WorkspaceResult{}, err
	}
	result, err := service.coordinator.BeginWorkspaceDelete(ctx, request)
	if err != nil || !result.Operation.State.Active() {
		return result, err
	}
	return service.remove(ctx, result, false)
}

// requestBarrier observes Ready sources before a new request can turn their
// missing data into deleting state. Historical terminal replay bypasses live
// discovery because its response must not inspect a newer same-ID incarnation.
func (service *Service) requestBarrier(ctx context.Context, id operation.OperationID) error {
	terminal := false
	err := service.store.View(ctx, func(reader state.Reader) error {
		record, err := reader.GetOperation(id)
		if errors.Is(err, state.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		terminal = !record.Operation.State.Active()
		return nil
	})
	if err != nil || terminal {
		return err
	}
	_, err = service.discover(ctx)
	return err
}

// remove requires a complete global discovery barrier and unchanged state while
// the exact backend inverse runs; confirmation is a separate durable transaction.
func (service *Service) remove(ctx context.Context, result lifecycle.WorkspaceResult, rollbackCreate bool) (lifecycle.WorkspaceResult, error) {
	if result.Workspace == nil || result.DeleteAuthority == nil {
		return result, state.ErrInvariantViolation
	}
	plan, err := service.discover(ctx)
	if err != nil {
		return result, err
	}
	var proof ownership.WorkspaceSourceAbsenceProof
	err = service.withSourceFence(ctx, plan, result, func(reader state.Reader, current state.WorkspaceRecord, op state.OperationRecord) error {
		if current.Workspace.Storage != nil {
			if service.quota == nil {
				return ErrUnknown
			}
			fence, err := quotaSourceFence(reader, current, op)
			if err != nil {
				return err
			}
			proof, err = service.quota.RemoveQuotaSource(ctx, fence, *result.DeleteAuthority)
			return err
		}
		var err error
		proof, err = service.sources.Remove(ctx, sourceRequest(*result.Workspace), result.Workspace.Source, *result.DeleteAuthority)
		return err
	})
	if err != nil {
		return result, err
	}
	var confirmed lifecycle.WorkspaceResult
	if rollbackCreate {
		confirmed, err = service.coordinator.ConfirmWorkspaceCreateRollback(ctx, lifecycle.WorkspaceConfirmCreateRollbackRequest{Fingerprint: result.Fingerprint, Proof: proof})
	} else {
		confirmed, err = service.coordinator.ConfirmWorkspaceDelete(ctx, lifecycle.WorkspaceConfirmDeleteRequest{Fingerprint: result.Fingerprint, Proof: proof})
	}
	if err != nil {
		// A failed or uncertain metadata commit cannot erase the last durable
		// deleting fence; retry must rediscover its exact outside journal.
		return result, err
	}
	return confirmed, nil
}

// Reconcile first verifies every source, then resumes only C1 operations that
// were already active in that plan. Each inverse repeats the barrier; it never
// creates cleanup authority for Ready resources or handles attachment effects.
func (service *Service) Reconcile(ctx context.Context) (SourceRecoveryReport, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	plan, err := service.discover(ctx)
	if err != nil {
		return SourceRecoveryReport{}, err
	}
	report := SourceRecoveryReport{Plan: plan}
	for _, op := range plan.ActiveOperations {
		var record *state.WorkspaceRecord
		for _, entry := range plan.Workspaces {
			if entry.Record.Workspace.ID == domain.WorkspaceID(op.Operation.Target.ID) {
				copy := entry.Record.Clone()
				record = &copy
				break
			}
		}
		if record == nil {
			return report, state.ErrInvariantViolation
		}
		var result lifecycle.WorkspaceResult
		if op.Operation.Type == operation.TypeCreate {
			result, err = service.create(ctx, lifecycle.WorkspaceCreateRequest{OperationID: op.Operation.ID, WorkspaceID: record.Workspace.ID, Spec: record.Workspace.Spec})
		} else {
			result, err = service.delete(ctx, lifecycle.WorkspaceDeleteRequest{OperationID: op.Operation.ID, WorkspaceID: record.Workspace.ID})
		}
		report.Results = append(report.Results, result.Clone())
		var failed *CreateFailure
		if err != nil && !(result.Removed && result.Operation.State == operation.StateFailed && errors.As(err, &failed)) {
			return report, err
		}
	}
	return report, nil
}
