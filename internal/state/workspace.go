package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// WorkspaceRecord owns persistent data independently of Container metadata and pins its original create binding.
type WorkspaceRecord struct {
	SchemaVersion SchemaVersion                       `json:"schema_version"`
	Revision      Revision                            `json:"revision"`
	Workspace     domain.Workspace                    `json:"workspace"`
	Owner         ownership.OwnerKey                  `json:"owner"`
	Fingerprint   operation.RequestFingerprint        `json:"fingerprint"`
	Source        *ownership.WorkspaceSourceAuthority `json:"source,omitempty"`
}

// Clone isolates optional source authority at every transaction and caller boundary.
func (record WorkspaceRecord) Clone() WorkspaceRecord {
	clone := record
	clone.Workspace = record.Workspace.Clone()
	if record.Source != nil {
		source := *record.Source
		clone.Source = &source
	}
	return clone
}

// Validate binds the resource to its exact create owner and permits a source only after independently verified preparation.
func (record WorkspaceRecord) Validate() error {
	if err := validateSchema(record.SchemaVersion); err != nil {
		return err
	}
	if err := record.Workspace.Validate(); err != nil {
		return err
	}
	if err := record.Owner.Validate(); err != nil {
		return err
	}
	if err := record.Fingerprint.Validate(); err != nil {
		return err
	}
	expected, err := operation.CanonicalRequestFingerprint(struct {
		WorkspaceID domain.WorkspaceID   `json:"workspace_id"`
		Spec        domain.WorkspaceSpec `json:"spec"`
	}{record.Workspace.ID, record.Workspace.Spec})
	if err != nil {
		return err
	}
	if expected != record.Fingerprint {
		return fmt.Errorf("workspace immutable spec fingerprint differs: %w", ErrInvalidRecord)
	}
	if record.Owner.Target != (operation.Target{Kind: operation.TargetWorkspace, ID: string(record.Workspace.ID)}) || record.Owner.Generation != record.Workspace.Generation {
		return fmt.Errorf("workspace owner differs: %w", ErrInvalidRecord)
	}
	if record.Workspace.Phase == domain.WorkspaceReady && record.Source == nil {
		return fmt.Errorf("ready workspace lacks source authority: %w", ErrInvalidRecord)
	}
	if record.Source != nil {
		if (record.Workspace.Storage != nil) != (record.Source.SchemaVersion == 2) {
			return fmt.Errorf("Workspace storage policy and source authority version differ: %w", ErrInvalidRecord)
		}
		if err := record.Source.Validate(); err != nil {
			return err
		}
		if record.Source.Owner != record.Owner || record.Source.WorkspaceID != record.Workspace.ID || record.Source.UID != record.Workspace.Spec.UID || record.Source.GID != record.Workspace.Spec.GID {
			return fmt.Errorf("workspace source binding differs: %w", ErrInvalidRecord)
		}
	}
	return nil
}

// WorkspaceLeaseState records exclusive attachment progress; all states except released continue to occupy the Workspace.
type WorkspaceLeaseState string

const (
	WorkspaceLeaseReserved       WorkspaceLeaseState = "reserved"
	WorkspaceLeaseAttached       WorkspaceLeaseState = "attached"
	WorkspaceLeaseReleasePending WorkspaceLeaseState = "release_pending"
	WorkspaceLeaseReleased       WorkspaceLeaseState = "released"
)

// WorkspaceAttachmentReleaseProof binds independent mount and pin absence observations to the immutable attachment; it never derives absence from a missing PID.
type WorkspaceAttachmentReleaseProof struct {
	OperationID       operation.OperationID `json:"operation_id"`
	BindingSHA256     string                `json:"binding_sha256"`
	MountAbsentSHA256 string                `json:"mount_absent_sha256,omitempty"`
	PinAbsentSHA256   string                `json:"pin_absent_sha256,omitempty"`
}

// WorkspaceAttachmentRecord is an immutable lease binding plus an append-only acquisition/release journal keyed by AttemptID.
type WorkspaceAttachmentRecord struct {
	SchemaVersion       SchemaVersion                      `json:"schema_version"`
	Revision            Revision                           `json:"revision"`
	WorkspaceID         domain.WorkspaceID                 `json:"workspace_id"`
	WorkspaceGeneration domain.Generation                  `json:"workspace_generation"`
	SandboxID           domain.SandboxID                   `json:"sandbox_id"`
	ContainerID         domain.ContainerID                 `json:"container_id"`
	AttemptID           domain.AttemptID                   `json:"attempt_id"`
	Owner               ownership.OwnerKey                 `json:"owner"`
	Fingerprint         operation.RequestFingerprint       `json:"fingerprint"`
	Source              ownership.WorkspaceSourceAuthority `json:"source"`
	Mode                domain.WorkspaceMode               `json:"mode"`
	Target              string                             `json:"target"`
	State               WorkspaceLeaseState                `json:"state"`
	EffectsStarted      bool                               `json:"effects_started"`
	Pin                 *ownership.Receipt                 `json:"pin,omitempty"`
	Mount               *ownership.Receipt                 `json:"mount,omitempty"`
	Release             *WorkspaceAttachmentReleaseProof   `json:"release,omitempty"`
	Kernel              *WorkspaceAttachmentKernelJournal  `json:"kernel,omitempty"`
}

// Clone prevents receipt attributes and release pointers from escaping the store lock by alias.
func (record WorkspaceAttachmentRecord) Clone() WorkspaceAttachmentRecord {
	clone := record
	clone.Kernel = record.Kernel.Clone()
	if record.Pin != nil {
		receipt := record.Pin.Clone()
		clone.Pin = &receipt
	}
	if record.Mount != nil {
		receipt := record.Mount.Clone()
		clone.Mount = &receipt
	}
	if record.Release != nil {
		proof := *record.Release
		clone.Release = &proof
	}
	return clone
}

// Binding returns the unique immutable lease projection shared with bundle and
// runtime configuration, without exposing acquisition or cleanup authority.
func (record WorkspaceAttachmentRecord) Binding() ownership.WorkspaceAttachmentBinding {
	return ownership.WorkspaceAttachmentBinding{WorkspaceID: record.WorkspaceID, WorkspaceGeneration: record.WorkspaceGeneration, SandboxID: record.SandboxID, ContainerID: record.ContainerID, AttemptID: record.AttemptID, Owner: record.Owner, Fingerprint: record.Fingerprint, Source: record.Source, Mode: record.Mode, Target: record.Target}
}

// BindingDigest delegates to the unchanged immutable projection so old lease
// hashes survive bundle/config versioning and all mutable journal transitions.
func (record WorkspaceAttachmentRecord) BindingDigest() (string, error) {
	return record.Binding().EvidenceDigest()
}

// Validate rejects incomplete scopes, false attached states, and release proofs that do not cover all potentially started effects.
func (record WorkspaceAttachmentRecord) Validate() error {
	if err := validateSchema(record.SchemaVersion); err != nil {
		return err
	}
	if err := record.Source.Validate(); err != nil {
		return err
	}
	if err := record.SandboxID.Validate(); err != nil {
		return err
	}
	if err := record.ContainerID.Validate(); err != nil {
		return err
	}
	if err := record.AttemptID.Validate(); err != nil {
		return err
	}
	if err := record.Owner.Validate(); err != nil {
		return err
	}
	if err := record.Fingerprint.Validate(); err != nil {
		return err
	}
	if err := (domain.WorkspaceAttachmentSpec{WorkspaceID: record.WorkspaceID, Mode: record.Mode}).Validate(); err != nil {
		return err
	}
	if record.WorkspaceID != record.Source.WorkspaceID || record.WorkspaceGeneration != record.Source.Owner.Generation || record.Target != domain.WorkspaceTarget || record.Owner.Target != (operation.Target{Kind: operation.TargetContainer, ID: string(record.ContainerID)}) || record.Owner.Generation != domain.InitialGeneration {
		return fmt.Errorf("workspace attachment scope differs: %w", ErrInvalidRecord)
	}
	if record.State != WorkspaceLeaseReserved && record.State != WorkspaceLeaseAttached && record.State != WorkspaceLeaseReleasePending && record.State != WorkspaceLeaseReleased {
		return fmt.Errorf("workspace lease state is invalid: %w", ErrInvalidRecord)
	}
	if (record.Pin != nil || record.Mount != nil) && !record.EffectsStarted {
		return fmt.Errorf("workspace receipts precede effect intent: %w", ErrInvalidRecord)
	}
	if record.Mount != nil && record.Pin == nil {
		return fmt.Errorf("workspace mount lacks namespace pin: %w", ErrInvalidRecord)
	}
	if record.State == WorkspaceLeaseAttached && record.Mount == nil {
		return fmt.Errorf("attached workspace lacks mount readback: %w", ErrInvalidRecord)
	}
	for kind, receipt := range map[ownership.Kind]*ownership.Receipt{ownership.KindWorkspaceNamespacePin: record.Pin, ownership.KindWorkspaceMount: record.Mount} {
		if receipt == nil {
			continue
		}
		if err := record.validateReceipt(*receipt, kind); err != nil {
			return err
		}
	}
	if record.State == WorkspaceLeaseReleased {
		if record.Release == nil {
			return fmt.Errorf("released workspace has no proof: %w", ErrInvalidRecord)
		}
		if err := record.Release.OperationID.Validate(); err != nil {
			return err
		}
		digest, err := record.BindingDigest()
		if err != nil {
			return err
		}
		if record.Release.BindingSHA256 != digest {
			return fmt.Errorf("workspace release binding differs: %w", ErrInvalidRecord)
		}
		if record.EffectsStarted && ((record.Kernel == nil && record.Pin == nil) || !validStateSHA256(record.Release.MountAbsentSHA256) || !validStateSHA256(record.Release.PinAbsentSHA256)) {
			return fmt.Errorf("workspace release lacks independently bound mount/pin absence: %w", ErrInvalidRecord)
		}
		if !record.EffectsStarted && (record.Release.MountAbsentSHA256 != "" || record.Release.PinAbsentSHA256 != "") {
			return fmt.Errorf("unused reservation must not invent host effects: %w", ErrInvalidRecord)
		}
	} else if record.Release != nil {
		return fmt.Errorf("workspace release proof precedes released state: %w", ErrInvalidRecord)
	}
	return validateWorkspaceKernel(record)
}

// validateReceipt binds a backend readback to its fixed role and exact lease, without interpreting provider-private path or namespace attributes.
func (record WorkspaceAttachmentRecord) validateReceipt(receipt ownership.Receipt, kind ownership.Kind) error {
	if err := receipt.Validate(); err != nil {
		return err
	}
	digest, err := record.BindingDigest()
	if err != nil {
		return err
	}
	if receipt.Owner != record.Owner || receipt.Provider != ownership.ProviderLinux || receipt.Kind != kind || receipt.Adopted || receipt.Attributes["workspace_binding_sha256"] != digest || receipt.Attributes["attempt_id"] != string(record.AttemptID) || receipt.Attributes["workspace_id"] != string(record.WorkspaceID) || receipt.Attributes["workspace_generation"] != strconv.FormatUint(uint64(record.WorkspaceGeneration), 10) || receipt.Attributes["target"] != record.Target || receipt.Attributes["mode"] != string(record.Mode) {
		return fmt.Errorf("workspace receipt differs from lease: %w", ErrInvalidRecord)
	}
	return nil
}

// GetWorkspace returns one deeply independent persistent data record.
func (view *memoryView) GetWorkspace(id domain.WorkspaceID) (WorkspaceRecord, error) {
	if err := view.ensureOpen(); err != nil {
		return WorkspaceRecord{}, err
	}
	record, ok := view.data.workspaces[id]
	if !ok {
		return WorkspaceRecord{}, ErrNotFound
	}
	return record.Clone(), nil
}

// ListWorkspaces returns all Workspaces, or one Sandbox's records, in deterministic ID order.
func (view *memoryView) ListWorkspaces(sandboxID domain.SandboxID) ([]WorkspaceRecord, error) {
	if err := view.ensureOpen(); err != nil {
		return nil, err
	}
	records := make([]WorkspaceRecord, 0)
	for _, record := range view.data.workspaces {
		if sandboxID == "" || record.Workspace.Spec.SandboxID == sandboxID {
			records = append(records, record.Clone())
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Workspace.ID < records[j].Workspace.ID })
	return records, nil
}

// GetWorkspaceAttachment returns the exact Attempt reservation including retained release proof.
func (view *memoryView) GetWorkspaceAttachment(id domain.AttemptID) (WorkspaceAttachmentRecord, error) {
	if err := view.ensureOpen(); err != nil {
		return WorkspaceAttachmentRecord{}, err
	}
	record, ok := view.data.workspaceAttachments[id]
	if !ok {
		return WorkspaceAttachmentRecord{}, ErrNotFound
	}
	return record.Clone(), nil
}

// ListWorkspaceAttachments returns every active and released journal in stable Attempt identity order.
func (view *memoryView) ListWorkspaceAttachments() ([]WorkspaceAttachmentRecord, error) {
	if err := view.ensureOpen(); err != nil {
		return nil, err
	}
	records := make([]WorkspaceAttachmentRecord, 0, len(view.data.workspaceAttachments))
	for _, record := range view.data.workspaceAttachments {
		records = append(records, record.Clone())
	}
	sort.Slice(records, func(i, j int) bool { return records[i].AttemptID < records[j].AttemptID })
	return records, nil
}

// PutWorkspace creates or CAS-advances immutable data intent; source authority can only be acquired once.
func (view *memoryView) PutWorkspace(record WorkspaceRecord, expected Revision) (WorkspaceRecord, error) {
	if err := view.ensureWritable(); err != nil {
		return WorkspaceRecord{}, err
	}
	if err := record.Validate(); err != nil {
		return WorkspaceRecord{}, err
	}
	current, exists := view.data.workspaces[record.Workspace.ID]
	next, err := nextRevision(expected, current.Revision, exists)
	if err != nil {
		return WorkspaceRecord{}, err
	}
	if exists {
		if current.Owner != record.Owner || current.Fingerprint != record.Fingerprint || current.Workspace.ID != record.Workspace.ID || current.Workspace.Spec != record.Workspace.Spec || current.Workspace.Generation != record.Workspace.Generation || !reflect.DeepEqual(current.Workspace.Storage, record.Workspace.Storage) || (current.Source != nil && !reflect.DeepEqual(current.Source, record.Source)) {
			return WorkspaceRecord{}, fmt.Errorf("workspace identity/source changed: %w", ErrInvalidRecord)
		}
		old, new := current.Workspace.Phase, record.Workspace.Phase
		if old != new && !(old == domain.WorkspaceCreating && (new == domain.WorkspaceReady || new == domain.WorkspaceDeleting)) && !(old == domain.WorkspaceReady && new == domain.WorkspaceDeleting) {
			return WorkspaceRecord{}, fmt.Errorf("workspace phase moved backwards: %w", ErrInvalidRecord)
		}
	} else if record.Workspace.Phase != domain.WorkspaceCreating || record.Source != nil {
		return WorkspaceRecord{}, fmt.Errorf("workspace must begin with source-free creating intent: %w", ErrInvalidRecord)
	}
	record = record.Clone()
	record.Revision = next
	view.data.workspaces[record.Workspace.ID] = record
	return record.Clone(), nil
}

// PutWorkspaceAttachment CAS-appends acquisition facts and one terminal release proof; partial and unknown state never lose the reservation.
func (view *memoryView) PutWorkspaceAttachment(record WorkspaceAttachmentRecord, expected Revision) (WorkspaceAttachmentRecord, error) {
	return view.putWorkspaceAttachment(record, expected, false)
}

// ObserveWorkspaceAttachment appends only read-only rediscovery of previously authorized receipts during cleanup; it cannot authorize any new kernel operation.
func (view *memoryView) ObserveWorkspaceAttachment(record WorkspaceAttachmentRecord, expected Revision) (WorkspaceAttachmentRecord, error) {
	return view.putWorkspaceAttachment(record, expected, true)
}

// putWorkspaceAttachment shares CAS and whole-journal fences while keeping normal acquisition distinct from explicit cleanup rediscovery.
func (view *memoryView) putWorkspaceAttachment(record WorkspaceAttachmentRecord, expected Revision, observationOnly bool) (WorkspaceAttachmentRecord, error) {
	if err := view.ensureWritable(); err != nil {
		return WorkspaceAttachmentRecord{}, err
	}
	if err := record.Validate(); err != nil {
		return WorkspaceAttachmentRecord{}, err
	}
	current, exists := view.data.workspaceAttachments[record.AttemptID]
	if observationOnly && !exists {
		return WorkspaceAttachmentRecord{}, errors.New("workspace rediscovery requires an existing cleanup journal")
	}
	next, err := nextRevision(expected, current.Revision, exists)
	if err != nil {
		return WorkspaceAttachmentRecord{}, err
	}
	if exists {
		if err := validateWorkspaceKernelAdvance(current, record, observationOnly); err != nil {
			return WorkspaceAttachmentRecord{}, err
		}
		oldDigest, _ := current.BindingDigest()
		newDigest, _ := record.BindingDigest()
		if oldDigest != newDigest || (current.EffectsStarted && !record.EffectsStarted) || (current.Pin != nil && !reflect.DeepEqual(current.Pin, record.Pin)) || (current.Mount != nil && !reflect.DeepEqual(current.Mount, record.Mount)) || (current.Release != nil && !reflect.DeepEqual(current.Release, record.Release)) {
			return WorkspaceAttachmentRecord{}, fmt.Errorf("workspace lease authority changed: %w", ErrInvalidRecord)
		}
		old, new := current.State, record.State
		if old != new && !(old == WorkspaceLeaseReserved && (new == WorkspaceLeaseAttached || new == WorkspaceLeaseReleasePending)) && !(old == WorkspaceLeaseAttached && new == WorkspaceLeaseReleasePending) && !(old == WorkspaceLeaseReleasePending && new == WorkspaceLeaseReleased) {
			return WorkspaceAttachmentRecord{}, fmt.Errorf("workspace lease phase moved backwards or skipped release intent: %w", ErrInvalidRecord)
		}
		if current.State == WorkspaceLeaseReleased && !reflect.DeepEqual(current, record) {
			return WorkspaceAttachmentRecord{}, fmt.Errorf("released workspace journal is immutable: %w", ErrInvalidRecord)
		}
	} else if record.State != WorkspaceLeaseReserved || record.EffectsStarted || record.Pin != nil || record.Mount != nil || record.Release != nil {
		return WorkspaceAttachmentRecord{}, fmt.Errorf("new workspace lease must be unused reservation: %w", ErrInvalidRecord)
	}
	if record.State == WorkspaceLeaseReleasePending || record.State == WorkspaceLeaseReleased {
		op, err := view.ActiveOperation(record.Owner.Target)
		if err != nil {
			return WorkspaceAttachmentRecord{}, err
		}
		if op.Operation.Type != operation.TypeDelete && !(op.Operation.Type == operation.TypeCreate && op.Operation.ID == record.Owner.OperationID && op.Operation.Stage == operation.StageRollback && op.RollbackCause != nil) {
			return WorkspaceAttachmentRecord{}, fmt.Errorf("workspace cleanup requires exact active operation: %w", ErrInvalidRecord)
		}
		if record.Release != nil && record.Release.OperationID != op.Operation.ID {
			return WorkspaceAttachmentRecord{}, fmt.Errorf("workspace release operation differs: %w", ErrInvalidRecord)
		}
	}
	if record.State == WorkspaceLeaseReserved || record.State == WorkspaceLeaseAttached {
		op, ok := view.data.operations[record.Owner.OperationID]
		if !ok || op.Operation.Type != operation.TypeCreate || !op.Operation.State.Active() || op.Operation.Stage == operation.StageRollback || op.RollbackCause != nil {
			return WorkspaceAttachmentRecord{}, fmt.Errorf("attachment mutation requires active original create: %w", ErrInvalidRecord)
		}
	}
	if record.Kernel != nil {
		create, err := view.GetOperation(record.Owner.OperationID)
		if err != nil {
			return WorkspaceAttachmentRecord{}, err
		}
		var cleanup *OperationRecord
		if record.Kernel.CleanupIntent != nil {
			op, err := view.ActiveOperation(record.Owner.Target)
			if err != nil {
				return WorkspaceAttachmentRecord{}, err
			}
			cleanup = &op
		}
		if err := validateWorkspaceKernelOperation(record, create, cleanup); err != nil {
			return WorkspaceAttachmentRecord{}, err
		}
	}
	record = record.Clone()
	record.Revision = next
	view.data.workspaceAttachments[record.AttemptID] = record
	return record.Clone(), nil
}

// DeleteWorkspace removes metadata only inside an exact active delete transaction after its caller supplied independently verified source absence.
func (view *memoryView) DeleteWorkspace(id domain.WorkspaceID, expected Revision, proof ownership.WorkspaceSourceAbsenceProof) error {
	if err := view.ensureWritable(); err != nil {
		return err
	}
	record, ok := view.data.workspaces[id]
	if !ok {
		return ErrNotFound
	}
	if expected == 0 || expected != record.Revision {
		return ErrRevisionConflict
	}
	if record.Workspace.Phase != domain.WorkspaceDeleting {
		return fmt.Errorf("workspace deletion intent is missing: %w", ErrInvalidRecord)
	}
	if err := proof.Validate(); err != nil {
		return err
	}
	authority, err := WorkspaceDeletionAuthority(record, proof.Authority.DeleteOperationID)
	if err != nil {
		return err
	}
	if authority != proof.Authority {
		return fmt.Errorf("workspace deletion proof differs from current authority: %w", ErrInvalidRecord)
	}
	op, ok := view.data.operations[authority.DeleteOperationID]
	if !ok || !op.Operation.State.Active() || (op.Operation.Type != operation.TypeDelete && !(op.Operation.Type == operation.TypeCreate && op.Operation.ID == record.Owner.OperationID && op.Operation.Stage == operation.StageRollback)) || op.Operation.Target != record.Owner.Target {
		return fmt.Errorf("workspace delete operation is missing: %w", ErrInvalidRecord)
	}
	active, err := view.ActiveOperation(record.Owner.Target)
	if err != nil || active.Operation.ID != op.Operation.ID {
		return fmt.Errorf("workspace removal is not the exact active operation: %w", ErrInvalidRecord)
	}
	for _, lease := range view.data.workspaceAttachments {
		if lease.WorkspaceID == id && lease.Source.Owner == record.Owner && lease.State != WorkspaceLeaseReleased {
			return fmt.Errorf("workspace still has an occupied lease: %w", ErrInvalidRecord)
		}
	}
	delete(view.data.workspaces, id)
	return nil
}

// validateWorkspaceGraph closes single-Workspace/single-lease cardinality and original-create binding at every atomic commit and file reopen.
func (data memoryData) validateWorkspaceGraph() error {
	if data.workspaces == nil || data.workspaceAttachments == nil {
		return fmt.Errorf("workspace collections are missing: %w", ErrInvariantViolation)
	}
	bySandbox := make(map[domain.SandboxID]domain.WorkspaceID)
	for id, record := range data.workspaces {
		if err := record.Validate(); err != nil {
			return err
		}
		parent, ok := data.sandboxes[record.Workspace.Spec.SandboxID]
		if !ok {
			return fmt.Errorf("workspace has no owning Sandbox: %w", ErrInvariantViolation)
		}
		expectedLimits, err := domain.ResolveResourceLimits(parent.Sandbox.Spec.Resources)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(expectedLimits.WorkspaceStorage, record.Workspace.Storage) {
			return fmt.Errorf("Workspace quota differs from original Sandbox: %w", ErrInvariantViolation)
		}
		if previous, ok := bySandbox[record.Workspace.Spec.SandboxID]; ok && previous != id {
			return fmt.Errorf("Sandbox has multiple Workspaces: %w", ErrInvariantViolation)
		}
		bySandbox[record.Workspace.Spec.SandboxID] = id
		if record.Workspace.Phase == domain.WorkspaceDeleting {
			found := false
			for _, active := range data.operations {
				if active.Operation.Target == record.Owner.Target && active.Operation.State.Active() {
					if active.Operation.Type == operation.TypeDelete || (active.Operation.Type == operation.TypeCreate && active.Operation.ID == record.Owner.OperationID && active.Operation.Stage == operation.StageRollback && active.RollbackCause != nil) {
						found = true
					}
				}
			}
			if !found {
				return fmt.Errorf("deleting workspace has no active exact removal authority: %w", ErrInvariantViolation)
			}
		}
		create, ok := data.operations[record.Owner.OperationID]
		if ok {
			if record.Workspace.Phase == domain.WorkspaceCreating && (!create.Operation.State.Active() || record.Source != nil) {
				return fmt.Errorf("creating workspace has invalid original operation/source: %w", ErrInvariantViolation)
			}
			if record.Workspace.Phase == domain.WorkspaceReady && (create.Operation.State != operation.StateSucceeded || create.Operation.Result != operation.ResultSucceeded) {
				return fmt.Errorf("ready workspace has no successful original create: %w", ErrInvariantViolation)
			}
			if record.Source != nil && create.Operation.State == operation.StateSucceeded {
				var response struct {
					Workspace *WorkspaceRecord `json:"workspace"`
				}
				if err := json.Unmarshal(create.Operation.Response, &response); err != nil || response.Workspace == nil || response.Workspace.Source == nil || *response.Workspace.Source != *record.Source || response.Workspace.Owner != record.Owner || response.Workspace.Workspace.Spec != record.Workspace.Spec || !reflect.DeepEqual(response.Workspace.Workspace.Storage, record.Workspace.Storage) || response.Workspace.Fingerprint != record.Fingerprint {
					return fmt.Errorf("workspace source differs from original terminal create: %w", ErrInvariantViolation)
				}
			}
			if create.Operation.Type != operation.TypeCreate || create.Operation.Target != record.Owner.Target || create.Operation.Fingerprint != record.Fingerprint {
				return fmt.Errorf("workspace create binding differs: %w", ErrInvariantViolation)
			}
		} else {
			retired, found := data.retiredOperationFor(record.Owner.OperationID)
			if !found || retired.Type != operation.TypeCreate || retired.Target != record.Owner.Target || retired.Fingerprint != record.Fingerprint {
				return fmt.Errorf("workspace original create authority is missing: %w", ErrInvariantViolation)
			}
		}
	}
	for _, op := range data.operations {
		if op.HostProfile != HostProfileWorkspaceC1 || !op.Operation.State.Active() {
			continue
		}
		record, ok := data.workspaces[domain.WorkspaceID(op.Operation.Target.ID)]
		if !ok {
			return fmt.Errorf("active workspace operation has no resource: %w", ErrInvariantViolation)
		}
		if op.Operation.Type == operation.TypeCreate {
			phase := domain.WorkspaceCreating
			if op.Operation.Stage == operation.StageRollback {
				phase = domain.WorkspaceDeleting
			}
			if record.Owner.OperationID != op.Operation.ID || record.Fingerprint != op.Operation.Fingerprint || record.Workspace.Phase != phase {
				return fmt.Errorf("active workspace create differs from current incarnation: %w", ErrInvariantViolation)
			}
		} else if record.Workspace.Phase != domain.WorkspaceDeleting {
			return fmt.Errorf("active workspace delete lacks deleting resource: %w", ErrInvariantViolation)
		}
	}
	occupied := make(map[domain.WorkspaceID]domain.AttemptID)
	for id, lease := range data.workspaceAttachments {
		if err := lease.Validate(); err != nil {
			return err
		}
		if lease.Kernel != nil {
			create, ok := data.operations[lease.Owner.OperationID]
			if !ok && lease.State != WorkspaceLeaseReleased {
				return errors.New("workspace kernel original create is unavailable")
			}
			if lease.Kernel.CleanupIntent != nil && lease.Kernel.CleanupIntent.StartRevision >= uint64(lease.Revision) {
				return errors.New("workspace cleanup fence does not precede its checkpoint")
			}
			var cleanup *OperationRecord
			if lease.Kernel.CleanupIntent != nil {
				if op, ok := data.operations[lease.Kernel.CleanupIntent.OperationID]; ok {
					cleanup = &op
				}
			}
			if ok {
				if err := validateWorkspaceKernelOperation(lease, create, cleanup); err != nil {
					return err
				}
			}
		}
		if lease.Release != nil {
			op, ok := data.operations[lease.Release.OperationID]
			if ok {
				if op.Operation.Target != lease.Owner.Target || (op.Operation.Type != operation.TypeDelete && !(op.Operation.Type == operation.TypeCreate && op.Operation.ID == lease.Owner.OperationID)) {
					return fmt.Errorf("lease release operation differs: %w", ErrInvariantViolation)
				}
			} else {
				retired, found := data.retiredOperationFor(lease.Release.OperationID)
				if !found || retired.Target != lease.Owner.Target || (retired.Type != operation.TypeDelete && !(retired.Type == operation.TypeCreate && lease.Release.OperationID == lease.Owner.OperationID)) {
					return fmt.Errorf("lease release authority missing: %w", ErrInvariantViolation)
				}
			}
		}
		if id != lease.AttemptID {
			return ErrInvariantViolation
		}
		if lease.State != WorkspaceLeaseReleased {
			workspace, ok := data.workspaces[lease.WorkspaceID]
			if !ok || workspace.Workspace.Phase != domain.WorkspaceReady || workspace.Owner != lease.Source.Owner || workspace.Source == nil || *workspace.Source != lease.Source || workspace.Workspace.Spec.SandboxID != lease.SandboxID {
				return fmt.Errorf("occupied lease has missing or changed workspace: %w", ErrInvariantViolation)
			}
			if other, ok := occupied[lease.WorkspaceID]; ok && other != id {
				return fmt.Errorf("Workspace has more than one exclusive lease: %w", ErrInvariantViolation)
			}
			occupied[lease.WorkspaceID] = id
		}
		pair, ok := data.containerAttempts[lease.ContainerID]
		if ok && pair.ContainerAttempt.Attempt.ID == id {
			spec := pair.ContainerAttempt.Container.Spec
			binding := pair.CreateBinding
			phase := pair.ContainerAttempt.Attempt.Phase
			if (phase == domain.AttemptCreated || phase == domain.AttemptRunning) && lease.State != WorkspaceLeaseAttached {
				return fmt.Errorf("created or running Attempt lacks attached workspace: %w", ErrInvariantViolation)
			}
			if pair.FailedCreateRollbackProof != nil && lease.State != WorkspaceLeaseReleased {
				return fmt.Errorf("completed failed create still owns Workspace effects: %w", ErrInvariantViolation)
			}
			if spec.Workspace == nil || spec.Workspace.WorkspaceID != lease.WorkspaceID || spec.Workspace.Mode != lease.Mode || pair.ContainerAttempt.Container.SandboxID != lease.SandboxID || binding == nil || binding.CreateOperationID != lease.Owner.OperationID || binding.RequestFingerprint != lease.Fingerprint || spec.Process.Security == nil || spec.Process.Security.UID != lease.Source.UID || spec.Process.Security.GID != lease.Source.GID {
				return fmt.Errorf("workspace lease differs from original Container create: %w", ErrInvariantViolation)
			}
		} else if lease.State != WorkspaceLeaseReleased {
			return fmt.Errorf("occupied lease has no exact Attempt: %w", ErrInvariantViolation)
		}
	}
	for _, pair := range data.containerAttempts {
		if pair.ContainerAttempt.Container.Spec.Workspace != nil {
			if _, ok := data.workspaceAttachments[pair.ContainerAttempt.Attempt.ID]; !ok {
				return fmt.Errorf("Workspace input has no durable reservation: %w", ErrInvariantViolation)
			}
		}
	}
	return nil
}

// RequireWorkspaceReleased prevents aggregate deletion or rollback completion from erasing an occupied or missing attachment journal.
func RequireWorkspaceReleased(reader Reader, pair domain.ContainerAttempt) error {
	if pair.Container.Spec.Workspace == nil {
		return nil
	}
	lease, err := reader.GetWorkspaceAttachment(pair.Attempt.ID)
	if err != nil {
		return err
	}
	if lease.State != WorkspaceLeaseReleased {
		return fmt.Errorf("workspace lease has not been durably released: %w", ErrInvalidRecord)
	}
	return nil
}

// RequireWorkspaceAttached prevents Created publication until the independently journaled attachment has exact mount evidence.
func RequireWorkspaceAttached(reader Reader, pair domain.ContainerAttempt) error {
	if pair.Container.Spec.Workspace == nil {
		return nil
	}
	lease, err := reader.GetWorkspaceAttachment(pair.Attempt.ID)
	if err != nil {
		return err
	}
	if lease.State != WorkspaceLeaseAttached {
		return errors.New("workspace attachment is not verified attached")
	}
	return nil
}

// WorkspaceDeletionAuthority derives the backend fence only from a durable deleting record whose lease exclusion is enforced by the whole-store graph.
func WorkspaceDeletionAuthority(record WorkspaceRecord, deleteID operation.OperationID) (ownership.WorkspaceDeleteAuthority, error) {
	if err := record.Validate(); err != nil {
		return ownership.WorkspaceDeleteAuthority{}, err
	}
	if record.Workspace.Phase != domain.WorkspaceDeleting {
		return ownership.WorkspaceDeleteAuthority{}, ErrInvalidRecord
	}
	authority := ownership.WorkspaceDeleteAuthority{WorkspaceID: record.Workspace.ID, Owner: record.Owner, DeleteOperationID: deleteID, StateRevision: uint64(record.Revision)}
	if record.Source != nil {
		digest, err := record.Source.EvidenceDigest()
		if err != nil {
			return ownership.WorkspaceDeleteAuthority{}, err
		}
		authority.SourceSHA256 = digest
	}
	return authority, authority.Validate()
}
