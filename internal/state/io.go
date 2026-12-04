package state

import (
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// cloneIOIntent keeps nil historical records byte-compatible and isolates source slices.
func cloneIOIntent(intent *ownership.IOIntent) *ownership.IOIntent {
	if intent == nil {
		return nil
	}
	clone := intent.Clone()
	return &clone
}

// validateIOIntentAdvance permits one pre-effect append and refuses replacement or removal.
func validateIOIntentAdvance(current, next *ownership.IOIntent) error {
	if current != nil && !reflect.DeepEqual(current, next) {
		return fmt.Errorf("immutable I/O intent changed or removed: %w", ErrInvalidRecord)
	}
	return nil
}

// validateContainerIOIntent binds durable evidence to its original pair and copied policy.
// A stopped failed create may retain no intent; Created and Running require admission.
func validateContainerIOIntent(record ContainerAttemptRecord) error {
	pair := record.ContainerAttempt
	intent := record.IOIntent
	if intent == nil {
		if pair.Container.Spec.Limits.IO != nil && (pair.Attempt.Phase == domain.AttemptCreated || pair.Attempt.Phase == domain.AttemptRunning) {
			return fmt.Errorf("created I/O Attempt lacks pre-effect intent: %w", ErrInvalidRecord)
		}
		return nil
	}
	if err := intent.Validate(); err != nil {
		return fmt.Errorf("I/O intent: %w: %v", ErrInvalidRecord, err)
	}
	if intent.Actor != nil && record.ExecutorBinding == nil {
		return fmt.Errorf("actor I/O lacks Executor binding: %w", ErrInvalidRecord)
	}
	if intent.Actor != nil && (pair.Container.Spec.Workspace != nil) != (intent.WorkspaceBindingSHA256 != "") {
		return fmt.Errorf("actor I/O differs from requested Workspace: %w", ErrInvalidRecord)
	}
	if record.CreateBinding == nil || intent.Owner.OperationID != record.CreateBinding.CreateOperationID || intent.Owner.Target != (operation.Target{Kind: operation.TargetContainer, ID: string(pair.Container.ID)}) || intent.Owner.Generation != domain.InitialGeneration || intent.AttemptID != pair.Attempt.ID || intent.SandboxID != pair.Attempt.SandboxID || pair.Container.Spec.Limits.IO == nil || *pair.Container.Spec.Limits.IO != intent.Policy {
		return fmt.Errorf("I/O intent differs from original Container create: %w", ErrInvalidRecord)
	}
	return nil
}

// validateOperationIOIntent admits pre-effect evidence only at the original create
// attachment checkpoint, after the complete selected image profile and original OOM baseline.
func validateOperationIOIntent(record OperationRecord) error {
	intent := record.IOIntent
	if intent == nil {
		for _, receipt := range record.Receipts {
			if receipt.Kind == ownership.KindIOAdmission {
				return fmt.Errorf("I/O admission lacks original intent: %w", ErrInvalidRecord)
			}
		}
		if record.Operation.Stage == operation.StageAdmitIO {
			return fmt.Errorf("I/O stage lacks original intent: %w", ErrInvalidRecord)
		}
		return nil
	}
	if err := intent.Validate(); err != nil {
		return fmt.Errorf("I/O intent: %w: %v", ErrInvalidRecord, err)
	}
	op := record.Operation
	if record.HostProfile != HostProfileLinuxM2 || op.Type != operation.TypeCreate || op.Target.Kind != operation.TargetContainer || intent.Owner.OperationID != op.ID || !intent.Owner.Target.Equal(op.Target) || record.OOMBaseline == nil || record.OOMBaseline.Owner != intent.Owner || operationStageRank(op.Stage) < operationStageRank(operation.StageAttachCgroup) {
		return fmt.Errorf("I/O intent lacks original Linux create attachment: %w", ErrInvalidRecord)
	}
	wanted := map[ownership.Kind]string{ownership.KindInitProcess: intent.InitReceiptSHA256, ownership.KindAttemptCgroup: intent.CgroupReceiptSHA256, ownership.KindRootfsMount: intent.RootfsReceiptSHA256}
	for _, receipt := range record.Receipts {
		if digest, ok := wanted[receipt.Kind]; ok {
			originalDigest, err := ownership.OriginalReceiptDigest(receipt)
			if err != nil || receipt.Owner != intent.Owner || originalDigest != digest {
				return fmt.Errorf("I/O intent receipt differs: %w", ErrInvalidRecord)
			}
			if receipt.Kind == ownership.KindAttemptCgroup && record.OOMBaseline.CgroupEvidenceSHA256 != receipt.EvidenceSHA256 {
				return fmt.Errorf("I/O baseline differs from cgroup original: %w", ErrInvalidRecord)
			}
			delete(wanted, receipt.Kind)
		}
	}
	if intent.Actor != nil {
		if record.ExecutorBinding == nil || !ownership.IsExecutorReceiptJournal(record.Receipts) {
			return fmt.Errorf("actor I/O lacks original Executor create: %w", ErrInvalidRecord)
		}
		for _, r := range record.Receipts {
			var digest string
			switch r.Kind {
			case ownership.KindMountNamespacePin:
				digest = intent.Actor.PinSHA256
			case ownership.KindBundle:
				lease, present := r.Attributes["workspace_binding_sha256"]
				if present != (intent.WorkspaceBindingSHA256 != "") || lease != intent.WorkspaceBindingSHA256 {
					return fmt.Errorf("actor I/O differs from original Bundle Workspace: %w", ErrInvalidRecord)
				}
				digest = intent.Actor.BundleSHA256
			case ownership.KindOverlayMount:
				digest = intent.Actor.OverlaySHA256
			case ownership.KindSnapshot:
				digest = intent.Actor.SnapshotSHA256
			case ownership.KindRootfsMount:
				if r.Attributes["rootfs_evidence_sha256"] != intent.RootfsPreparationSHA256 {
					return fmt.Errorf("actor I/O differs from original PID1 rootfs evidence: %w", ErrInvalidRecord)
				}
			case ownership.KindInitProcess, ownership.KindMountNamespace:
			default:
				continue
			}
			if digest != "" {
				actual, e := ownership.OriginalReceiptDigest(r)
				if e != nil || actual != digest {
					return fmt.Errorf("actor I/O differs from original %s: %w", r.Kind, ErrInvalidRecord)
				}
			}
			if r.Kind != ownership.KindBundle && (r.Attributes["actor_incarnation"] != intent.Actor.Incarnation || r.Attributes["actor_birth_sha256"] != intent.Actor.BirthSHA256) {
				return fmt.Errorf("actor I/O differs from birth: %w", ErrInvalidRecord)
			}
		}
	}
	prefix, prefixErr := managedImagePrefixLength(record.ExecutorBinding, record.Receipts)
	if len(wanted) != 0 || prefixErr != nil {
		return fmt.Errorf("I/O intent lacks complete managed image prefix: %w", ErrInvalidRecord)
	}
	var admission *ownership.Receipt
	for i := range record.Receipts {
		if record.Receipts[i].Kind == ownership.KindIOAdmission {
			admission = &record.Receipts[i]
		}
	}
	if admission != nil {
		if err := validateIOAdmission(*intent, *admission); err != nil {
			return err
		}
	}
	if (op.Stage == operation.StageAdmitIO || op.State == operation.StateSucceeded) && (admission == nil || len(record.Receipts) != prefix+1) {
		return fmt.Errorf("I/O create lacks final admission receipt: %w", ErrInvalidRecord)
	}
	return nil
}

// validateIOAdmission joins only the final digest receipt to immutable private evidence.
func validateIOAdmission(intent ownership.IOIntent, receipt ownership.Receipt) error {
	if err := provider.ValidateIOAdmissionReceipt(receipt, intent); err != nil {
		return fmt.Errorf("I/O admission differs from original intent: %w: %v", ErrInvalidRecord, err)
	}
	return nil
}

// validateIOIntentGraph prevents torn pair/operation journals while preserving
// terminal evidence after deletion and previously validated retention compaction;
// each bound image profile locates its own final admission slot.
func (d memoryData) validateIOIntentGraph() error {
	for id, pair := range d.containerAttempts {
		if pair.CreateBinding == nil {
			continue
		}
		create, exists := d.operations[pair.CreateBinding.CreateOperationID]
		if exists && !reflect.DeepEqual(pair.IOIntent, create.IOIntent) {
			return fmt.Errorf("container %q I/O journals differ: %w", id, ErrInvariantViolation)
		}
		if intent := pair.IOIntent; intent != nil && intent.Actor != nil && intent.WorkspaceBindingSHA256 != "" {
			lease, exists := d.workspaceAttachments[intent.AttemptID]
			binding := lease.Binding()
			if !exists || intent.ValidateActorWorkspaceBinding(&binding) != nil {
				return fmt.Errorf("container %q I/O lost its original quota Workspace lease: %w", id, ErrInvariantViolation)
			}
		}
		if pair.IOIntent != nil && (pair.ContainerAttempt.Attempt.Phase == domain.AttemptCreated || pair.ContainerAttempt.Attempt.Phase == domain.AttemptRunning) {
			prefix, err := managedImagePrefixLength(pair.ExecutorBinding, pair.HostResources)
			if err != nil || len(pair.HostResources) != prefix+1 {
				return fmt.Errorf("container %q lacks I/O admission inventory: %w", id, ErrInvariantViolation)
			}
			if err := validateIOAdmission(*pair.IOIntent, pair.HostResources[prefix]); err != nil {
				return err
			}
		}
	}
	for _, record := range d.operations {
		if record.IOIntent == nil {
			continue
		}
		pair, exists := d.containerAttempts[domain.ContainerID(record.Operation.Target.ID)]
		if exists {
			if !reflect.DeepEqual(record.IOIntent, pair.IOIntent) {
				return fmt.Errorf("operation I/O intent differs from pair: %w", ErrInvariantViolation)
			}
		} else if record.Operation.State.Active() {
			return fmt.Errorf("active I/O create lacks pair: %w", ErrInvariantViolation)
		}
	}
	return nil
}

// RequireIOAdmitted gates Created and Start on the complete original admission
// journal for its selected image profile. It validates durable facts only;
// providers must separately recheck live FDs.
func RequireIOAdmitted(record ContainerAttemptRecord, create OperationRecord) error {
	if record.ContainerAttempt.Container.Spec.Limits.IO == nil {
		return nil
	}
	prefix, err := managedImagePrefixLength(create.ExecutorBinding, create.Receipts)
	if err != nil || record.IOIntent == nil || !reflect.DeepEqual(record.IOIntent, create.IOIntent) || len(create.Receipts) != prefix+1 {
		return fmt.Errorf("I/O admission is incomplete: %w", ErrInvalidRecord)
	}
	if err := validateContainerIOIntent(record); err != nil {
		return err
	}
	if err := validateOperationIOIntent(create); err != nil {
		return err
	}
	return validateIOAdmission(*record.IOIntent, create.Receipts[prefix])
}
