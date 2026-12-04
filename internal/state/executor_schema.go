package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"

	"mydocker/internal/operation"
)

// preExecutorPayload preserves the exact ordered FileStore v11-v16 checksum
// fields, excluding the new permanent reservation collection.
func preExecutorPayload(payload filePayload) any {
	return struct {
		Sandboxes                     []SandboxRecord             `json:"sandboxes"`
		ContainerAttempts             []ContainerAttemptRecord    `json:"container_attempts"`
		Images                        []ImageRecord               `json:"images"`
		NetworkAllocations            []NetworkAllocationRecord   `json:"network_allocations"`
		Workspaces                    []WorkspaceRecord           `json:"workspaces"`
		WorkspaceAttachments          []WorkspaceAttachmentRecord `json:"workspace_attachments"`
		Operations                    []OperationRecord           `json:"operations"`
		Events                        []operation.Event           `json:"events"`
		LastEventSequence             EventSequence               `json:"last_event_sequence"`
		FirstEventSequence            EventSequence               `json:"first_event_sequence,omitempty"`
		TerminalOperationSequences    []terminalOperationSequence `json:"terminal_operation_sequences,omitempty"`
		LastTerminalOperationSequence uint64                      `json:"last_terminal_operation_sequence,omitempty"`
		RetiredOperations             []retiredOperation          `json:"retired_operations,omitempty"`
	}{payload.Sandboxes, payload.ContainerAttempts, payload.Images, payload.NetworkAllocations, payload.Workspaces, payload.WorkspaceAttachments, payload.Operations, payload.Events, payload.LastEventSequence, payload.FirstEventSequence, payload.TerminalOperationSequences, payload.LastTerminalOperationSequence, payload.RetiredOperations}
}

// filePayloadWithoutExecutor projects only typed new fields away for historical
// checksum validation; it neither mutates originals nor grants execution rights.
func filePayloadWithoutExecutor(payload filePayload) filePayload {
	if payload.ContainerAttempts != nil {
		pairs := make([]ContainerAttemptRecord, len(payload.ContainerAttempts))
		for i, record := range payload.ContainerAttempts {
			pairs[i] = record.Clone()
			pairs[i].ExecutorBinding = nil
			pairs[i].ContainerAttempt.Container.Spec.Process.Executor = nil
		}
		payload.ContainerAttempts = pairs
	}
	if payload.Operations != nil {
		ops := make([]OperationRecord, len(payload.Operations))
		for i, record := range payload.Operations {
			ops[i] = record.Clone()
			ops[i].ExecutorBinding = nil
		}
		payload.Operations = ops
	}
	payload.ExecutorIdentityLeases = nil
	return payload
}

// payloadWireUsesExecutor remembers complete new field paths, including aliases
// and null, including Sandbox/Attempt storage, without interpreting labels as vocabulary.
func payloadWireUsesExecutor(fields map[string]json.RawMessage) (bool, error) {
	present := false
	for _, collection := range []string{"sandboxes", "workspaces", "container_attempts", "operations"} {
		rawCollection, presentCollection := fields[collection]
		if !presentCollection {
			continue
		}
		var records []json.RawMessage
		if err := json.Unmarshal(rawCollection, &records); err != nil {
			return false, err
		}
		for _, raw := range records {
			paths := [][]string{}
			if collection != "sandboxes" && collection != "workspaces" {
				paths = append(paths, []string{"executor_binding"})
			}
			if collection == "container_attempts" {
				paths = append(paths, []string{"container_attempt", "container", "spec", "process", "executor"}, []string{"container_attempt", "container", "spec", "limits", "storage"}, []string{"container_attempt", "container", "spec", "limits", "workspace_storage"})
			} else if collection == "sandboxes" {
				paths = append(paths, []string{"sandbox", "spec", "resources", "limits", "storage"}, []string{"sandbox", "spec", "resources", "limits", "workspace_storage"})
			} else if collection == "workspaces" {
				paths = append(paths, []string{"workspace", "storage"})
			} else {
				paths = append(paths, []string{"operation", "response", "container_attempt", "container", "spec", "process", "executor"}, []string{"operation", "response", "container_attempt", "container", "spec", "limits", "storage"}, []string{"operation", "response", "sandbox", "spec", "resources", "limits", "storage"}, []string{"operation", "response", "sandbox", "spec", "resources", "limits", "workspace_storage"}, []string{"operation", "response", "container_attempt", "container", "spec", "limits", "workspace_storage"}, []string{"operation", "response", "workspace", "workspace", "storage"}, []string{"operation", "response", "workspace", "storage"})
			}
			values, err := ioWire(raw, paths...)
			if err != nil {
				return false, err
			}
			if len(values) > 0 {
				present = true
			}
			for _, value := range values {
				if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
					return false, fmt.Errorf("Executor vocabulary must not be null: %w", ErrInvalidRecord)
				}
			}
		}
	}
	return present, nil
}

// rejectNullExecutorBinding distinguishes absent legacy admission from an
// explicitly malformed value before pointer decoding discards that distinction.
func rejectNullExecutorBinding(raw []byte) error {
	values, err := ioWire(raw, []string{"executor_binding"}, []string{"container_attempt", "container", "spec", "process", "executor"}, []string{"operation", "response", "container_attempt", "container", "spec", "process", "executor"})
	if err != nil {
		return err
	}
	for _, value := range values {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("Executor vocabulary must not be null: %w", ErrInvalidRecord)
		}
	}
	return nil
}

// validateExecutorPayloadSchema refuses permission upgrades in historical files;
// v17 requires an explicit non-null permanent reservation collection.
func validateExecutorPayloadSchema(payload filePayload, version uint32) error {
	used := payload.executorPresent || executorPayloadProfileUsed(payload)
	for _, workspace := range payload.Workspaces {
		used = used || workspace.Workspace.Storage != nil
	}
	for _, sandbox := range payload.Sandboxes {
		used = used || sandbox.Sandbox.Spec.Resources.Limits.Storage != nil || sandbox.Sandbox.Spec.Resources.Limits.WorkspaceStorage != nil
	}
	for _, pair := range payload.ContainerAttempts {
		used = used || pair.ExecutorBinding != nil || pair.ContainerAttempt.Container.Spec.Process.Executor != nil || pair.ContainerAttempt.Container.Spec.Limits.Storage != nil || pair.ContainerAttempt.Container.Spec.Limits.WorkspaceStorage != nil
	}
	for _, record := range payload.Operations {
		used = used || record.ExecutorBinding != nil
		values, err := ioWire(record.Operation.Response, []string{"container_attempt", "container", "spec", "process", "executor"}, []string{"container_attempt", "container", "spec", "limits", "storage"}, []string{"sandbox", "spec", "resources", "limits", "storage"}, []string{"sandbox", "spec", "resources", "limits", "workspace_storage"}, []string{"container_attempt", "container", "spec", "limits", "workspace_storage"}, []string{"workspace", "workspace", "storage"}, []string{"workspace", "storage"})
		if err != nil {
			return err
		}
		used = used || len(values) > 0
	}
	if version <= fileSchemaVersionV16 {
		if used || payload.executorIdentityLeasesPresent || payload.ExecutorIdentityLeases != nil {
			return fmt.Errorf("file schema v%d forbids Executor vocabulary: %w", version, ErrInvalidRecord)
		}
		return nil
	}
	if (version != fileSchemaVersionV17 && version != fileSchemaVersionV18 && version != fileSchemaVersionV19) || !payload.executorIdentityLeasesPresent || payload.ExecutorIdentityLeases == nil {
		return fmt.Errorf("Executor identity collection is missing or unsupported: %w", ErrInvalidRecord)
	}
	return nil
}

// loadExecutorIdentityPayload restores permanent reservations with duplicate
// detection; it never reacquires process, namespace, quota or lease authority.
func loadExecutorIdentityPayload(data *memoryData, payload filePayload) error {
	for _, lease := range payload.ExecutorIdentityLeases {
		if err := lease.Validate(); err != nil {
			return err
		}
		if _, ok := data.executorIdentityLeases[lease.ID]; ok {
			return fmt.Errorf("duplicate executor lease ID: %w", ErrInvalidRecord)
		}
		data.executorIdentityLeases[lease.ID] = lease
	}
	return data.validateExecutorIdentityLeases()
}

// validateContainerExecutorBinding requires resolved intent at original create,
// preserving nil legacy behavior and refusing selector-only persisted Attempts.
func validateContainerExecutorBinding(record ContainerAttemptRecord) error {
	spec := record.ContainerAttempt.Container.Spec
	if err := validateExecutorReceiptSelection(record.ExecutorBinding, record.HostResources); err != nil {
		return err
	}
	if err := validateExecutorPairReceiptIdentity(record, record.HostResources); err != nil {
		return err
	}
	if spec.Process.Executor == nil {
		if record.ExecutorBinding != nil {
			return fmt.Errorf("Executor binding without selector: %w", ErrInvalidRecord)
		}
		return nil
	}
	if record.ExecutorBinding == nil {
		return fmt.Errorf("Executor selector lacks immutable binding: %w", ErrInvalidRecord)
	}
	if err := record.ExecutorBinding.ValidateFor(spec.ImageDigest, spec.Process); err != nil {
		return fmt.Errorf("Executor binding: %w: %v", ErrInvalidRecord, err)
	}
	if record.CreateBinding == nil {
		return fmt.Errorf("Executor binding lacks original create: %w", ErrInvalidRecord)
	}
	return nil
}

// validateOperationExecutorBinding limits resolved admission to the original
// Linux Container create; later lifecycle operations consume the pair's binding.
func validateOperationExecutorBinding(record OperationRecord) error {
	if err := validateExecutorReceiptSelection(record.ExecutorBinding, record.Receipts); err != nil {
		return err
	}
	if executorBirthStage(record.Operation.Stage) && record.ExecutorBinding == nil {
		return fmt.Errorf("Executor birth stage lacks admission: %w", ErrInvalidRecord)
	}
	if record.ExecutorBinding == nil {
		return nil
	}
	if err := record.ExecutorBinding.Validate(); err != nil {
		return err
	}
	if record.HostProfile != HostProfileLinuxM2 || record.Operation.Type != operation.TypeCreate || record.Operation.Target.Kind != operation.TargetContainer {
		return fmt.Errorf("Executor binding has wrong operation scope: %w", ErrInvalidRecord)
	}
	return nil
}

// validateExecutorBindingGraph joins immutable pair/create intent to a permanent
// identity lease without deriving live kernel ownership from persisted fields.
func (data memoryData) validateExecutorBindingGraph() error {
	if err := data.validateExecutorIdentityExclusion(); err != nil {
		return err
	}
	for _, pair := range data.containerAttempts {
		if parent, ok := data.sandboxes[pair.ContainerAttempt.Container.SandboxID]; ok {
			if err := validateContainerStorageOrigin(parent.Sandbox, pair.ContainerAttempt.Container.Spec); err != nil {
				return err
			}
		}
		if err := validateContainerExecutorBinding(pair); err != nil {
			return err
		}
		if pair.ExecutorBinding == nil {
			continue
		}
		binding := pair.ExecutorBinding
		lease, ok := data.executorIdentityLeases[binding.IdentityLeaseID]
		if !ok || lease.UID != binding.UID || lease.GID != binding.GID || lease.SandboxOwner.Target.ID != string(pair.ContainerAttempt.Container.SandboxID) {
			return fmt.Errorf("Executor pair lacks matching permanent identity lease: %w", ErrInvariantViolation)
		}
		sandbox, exists := data.sandboxes[pair.ContainerAttempt.Container.SandboxID]
		if !exists || len(sandbox.HostResources) == 0 || sandbox.Sandbox.Status.Generation != lease.SandboxOwner.Generation {
			return fmt.Errorf("Executor pair lacks original owned Sandbox: %w", ErrInvariantViolation)
		}
		for _, receipt := range sandbox.HostResources {
			if receipt.Owner != lease.SandboxOwner {
				return fmt.Errorf("Executor Sandbox incarnation differs: %w", ErrInvariantViolation)
			}
		}
		if create, ok := data.operations[pair.CreateBinding.CreateOperationID]; ok {
			if err := validateExecutorPairReceiptIdentity(pair, create.Receipts); err != nil {
				return err
			}
		}
		if create, ok := data.operations[pair.CreateBinding.CreateOperationID]; ok && !reflect.DeepEqual(create.ExecutorBinding, binding) {
			return fmt.Errorf("Executor create/pair bindings differ: %w", ErrInvariantViolation)
		}
	}
	for _, record := range data.operations {
		if err := validateOperationExecutorBinding(record); err != nil {
			return err
		}
		if record.ExecutorBinding == nil {
			continue
		}
		binding := record.ExecutorBinding
		lease, ok := data.executorIdentityLeases[binding.IdentityLeaseID]
		if !ok || lease.UID != binding.UID || lease.GID != binding.GID {
			return fmt.Errorf("Executor operation lacks matching identity lease: %w", ErrInvariantViolation)
		}
	}
	return nil
}
