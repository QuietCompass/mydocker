package state

import (
	"bytes"
	"encoding/json"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

// preWorkspacePayload preserves the exact struct field order and vocabulary of FileStore v7-v10 checksums.
func preWorkspacePayload(payload filePayload) any {
	return struct {
		Sandboxes                     []SandboxRecord             `json:"sandboxes"`
		ContainerAttempts             []ContainerAttemptRecord    `json:"container_attempts"`
		Images                        []ImageRecord               `json:"images"`
		NetworkAllocations            []NetworkAllocationRecord   `json:"network_allocations"`
		Operations                    []OperationRecord           `json:"operations"`
		Events                        []operation.Event           `json:"events"`
		LastEventSequence             EventSequence               `json:"last_event_sequence"`
		FirstEventSequence            EventSequence               `json:"first_event_sequence,omitempty"`
		TerminalOperationSequences    []terminalOperationSequence `json:"terminal_operation_sequences,omitempty"`
		LastTerminalOperationSequence uint64                      `json:"last_terminal_operation_sequence,omitempty"`
		RetiredOperations             []retiredOperation          `json:"retired_operations,omitempty"`
	}{payload.Sandboxes, payload.ContainerAttempts, payload.Images, payload.NetworkAllocations, payload.Operations, payload.Events, payload.LastEventSequence, payload.FirstEventSequence, payload.TerminalOperationSequences, payload.LastTerminalOperationSequence, payload.RetiredOperations}
}

// filePayloadWithoutWorkspace removes only typed new input when checking historical hashes; opaque replay bytes remain untouched.
func filePayloadWithoutWorkspace(payload filePayload) filePayload {
	if payload.ContainerAttempts != nil {
		records := make([]ContainerAttemptRecord, len(payload.ContainerAttempts))
		copy(records, payload.ContainerAttempts)
		for i := range records {
			records[i].ContainerAttempt.Container.Spec.Workspace = nil
		}
		payload.ContainerAttempts = records
	}
	return payload
}

// containerWorkspaceWire finds only the canonical ContainerSpec slot, so unrelated user labels cannot masquerade as new vocabulary.
func containerWorkspaceWire(raw json.RawMessage) (json.RawMessage, bool, error) {
	for _, key := range []string{"container", "spec", "workspace"} {
		value, present, err := securityWireMember(raw, key)
		if err != nil || !present {
			return nil, false, err
		}
		raw = value
	}
	return raw, true, nil
}

// replayWorkspaceWire finds attachment intent inside the existing opaque Container response shape.
func replayWorkspaceWire(raw json.RawMessage) (json.RawMessage, bool, error) {
	pair, present, err := securityWireMember(raw, "container_attempt")
	if err != nil || !present {
		return nil, false, err
	}
	return containerWorkspaceWire(pair)
}

// payloadWireUsesWorkspace retains raw null/presence before optional pointer decoding can erase the v11 field.
func payloadWireUsesWorkspace(fields map[string]json.RawMessage) bool {
	var pairs []struct {
		ContainerAttempt json.RawMessage `json:"container_attempt"`
	}
	if err := json.Unmarshal(fields["container_attempts"], &pairs); err != nil {
		return true
	}
	for _, pair := range pairs {
		if _, present, err := containerWorkspaceWire(pair.ContainerAttempt); present || err != nil {
			return true
		}
	}
	var records []struct {
		Operation struct {
			Response json.RawMessage `json:"response"`
		} `json:"operation"`
	}
	if err := json.Unmarshal(fields["operations"], &records); err != nil {
		return true
	}
	for _, record := range records {
		if _, present, err := replayWorkspaceWire(record.Operation.Response); present || err != nil {
			return true
		}
	}
	return false
}

// validateWorkspacePayloadSchema preserves each version's vocabulary, including receipt intent attributes, before admitting explicit v11 collections or v12 kernel journals.
func validateWorkspacePayloadSchema(payload filePayload, schema uint32) error {
	if schema < fileSchemaVersionV19 {
		for _, r := range payload.Workspaces {
			if r.Source != nil && r.Source.SchemaVersion == 2 {
				return fmt.Errorf("quota Workspace source requires file schema v19: %w", ErrInvalidRecord)
			}
		}
		for _, lease := range payload.WorkspaceAttachments {
			if lease.Source.SchemaVersion == 2 {
				return fmt.Errorf("quota Workspace lease requires file schema v19: %w", ErrInvalidRecord)
			}
		}
		for _, op := range payload.Operations {
			if op.Operation.Target.Kind != operation.TargetWorkspace || len(op.Operation.Response) == 0 {
				continue
			}
			var response struct {
				Workspace *struct {
					Source *ownership.WorkspaceSourceAuthority `json:"source"`
				} `json:"workspace"`
			}
			if err := json.Unmarshal(op.Operation.Response, &response); err != nil || (response.Workspace != nil && response.Workspace.Source != nil && response.Workspace.Source.SchemaVersion == 2) {
				return fmt.Errorf("invalid historical Workspace source response: %w", ErrInvalidRecord)
			}
		}
	}
	if schema == fileSchemaVersionV11 || schema == fileSchemaVersionV12 || schema == fileSchemaVersionV13 || schema == fileSchemaVersionV14 || schema == fileSchemaVersionV15 || schema == fileSchemaVersionV16 || schema == fileSchemaVersionV17 || schema == fileSchemaVersionV18 || schema == fileSchemaVersionV19 {
		if schema == fileSchemaVersionV11 && payload.workspaceKernelPresent {
			return fmt.Errorf("v11 contains v12 workspace kernel vocabulary: %w", ErrInvalidRecord)
		}
		if schema == fileSchemaVersionV11 {
			for _, lease := range payload.WorkspaceAttachments {
				if lease.Kernel != nil {
					return fmt.Errorf("v11 contains workspace kernel intent: %w", ErrInvalidRecord)
				}
				for _, receipt := range []*ownership.Receipt{lease.Pin, lease.Mount} {
					if receipt == nil {
						continue
					}
					for _, key := range []string{"pin_intent_sha256", "mount_intent_sha256"} {
						if _, present := receipt.Attributes[key]; present {
							return fmt.Errorf("v11 contains workspace kernel receipt vocabulary: %w", ErrInvalidRecord)
						}
					}
				}
			}
		}
		if !payload.workspacesPresent || !payload.workspaceAttachmentsPresent || payload.Workspaces == nil || payload.WorkspaceAttachments == nil {
			return fmt.Errorf("v11 workspace collections must be present and non-null: %w", ErrInvalidRecord)
		}
		return nil
	}
	if payload.workspacesPresent || payload.workspaceAttachmentsPresent || len(payload.Workspaces) != 0 || len(payload.WorkspaceAttachments) != 0 || payload.workspaceVocabularyPresent {
		return fmt.Errorf("v%d contains v11 workspace vocabulary: %w", schema, ErrInvalidRecord)
	}
	for _, pair := range payload.ContainerAttempts {
		if workspaceReceiptVocabulary(pair.HostResources) {
			return fmt.Errorf("legacy Workspace receipt: %w", ErrInvalidRecord)
		}
		if pair.ContainerAttempt.Container.Spec.Workspace != nil {
			return fmt.Errorf("v%d contains workspace input: %w", schema, ErrInvalidRecord)
		}
	}
	for _, record := range payload.Operations {
		if workspaceReceiptVocabulary(record.Receipts) {
			return fmt.Errorf("legacy Workspace receipt: %w", ErrInvalidRecord)
		}
		for _, release := range record.Releases {
			if workspaceReceiptVocabulary([]ownership.Receipt{release.Resource}) {
				return fmt.Errorf("legacy Workspace release: %w", ErrInvalidRecord)
			}
		}
		for _, inverse := range record.Rollback {
			if inverse.Descriptor.Action == string(ownership.ActionUnpinWorkspaceNamespace) || inverse.Descriptor.Action == string(ownership.ActionUnmountWorkspace) {
				return fmt.Errorf("legacy Workspace inverse: %w", ErrInvalidRecord)
			}
		}
		if record.Operation.Target.Kind == operation.TargetWorkspace || record.HostProfile == HostProfileWorkspaceC1 {
			return fmt.Errorf("v%d contains workspace operation: %w", schema, ErrInvalidRecord)
		}
		if _, present, err := replayWorkspaceWire(record.Operation.Response); present || err != nil {
			return fmt.Errorf("v%d contains workspace replay: %w", schema, ErrInvalidRecord)
		}
	}
	for _, event := range payload.Events {
		if event.Target.Kind == operation.TargetWorkspace {
			return fmt.Errorf("v%d contains workspace event: %w", schema, ErrInvalidRecord)
		}
		for _, resource := range event.Resources {
			if resource.Kind == operation.TargetWorkspace {
				return fmt.Errorf("v%d contains workspace event reference: %w", schema, ErrInvalidRecord)
			}
		}
	}
	for _, retired := range payload.RetiredOperations {
		if retired.Target.Kind == operation.TargetWorkspace {
			return fmt.Errorf("v%d contains workspace tombstone: %w", schema, ErrInvalidRecord)
		}
	}
	return nil
}

// loadWorkspacePayload refuses duplicate or unordered durable identities before constructing the atomic store graph.
func loadWorkspacePayload(data *memoryData, payload filePayload) error {
	var previous domain.WorkspaceID
	for _, record := range payload.Workspaces {
		if record.Revision == 0 || record.Workspace.ID <= previous {
			return fmt.Errorf("workspace records require nonzero revisions and strict ordering: %w", ErrInvalidRecord)
		}
		if err := record.Validate(); err != nil {
			return err
		}
		data.workspaces[record.Workspace.ID] = record.Clone()
		previous = record.Workspace.ID
	}
	var prior domain.AttemptID
	for _, record := range payload.WorkspaceAttachments {
		if record.Revision == 0 || record.AttemptID <= prior {
			return fmt.Errorf("workspace attachment records require nonzero revisions and strict ordering: %w", ErrInvalidRecord)
		}
		if err := record.Validate(); err != nil {
			return err
		}
		data.workspaceAttachments[record.AttemptID] = record.Clone()
		prior = record.AttemptID
	}
	return nil
}

// validateReplayWorkspace validates explicit attachment semantics without interpreting unrelated response members or rewriting replay bytes.
func validateReplayWorkspace(raw json.RawMessage) error {
	value, present, err := replayWorkspaceWire(raw)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	var spec *domain.WorkspaceAttachmentSpec
	if err := strictjson.Decode(value, &spec); err != nil {
		return err
	}
	if spec == nil {
		return nil
	}
	for _, key := range []string{"container_attempt", "container", "spec"} {
		raw, _, err = securityWireMember(raw, key)
		if err != nil {
			return err
		}
	}
	var prerequisites struct {
		ImageDigest string             `json:"image_digest"`
		RootFS      string             `json:"rootfs"`
		Process     domain.ProcessSpec `json:"process"`
	}
	if err := json.Unmarshal(raw, &prerequisites); err != nil {
		return err
	}
	return spec.ValidateFor(prerequisites.ImageDigest, prerequisites.RootFS, prerequisites.Process)
}

// UnmarshalJSON requires an explicit boolean effect-intent fence so a missing/null false cannot unlock an unknown acquisition on reopen.
func (record *WorkspaceAttachmentRecord) UnmarshalJSON(raw []byte) error {
	type wire WorkspaceAttachmentRecord
	var decoded wire
	if err := strictjson.Decode(raw, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if kernel, present := fields["kernel"]; present && bytes.Equal(bytes.TrimSpace(kernel), []byte("null")) {
		return fmt.Errorf("workspace kernel must be absent or a complete object: %w", ErrInvalidRecord)
	}
	value, ok := fields["effects_started"]
	if !ok || (string(value) != "true" && string(value) != "false") {
		return fmt.Errorf("workspace effects_started must be an explicit boolean: %w", ErrInvalidRecord)
	}
	*record = WorkspaceAttachmentRecord(decoded)
	return nil
}

// validateWorkspaceOperationRecord confines independent backend transactions to create/delete without borrowing the legacy Attempt host profile.
func validateWorkspaceOperationRecord(record OperationRecord) error {
	if record.Operation.Target.Kind != operation.TargetWorkspace || (record.Operation.Type != operation.TypeCreate && record.Operation.Type != operation.TypeDelete) || len(record.Receipts) != 0 || len(record.Releases) != 0 || len(record.Rollback) != 0 || record.OOMBaseline != nil || record.KillEscalationDeadline != nil {
		return fmt.Errorf("workspace operation has incompatible profile or generic journal: %w", ErrInvalidRecord)
	}
	if record.Operation.Stage != operation.StagePersistIntent && record.Operation.Stage != operation.StageRollback && record.Operation.Stage != operation.StageComplete {
		return fmt.Errorf("workspace operation stage is unsupported: %w", ErrInvalidRecord)
	}
	if record.RollbackCause != nil && (record.Operation.Type != operation.TypeCreate || (record.Operation.Stage != operation.StageRollback && record.Operation.State != operation.StateFailed) || (record.Operation.State == operation.StateFailed && record.Operation.Reason != record.RollbackCause.Reason)) {
		return fmt.Errorf("workspace rollback cause differs from original create: %w", ErrInvalidRecord)
	}
	if record.Operation.Stage == operation.StageRollback && record.RollbackCause == nil {
		return fmt.Errorf("workspace rollback has no durable original cause: %w", ErrInvalidRecord)
	}
	return ValidateWorkspaceOperationReplay(record)
}

// ValidateWorkspaceOperationReplay binds each independent terminal response to its operation even after resource deletion; it never adopts a newer same-ID incarnation.
func ValidateWorkspaceOperationReplay(record OperationRecord) error {
	op := record.Operation
	if record.HostProfile != HostProfileWorkspaceC1 || op.Target.Kind != operation.TargetWorkspace {
		return fmt.Errorf("workspace replay has another profile or target: %w", ErrInvalidRecord)
	}
	if err := op.Validate(); err != nil {
		return err
	}
	if op.State.Active() {
		if len(op.Response) != 0 {
			return fmt.Errorf("active workspace operation has terminal response: %w", ErrInvalidRecord)
		}
		return nil
	}
	if op.State == operation.StateFailed && op.Reason == operation.ReasonConflict && record.RollbackCause == nil {
		var conflict struct {
			ActiveOperationID operation.OperationID `json:"active_operation_id"`
		}
		if err := strictjson.Decode(op.Response, &conflict); err != nil {
			return err
		}
		if err := conflict.ActiveOperationID.Validate(); err != nil {
			return err
		}
		if conflict.ActiveOperationID == op.ID {
			return fmt.Errorf("workspace conflict names itself: %w", ErrInvalidRecord)
		}
		return nil
	}
	var response struct {
		Workspace *WorkspaceRecord                       `json:"workspace,omitempty"`
		Removed   bool                                   `json:"removed,omitempty"`
		Absence   *ownership.WorkspaceSourceAbsenceProof `json:"absence,omitempty"`
	}
	if err := strictjson.Decode(op.Response, &response); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(op.Response, &fields); err != nil {
		return err
	}
	if op.Type == operation.TypeCreate && op.State == operation.StateSucceeded {
		workspace := response.Workspace
		if len(fields) != 1 || workspace == nil || workspace.Revision == 0 || workspace.Workspace.Phase != domain.WorkspaceReady || workspace.Workspace.ID != domain.WorkspaceID(op.Target.ID) || workspace.Fingerprint != op.Fingerprint || (op.Result == operation.ResultSucceeded && workspace.Owner.OperationID != op.ID) {
			return fmt.Errorf("workspace create replay differs from original operation: %w", ErrInvalidRecord)
		}
		return workspace.Validate()
	}
	if len(fields) != 2 || response.Workspace != nil || !response.Removed || response.Absence == nil {
		return fmt.Errorf("workspace removal replay is incomplete or mixed: %w", ErrInvalidRecord)
	}
	if err := response.Absence.Validate(); err != nil {
		return err
	}
	authority := response.Absence.Authority
	if authority.WorkspaceID != domain.WorkspaceID(op.Target.ID) || authority.Owner.Target != op.Target || authority.DeleteOperationID != op.ID {
		return fmt.Errorf("workspace absence replay differs from original operation: %w", ErrInvalidRecord)
	}
	if op.Type == operation.TypeDelete && op.State == operation.StateSucceeded && op.Result == operation.ResultSucceeded {
		expected, err := operation.CanonicalRequestFingerprint(struct {
			WorkspaceID domain.WorkspaceID `json:"workspace_id"`
		}{authority.WorkspaceID})
		if err != nil {
			return err
		}
		if expected != op.Fingerprint {
			return fmt.Errorf("workspace delete replay fingerprint differs: %w", ErrInvalidRecord)
		}
		return nil
	}
	if op.Type == operation.TypeCreate && op.State == operation.StateFailed && record.RollbackCause != nil && authority.Owner.OperationID == op.ID && record.RollbackCause.Reason == op.Reason {
		return nil
	}
	return fmt.Errorf("workspace replay has unsupported terminal result: %w", ErrInvalidRecord)
}

// workspaceReceiptVocabulary closes historical ownership journals to the new independent mount/pin roles and their explicit lease-binding attribute.
func workspaceReceiptVocabulary(receipts []ownership.Receipt) bool {
	for _, receipt := range receipts {
		if receipt.Kind == ownership.KindWorkspaceNamespacePin || receipt.Kind == ownership.KindWorkspaceMount {
			return true
		}
		if _, present := receipt.Attributes["workspace_binding_sha256"]; present {
			return true
		}
	}
	return false
}

// payloadWireUsesWorkspaceKernel records the new optional field before nil decoding can erase its presence in a historical envelope.
func payloadWireUsesWorkspaceKernel(fields map[string]json.RawMessage) bool {
	var leases []map[string]json.RawMessage
	if err := json.Unmarshal(fields["workspace_attachments"], &leases); err != nil {
		return false
	}
	for _, lease := range leases {
		if _, present := lease["kernel"]; present {
			return true
		}
	}
	return false
}

// filePayloadWithoutWorkspaceKernel preserves exact v11 lease bytes for checksum validation; migration never invents missing namespace intent or rewrites old release proof.
func filePayloadWithoutWorkspaceKernel(payload filePayload) filePayload {
	if payload.WorkspaceAttachments == nil {
		return payload
	}
	records := make([]WorkspaceAttachmentRecord, len(payload.WorkspaceAttachments))
	copy(records, payload.WorkspaceAttachments)
	for index := range records {
		records[index].Kernel = nil
	}
	payload.WorkspaceAttachments = records
	return payload
}
