package state

import (
	"encoding/json"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// executorBirthStage identifies stages exclusive to the admitted newborn-first
// create; other lifecycle operations cannot acquire or reconstruct that birth.
func executorBirthStage(stage operation.Stage) bool {
	return stage == operation.StageExecutorNewborn || stage == operation.StageExecutorNamespaces || stage == operation.StageExecutorNamespacePin
}

// executorReceiptVocabulary recognizes reserved actor metadata even in a partial
// or misordered journal, so malformed entries cannot fall back to the old profile.
func executorReceiptVocabulary(receipts []ownership.Receipt) bool {
	for _, receipt := range receipts {
		if receipt.Kind == ownership.KindMountNamespacePin {
			return true
		}
		switch receipt.Attributes["profile"] {
		case "executor-newborn-v1", "executor-namespace-v1", "namespace-executor-v1":
			return true
		}
	}
	return false
}

// executorPayloadProfileUsed closes historical schema upgrade paths through
// acquisitions, releases, inverse descriptors and events, including old history.
// It never interprets unrelated opaque replay data as live resource authority.
func executorPayloadProfileUsed(payload filePayload) bool {
	for _, sandbox := range payload.Sandboxes {
		if executorReceiptVocabulary(sandbox.HostResources) {
			return true
		}
	}
	for _, pair := range payload.ContainerAttempts {
		if executorReceiptVocabulary(pair.HostResources) {
			return true
		}
	}
	for _, record := range payload.Operations {
		if executorBirthStage(record.Operation.Stage) || executorReceiptVocabulary(record.Receipts) {
			return true
		}
		for _, release := range record.Releases {
			if executorReceiptVocabulary([]ownership.Receipt{release.Resource}) {
				return true
			}
		}
		for _, inverse := range record.Rollback {
			if inverse.Descriptor.Action == string(ownership.ActionUnpinMountNamespace) {
				return true
			}
			if ownership.Action(inverse.Descriptor.Action).Valid() {
				var receipt ownership.Receipt
				if json.Unmarshal(inverse.Descriptor.Metadata, &receipt) == nil && executorReceiptVocabulary([]ownership.Receipt{receipt}) {
					return true
				}
			}
		}
	}
	for _, event := range payload.Events {
		if executorBirthStage(event.Stage) {
			return true
		}
	}
	return false
}

// validateExecutorReceiptSelection joins a receipt branch to durable admission.
// The first three common receipts do not select a profile; a bound create must
// select the newborn branch at its next acquisition and may never downgrade it.
func validateExecutorReceiptSelection(binding *domain.ExecutorBinding, receipts []ownership.Receipt) error {
	if binding == nil {
		if executorReceiptVocabulary(receipts) {
			return fmt.Errorf("Executor receipts lack admission: %w", ErrInvalidRecord)
		}
		return nil
	}
	if len(receipts) > 3 && !ownership.IsExecutorReceiptJournal(receipts) {
		return fmt.Errorf("admitted Executor selected another receipt profile: %w", ErrInvalidRecord)
	}
	return nil
}

// validateExecutorReceiptStage bounds every create checkpoint to the current
// completed acquisition and the next recoverable effect, including the common
// prefix before the Init receipt makes its discriminator durable. Rollback and
// terminal history retain valid partial prefixes without claiming completion.
func validateExecutorReceiptStage(record OperationRecord) error {
	stage, receipts := record.Operation.Stage, record.Receipts
	if stage == operation.StageRollback || stage == operation.StagePersistResult || stage == operation.StageComplete {
		return nil
	}
	stages := []operation.Stage{
		operation.StagePrepareCgroup, operation.StagePrepareStartGate, operation.StagePrepareStreams,
		operation.StageExecutorNewborn, operation.StageExecutorNamespaces, operation.StageExecutorNamespaces,
		operation.StageExecutorNamespacePin, operation.StageSnapshotPrepare, operation.StageOverlayMount,
		operation.StageBundlePrepare, operation.StagePrepareRootfs, operation.StageAdmitIO,
	}
	if len(receipts) > len(stages) {
		return fmt.Errorf("Executor receipt prefix is too long: %w", ErrInvalidRecord)
	}
	if len(receipts) > 0 && operationStageRank(stage) < operationStageRank(stages[len(receipts)-1]) {
		return fmt.Errorf("Executor stage precedes its last receipt: %w", ErrInvalidRecord)
	}
	if len(receipts) < 11 && operationStageRank(stage) > operationStageRank(stages[len(receipts)]) {
		return fmt.Errorf("Executor stage skips its next acquisition: %w", ErrInvalidRecord)
	}
	if stage == operation.StageCreateProcess || stage == operation.StagePrepareNamespaces ||
		(stage != operation.StageBundlePrepare && operationStageRank(stage) > operationStageRank(operation.StageOverlayMount) && operationStageRank(stage) < operationStageRank(operation.StageBundlePrepare)) {
		return fmt.Errorf("Executor create selected a legacy acquisition stage: %w", ErrInvalidRecord)
	}
	return nil
}

// validateExecutorPairReceiptIdentity binds actor metadata to its original pair.
// Full receipt validation and live actor/FD verification remain independent gates.
func validateExecutorPairReceiptIdentity(pair ContainerAttemptRecord, receipts []ownership.Receipt) error {
	if !ownership.IsExecutorReceiptJournal(receipts) {
		return nil
	}
	attrs := receipts[3].Attributes
	if attrs["sandbox_id"] != string(pair.ContainerAttempt.Container.SandboxID) || attrs["attempt_id"] != string(pair.ContainerAttempt.Attempt.ID) {
		return fmt.Errorf("Executor actor receipt names another pair: %w", ErrInvariantViolation)
	}
	return nil
}

// managedImagePrefixLength distinguishes the two explicitly validated image
// profiles. It grants no admission to an incomplete or unbound actor journal.
func managedImagePrefixLength(binding *domain.ExecutorBinding, receipts []ownership.Receipt) (int, error) {
	if err := validateExecutorReceiptSelection(binding, receipts); err != nil {
		return 0, err
	}
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, receipts); err != nil {
		return 0, err
	}
	if binding != nil {
		if len(receipts) >= 11 && ownership.IsExecutorReceiptJournal(receipts) {
			return 11, nil
		}
	} else if len(receipts) >= 10 && receipts[3].Kind == ownership.KindSnapshot {
		return 10, nil
	}
	return 0, fmt.Errorf("managed image prefix is incomplete: %w", ErrInvalidRecord)
}
