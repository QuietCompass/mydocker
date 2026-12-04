package provider

import (
	"errors"
	"reflect"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

// ExecutorCancelRequest carries the original durable rollback fence and exact
// acquired prefix. Reference is absent only in the response-loss window before
// an Init receipt was checkpointed; the authenticated actor supplies its own
// original incarnation in the response. No field authorizes another birth.
type ExecutorCancelRequest struct {
	SchemaVersion   uint32                  `json:"schema_version"`
	Birth           ExecutorNewbornRequest  `json:"birth"`
	Reference       *ExecutorActorReference `json:"reference,omitempty"`
	CreateOperation operation.Operation     `json:"create_operation"`
	RollbackCause   rollback.Cause          `json:"rollback_cause"`
	Receipts        []ownership.Receipt     `json:"receipts"`
	StateRevision   uint64                  `json:"state_revision"`
}

// Validate confines cancellation to one active fenced create and its original
// pending receipts. The actor must additionally compare each receipt with its
// held publication and permanently consume the acquisition before acknowledging.
func (request ExecutorCancelRequest) Validate() error {
	if request.SchemaVersion != 1 || request.StateRevision == 0 {
		return errors.New("Executor cancellation requires its original version and state revision")
	}
	if err := request.Birth.Validate(); err != nil {
		return err
	}
	if err := request.CreateOperation.Validate(); err != nil {
		return err
	}
	if err := request.RollbackCause.Validate(); err != nil {
		return err
	}
	create, birth := request.CreateOperation, request.Birth
	if create.ID != birth.Owner.OperationID || create.Type != operation.TypeCreate || create.Target != birth.Owner.Target || create.Fingerprint != birth.CreateBinding.RequestFingerprint || !create.State.Active() || create.Stage != operation.StageRollback {
		return errors.New("Executor cancellation lost its original active rollback fence")
	}
	if len(request.Receipts) < 3 || len(request.Receipts) > 12 {
		return errors.New("Executor cancellation has an incomplete or excessive original prefix")
	}
	if err := ownership.ValidateReceiptJournalPrefix(operation.TargetContainer, request.Receipts); err != nil {
		return err
	}
	for index, original := range []ownership.Receipt{birth.Cgroup, birth.Gate, birth.Streams} {
		if !reflect.DeepEqual(original, request.Receipts[index]) {
			return errors.New("Executor cancellation changed an original pre-birth resource")
		}
	}
	for _, original := range request.Receipts {
		if original.Adopted || original.Owner != birth.Owner {
			return errors.New("Executor cancellation cannot replace or clean an adopted receipt")
		}
	}
	if len(request.Receipts) == 3 {
		if request.Reference != nil {
			return errors.New("receipt-free Executor cancellation cannot claim an accepted Init reference")
		}
		return nil
	}
	if !ownership.IsExecutorReceiptJournal(request.Receipts) || request.Reference == nil {
		return errors.New("Executor cancellation requires the original birth-first branch")
	}
	ref := *request.Reference
	if err := ref.ValidateFor(ref.Incarnation, birth); err != nil {
		return err
	}
	init := request.Receipts[3]
	if init.Attributes["actor_incarnation"] != ref.Incarnation || init.Attributes["actor_birth_sha256"] != ref.BirthSHA256 || init.Attributes["sandbox_id"] != string(ref.SandboxID) || init.Attributes["attempt_id"] != string(ref.AttemptID) {
		return errors.New("Executor cancellation reference differs from original Init")
	}
	return nil
}

// EvidenceDigest binds the entire cancellation fence and prefix. This digest is
// transport provenance only and cannot prove namespace absence or quota release.
func (request ExecutorCancelRequest) EvidenceDigest() (string, error) {
	if err := request.Validate(); err != nil {
		return "", err
	}
	return ownership.EvidenceDigest(request)
}

// Clone detaches the mutable birth, operation and original receipt maps before
// a request waits for the actor's original per-Attempt lifecycle lock.
func (request ExecutorCancelRequest) Clone() ExecutorCancelRequest {
	request.Birth = request.Birth.Clone()
	request.CreateOperation = request.CreateOperation.Clone()
	request.RollbackCause = request.RollbackCause.Clone()
	if request.Reference != nil {
		value := *request.Reference
		request.Reference = &value
	}
	originals := request.Receipts
	request.Receipts = make([]ownership.Receipt, len(originals))
	for index, receipt := range originals {
		request.Receipts[index] = receipt.Clone()
	}
	return request
}

// ExecutorAcquisitionClosedObservation proves only that the original actor has
// durably closed acquisition and settled its in-flight continuation. It carries
// no Presence, Removed, Retired or reference-release boolean. Each original
// resource still requires its own real cleanup and independent observation.
type ExecutorAcquisitionClosedObservation struct {
	SchemaVersion uint32                 `json:"schema_version"`
	Reference     ExecutorActorReference `json:"reference"`
	RequestSHA256 string                 `json:"request_sha256"`
	JournalIndex  uint64                 `json:"journal_index"`
	JournalSHA256 string                 `json:"journal_sha256"`
	Phase         string                 `json:"phase"`
}

// ValidateFor binds a closed-acquisition response to the authenticated actor and
// exact request, including the previously uncheckpointed newborn window. A valid
// response never authorizes the engine to skip resource-specific teardown.
func (observed ExecutorAcquisitionClosedObservation) ValidateFor(request ExecutorCancelRequest, incarnation string) error {
	digest, err := request.EvidenceDigest()
	if err != nil {
		return err
	}
	if observed.SchemaVersion != 1 || observed.Phase != "acquisition-closed" || observed.JournalIndex == 0 || !validDigest(observed.JournalSHA256) || observed.RequestSHA256 != digest {
		return errors.New("Executor cancellation response lacks exact closed-acquisition provenance")
	}
	if err := observed.Reference.ValidateFor(incarnation, request.Birth); err != nil {
		return err
	}
	if request.Reference != nil && observed.Reference != *request.Reference {
		return errors.New("Executor cancellation changed its original actor reference")
	}
	return nil
}

// ValidateReplay permits only read-only observation of a previously completed
// acquisition closure after later inverse checkpoints raised the Store revision.
// The actor must not call this to retry an unknown or unfinished effect: all
// birth, prefix, cause and operation bytes remain exact, and revisions never go
// backwards. The original closure journal is retained without rewriting it.
func (request ExecutorCancelRequest) ValidateReplay(original ExecutorCancelRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if err := original.Validate(); err != nil {
		return err
	}
	if request.StateRevision < original.StateRevision {
		return errors.New("Executor cancellation replay moved state revision backwards")
	}
	request.StateRevision = original.StateRevision
	if !reflect.DeepEqual(request, original) {
		return errors.New("Executor cancellation replay changed original fenced intent")
	}
	return nil
}
