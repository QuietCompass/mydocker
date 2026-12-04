package provider

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
)

// ExecutorNamespaceRequest checkpoints a real namespace of the already owned
// newborn. The server must find its retained child by Reference and compare the
// complete original Init receipt before opening any process or namespace FD.
type ExecutorNamespaceRequest struct {
	Reference ExecutorActorReference  `json:"reference"`
	Process   ownership.Receipt       `json:"process"`
	Namespace isolation.NamespaceType `json:"namespace"`
}

// ValidateFor binds this checkpoint to the live actor's original request. Only
// Attempt PID and mount namespaces are supported; no numeric PID is accepted.
func (request ExecutorNamespaceRequest) ValidateFor(incarnation string, birth ExecutorNewbornRequest) error {
	if err := request.Reference.ValidateFor(incarnation, birth); err != nil {
		return err
	}
	if request.Namespace != isolation.NamespacePID && request.Namespace != isolation.NamespaceMount {
		return errors.New("actor checkpoints only Attempt PID/mount namespaces")
	}
	return validateExecutorActorDependency(request.Reference, request.Process, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1")
}

// ExecutorPinRequest names the exact separately checkpointed process and two
// namespace receipts. A successful pin result still does not assert exclusive
// overlay birth, command readiness or last-reference closure.
type ExecutorPinRequest struct {
	Reference ExecutorActorReference `json:"reference"`
	Process   ownership.Receipt      `json:"process"`
	PID       ownership.Receipt      `json:"pid"`
	Mount     ownership.Receipt      `json:"mount"`
}

// ValidateFor rejects crossed namespace checkpoints before the actor considers
// its real retained namespace originals or creates a persistent namespace pin.
func (request ExecutorPinRequest) ValidateFor(incarnation string, birth ExecutorNewbornRequest) error {
	if err := request.Reference.ValidateFor(incarnation, birth); err != nil {
		return err
	}
	if err := validateExecutorActorDependency(request.Reference, request.Process, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1"); err != nil {
		return err
	}
	if err := validateExecutorActorDependency(request.Reference, request.PID, ownership.ProviderLinux, ownership.KindPIDNamespace, "executor-namespace-v1"); err != nil {
		return err
	}
	return validateExecutorActorDependency(request.Reference, request.Mount, ownership.ProviderLinux, ownership.KindMountNamespace, "executor-namespace-v1")
}

// ExecutorSnapshotRequest begins one fresh source acquisition in the original
// actor continuation. Its response checkpoints directory preparation while the
// synchronous callback retains all source FDs for the subsequent Overlay call.
type ExecutorSnapshotRequest struct {
	Reference ExecutorActorReference `json:"reference"`
	Pin       ownership.Receipt      `json:"pin"`
}

// ValidateFor binds the preparation to the actor pin receipt without granting
// permission to reopen a prior v5 source or reinterpret any legacy snapshot.
func (request ExecutorSnapshotRequest) ValidateFor(incarnation string, birth ExecutorNewbornRequest) error {
	if err := request.Reference.ValidateFor(incarnation, birth); err != nil {
		return err
	}
	return validateExecutorActorDependency(request.Reference, request.Pin, ownership.ProviderLinux, ownership.KindMountNamespacePin, "executor-namespace-v1")
}

// ExecutorOverlayRequest continues only the original outstanding source
// callback. The actor compares this complete Snapshot receipt to its journal;
// no source paths or descriptors cross the daemon/actor transport.
type ExecutorOverlayRequest struct {
	Reference ExecutorActorReference `json:"reference"`
	Snapshot  ownership.Receipt      `json:"snapshot"`
}

// ValidateFor retains the namespace-specific profile and same birth binding;
// public filesystem mount receipts cannot substitute for this live source.
func (request ExecutorOverlayRequest) ValidateFor(incarnation string, birth ExecutorNewbornRequest) error {
	if err := request.Reference.ValidateFor(incarnation, birth); err != nil {
		return err
	}
	return validateExecutorActorDependency(request.Reference, request.Snapshot, ownership.ProviderFilesystem, ownership.KindSnapshot, "namespace-executor-v1")
}

// ExecutorFinalizeRequest supplies the exact final RuntimeConfig bytes produced
// by the versioned builder. Its checksum is the complete transport-byte digest;
// RuntimeConfigEvidence remains a separate typed semantic binding validated by
// the actor and PID1. AppArmor policy proof is produced by the actor afterwards,
// so it cannot participate in a circular configuration hash.
type ExecutorFinalizeRequest struct {
	Reference           ExecutorActorReference `json:"reference"`
	Bundle              ownership.Receipt      `json:"bundle"`
	Configuration       json.RawMessage        `json:"configuration"`
	ConfigurationSHA256 string                 `json:"configuration_sha256"`
}

// ValidateFor checks bounded exact bytes and an independent Builder receipt.
// It does not parse or authorize a RuntimeConfig; the concrete shim consumer
// independently validates all final originals before its one finalization ACK.
func (request ExecutorFinalizeRequest) ValidateFor(incarnation string, birth ExecutorNewbornRequest) error {
	if err := request.Reference.ValidateFor(incarnation, birth); err != nil {
		return err
	}
	if err := request.Bundle.Validate(); err != nil {
		return err
	}
	if request.Bundle.Owner != request.Reference.Owner || request.Bundle.Provider != ownership.ProviderFilesystem || request.Bundle.Kind != ownership.KindBundle || request.Bundle.Adopted {
		return errors.New("actor finalization requires the original independent Builder receipt")
	}
	// Bundle attributes belong to the Builder's own protocol. The actor must
	// verify its full original bytes/configuration and dependency joins later;
	// daemon-added actor metadata must never stand in for that verification.
	if len(request.Configuration) == 0 || len(request.Configuration) > 1<<20 || !json.Valid(request.Configuration) || !bytes.Equal(bytes.TrimSpace(request.Configuration), request.Configuration) {
		return errors.New("actor final configuration bytes invalid")
	}
	digest := sha256.Sum256(request.Configuration)
	if hex.EncodeToString(digest[:]) != request.ConfigurationSHA256 {
		return errors.New("actor final configuration transport digest differs")
	}
	return nil
}

// validateExecutorActorDependency performs structural routing checks only. The
// live actor must additionally compare the whole receipt to its own durable
// original; a caller-recomputed checksum or matching attributes is not authority.
func validateExecutorActorDependency(reference ExecutorActorReference, receipt ownership.Receipt, provider ownership.Provider, kind ownership.Kind, profile string) error {
	if err := receipt.Validate(); err != nil {
		return err
	}
	if receipt.Owner != reference.Owner || receipt.Provider != provider || receipt.Kind != kind || receipt.Adopted || receipt.Attributes["profile"] != profile || receipt.Attributes["actor_incarnation"] != reference.Incarnation || receipt.Attributes["actor_birth_sha256"] != reference.BirthSHA256 || receipt.Attributes["sandbox_id"] != string(reference.SandboxID) || receipt.Attributes["attempt_id"] != string(reference.AttemptID) {
		return errors.New("actor dependency differs from the original birth or phase")
	}
	return nil
}
