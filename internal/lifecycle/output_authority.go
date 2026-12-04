package lifecycle

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// ContainerOutputAuthority is one atomic read of an Attempt and its original
// adopted init authority. It authorizes only artifact comparison, never process
// adoption, signaling, or a caller-selected host path.
type ContainerOutputAuthority struct {
	Pair          domain.ContainerAttempt
	CreateBinding *state.ContainerCreateBinding
	HostBinding   *ContainerHostBinding
	InitReceipt   *ownership.Receipt
	Executor      *ExecutorOutputAuthority
}

// ExecutorOutputAuthority records the independently adopted image bundle and
// final rootfs receipt alongside the immutable admission. The init receipt was
// issued before either existed and cannot itself authenticate the wrapper.
type ExecutorOutputAuthority struct {
	Binding domain.ExecutorBinding
	Bundle  ownership.Receipt
	Rootfs  ownership.Receipt
}

// WrapperEvidenceSHA256 selects the wrapper digest supplied by the original
// runtime profile. Callers must validate the whole authority before use.
func (authority ContainerOutputAuthority) WrapperEvidenceSHA256() string {
	if authority.Executor != nil {
		return authority.Executor.Rootfs.Attributes["wrapper_evidence_sha256"]
	}
	if authority.InitReceipt == nil {
		return ""
	}
	return authority.InitReceipt.Attributes["wrapper_evidence_sha256"]
}

// Clone isolates mutable pair data and receipt attributes from the state reader
// and from later completion lookups performed outside the transaction.
func (authority ContainerOutputAuthority) Clone() ContainerOutputAuthority {
	clone := authority
	clone.Pair = authority.Pair.Clone()
	if authority.CreateBinding != nil {
		binding := authority.CreateBinding.Clone()
		clone.CreateBinding = &binding
	}
	if authority.HostBinding != nil {
		binding := *authority.HostBinding
		clone.HostBinding = &binding
	}
	if authority.InitReceipt != nil {
		receipt := authority.InitReceipt.Clone()
		clone.InitReceipt = &receipt
	}
	if authority.Executor != nil {
		e := authority.Executor
		clone.Executor = &ExecutorOutputAuthority{Binding: *e.Binding.Clone(), Bundle: e.Bundle.Clone(), Rootfs: e.Rootfs.Clone()}
	}
	return clone
}

// Validate rejects incomplete or transplanted artifact authority. Historical
// and abstract records without an adopted init remain explicitly unbound.
func (authority ContainerOutputAuthority) Validate() error {
	if err := authority.Pair.Validate(); err != nil {
		return fmt.Errorf("output authority pair: %w", err)
	}
	if authority.Pair.Attempt.Phase == domain.AttemptAbsent {
		return errors.New("absent Attempt has no current output authority")
	}
	if authority.CreateBinding != nil {
		expected, err := state.NewContainerCreateBinding(authority.Pair,
			authority.CreateBinding.CreateOperationID, authority.CreateBinding.RequestFingerprint)
		if err != nil || expected != *authority.CreateBinding {
			return fmt.Errorf("output authority create binding differs from immutable pair: %w", errors.Join(state.ErrInvalidRecord, err))
		}
	}
	if authority.HostBinding == nil && authority.InitReceipt == nil && authority.Executor == nil {
		return nil
	}
	if authority.CreateBinding == nil || authority.HostBinding == nil || authority.InitReceipt == nil {
		return errors.New("output authority requires create, host and init bindings together")
	}
	binding, receipt := *authority.HostBinding, *authority.InitReceipt
	if err := binding.Validate(); err != nil {
		return err
	}
	if err := receipt.Validate(); err != nil {
		return err
	}
	if binding.ContainerID != authority.Pair.Container.ID || binding.AttemptID != authority.Pair.Attempt.ID ||
		binding.Generation != authority.Pair.Container.Status.Generation ||
		binding.Owner.OperationID != authority.CreateBinding.CreateOperationID || receipt.Owner != binding.Owner ||
		!receipt.Adopted || receipt.Provider != ownership.ProviderLinux || receipt.Kind != ownership.KindInitProcess ||
		receipt.Attributes["sandbox_id"] != string(authority.Pair.Container.SandboxID) ||
		receipt.Attributes["attempt_id"] != string(authority.Pair.Attempt.ID) {
		return errors.New("output authority init receipt differs from its original Container owner")
	}
	executor := authority.Pair.Container.Spec.Process.Executor != nil
	if executor != (authority.Executor != nil) || executor != (receipt.Attributes["profile"] == "executor-newborn-v1") {
		return errors.New("output authority does not match the admitted runtime profile")
	}
	if executor {
		if err := authority.validateExecutorOutput(); err != nil {
			return err
		}
	}
	if !canonicalOutputDigest(authority.WrapperEvidenceSHA256()) {
		return errors.New("output authority lacks a canonical immutable wrapper digest")
	}
	return nil
}

// canonicalOutputDigest requires the exact lowercase wire form of an immutable
// SHA-256 receipt attribute, including the digest of the complete config bytes.
func canonicalOutputDigest(digest string) bool {
	decoded, err := hex.DecodeString(digest)
	return err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == digest
}

// validateExecutorOutput joins the newborn to the separate finalization of the
// same Attempt and to the independently adopted image bundle. A log header or
// filesystem name can never supply any of the missing admission facts.
func (authority ContainerOutputAuthority) validateExecutorOutput() error {
	e := authority.Executor
	spec := authority.Pair.Container.Spec
	if err := e.Binding.ValidateFor(spec.ImageDigest, spec.Process); err != nil {
		return err
	}
	init := authority.InitReceipt
	root, bundle := e.Rootfs, e.Bundle
	if err := errors.Join(root.Validate(), bundle.Validate()); err != nil {
		return err
	}
	if !root.Adopted || !bundle.Adopted || root.Owner != init.Owner || bundle.Owner != init.Owner ||
		root.Kind != ownership.KindRootfsMount || root.Provider != ownership.ProviderLinux ||
		bundle.Kind != ownership.KindBundle || bundle.Provider != ownership.ProviderFilesystem ||
		root.Attributes["profile"] != "namespace-executor-v1" {
		return errors.New("output authority Executor final rootfs or bundle owner differs")
	}
	for _, original := range []ownership.Receipt{*init, root} {
		digest, err := ownership.ExecutorActorReceiptDigest(original)
		if err != nil || digest != original.EvidenceSHA256 {
			return errors.Join(errors.New("output authority Executor stage receipt checksum differs"), err)
		}
	}
	for _, k := range []string{"actor_incarnation", "actor_birth_sha256", "sandbox_id", "attempt_id"} {
		if root.Attributes[k] != init.Attributes[k] {
			return fmt.Errorf("output authority Executor final rootfs differs in %s", k)
		}
	}
	for _, digest := range []string{init.Attributes["actor_incarnation"], init.Attributes["actor_birth_sha256"], init.Attributes["component_sha256"], root.Attributes["component_sha256"], root.Attributes["configuration_sha256"], root.Attributes["rootfs_evidence_sha256"]} {
		if !canonicalOutputDigest(digest) {
			return errors.New("output authority lacks the original Executor publication digest")
		}
	}
	if _, present := init.Attributes["wrapper_evidence_sha256"]; present {
		return errors.New("newborn receipt unexpectedly names a finalized wrapper")
	}
	if root.Attributes["bundle_evidence_sha256"] != bundle.EvidenceSHA256 ||
		bundle.Attributes["attempt_id"] != string(authority.Pair.Attempt.ID) || bundle.Attributes["image_digest"] != spec.ImageDigest ||
		root.Attributes["rootfs_source_id"] == "" || root.Attributes["rootfs_source_id"] != bundle.Attributes["rootfs_source_id"] {
		return errors.New("output authority Executor bundle differs from final rootfs")
	}
	return nil
}

// SameIncarnation ignores ordinary lifecycle progress while rejecting invalid
// pairs, ID reuse, spec replacement and changes to the adopted artifact authority.
// Queries additionally fence an active Delete inside their single state view.
func (authority ContainerOutputAuthority) SameIncarnation(other ContainerOutputAuthority) bool {
	return authority.Validate() == nil && other.Validate() == nil &&
		authority.Pair.Container.ID == other.Pair.Container.ID &&
		authority.Pair.Container.SandboxID == other.Pair.Container.SandboxID &&
		authority.Pair.Attempt.ID == other.Pair.Attempt.ID &&
		authority.Pair.Container.Status.Generation == other.Pair.Container.Status.Generation &&
		authority.Pair.Attempt.Streams == other.Pair.Attempt.Streams &&
		reflect.DeepEqual(authority.Pair.Container.Spec, other.Pair.Container.Spec) &&
		reflect.DeepEqual(authority.CreateBinding, other.CreateBinding) &&
		reflect.DeepEqual(authority.HostBinding, other.HostBinding) &&
		reflect.DeepEqual(authority.InitReceipt, other.InitReceipt) && reflect.DeepEqual(authority.Executor, other.Executor)
}

// GetContainerOutputAuthority reads the pair and adopted init receipt in one
// state view, rejecting an active Delete before any caller scans artifacts. It
// creates no operation or registration and never reconciles or scans artifacts.
func (c *Coordinator) GetContainerOutputAuthority(ctx context.Context, id domain.ContainerID) (ContainerOutputAuthority, error) {
	if err := id.Validate(); err != nil {
		return ContainerOutputAuthority{}, err
	}
	var authority ContainerOutputAuthority
	err := c.store.View(ctx, func(reader state.Reader) error {
		record, err := reader.GetContainerAttempt(id)
		if err != nil {
			return err
		}
		if record.ContainerAttempt.Container.ID != id {
			return errors.New("output authority record differs from requested Container")
		}
		target := operation.Target{Kind: operation.TargetContainer, ID: string(id)}
		active, err := reader.ActiveOperation(target)
		if err != nil && !errors.Is(err, state.ErrNotFound) {
			return fmt.Errorf("read output authority active operation: %w", err)
		}
		if err == nil && active.Operation.Type == operation.TypeDelete {
			return domain.NewError(domain.CodeFailedPrecondition, "container.output_authority", "Container deletion is in progress")
		}
		authority.Pair = record.ContainerAttempt.Clone()
		if record.CreateBinding != nil {
			binding := record.CreateBinding.Clone()
			authority.CreateBinding = &binding
		}
		if len(record.HostResources) == 0 {
			return authority.Validate()
		}
		if err := ownership.ValidateReceiptJournalProfile(operation.TargetContainer, record.HostResources); err != nil {
			return fmt.Errorf("output authority requires complete adopted host inventory: %w", err)
		}
		binding, err := containerHostBindingFromRecord(record)
		if err != nil {
			return err
		}
		// A valid legacy inventory is still unbound without its independently
		// persisted original create. Do not reconstruct that binding from receipts.
		if record.CreateBinding == nil {
			return authority.Validate()
		}
		authority.HostBinding = binding
		if record.ExecutorBinding != nil {
			authority.Executor = &ExecutorOutputAuthority{Binding: *record.ExecutorBinding.Clone()}
		}
		for _, receipt := range record.HostResources {
			switch receipt.Kind {
			case ownership.KindInitProcess:
				clone := receipt.Clone()
				authority.InitReceipt = &clone
			case ownership.KindRootfsMount:
				if authority.Executor != nil {
					authority.Executor.Rootfs = receipt.Clone()
				}
			case ownership.KindBundle:
				if authority.Executor != nil {
					authority.Executor.Bundle = receipt.Clone()
				}
			}
		}
		return authority.Validate()
	})
	if err != nil {
		return ContainerOutputAuthority{}, err
	}
	return authority.Clone(), nil
}
