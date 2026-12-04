package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

// ErrWorkspaceKernelUnknown preserves occupied legacy effects for which v11 never recorded the pre-effect namespace authority needed by v12 recovery.
var ErrWorkspaceKernelUnknown = errors.New("workspace legacy kernel effects lack recoverable intent")

// WorkspaceAttachmentKernelJournal separates durable permissions, actual receipts, and independently checkpointed cleanup observations.
type WorkspaceAttachmentKernelJournal struct {
	SchemaVersion uint32                                      `json:"schema_version"`
	PinIntent     *ownership.WorkspacePinIntent               `json:"pin_intent"`
	MountIntent   *ownership.WorkspaceMountIntent             `json:"mount_intent,omitempty"`
	CleanupIntent *ownership.WorkspaceAttachmentCleanupIntent `json:"cleanup_intent,omitempty"`
	MountAbsent   *ownership.WorkspaceMountAbsenceProof       `json:"mount_absent,omitempty"`
	PinAbsent     *ownership.WorkspacePinAbsenceProof         `json:"pin_absent,omitempty"`
}

// Clone detaches every append-only object while preserving historical nil vocabulary.
func (journal *WorkspaceAttachmentKernelJournal) Clone() *WorkspaceAttachmentKernelJournal {
	if journal == nil {
		return nil
	}
	copy := *journal
	if journal.PinIntent != nil {
		v := *journal.PinIntent
		copy.PinIntent = &v
	}
	if journal.MountIntent != nil {
		v := *journal.MountIntent
		copy.MountIntent = &v
	}
	if journal.CleanupIntent != nil {
		v := *journal.CleanupIntent
		copy.CleanupIntent = &v
	}
	if journal.MountAbsent != nil {
		v := *journal.MountAbsent
		copy.MountAbsent = &v
	}
	if journal.PinAbsent != nil {
		v := *journal.PinAbsent
		copy.PinAbsent = &v
	}
	return &copy
}

// UnmarshalJSON requires a complete explicit journal header and rejects null optional facts rather than treating them as absent evidence.
func (journal *WorkspaceAttachmentKernelJournal) UnmarshalJSON(raw []byte) error {
	type wire WorkspaceAttachmentKernelJournal
	var decoded wire
	if err := strictjson.Decode(raw, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if decoded.SchemaVersion != 1 || decoded.PinIntent == nil {
		return errors.New("workspace kernel journal needs its explicit version and pin intent")
	}
	for _, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("workspace kernel journal cannot contain null observations")
		}
	}
	*journal = WorkspaceAttachmentKernelJournal(decoded)
	return nil
}

// validateWorkspaceKernel binds structured backend observations to the immutable lease and cleanup decision; it never substitutes a hash for kernel readback.
func validateWorkspaceKernel(record WorkspaceAttachmentRecord) error {
	k := record.Kernel
	if k == nil {
		return nil
	}
	if k.SchemaVersion != 1 || k.PinIntent == nil || !record.EffectsStarted {
		return fmt.Errorf("workspace kernel intent is incomplete: %w", ErrInvalidRecord)
	}
	pin := k.PinIntent
	if err := pin.Validate(); err != nil {
		return err
	}
	binding, _ := record.BindingDigest()
	pinSHA, _ := pin.EvidenceDigest()
	sourceSHA, _ := record.Source.EvidenceDigest()
	if pin.BindingSHA256 != binding || pin.Owner != record.Owner || pin.AttemptID != record.AttemptID {
		return fmt.Errorf("workspace pin intent scope differs: %w", ErrInvalidRecord)
	}
	if record.Pin != nil && record.Pin.Attributes["pin_intent_sha256"] != pinSHA {
		return fmt.Errorf("workspace pin receipt is not bound to durable intent: %w", ErrInvalidRecord)
	}
	mountSHA := ""
	if k.MountIntent != nil {
		m := k.MountIntent
		if err := m.Validate(); err != nil {
			return err
		}
		if record.Pin == nil {
			return errors.New("workspace mount intent lacks acquired pin")
		}
		receiptSHA, _ := ownership.EvidenceDigest(*record.Pin)
		if m.BindingSHA256 != binding || m.PinIntentSHA256 != pinSHA || m.PinReceiptSHA256 != receiptSHA || m.SourceSHA256 != sourceSHA || m.Target != record.Target || m.Mode != record.Mode {
			return errors.New("workspace mount intent scope differs")
		}
		mountSHA, _ = m.EvidenceDigest()
	}
	if record.Mount != nil && (mountSHA == "" || record.Mount.Attributes["mount_intent_sha256"] != mountSHA) {
		return errors.New("workspace mount receipt lacks exact durable intent")
	}
	if k.CleanupIntent == nil {
		if record.State == WorkspaceLeaseReleasePending || record.State == WorkspaceLeaseReleased || k.MountAbsent != nil || k.PinAbsent != nil {
			return errors.New("workspace cleanup facts precede cleanup intent")
		}
		return nil
	}
	cleanup := k.CleanupIntent
	if err := cleanup.Validate(); err != nil {
		return err
	}
	cleanupSHA, _ := cleanup.EvidenceDigest()
	if cleanup.BindingSHA256 != binding || cleanup.Owner != record.Owner || cleanup.AttemptID != record.AttemptID || cleanup.PinIntentSHA256 != pinSHA || cleanup.MountIntentSHA256 != mountSHA || (record.State != WorkspaceLeaseReleasePending && record.State != WorkspaceLeaseReleased) {
		return errors.New("workspace cleanup acquisition fence differs")
	}
	if k.MountAbsent != nil {
		p := k.MountAbsent
		if err := p.Validate(); err != nil {
			return err
		}
		if p.CleanupIntentSHA256 != cleanupSHA || p.SourceSHA256 != sourceSHA || p.TargetMountNamespace != pin.TargetMountNamespace {
			return errors.New("workspace mount absence scope differs")
		}
		if p.Method == ownership.WorkspaceKernelBootChanged {
			if p.ObservationBootID == pin.BootID {
				return errors.New("workspace boot-change proof reused original boot")
			}
		} else if p.ObservationBootID != pin.BootID || p.HostMountNamespace != pin.HostMountNamespace {
			return errors.New("workspace same-boot mount observation changed namespace")
		}
		if p.Method == ownership.WorkspaceMountNeverAuthorized && k.MountIntent != nil {
			return errors.New("workspace mount was authorized before cleanup")
		}
		if p.Method == ownership.WorkspaceMountNamespaceReadback && record.Pin == nil {
			return errors.New("workspace namespace readback lacks original acquired pin")
		}
	}
	if k.PinAbsent != nil {
		p := k.PinAbsent
		if err := p.Validate(); err != nil {
			return err
		}
		if k.MountAbsent == nil {
			return errors.New("workspace unpin proof precedes durable mount absence")
		}
		mountAbsentSHA, _ := k.MountAbsent.EvidenceDigest()
		if p.CleanupIntentSHA256 != cleanupSHA || p.MountAbsenceSHA256 != mountAbsentSHA || p.SourceSHA256 != sourceSHA || p.PinKey != pin.PinKey {
			return errors.New("workspace pin absence scope differs")
		}
		if p.Method == ownership.WorkspaceKernelBootChanged {
			if p.ObservationBootID == k.MountAbsent.ObservationBootID || p.ObservationBootID == pin.BootID {
				return errors.New("workspace pin boot-change proof reused a prior boot")
			}
		} else if p.ObservationBootID != k.MountAbsent.ObservationBootID || p.HostMountNamespace != k.MountAbsent.HostMountNamespace {
			return errors.New("workspace same-boot pin observation changed namespace")
		}
		if p.ObservationBootID == pin.BootID && p.PinRoot != pin.PinRoot {
			return errors.New("workspace pin root changed within boot")
		}
	}
	if record.State == WorkspaceLeaseReleased {
		if record.Release == nil || k.MountAbsent == nil || k.PinAbsent == nil {
			return errors.New("workspace release lacks complete typed absence")
		}
		m, _ := k.MountAbsent.EvidenceDigest()
		p, _ := k.PinAbsent.EvidenceDigest()
		if record.Release.OperationID != cleanup.OperationID || record.Release.MountAbsentSHA256 != m || record.Release.PinAbsentSHA256 != p {
			return errors.New("workspace release digests differ from complete typed observations")
		}
	}
	return nil
}

// validateWorkspaceKernelAdvance enforces separate durable effect boundaries and permits receipt rediscovery only through the explicit observation path after cleanup begins.
func validateWorkspaceKernelAdvance(current, next WorkspaceAttachmentRecord, observationOnly bool) error {
	old, k := current.Kernel, next.Kernel
	if observationOnly && (old == nil || old.CleanupIntent == nil) {
		return errors.New("workspace rediscovery requires a prior cleanup fence")
	}
	if current.EffectsStarted && old == nil && !reflect.DeepEqual(current, next) {
		return ErrWorkspaceKernelUnknown
	}
	if old != nil && k == nil {
		return errors.New("workspace kernel journal cannot be removed")
	}
	if !current.EffectsStarted && next.EffectsStarted {
		if k == nil || k.PinIntent == nil || current.State != WorkspaceLeaseReserved || next.State != WorkspaceLeaseReserved || observationOnly || next.Pin != nil || next.Mount != nil {
			return errors.New("workspace effects require separately committed pin intent")
		}
	}
	if old == nil && k != nil && current.EffectsStarted {
		return ErrWorkspaceKernelUnknown
	}
	if k == nil {
		return nil
	}
	if old != nil {
		for _, pair := range [][2]any{{old.PinIntent, k.PinIntent}, {old.MountIntent, k.MountIntent}, {old.CleanupIntent, k.CleanupIntent}, {old.MountAbsent, k.MountAbsent}, {old.PinAbsent, k.PinAbsent}} {
			if !reflect.ValueOf(pair[0]).IsNil() && !reflect.DeepEqual(pair[0], pair[1]) {
				return errors.New("workspace kernel journal fact changed")
			}
		}
	}
	pinAdded := current.Pin == nil && next.Pin != nil
	mountAdded := current.Mount == nil && next.Mount != nil
	if pinAdded && (old == nil || old.PinIntent == nil) {
		return errors.New("workspace pin readback precedes durable intent")
	}
	if (old == nil || old.MountIntent == nil) && k.MountIntent != nil && (current.Pin == nil || current.State != WorkspaceLeaseReserved || next.State != WorkspaceLeaseReserved || k.CleanupIntent != nil || observationOnly || mountAdded) {
		return errors.New("workspace mount permission requires prior pin and an open acquisition path")
	}
	if mountAdded && (old == nil || old.MountIntent == nil) {
		return errors.New("workspace mount readback precedes durable intent")
	}
	if (old == nil || old.CleanupIntent == nil) && k.CleanupIntent != nil {
		if k.CleanupIntent.StartRevision != uint64(current.Revision) || next.State != WorkspaceLeaseReleasePending || k.MountAbsent != nil || k.PinAbsent != nil || pinAdded || mountAdded || observationOnly {
			return errors.New("workspace cleanup fence must precede cleanup observations")
		}
	}
	if old != nil && old.CleanupIntent != nil {
		if next.EffectsStarted != current.EffectsStarted || !reflect.DeepEqual(old.PinIntent, k.PinIntent) || !reflect.DeepEqual(old.MountIntent, k.MountIntent) {
			return errors.New("workspace cleanup cannot authorize new effects")
		}
		if (pinAdded || mountAdded) && !observationOnly {
			return errors.New("workspace cleanup requires explicit read-only receipt rediscovery")
		}
	}
	if observationOnly {
		if old == nil || old.CleanupIntent == nil || old.MountAbsent != nil || old.PinAbsent != nil || current.State != WorkspaceLeaseReleasePending || next.State != current.State || !reflect.DeepEqual(old, k) || !reflect.DeepEqual(current.Release, next.Release) || (!pinAdded && !mountAdded) {
			return errors.New("workspace rediscovery may only append previously authorized readback receipts")
		}
	}
	if k.MountAbsent != nil && (old == nil || old.MountAbsent == nil) && (old == nil || old.CleanupIntent == nil || k.PinAbsent != nil) {
		return errors.New("workspace mount absence needs a prior cleanup fence and its own commit")
	}
	if k.PinAbsent != nil && (old == nil || old.PinAbsent == nil) && (old == nil || old.MountAbsent == nil || next.State == WorkspaceLeaseReleased) {
		return errors.New("workspace pin absence needs a prior durable mount proof and its own commit")
	}
	if next.State == WorkspaceLeaseReleased && (old == nil || old.PinAbsent == nil) {
		return errors.New("workspace final release precedes durable pin absence")
	}
	return nil
}

// validateWorkspaceKernelOperation closes acquisition after rollback and binds
// Linux intents to their original pre-adoption checkpoint projection. Later
// adoption changes no kernel authority; every other receipt field remains exact.
// The abstract profile only exercises the pure transaction model.
func validateWorkspaceKernelOperation(record WorkspaceAttachmentRecord, create OperationRecord, cleanup *OperationRecord) error {
	k := record.Kernel
	if k == nil {
		return nil
	}
	if create.Operation.ID != record.Owner.OperationID || create.Operation.Type != operation.TypeCreate || create.Operation.Target != record.Owner.Target {
		return errors.New("workspace kernel journal has another original operation")
	}
	if create.HostProfile == HostProfileLinuxM2 {
		expected := map[ownership.Kind]string{ownership.KindInitProcess: k.PinIntent.InitReceiptSHA256, ownership.KindMountNamespace: k.PinIntent.MountNamespaceReceiptSHA256}
		if k.MountIntent != nil {
			expected[ownership.KindRootfsMount] = k.MountIntent.RootfsReceiptSHA256
		}
		for kind, digest := range expected {
			found := false
			for _, receipt := range create.Receipts {
				if receipt.Kind != kind {
					continue
				}
				acquired, err := ownership.WorkspaceAcquisitionReceipt(receipt)
				if err != nil {
					return err
				}
				actual, err := ownership.EvidenceDigest(acquired)
				if err != nil {
					return err
				}
				if found || receipt.Owner != record.Owner || actual != digest {
					return errors.New("workspace intent differs from original namespace/rootfs checkpoint")
				}
				found = true
			}
			if !found {
				return errors.New("workspace intent precedes original namespace/rootfs checkpoint")
			}
		}
	}
	if k.CleanupIntent != nil && record.State != WorkspaceLeaseReleased {
		if cleanup == nil || !cleanup.Operation.State.Active() || cleanup.Operation.ID != k.CleanupIntent.OperationID || cleanup.Operation.Target != record.Owner.Target {
			return errors.New("workspace cleanup lost its exact active operation")
		}
		if cleanup.Operation.Type != operation.TypeDelete && !(cleanup.Operation.Type == operation.TypeCreate && cleanup.Operation.ID == record.Owner.OperationID && cleanup.Operation.Stage == operation.StageRollback && cleanup.RollbackCause != nil) {
			return errors.New("workspace cleanup requires original rollback or exact delete")
		}
	}
	return nil
}
