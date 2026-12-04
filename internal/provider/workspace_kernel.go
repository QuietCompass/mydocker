package provider

import (
	"context"
	"errors"
	"reflect"
	"strconv"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
)

// WorkspacePinPlanRequest binds namespace borrowing to the original create receipts and immutable exclusive lease.
type WorkspacePinPlanRequest struct {
	Binding        ownership.WorkspaceAttachmentBinding `json:"binding"`
	Init           ownership.Receipt                    `json:"init"`
	MountNamespace ownership.Receipt                    `json:"mount_namespace"`
	Cgroup         ownership.Receipt                    `json:"cgroup"`
}

// Validate rejects receipt substitutions before a provider may borrow a descriptor or inspect storage.
func (r WorkspacePinPlanRequest) Validate() error {
	if err := r.Binding.Validate(); err != nil {
		return err
	}
	for _, entry := range []struct {
		receipt ownership.Receipt
		kind    ownership.Kind
	}{{r.Init, ownership.KindInitProcess}, {r.MountNamespace, ownership.KindMountNamespace}} {
		if err := (OwnedReceiptRequest{Owner: r.Binding.Owner, Receipt: entry.receipt}).ValidateFor(ownership.ProviderLinux, entry.kind); err != nil {
			return err
		}
		if entry.receipt.Attributes["attempt_id"] != string(r.Binding.AttemptID) {
			return errors.New("workspace namespace receipt has another Attempt")
		}
	}
	if r.Cgroup.Attributes["attempt_id"] != string(r.Binding.AttemptID) || r.Cgroup.Attributes["sandbox_id"] != string(r.Binding.SandboxID) {
		return errors.New("workspace cgroup receipt has another Sandbox or Attempt")
	}
	return (OwnedReceiptRequest{Owner: r.Binding.Owner, Receipt: r.Cgroup}).ValidateFor(ownership.ProviderCgroupV2, ownership.KindAttemptCgroup)
}

// WorkspaceNamespaceReadback is supplied only by an outer strong process/namespace callback; its inode alone is not owner authority.
type WorkspaceNamespaceReadback struct {
	BootID    string
	Namespace ownership.WorkspaceNamespaceIdentity
	Cgroup    WorkspaceCgroupIdentity
}

// WorkspaceCgroupIdentity is captured from a held cgroup2 FD with live init membership, then retained in the backend's boot-scoped pin journal.
type WorkspaceCgroupIdentity struct {
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	MountID uint64 `json:"mount_id"`
}

// Validate requires all current-kernel identity components without asserting membership or emptiness.
func (i WorkspaceCgroupIdentity) Validate() error {
	if i.Device == 0 || i.Inode == 0 || i.MountID == 0 {
		return errors.New("workspace cgroup identity incomplete")
	}
	return nil
}

// WorkspaceNamespaceAccess serializes original init/ns verification with descriptor borrowing and exact Attempt quiescence checks.
type WorkspaceNamespaceAccess interface {
	WithWorkspaceMountNamespace(context.Context, WorkspacePinPlanRequest, func(context.Context, int, WorkspaceNamespaceReadback) error) error
}

// WorkspaceQuiescenceVerifier requires the exact init exit and owned Attempt cgroup emptiness; a missing wrapper alone is insufficient.
type WorkspaceQuiescenceVerifier interface {
	VerifyWorkspaceAttemptQuiescent(context.Context, WorkspacePinPlanRequest, WorkspaceCgroupIdentity) error
}

// WorkspacePinRequest carries the state-durable permission that must precede backend effects.
type WorkspacePinRequest struct {
	Plan   WorkspacePinPlanRequest      `json:"plan"`
	Intent ownership.WorkspacePinIntent `json:"intent"`
}

// Validate compares whole original receipts with their durable intent digests without claiming a kernel readback.
func (r WorkspacePinRequest) Validate() error {
	if err := r.Plan.Validate(); err != nil {
		return err
	}
	if err := r.Intent.Validate(); err != nil {
		return err
	}
	b, _ := r.Plan.Binding.EvidenceDigest()
	i, _ := ownership.EvidenceDigest(r.Plan.Init)
	n, _ := ownership.EvidenceDigest(r.Plan.MountNamespace)
	if r.Intent.BindingSHA256 != b || r.Intent.Owner != r.Plan.Binding.Owner || r.Intent.AttemptID != r.Plan.Binding.AttemptID || r.Intent.InitReceiptSHA256 != i || r.Intent.MountNamespaceReceiptSHA256 != n {
		return errors.New("workspace pin intent differs from original authority")
	}
	return nil
}

// WorkspaceMountRequest supplies independent rootfs ACK evidence after the pin and mount intent have been committed.
type WorkspaceMountRequest struct {
	Pin        WorkspacePinRequest               `json:"pin"`
	PinReceipt ownership.Receipt                 `json:"pin_receipt"`
	Intent     ownership.WorkspaceMountIntent    `json:"intent"`
	Rootfs     ownership.Receipt                 `json:"rootfs"`
	Evidence   isolation.WorkspaceRootfsEvidence `json:"evidence"`
}

// WorkspaceMountObservationRequest binds read-only recovery to durable intent and original receipts without inventing a fresh shim ACK.
type WorkspaceMountObservationRequest struct {
	Pin        WorkspacePinRequest            `json:"pin"`
	PinReceipt ownership.Receipt              `json:"pin_receipt"`
	Intent     ownership.WorkspaceMountIntent `json:"intent"`
	Rootfs     ownership.Receipt              `json:"rootfs"`
}

// Validate checks the complete original authority; an observer must separately read the saved realization and current kernel state.
func (r WorkspaceMountObservationRequest) Validate() error {
	if err := r.Pin.Validate(); err != nil {
		return err
	}
	if err := r.Intent.Validate(); err != nil {
		return err
	}
	if err := ValidateWorkspaceKernelReceipt(r.PinReceipt, r.Pin, ownership.KindWorkspaceNamespacePin); err != nil {
		return err
	}
	if err := (OwnedReceiptRequest{Owner: r.Pin.Plan.Binding.Owner, Receipt: r.Rootfs}).ValidateFor(ownership.ProviderLinux, ownership.KindRootfsMount); err != nil {
		return err
	}
	if r.Rootfs.Attributes["attempt_id"] != string(r.Pin.Plan.Binding.AttemptID) {
		return errors.New("workspace rootfs receipt has another Attempt")
	}
	b, _ := r.Pin.Plan.Binding.EvidenceDigest()
	p, _ := r.Pin.Intent.EvidenceDigest()
	pr, _ := ownership.EvidenceDigest(r.PinReceipt)
	s, _ := r.Pin.Plan.Binding.Source.EvidenceDigest()
	root, _ := ownership.EvidenceDigest(r.Rootfs)
	if r.Intent.BindingSHA256 != b || r.Intent.PinIntentSHA256 != p || r.Intent.PinReceiptSHA256 != pr || r.Intent.SourceSHA256 != s || r.Intent.RootfsReceiptSHA256 != root || r.Intent.Target != r.Pin.Plan.Binding.Target || r.Intent.Mode != r.Pin.Plan.Binding.Mode {
		return errors.New("workspace mount authority differs")
	}
	return nil
}

// Observation copies original immutable authority while leaving actual ACK evidence in the creation request and durable backend journal.
func (r WorkspaceMountRequest) Observation() WorkspaceMountObservationRequest {
	return WorkspaceMountObservationRequest{Pin: r.Pin.Clone(), PinReceipt: r.PinReceipt.Clone(), Intent: r.Intent, Rootfs: r.Rootfs.Clone()}
}

// Clone detaches original receipt maps before recovery crosses a provider boundary.
func (r WorkspaceMountObservationRequest) Clone() WorkspaceMountObservationRequest {
	r.Pin = r.Pin.Clone()
	r.PinReceipt = r.PinReceipt.Clone()
	r.Rootfs = r.Rootfs.Clone()
	return r
}

// Validate binds the fixed target and independently observed root to the exact source, namespace, receipts and lease.
func (r WorkspaceMountRequest) Validate() error {
	if err := r.Observation().Validate(); err != nil {
		return err
	}
	b, _ := r.Pin.Plan.Binding.EvidenceDigest()
	if err := r.Evidence.ValidateFor(b, r.Pin.Intent.TargetMountNamespace.Inode); err != nil {
		return err
	}
	for _, pair := range []struct {
		object isolation.RootfsViewObjectIdentity
		path   ownership.WorkspacePathIdentity
	}{{r.Evidence.Root, r.Intent.Root}, {r.Evidence.Target, r.Intent.TargetDirectory}} {
		major, minor := uint64(pair.object.DeviceMajor), uint64(pair.object.DeviceMinor)
		device := (major&0xfff)<<8 | (major&0xfffff000)<<32 | (minor & 0xff) | (minor&0xffffff00)<<12
		if pair.path.Device != device || pair.path.Inode != pair.object.Inode || pair.path.MountID != pair.object.MountID {
			return errors.New("workspace mount intent differs from independent rootfs ACK")
		}
	}
	if r.Evidence.BootID != r.Pin.Intent.BootID || r.Evidence.MountNamespaceDevice != r.Pin.Intent.TargetMountNamespace.Device {
		return errors.New("workspace mount namespace differs from independent rootfs ACK")
	}
	return nil
}

// WorkspaceCleanupRequest carries an already committed cleanup fence, including optional facts absent during partial creation.
type WorkspaceCleanupRequest struct {
	Pin          WorkspacePinRequest                        `json:"pin"`
	PinReceipt   *ownership.Receipt                         `json:"pin_receipt,omitempty"`
	MountIntent  *ownership.WorkspaceMountIntent            `json:"mount_intent,omitempty"`
	MountReceipt *ownership.Receipt                         `json:"mount_receipt,omitempty"`
	Intent       ownership.WorkspaceAttachmentCleanupIntent `json:"intent"`
}

// Validate freezes the original acquisition high-watermark and never promotes a missing mount intent into authority.
func (r WorkspaceCleanupRequest) Validate() error {
	if err := r.Pin.Validate(); err != nil {
		return err
	}
	if err := r.Intent.Validate(); err != nil {
		return err
	}
	b, _ := r.Pin.Plan.Binding.EvidenceDigest()
	p, _ := r.Pin.Intent.EvidenceDigest()
	m := ""
	if r.PinReceipt != nil {
		if err := ValidateWorkspaceKernelReceipt(*r.PinReceipt, r.Pin, ownership.KindWorkspaceNamespacePin); err != nil {
			return err
		}
	}
	if r.MountIntent != nil {
		if err := r.MountIntent.Validate(); err != nil {
			return err
		}
		m, _ = r.MountIntent.EvidenceDigest()
		if r.PinReceipt == nil {
			return errors.New("workspace mount intent requires pin receipt")
		}
		pr, _ := ownership.EvidenceDigest(*r.PinReceipt)
		s, _ := r.Pin.Plan.Binding.Source.EvidenceDigest()
		if r.MountIntent.BindingSHA256 != b || r.MountIntent.PinIntentSHA256 != p || r.MountIntent.PinReceiptSHA256 != pr || r.MountIntent.SourceSHA256 != s || r.MountIntent.Mode != r.Pin.Plan.Binding.Mode || r.MountIntent.Target != r.Pin.Plan.Binding.Target {
			return errors.New("workspace cleanup mount intent differs")
		}
	}
	if r.MountReceipt != nil {
		if err := ValidateWorkspaceKernelReceipt(*r.MountReceipt, r.Pin, ownership.KindWorkspaceMount); err != nil {
			return err
		}
		if m == "" || r.MountReceipt.Attributes["mount_intent_sha256"] != m {
			return errors.New("workspace cleanup mount receipt differs")
		}
	}
	if r.Intent.BindingSHA256 != b || r.Intent.Owner != r.Pin.Plan.Binding.Owner || r.Intent.AttemptID != r.Pin.Plan.Binding.AttemptID || r.Intent.PinIntentSHA256 != p || r.Intent.MountIntentSHA256 != m {
		return errors.New("workspace cleanup fence differs")
	}
	return nil
}

// WorkspaceUnpinRequest requires the complete independently durable mount-absence proof before dropping the final pin.
type WorkspaceUnpinRequest struct {
	Cleanup     WorkspaceCleanupRequest
	MountAbsent ownership.WorkspaceMountAbsenceProof
}

// Validate checks complete proof provenance; the backend must also reread its own durable proof before unpinning.
func (r WorkspaceUnpinRequest) Validate() error {
	if err := r.Cleanup.Validate(); err != nil {
		return err
	}
	if err := r.MountAbsent.Validate(); err != nil {
		return err
	}
	c, _ := r.Cleanup.Intent.EvidenceDigest()
	s, _ := r.Cleanup.Pin.Plan.Binding.Source.EvidenceDigest()
	if r.MountAbsent.CleanupIntentSHA256 != c || r.MountAbsent.SourceSHA256 != s || r.MountAbsent.TargetMountNamespace != r.Cleanup.Pin.Intent.TargetMountNamespace {
		return errors.New("workspace unpin proof differs")
	}
	return nil
}

// WorkspaceKernelObservation distinguishes verified absence from a recovered receipt; errors carry no usable receipt.
type WorkspaceKernelObservation struct {
	Presence Presence
	Receipt  *ownership.Receipt
}

// WorkspaceAttachmentProvider is the independent lease kernel backend; observations never acquire resources and cleanup never recreates them.
type WorkspaceAttachmentProvider interface {
	PlanPin(context.Context, WorkspacePinPlanRequest) (ownership.WorkspacePinIntent, error)
	EnsurePin(context.Context, WorkspacePinRequest) (ownership.Receipt, error)
	InspectPin(context.Context, WorkspacePinRequest) (WorkspaceKernelObservation, error)
	EnsureMount(context.Context, WorkspaceMountRequest) (ownership.Receipt, error)
	InspectMount(context.Context, WorkspaceMountRequest) (WorkspaceKernelObservation, error)
	InspectRetainedMount(context.Context, WorkspaceMountObservationRequest) (WorkspaceKernelObservation, error)
	RemoveMount(context.Context, WorkspaceCleanupRequest) (ownership.WorkspaceMountAbsenceProof, error)
	RemovePin(context.Context, WorkspaceUnpinRequest) (ownership.WorkspacePinAbsenceProof, error)
}

// ValidateWorkspaceKernelReceipt confines an independent receipt to its original lease and pin intent; backend callers must additionally compare exact realized evidence.
func ValidateWorkspaceKernelReceipt(receipt ownership.Receipt, pin WorkspacePinRequest, kind ownership.Kind) error {
	if err := receipt.Validate(); err != nil {
		return err
	}
	b, _ := pin.Plan.Binding.EvidenceDigest()
	p, _ := pin.Intent.EvidenceDigest()
	binding := pin.Plan.Binding
	count := 7
	if kind == ownership.KindWorkspaceMount {
		count = 8
	} else if kind != ownership.KindWorkspaceNamespacePin {
		return errors.New("unsupported workspace kernel receipt kind")
	}
	if len(receipt.Attributes) != count || receipt.LocalID != pin.Intent.PinKey || receipt.Provider != ownership.ProviderLinux || receipt.Kind != kind || receipt.Owner != binding.Owner || receipt.Adopted || receipt.Attributes["workspace_binding_sha256"] != b || receipt.Attributes["attempt_id"] != string(binding.AttemptID) || receipt.Attributes["pin_intent_sha256"] != p || receipt.Attributes["workspace_id"] != string(binding.WorkspaceID) || receipt.Attributes["workspace_generation"] != strconv.FormatUint(uint64(binding.WorkspaceGeneration), 10) || receipt.Attributes["mode"] != string(binding.Mode) || receipt.Attributes["target"] != binding.Target {
		return errors.New("workspace kernel receipt scope differs")
	}
	return nil
}

// Clone detaches original receipt maps before descriptor borrowing crosses a provider boundary.
func (r WorkspacePinPlanRequest) Clone() WorkspacePinPlanRequest {
	r.Init = r.Init.Clone()
	r.MountNamespace = r.MountNamespace.Clone()
	r.Cgroup = r.Cgroup.Clone()
	return r
}

// Clone detaches the immutable plan while preserving the exact state intent value.
func (r WorkspacePinRequest) Clone() WorkspacePinRequest { r.Plan = r.Plan.Clone(); return r }

// Clone detaches all receipt attributes and ACK option slices without normalizing historical evidence.
func (r WorkspaceMountRequest) Clone() WorkspaceMountRequest {
	r.Pin = r.Pin.Clone()
	r.PinReceipt = r.PinReceipt.Clone()
	r.Rootfs = r.Rootfs.Clone()
	r.Evidence = r.Evidence.Clone()
	return r
}

// Clone preserves absent partial-acquisition facts and detaches every supplied receipt.
func (r WorkspaceCleanupRequest) Clone() WorkspaceCleanupRequest {
	r.Pin = r.Pin.Clone()
	if r.PinReceipt != nil {
		v := r.PinReceipt.Clone()
		r.PinReceipt = &v
	}
	if r.MountReceipt != nil {
		v := r.MountReceipt.Clone()
		r.MountReceipt = &v
	}
	if r.MountIntent != nil {
		v := *r.MountIntent
		r.MountIntent = &v
	}
	return r
}

// Clone keeps the immutable typed mount proof separate from mutable caller-owned receipt maps.
func (r WorkspaceUnpinRequest) Clone() WorkspaceUnpinRequest { r.Cleanup = r.Cleanup.Clone(); return r }

// SameWorkspaceKernelReceipt compares every immutable attribute without accepting merely equal diagnostic hashes.
func SameWorkspaceKernelReceipt(left, right ownership.Receipt) bool {
	return reflect.DeepEqual(left, right)
}
