package provider

import (
	"context"
	"errors"
	"os"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

// ValidateIOWorkload confines the new policy to a managed immutable image and
// restricted private-devpts view. Nil preserves every historical admission path.
func ValidateIOWorkload(policy *domain.IOPolicy, image string, process domain.ProcessSpec, view *domain.AttemptRootfsViewSpec) error {
	if policy == nil {
		return nil
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	if err := domain.ValidateSHA256Digest("I/O image", image); err != nil {
		return err
	}
	if process.Security == nil || process.Security.Profile != "restricted-v1" || view == nil || view.Profile != "private-devpts-v1" {
		return errors.New("managed I/O requires a restricted OCI image and private-devpts view")
	}
	return view.ValidateFor(image, "", process)
}

// IOStorageRequest identifies existing original snapshot and overlay receipts;
// it cannot request a new storage root or supply a host path.
type IOStorageRequest struct {
	Owner     ownership.OwnerKey
	AttemptID domain.AttemptID
	Snapshot  ownership.Receipt
	Overlay   ownership.Receipt
}

// Validate checks both pending and adopted originals without mutating either.
func (request IOStorageRequest) Validate() error {
	for _, part := range []struct {
		receipt ownership.Receipt
		kind    ownership.Kind
	}{{request.Snapshot, ownership.KindSnapshot}, {request.Overlay, ownership.KindOverlayMount}} {
		if err := (OwnedReceiptRequest{Owner: request.Owner, Receipt: part.receipt}).ValidateFor(ownership.ProviderFilesystem, part.kind); err != nil {
			return err
		}
		if part.receipt.Attributes["attempt_id"] != string(request.AttemptID) {
			return errors.New("I/O storage receipt belongs to another Attempt")
		}
	}
	if request.Overlay.Attributes["snapshot_key"] == "" || request.Overlay.Attributes["snapshot_key"] != request.Snapshot.Attributes["snapshot_key"] {
		return errors.New("I/O storage receipts disagree on snapshot")
	}
	return request.AttemptID.Validate()
}

// IOStorageReadback lends three real immutable lower/exclusive upper/work FDs
// under the owner's existing lifecycle guards. The callback must not close or
// retain them; paths remain internal mount inputs and are never API authority.
type IOStorageReadback struct {
	LowerPath     string
	UpperPath     string
	WorkPath      string
	Files         [3]*os.File
	OverlayRoot   *os.File
	OverlayTarget string
}

// IOStorageSources is implemented only by the real managed storage owner; an
// unsupported provider rejects the new policy rather than claiming completeness.
type IOStorageSources interface {
	WithIOStorageSources(context.Context, IOStorageRequest, func(IOStorageReadback) error) error
}

// IOWorkspaceSources retains the original exclusive attachment and source
// authority throughout one final I/O admission callback.
type IOWorkspaceSources interface {
	WithIOWorkspaceSource(context.Context, WorkspaceMountObservationRequest, func(*os.File) error) error
}

// IOAdmissionRequest binds the final effect to immutable public policy and every
// already-owned runtime/storage receipt. Existing never authorizes another write.
type IOAdmissionRequest struct {
	Executor       *ExecutorIOBinding `json:"executor,omitempty"`
	Owner          ownership.OwnerKey
	SandboxID      domain.SandboxID
	AttemptID      domain.AttemptID
	Policy         domain.IOPolicy
	Init           ownership.Receipt
	MountNamespace ownership.Receipt
	Cgroup         ownership.Receipt
	Rootfs         ownership.Receipt
	Storage        IOStorageRequest
	Workspace      *WorkspaceMountObservationRequest
	Existing       *ownership.IOIntent
}

// Validate checks the complete final receipt graph before any owner is borrowed.
func (request IOAdmissionRequest) Validate() error {
	if err := validateExecutorIO(request); err != nil {
		return err
	}
	if err := request.Policy.Validate(); err != nil {
		return err
	}
	if err := request.Storage.Validate(); err != nil {
		return err
	}
	if request.Storage.Owner != request.Owner || request.Storage.AttemptID != request.AttemptID {
		return errors.New("I/O storage and runtime scopes differ")
	}
	for _, part := range []struct {
		receipt  ownership.Receipt
		provider ownership.Provider
		kind     ownership.Kind
	}{{request.Init, ownership.ProviderLinux, ownership.KindInitProcess}, {request.MountNamespace, ownership.ProviderLinux, ownership.KindMountNamespace}, {request.Rootfs, ownership.ProviderLinux, ownership.KindRootfsMount}, {request.Cgroup, ownership.ProviderCgroupV2, ownership.KindAttemptCgroup}} {
		if err := (OwnedReceiptRequest{Owner: request.Owner, Receipt: part.receipt}).ValidateFor(part.provider, part.kind); err != nil {
			return err
		}
		if part.receipt.Attributes["attempt_id"] != string(request.AttemptID) {
			return errors.New("I/O runtime receipt has another Attempt")
		}
	}
	if request.Cgroup.Attributes["sandbox_id"] != string(request.SandboxID) {
		return errors.New("I/O cgroup has another Sandbox")
	}
	if request.Workspace != nil {
		if err := request.Workspace.Validate(); err != nil {
			return err
		}
		if request.Workspace.Pin.Plan.Binding.Owner != request.Owner || request.Workspace.Pin.Plan.Binding.AttemptID != request.AttemptID {
			return errors.New("I/O Workspace has another owner")
		}
	}
	if request.Existing != nil {
		if err := request.Existing.Validate(); err != nil {
			return err
		}
		if request.Existing.Owner != request.Owner || request.Existing.AttemptID != request.AttemptID || request.Existing.SandboxID != request.SandboxID || request.Existing.Policy != request.Policy {
			return errors.New("I/O persisted intent has another immutable request")
		}
	}
	return request.SandboxID.Validate()
}

// IOAdmission coordinates a durable engine intent with one guarded final kernel
// effect. The fresh call invokes persist before writes; restored calls are read
// only and require the exact existing live seal. Verify never writes or seals.
type IOAdmission interface {
	AdmitIO(context.Context, IOAdmissionRequest, func(ownership.IOIntent) error) (ownership.Receipt, error)
	VerifyIO(context.Context, IOAdmissionRequest) error
}

// IOCgroupRequest carries the immutable pre-effect directory identity for
// cleanup after the init, source namespace or filesystem has already gone.
// It is not authority to configure limits or release a workload.
type IOCgroupRequest struct {
	Intent ownership.IOIntent
	Cgroup ownership.Receipt
}

// Validate binds the exact logical owner receipt to the durable actual inode.
func (request IOCgroupRequest) Validate() error {
	if err := request.Intent.Validate(); err != nil {
		return err
	}
	if err := (OwnedReceiptRequest{Owner: request.Intent.Owner, Receipt: request.Cgroup}).ValidateFor(ownership.ProviderCgroupV2, ownership.KindAttemptCgroup); err != nil {
		return err
	}
	digest, err := ownership.OriginalReceiptDigest(request.Cgroup)
	if err != nil || digest != request.Intent.CgroupReceiptSHA256 || request.Cgroup.Attributes["sandbox_id"] != string(request.Intent.SandboxID) || request.Cgroup.Attributes["attempt_id"] != string(request.Intent.AttemptID) {
		return errors.New("I/O cleanup differs from original cgroup receipt")
	}
	return nil
}

// IOCgroupOwner verifies and removes only the original directory; observation
// proves lifetime, not live I/O enforcement. No method writes unlimited.
type IOCgroupOwner interface {
	ObserveIOCgroup(context.Context, IOCgroupRequest) (ResourceObservation, error)
	RemoveIOCgroup(context.Context, IOCgroupRequest) (CleanupObservation, error)
}
