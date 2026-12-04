package provider

import (
	"context"
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// FilesystemProvider exposes every M4B snapshot, OverlayFS, and bundle effect
// as a separate owner-scoped checkpoint. Implementations must rediscover by
// durable owner metadata and verify live mounts before authorizing cleanup.
type FilesystemProvider interface {
	// DiscoverFilesystem rejects unknown managed entries, including those without receipts, using only read-only observations before any recovery effect.
	DiscoverFilesystem(context.Context) error
	// ResolveProcess verifies immutable Image config and deterministically merges the caller's structured overrides before init creation.
	ResolveProcess(context.Context, ImageProcessRequest) (domain.ProcessSpec, error)
	// EnsureSnapshot prepares or rediscovers one per-Attempt writable snapshot over a verified Image chain.
	EnsureSnapshot(context.Context, SnapshotRequest) (ownership.Receipt, error)
	// CancelSnapshot validates the complete original create rollback fence before observing or canceling its receipt-free acquisition.
	CancelSnapshot(context.Context, SnapshotCancelRequest) (CleanupObservation, error)
	// InspectSnapshot verifies presence or absence of one exact snapshot receipt.
	InspectSnapshot(context.Context, OwnedReceiptRequest) (ResourceObservation, error)
	// InspectSnapshotForCleanup compares the original publication during an already-fenced delete or rollback; it never asserts current usability.
	InspectSnapshotForCleanup(context.Context, OwnedReceiptRequest) (ResourceObservation, error)
	// RemoveSnapshot removes one exact snapshot only after its mount is proved absent.
	RemoveSnapshot(context.Context, OwnedReceiptRequest) (CleanupObservation, error)
	// EnsureOverlayMount mounts or rediscovers one owner-scoped merged view from the snapshot specification.
	EnsureOverlayMount(context.Context, OverlayMountRequest) (ownership.Receipt, error)
	// InspectOverlayMount compares durable owner metadata with the live mount table.
	InspectOverlayMount(context.Context, OwnedReceiptRequest) (ResourceObservation, error)
	// RemoveOverlayMount performs a verified non-lazy unmount and proves the target absent.
	RemoveOverlayMount(context.Context, OwnedReceiptRequest) (CleanupObservation, error)
	// EnsureBundle atomically builds or rediscovers one versioned runtime bundle from structured inputs.
	EnsureBundle(context.Context, BundleRequest) (ownership.Receipt, error)
	// InspectBundle verifies one exact owner-bound bundle publication.
	InspectBundle(context.Context, OwnedReceiptRequest) (ResourceObservation, error)
	// RemoveBundle removes one exact bundle only after its runtime user is absent.
	RemoveBundle(context.Context, OwnedReceiptRequest) (CleanupObservation, error)
	// ResolveBundle revalidates a bundle plus its mounted rootfs and returns the structured runtime input.
	ResolveBundle(context.Context, OwnedReceiptRequest) (ResolvedBundle, error)
	// FilesystemUsage returns a path-free writable-upper measurement only after the exact adopted snapshot and live OverlayFS receipts verify before and after the scan.
	FilesystemUsage(context.Context, FilesystemUsageRequest) (FilesystemUsageObservation, error)
}

const (
	// FilesystemUsageMethodUniqueInodeLstatV1 identifies the no-follow walk that counts each Unix device/inode pair once.
	FilesystemUsageMethodUniqueInodeLstatV1 = "unique_inode_lstat_v1"
	// FilesystemUsageScopeOverlayWritableUpper excludes the shared immutable lower image from per-Attempt accounting.
	FilesystemUsageScopeOverlayWritableUpper = "overlay_writable_upper"
	// FilesystemUsageOverlay identifies the only live filesystem profile accepted by the M4B query.
	FilesystemUsageOverlay = "overlay"
	// FilesystemUsageMaximumLowerdirs matches the bounded OverlayFS provider input accepted by M4B.
	FilesystemUsageMaximumLowerdirs = uint64(128)
)

// FilesystemUsageRequest binds a read-only scan to the exact adopted snapshot
// and OverlayFS receipts in one authoritative Container/Attempt inventory.
type FilesystemUsageRequest struct {
	Owner       ownership.OwnerKey `json:"owner"`
	AttemptID   domain.AttemptID   `json:"attempt_id"`
	ImageDigest string             `json:"image_digest"`
	Snapshot    ownership.Receipt  `json:"snapshot"`
	Overlay     ownership.Receipt  `json:"overlay"`
}

// Validate rejects pending, cross-owner, cross-Attempt, or mutable filesystem
// identities before a provider may inspect any snapshot or live mount.
func (request FilesystemUsageRequest) Validate() error {
	if err := request.Owner.Validate(); err != nil {
		return fmt.Errorf("filesystem usage owner: %w", err)
	}
	if request.Owner.Target.Kind != operation.TargetContainer {
		return errors.New("filesystem usage owner must target a Container")
	}
	if err := request.AttemptID.Validate(); err != nil {
		return err
	}
	if err := domain.ValidateSHA256Digest("filesystem_usage.image_digest", request.ImageDigest); err != nil {
		return err
	}
	for _, dependency := range []struct {
		name    string
		receipt ownership.Receipt
		kind    ownership.Kind
	}{
		{name: "snapshot", receipt: request.Snapshot, kind: ownership.KindSnapshot},
		{name: "overlay", receipt: request.Overlay, kind: ownership.KindOverlayMount},
	} {
		if err := validateReceipt(request.Owner, dependency.receipt, ownership.ProviderFilesystem, dependency.kind); err != nil {
			return fmt.Errorf("filesystem usage %s: %w", dependency.name, err)
		}
		if !dependency.receipt.Adopted {
			return fmt.Errorf("filesystem usage %s receipt must be adopted by the Attempt inventory", dependency.name)
		}
	}
	if request.Snapshot.Attributes["attempt_id"] != string(request.AttemptID) ||
		request.Snapshot.Attributes["image_digest"] != request.ImageDigest {
		return errors.New("filesystem usage snapshot differs from the requested Attempt or Image")
	}
	if request.Overlay.Attributes["attempt_id"] != string(request.AttemptID) ||
		request.Overlay.Attributes["snapshot_key"] == "" ||
		request.Overlay.Attributes["snapshot_key"] != request.Snapshot.Attributes["snapshot_key"] {
		return errors.New("filesystem usage OverlayFS mount differs from the requested snapshot")
	}
	return nil
}

// FilesystemUsage contains only bounded numeric writable-upper accounting and
// its fixed method/scope vocabulary; it never carries a managed host path.
type FilesystemUsage struct {
	Method         string `json:"method"`
	Scope          string `json:"scope"`
	ApparentBytes  uint64 `json:"apparent_bytes"`
	AllocatedBytes uint64 `json:"allocated_bytes"`
	Inodes         uint64 `json:"inodes"`
}

// Validate requires the implemented accounting semantics and the upper-root
// inode that makes even an otherwise empty writable layer observable.
func (usage FilesystemUsage) Validate() error {
	if usage.Method != FilesystemUsageMethodUniqueInodeLstatV1 || usage.Scope != FilesystemUsageScopeOverlayWritableUpper {
		return errors.New("filesystem usage method or scope is unsupported")
	}
	if usage.Inodes == 0 {
		return errors.New("filesystem usage must include the writable upper root inode")
	}
	if usage.AllocatedBytes%512 != 0 {
		return errors.New("filesystem usage allocated bytes must use 512-byte stat blocks")
	}
	return nil
}

// FilesystemMountProfile is the path-free portion of a verified live mount
// readback needed to interpret one writable-upper usage sample.
type FilesystemMountProfile struct {
	Filesystem       string   `json:"filesystem"`
	ReadbackVerified bool     `json:"readback_verified"`
	LowerdirCount    uint64   `json:"lowerdir_count"`
	OptionNames      []string `json:"option_names"`
}

// Validate accepts only the current single OverlayFS profile and exact sorted
// option-name vocabulary, never option values from mountinfo or mount intent.
func (profile FilesystemMountProfile) Validate() error {
	if profile.Filesystem != FilesystemUsageOverlay || !profile.ReadbackVerified || profile.LowerdirCount == 0 || profile.LowerdirCount > FilesystemUsageMaximumLowerdirs {
		return errors.New("filesystem mount profile requires verified OverlayFS readback and between one and 128 lowerdirs")
	}
	want := []string{"lowerdir", "upperdir", "workdir"}
	if len(profile.OptionNames) != len(want) {
		return errors.New("filesystem mount profile option names are incomplete")
	}
	for index := range want {
		if profile.OptionNames[index] != want[index] {
			return errors.New("filesystem mount profile option names must be sorted and canonical")
		}
	}
	return nil
}

// FilesystemUsageObservation is the provider's path-free result bound to one
// opaque snapshot-derived identity and one verified live OverlayFS profile.
type FilesystemUsageObservation struct {
	FilesystemInstanceID string                 `json:"filesystem_instance_id"`
	Usage                FilesystemUsage        `json:"usage"`
	MountProfile         FilesystemMountProfile `json:"mount_profile"`
}

// ValidateFor recomputes the opaque identity from the supplied owner-bound
// snapshot receipt and validates all path-free measurement semantics.
func (observation FilesystemUsageObservation) ValidateFor(request FilesystemUsageRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	expectedID, err := FilesystemInstanceID(request.Snapshot)
	if err != nil {
		return err
	}
	if observation.FilesystemInstanceID != expectedID {
		return errors.New("filesystem usage instance identity differs from its snapshot receipt")
	}
	if err := observation.Usage.Validate(); err != nil {
		return err
	}
	return observation.MountProfile.Validate()
}

// FilesystemInstanceID derives a public opaque SHA-256 identity without
// exposing the internal receipt evidence or any receipt attributes.
func FilesystemInstanceID(snapshotReceipt ownership.Receipt) (string, error) {
	if err := snapshotReceipt.Validate(); err != nil {
		return "", fmt.Errorf("filesystem instance snapshot receipt: %w", err)
	}
	if snapshotReceipt.Provider != ownership.ProviderFilesystem || snapshotReceipt.Kind != ownership.KindSnapshot {
		return "", errors.New("filesystem instance identity requires a snapshot receipt")
	}
	digest, err := ownership.EvidenceDigest(struct {
		Schema                  string `json:"schema"`
		SnapshotReceiptEvidence string `json:"snapshot_receipt_evidence"`
	}{Schema: "filesystem_instance_v1", SnapshotReceiptEvidence: snapshotReceipt.EvidenceSHA256})
	if err != nil {
		return "", err
	}
	return "sha256:" + digest, nil
}

// ImageProcessRequest binds optional structured Container process overrides
// to one immutable manifest identity. A nil argv permits Image Entrypoint/Cmd;
// an explicitly empty argv remains invalid.
type ImageProcessRequest struct {
	ImageDigest string                        `json:"image_digest"`
	Process     domain.ProcessSpec            `json:"process"`
	RootfsView  *domain.AttemptRootfsViewSpec `json:"rootfs_view,omitempty"`
}

// Validate rejects a mutable or malformed Image identity and unsafe process overrides.
func (request ImageProcessRequest) Validate() error {
	if err := request.RootfsView.ValidateFor(request.ImageDigest, "", request.Process); err != nil {
		return fmt.Errorf("image process rootfs view: %w", err)
	}
	if err := domain.ValidateSHA256Digest("image_process.image_digest", request.ImageDigest); err != nil {
		return err
	}
	return request.Process.ValidateImageOverride()
}

// SnapshotRequest carries the original durable Container create provenance for
// one Attempt-owned snapshot. Callers must verify its binding and Sandbox from
// one Store view; this request does not extend any persisted snapshot schema.
type SnapshotRequest struct {
	Owner         ownership.OwnerKey    `json:"owner"`
	SandboxID     domain.SandboxID      `json:"sandbox_id"`
	AttemptID     domain.AttemptID      `json:"attempt_id"`
	ImageDigest   string                `json:"image_digest"`
	CreateBinding SnapshotCreateBinding `json:"create_binding"`
}

// Validate requires complete original create provenance and rejects crossed
// owners, Attempts, operation identities and noncanonical manifest digests.
func (request SnapshotRequest) Validate() error {
	if err := request.Owner.Validate(); err != nil {
		return fmt.Errorf("snapshot owner: %w", err)
	}
	if request.Owner.Target.Kind != operation.TargetContainer {
		return errors.New("snapshot owner must target a Container")
	}
	if err := request.AttemptID.Validate(); err != nil {
		return err
	}
	if err := request.SandboxID.Validate(); err != nil {
		return err
	}
	if err := request.CreateBinding.Validate(); err != nil {
		return err
	}
	if request.CreateBinding.CreateOperationID != request.Owner.OperationID ||
		string(request.CreateBinding.ContainerID) != request.Owner.Target.ID ||
		request.CreateBinding.AttemptID != request.AttemptID {
		return errors.New("snapshot request differs from its original Container create binding")
	}
	return domain.ValidateSHA256Digest("snapshot.image_digest", request.ImageDigest)
}

// OverlayMountRequest binds one mount target to the exact pending snapshot
// receipt created earlier in the same acquisition journal.
type OverlayMountRequest struct {
	Owner     ownership.OwnerKey `json:"owner"`
	AttemptID domain.AttemptID   `json:"attempt_id"`
	Snapshot  ownership.Receipt  `json:"snapshot"`
}

// Validate rejects a mount request whose snapshot, owner, or Attempt scope is incomplete.
func (request OverlayMountRequest) Validate() error {
	if err := request.AttemptID.Validate(); err != nil {
		return err
	}
	if err := validateReceipt(request.Owner, request.Snapshot, ownership.ProviderFilesystem, ownership.KindSnapshot); err != nil {
		return fmt.Errorf("overlay snapshot: %w", err)
	}
	if request.Snapshot.Adopted {
		return errors.New("overlay acquisition requires a pending snapshot receipt")
	}
	return nil
}

// BundleRequest contains only structured, already verified inputs used to
// generate the Attempt's runtime bundle. The provider resolves Image config
// defaults by immutable digest and never receives an Image reference.
type BundleRequest struct {
	Workspace         *ownership.WorkspaceAttachmentBinding `json:"workspace,omitempty"`
	Owner             ownership.OwnerKey                    `json:"owner"`
	SandboxID         domain.SandboxID                      `json:"sandbox_id"`
	AttemptID         domain.AttemptID                      `json:"attempt_id"`
	ImageDigest       string                                `json:"image_digest"`
	Snapshot          ownership.Receipt                     `json:"snapshot"`
	Overlay           ownership.Receipt                     `json:"overlay"`
	Cgroup            ownership.Receipt                     `json:"cgroup"`
	PID               ownership.Receipt                     `json:"pid"`
	Mount             ownership.Receipt                     `json:"mount"`
	SandboxNamespaces SandboxNamespaces                     `json:"sandbox_namespaces"`
	Process           domain.ProcessSpec                    `json:"process"`
	Limits            domain.ResolvedResourceLimits         `json:"limits"`
	RootfsView        *domain.AttemptRootfsViewSpec         `json:"rootfs_view,omitempty"`
}

// Validate rejects a bundle unless every Attempt-owned dependency shares one
// owner and the adopted Sandbox namespaces belong to the requested Sandbox.
func (request BundleRequest) Validate() error {
	if err := domain.ValidateWallTimeProcess(request.Limits.WallTimeLimitMilliseconds, request.Process); err != nil {
		return err
	}
	if request.Workspace != nil {
		if err := request.Workspace.ValidateFor(request.Owner, request.SandboxID, request.AttemptID, request.ImageDigest, request.Process); err != nil {
			return err
		}
	}
	if err := request.RootfsView.ValidateFor(request.ImageDigest, "", request.Process); err != nil {
		return fmt.Errorf("bundle rootfs view: %w", err)
	}
	if err := request.SandboxID.Validate(); err != nil {
		return err
	}
	if err := request.AttemptID.Validate(); err != nil {
		return err
	}
	if err := domain.ValidateSHA256Digest("bundle.image_digest", request.ImageDigest); err != nil {
		return err
	}
	dependencies := []struct {
		name     string
		receipt  ownership.Receipt
		provider ownership.Provider
		kind     ownership.Kind
	}{
		{name: "snapshot", receipt: request.Snapshot, provider: ownership.ProviderFilesystem, kind: ownership.KindSnapshot},
		{name: "overlay", receipt: request.Overlay, provider: ownership.ProviderFilesystem, kind: ownership.KindOverlayMount},
		{name: "cgroup", receipt: request.Cgroup, provider: ownership.ProviderCgroupV2, kind: ownership.KindAttemptCgroup},
		{name: "pid", receipt: request.PID, provider: ownership.ProviderLinux, kind: ownership.KindPIDNamespace},
		{name: "mount", receipt: request.Mount, provider: ownership.ProviderLinux, kind: ownership.KindMountNamespace},
	}
	for _, dependency := range dependencies {
		if err := validateReceipt(request.Owner, dependency.receipt, dependency.provider, dependency.kind); err != nil {
			return fmt.Errorf("bundle %s: %w", dependency.name, err)
		}
		if dependency.receipt.Adopted {
			return fmt.Errorf("bundle %s receipt must remain pending during acquisition", dependency.name)
		}
	}
	if err := request.SandboxNamespaces.ValidateFor(request.SandboxID); err != nil {
		return fmt.Errorf("bundle Sandbox namespaces: %w", err)
	}
	if request.Snapshot.Attributes["attempt_id"] != string(request.AttemptID) ||
		request.Snapshot.Attributes["image_digest"] != request.ImageDigest {
		return errors.New("bundle snapshot identity differs from the requested Attempt or Image")
	}
	if request.Overlay.Attributes["attempt_id"] != string(request.AttemptID) ||
		request.Overlay.Attributes["snapshot_key"] != request.Snapshot.Attributes["snapshot_key"] {
		return errors.New("bundle overlay identity differs from the requested snapshot")
	}
	if err := request.Process.ValidateImageOverride(); err != nil {
		return fmt.Errorf("bundle process override: %w", err)
	}
	return request.Limits.Validate()
}

// ResolvedBundle is the minimum verified bundle projection consumed by the
// current in-process runtime boundary. RootfsSourceID remains opaque; only the
// configured source catalog may translate it to a managed host path.
type ResolvedBundle struct {
	Workspace            *ownership.WorkspaceAttachmentBinding `json:"workspace,omitempty"`
	Process              domain.ProcessSpec                    `json:"process"`
	RootfsSourceID       OpaqueID                              `json:"rootfs_source_id"`
	BundleEvidenceSHA256 string                                `json:"bundle_evidence_sha256"`
	RootfsView           *domain.AttemptRootfsViewSpec         `json:"rootfs_view,omitempty"`
}

// ValidateFor binds one resolved runtime input to the exact durable bundle receipt.
func (bundle ResolvedBundle) ValidateFor(scope OwnedReceiptRequest) error {
	if err := ValidateWorkspaceBundleBinding(bundle.Workspace, scope.Receipt); err != nil {
		return err
	}
	if bundle.Workspace != nil {
		if err := bundle.Workspace.ValidateFor(scope.Owner, bundle.Workspace.SandboxID, bundle.Workspace.AttemptID, scope.Receipt.Attributes["image_digest"], bundle.Process); err != nil {
			return err
		}
	}
	if err := scope.ValidateFor(ownership.ProviderFilesystem, ownership.KindBundle); err != nil {
		return err
	}
	if err := bundle.Process.Validate(); err != nil {
		return fmt.Errorf("resolved bundle process: %w", err)
	}
	if err := validateBundleRootfsView(bundle.RootfsView, scope.Receipt); err != nil {
		return err
	}
	if err := bundle.RootfsView.ValidateFor(scope.Receipt.Attributes["image_digest"], "", bundle.Process); err != nil {
		return fmt.Errorf("resolved bundle rootfs view: %w", err)
	}
	if err := bundle.RootfsSourceID.Validate(); err != nil {
		return fmt.Errorf("resolved bundle rootfs source: %w", err)
	}
	if (bundle.RootfsView != nil || bundle.Workspace != nil) && scope.Receipt.Attributes["rootfs_source_id"] != string(bundle.RootfsSourceID) {
		return errors.New("resolved bundle rootfs source differs from its ownership receipt")
	}
	if bundle.BundleEvidenceSHA256 != scope.Receipt.EvidenceSHA256 {
		return errors.New("resolved bundle evidence does not match its ownership receipt")
	}
	return nil
}
