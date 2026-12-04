//go:build linux

// Package filesystem composes the M4A Image/content/unpack boundary with the
// M4B snapshot, mount, and bundle components behind engine provider contracts.
package filesystem

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"mydocker/internal/bundle"
	"mydocker/internal/content"
	"mydocker/internal/domain"
	imageapi "mydocker/internal/image"
	"mydocker/internal/isolation"
	mountapi "mydocker/internal/mount"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
)

const (
	snapshotLocalID = "filesystem-snapshot"
	overlayLocalID  = "filesystem-overlay"
	bundleLocalID   = "filesystem-bundle"
	sourcePrefix    = "m4b-"
)

// ImageStore verifies one immutable manifest and all content/unpacked inputs
// before the filesystem path may create an Attempt-owned resource.
type ImageStore interface {
	EnsureWithInventory(context.Context, string) (domain.Image, imageapi.Inventory, error)
}

// Snapshotter is the narrow per-Attempt writable-state boundary used by Provider.
type Snapshotter interface {
	Prepare(context.Context, string, string, domain.AttemptID) (snapshot.Snapshot, error)
	Cancel(context.Context, string, string, domain.AttemptID, snapshot.MountState) error
	Get(context.Context, string) (snapshot.Snapshot, error)
	GetForCleanup(context.Context, string) (snapshot.Snapshot, error)
	Mounts(context.Context, string) (snapshot.MountSpec, error)
	Usage(context.Context, string) (snapshot.Usage, error)
	Remove(context.Context, string, snapshot.MountState) error
	Discover(context.Context) (snapshot.RecoverReport, error)
	QuotaInventory(context.Context) (snapshot.QuotaInventory, error)
	Recover(context.Context) (snapshot.RecoverReport, error)
}

// MountManager is the narrow live OverlayFS boundary used by Provider.
type MountManager interface {
	MountRootfs(context.Context, ownership.OwnerKey, string, mountapi.OverlaySpec) (mountapi.Record, error)
	InspectTarget(context.Context, ownership.OwnerKey, string) (mountapi.Inspection, error)
	UnmountAll(context.Context, ownership.OwnerKey) ([]mountapi.UnmountResult, error)
	Recover(context.Context) ([]mountapi.Inspection, error)
}

// BundleBuilder is the narrow realized runtime-input boundary used by Provider.
type BundleBuilder interface {
	Build(context.Context, bundle.Input) (bundle.BuildResult, error)
	Get(context.Context, domain.AttemptID) (bundle.Bundle, error)
	Remove(context.Context, domain.AttemptID, bundle.RuntimeUsePrecondition) error
	Discover(context.Context) (bundle.RecoveryReport, error)
	Recover(context.Context) (bundle.RecoveryReport, error)
}

// RecoveryReport preserves separate Snapshot originals, mount and bundle
// observations so callers never collapse correctness evidence into one count.
type RecoveryReport struct {
	Snapshot snapshot.RecoverReport
	Quota    snapshot.QuotaInventory
	Mounts   []mountapi.Inspection
	Bundle   bundle.RecoveryReport
}

// Provider owns the cross-component validation needed to turn one verified
// manifest digest into an owner-scoped runtime rootfs and bundle.
type Provider struct {
	images         ImageStore
	blobs          content.BlobReader
	snapshots      Snapshotter
	mounts         MountManager
	bundles        BundleBuilder
	quota          *QuotaConfig
	quotaLifecycle sync.RWMutex

	sourceMu sync.RWMutex
	sources  map[providerapi.OpaqueID]sourceBinding
}

// sourceBinding retains only owner-scoped durable evidence needed to resolve
// an opaque source ID for slim; it never grants authority without fresh mount
// and bundle verification.
type sourceBinding struct {
	Scope    providerapi.OwnedReceiptRequest
	TargetID string
}

// NewProvider rejects incomplete M4B wiring before any filesystem intent can be accepted.
func NewProvider(images ImageStore, blobs content.BlobReader, snapshots Snapshotter, mounts MountManager, bundles BundleBuilder) (*Provider, error) {
	if images == nil || blobs == nil || snapshots == nil || mounts == nil || bundles == nil {
		return nil, errors.New("filesystem provider requires image, blob, snapshot, mount, and bundle dependencies")
	}
	return &Provider{
		images: images, blobs: blobs, snapshots: snapshots, mounts: mounts, bundles: bundles,
		sources: make(map[providerapi.OpaqueID]sourceBinding),
	}, nil
}

// DiscoverFilesystem implements the engine's mandatory read-only filesystem
// gate, including entries without a receipt. Private quota records have no
// current public policy binding and cannot authorize adjacent recovery.
func (provider *Provider) DiscoverFilesystem(ctx context.Context) error {
	report, err := provider.Discover(ctx)
	if err != nil {
		return err
	}
	return requireUnboundedRecovery(report.Quota)
}

// Discover verifies all snapshot, mount and bundle inventories without storage
// mutation. MountManager.Recover is its existing read-only inventory API; the
// other Recover methods must never be used here because they can remove staging.
// Complete Snapshot originals are retained across the other component callbacks.
func (provider *Provider) Discover(ctx context.Context) (RecoveryReport, error) {
	var report RecoveryReport
	if provider == nil || ctx == nil {
		return report, errors.New("filesystem discovery requires a provider and context")
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	var acquisitionDigest string
	if provider.quota != nil {
		count, digest, err := provider.quota.Acquisitions.Inspect()
		if err != nil || count != 1 {
			return report, errors.Join(errors.New("private acquisition journal requires explicit recovery authority"), err)
		}
		acquisitionDigest = digest
	}
	var err error
	report.Snapshot, err = provider.snapshots.Discover(ctx)
	if err != nil {
		return report, fmt.Errorf("discover snapshots: %w", err)
	}
	if report.Snapshot.RemovedStaging != 0 || report.Snapshot.SkippedStaging != 0 {
		return report, errors.New("snapshot discovery did not preserve a fully known inventory")
	}
	report.Quota, err = provider.snapshots.QuotaInventory(ctx)
	if err != nil {
		return report, fmt.Errorf("discover Snapshot quota originals: %w", err)
	}
	report.Mounts, err = provider.mounts.Recover(ctx)
	if err != nil {
		return report, fmt.Errorf("discover mounts: %w", err)
	}
	if err := validateRecoveryInventory(report); err != nil {
		return report, err
	}
	report.Bundle, err = provider.bundles.Discover(ctx)
	if err != nil {
		return report, fmt.Errorf("discover bundles: %w", err)
	}
	if report.Bundle.RemovedStaging != 0 {
		return report, errors.New("bundle discovery reported a storage mutation")
	}
	current, err := provider.snapshots.QuotaInventory(ctx)
	if err != nil || !reflect.DeepEqual(current, report.Quota) {
		return report, errors.Join(errors.New("original Snapshot quota inventory changed during filesystem discovery"), err)
	}
	if provider.quota != nil {
		count, digest, err := provider.quota.Acquisitions.Inspect()
		if err != nil || count != 1 || digest != acquisitionDigest {
			return report, errors.Join(errors.New("original acquisition inventory changed during discovery"), err)
		}
	}
	return report, validateRecoveryInventory(report)
}

// Recover requires complete read-only discovery and rejects private quota state
// before any component cleanup, then rechecks returned observations.
// Component methods independently rediscover their own state at action time.
func (provider *Provider) Recover(ctx context.Context) (RecoveryReport, error) {
	if provider.quota != nil {
		return RecoveryReport{}, errors.New("quota recovery activation is unavailable, including an empty acquisition graph")
	}
	report, err := provider.Discover(ctx)
	if err != nil {
		return report, err
	}
	if err := requireUnboundedRecovery(report.Quota); err != nil {
		return report, err
	}
	report.Snapshot, err = provider.snapshots.Recover(ctx)
	if err != nil {
		return report, fmt.Errorf("recover snapshots: %w", err)
	}
	report.Mounts, err = provider.mounts.Recover(ctx)
	if err != nil {
		return report, fmt.Errorf("recover mounts: %w", err)
	}
	if err := validateRecoveryInventory(report); err != nil {
		return report, err
	}
	report.Bundle, err = provider.bundles.Recover(ctx)
	if err != nil {
		return report, fmt.Errorf("recover bundles: %w", err)
	}
	return report, validateRecoveryInventory(report)
}

// validateRecoveryInventory requires a complete Snapshot inventory envelope
// and accepts owned, busy or proven-absent mounts while rejecting unknown entries.
func validateRecoveryInventory(report RecoveryReport) error {
	var issues []error
	if err := validateQuotaInventoryEnvelope(report.Quota); err != nil {
		issues = append(issues, err)
	}
	if report.Snapshot.SkippedStaging != 0 {
		issues = append(issues, errors.New("snapshot recovery retained unproven staging"))
	}
	for _, inspection := range report.Mounts {
		if !inspection.Status.Valid() || inspection.Status == mountapi.StatusUnknown {
			issues = append(issues, fmt.Errorf("mount target %q has unproven recovery identity: %s", inspection.TargetID, inspection.Detail))
		}
	}
	if report.Bundle.PreservedStaging > 0 {
		issues = append(issues, fmt.Errorf("bundle recovery preserved %d unproven staging entries", report.Bundle.PreservedStaging))
	}
	return errors.Join(issues...)
}

// ResolveProcess verifies immutable Image content and merges its process
// defaults with the Container override before any init wrapper is launched.
// The explicit security request remains independently cloned; OCI User never
// supplies or overrides the versioned numeric execution policy.
func (provider *Provider) ResolveProcess(ctx context.Context, request providerapi.ImageProcessRequest) (domain.ProcessSpec, error) {
	return (&ImageResolver{images: provider.images, blobs: provider.blobs}).ResolveProcess(ctx, request)
}

// EnsureSnapshot verifies the M4A Image and atomically prepares one owner-keyed writable snapshot.
func (provider *Provider) EnsureSnapshot(ctx context.Context, request providerapi.SnapshotRequest) (ownership.Receipt, error) {
	provider.quotaLifecycle.RLock()
	defer provider.quotaLifecycle.RUnlock()
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	image, _, err := provider.images.EnsureWithInventory(ctx, request.ImageDigest)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	if image.Digest() != request.ImageDigest {
		return ownership.Receipt{}, providerapi.MarkNoEffect(errors.New("image service returned a different manifest digest"))
	}
	key := snapshotKey(request.Owner)
	value, err := provider.prepareConfiguredSnapshot(ctx, request, key, image.ChainID)
	if err != nil {
		return ownership.Receipt{}, err
	}
	attributes := snapshotAttributes(key, request.AttemptID, request.ImageDigest, image.ChainID)
	return newReceipt(request.Owner, ownership.KindSnapshot, snapshotLocalID, attributes, value)
}

// CancelSnapshot validates the complete original create rollback fence before
// any filesystem observation, then cancels its request when preparation or
// receipt checkpointing failed. It never calls Prepare to manufacture cleanup
// authority; pending and published acquisitions must match the original chain
// and Attempt, while truly absent state does not require a still-available Image.
func (provider *Provider) CancelSnapshot(ctx context.Context, cancel providerapi.SnapshotCancelRequest) (providerapi.CleanupObservation, error) {
	if provider.quota != nil {
		return providerapi.CleanupObservation{}, errors.New("quota cancellation requires the live engine rollback guard")
	}
	if err := cancel.Validate(); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	request := cancel.Request
	if err := provider.requireSnapshotMountAbsent(ctx, request.Owner); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	key := snapshotKey(request.Owner)
	value, getErr := provider.snapshots.Get(ctx, key)
	if errors.Is(getErr, snapshot.ErrNotFound) {
		return cleanupObservation(providerapi.PresenceAbsent), nil
	}
	if getErr != nil && !errors.Is(getErr, snapshot.ErrPending) {
		return providerapi.CleanupObservation{}, getErr
	}
	image, _, err := provider.images.EnsureWithInventory(ctx, request.ImageDigest)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if image.Digest() != request.ImageDigest {
		return providerapi.CleanupObservation{}, errors.New("snapshot cancellation Image differs from original manifest")
	}
	if getErr == nil && (value.Key != key || value.ParentChainID != image.ChainID || value.AttemptID != request.AttemptID) {
		return providerapi.CleanupObservation{}, errors.New("snapshot cancellation differs from original published identity")
	}
	if err := provider.snapshots.Cancel(ctx, key, image.ChainID, request.AttemptID, snapshot.MountStateAbsent); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if _, err := provider.snapshots.Get(ctx, key); !errors.Is(err, snapshot.ErrNotFound) {
		return providerapi.CleanupObservation{}, errors.Join(errors.New("snapshot cancellation did not prove absence"), err)
	}
	return cleanupObservation(providerapi.PresencePresent), nil
}

// requireSnapshotMountAbsent verifies the exact owner target before either form
// of snapshot cleanup; an unknown, foreign or mounted target authorizes nothing.
func (provider *Provider) requireSnapshotMountAbsent(ctx context.Context, owner ownership.OwnerKey) error {
	identifier := targetID(owner)
	observed, err := provider.mounts.InspectTarget(ctx, owner, identifier)
	if err != nil {
		return err
	}
	if observed.Owner != owner || observed.TargetID != identifier || observed.Status != mountapi.StatusAbsent {
		return snapshot.ErrBusy
	}
	return nil
}

// InspectSnapshot reopens snapshot metadata and verifies every immutable receipt attribute before reporting presence.
func (provider *Provider) InspectSnapshot(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	return provider.inspectSnapshot(ctx, scope, false)
}

// InspectSnapshotForCleanup verifies the original receipt against retained
// publication evidence during a fenced delete or rollback. Its presence result
// authorizes only cleanup; normal execution discovery continues to use Get.
func (provider *Provider) InspectSnapshotForCleanup(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	return provider.inspectSnapshot(ctx, scope, true)
}

// inspectSnapshot checks exact receipt evidence. Cleanup alone may read the
// retained original publication during deletion; ordinary inspection never
// treats incomplete creation or deletion as current usable snapshot presence.
func (provider *Provider) inspectSnapshot(ctx context.Context, scope providerapi.OwnedReceiptRequest, cleanup bool) (providerapi.ResourceObservation, error) {
	if err := validateFilesystemScope(scope, ownership.KindSnapshot, snapshotLocalID); err != nil {
		return providerapi.ResourceObservation{}, err
	}
	key, attemptID, err := snapshotIdentity(scope.Receipt)
	if err != nil {
		return unknownObservation(err), nil
	}
	get := provider.snapshots.Get
	if cleanup {
		get = provider.snapshots.GetForCleanup
	}
	value, err := get(ctx, key)
	if errors.Is(err, snapshot.ErrNotFound) {
		return absentObservation(), nil
	}
	if err != nil {
		return unknownObservation(err), nil
	}
	if value.Key != key || value.AttemptID != attemptID || value.ParentChainID != scope.Receipt.Attributes["parent_chain_id"] {
		return unknownObservation(errors.New("snapshot metadata differs from receipt identity")), nil
	}
	expected, err := newReceipt(scope.Owner, ownership.KindSnapshot, snapshotLocalID, scope.Receipt.Attributes, value)
	if err != nil || expected.EvidenceSHA256 != scope.Receipt.EvidenceSHA256 {
		return unknownObservation(errors.New("snapshot evidence differs from receipt")), nil
	}
	return presentObservation(expected.EvidenceSHA256), nil
}

// RemoveSnapshot refuses deletion until MountManager proves the exact owner target absent.
func (provider *Provider) RemoveSnapshot(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.CleanupObservation, error) {
	if provider.quota != nil {
		return providerapi.CleanupObservation{}, errors.New("quota removal requires the live engine rollback guard")
	}
	before, err := provider.InspectSnapshotForCleanup(ctx, scope)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if before.Presence == providerapi.PresenceUnknown {
		return providerapi.CleanupObservation{}, errors.New(before.Reason)
	}
	if err := provider.requireSnapshotMountAbsent(ctx, scope.Owner); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	key, _, err := snapshotIdentity(scope.Receipt)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if err := provider.snapshots.Remove(ctx, key, snapshot.MountStateAbsent); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	after, err := provider.InspectSnapshot(ctx, scope)
	if err != nil || after.Presence != providerapi.PresenceAbsent {
		return providerapi.CleanupObservation{}, errors.Join(errors.New("snapshot removal did not prove absence"), err)
	}
	return cleanupObservation(before.Presence), nil
}

// EnsureOverlayMount converts the verified snapshot mount description into one live owner-scoped OverlayFS mount.
func (provider *Provider) EnsureOverlayMount(ctx context.Context, request providerapi.OverlayMountRequest) (ownership.Receipt, error) {
	provider.quotaLifecycle.RLock()
	defer provider.quotaLifecycle.RUnlock()
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	if observation, err := provider.InspectSnapshot(ctx, providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Snapshot}); err != nil || observation.Presence != providerapi.PresencePresent {
		return ownership.Receipt{}, providerapi.MarkNoEffect(errors.Join(errors.New("overlay requires a verified present snapshot"), err))
	}
	key := request.Snapshot.Attributes["snapshot_key"]
	specification, err := provider.snapshots.Mounts(ctx, key)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	value, err := provider.snapshots.Get(ctx, key)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	expected, err := newReceipt(request.Owner, ownership.KindSnapshot, snapshotLocalID, request.Snapshot.Attributes, value)
	if err != nil || expected.EvidenceSHA256 != request.Snapshot.EvidenceSHA256 {
		return ownership.Receipt{}, providerapi.MarkNoEffect(errors.New("snapshot changed while resolving overlay sources"))
	}
	if err := validateSnapshotMountAccess(value, specification); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	mountSpec := mountapi.OverlaySpec{
		LowerDirs: append([]string(nil), specification.LowerDirs...), UpperDir: specification.UpperDir, WorkDir: specification.WorkDir,
	}
	if specification.Quota != nil {
		value := *specification.Quota
		mountSpec.Quota = &value
	}
	if specification.RootAccess != nil {
		if err := specification.RootAccess.Validate(); err != nil {
			return ownership.Receipt{}, providerapi.MarkNoEffect(err)
		}
		proof := specification.RootAccess
		mountSpec.RootAccess = &mountapi.RootAccessProof{Profile: proof.Profile,
			Parent: mountapi.RootDirectoryIdentity{Device: proof.Parent.Device, Inode: proof.Parent.Inode},
			Upper:  mountapi.RootDirectoryIdentity{Device: proof.Upper.Device, Inode: proof.Upper.Inode},
			Work:   mountapi.RootDirectoryIdentity{Device: proof.Work.Device, Inode: proof.Work.Inode}}
	}
	record, err := provider.mounts.MountRootfs(ctx, request.Owner, targetID(request.Owner), mountSpec)
	if err != nil {
		return ownership.Receipt{}, err
	}
	attributes := map[string]string{
		"target_id": targetID(request.Owner), "snapshot_key": key, "attempt_id": string(request.AttemptID),
	}
	return newReceipt(request.Owner, ownership.KindOverlayMount, overlayLocalID, attributes, record)
}

// InspectOverlayMount combines persisted owner intent with fresh mountinfo evidence and the exact receipt envelope.
func (provider *Provider) InspectOverlayMount(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	observation, _, err := provider.inspectOverlayMount(ctx, scope)
	return observation, err
}

// inspectOverlayMount returns the verified internal mount record alongside the
// path-free observation so usage accounting can interpret only proven fields.
func (provider *Provider) inspectOverlayMount(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, *mountapi.Record, error) {
	if err := validateFilesystemScope(scope, ownership.KindOverlayMount, overlayLocalID); err != nil {
		return providerapi.ResourceObservation{}, nil, err
	}
	target := scope.Receipt.Attributes["target_id"]
	if target == "" || target != targetID(scope.Owner) {
		return unknownObservation(errors.New("overlay target identity differs from owner")), nil, nil
	}
	inspection, err := provider.mounts.InspectTarget(ctx, scope.Owner, target)
	if err != nil {
		return providerapi.ResourceObservation{}, nil, err
	}
	switch inspection.Status {
	case mountapi.StatusAbsent:
		return absentObservation(), nil, nil
	case mountapi.StatusMountedOwned, mountapi.StatusBusy:
		if inspection.Record == nil {
			return unknownObservation(errors.New("owned overlay observation omitted its record")), nil, nil
		}
		if err := inspection.Record.Validate(); err != nil {
			return unknownObservation(errors.New("owned overlay observation returned an invalid record")), nil, nil
		}
		expected, receiptErr := newReceipt(scope.Owner, ownership.KindOverlayMount, overlayLocalID, scope.Receipt.Attributes, *inspection.Record)
		if receiptErr != nil || expected.EvidenceSHA256 != scope.Receipt.EvidenceSHA256 {
			return unknownObservation(errors.New("overlay mount evidence differs from receipt")), nil, nil
		}
		record := inspection.Record.Clone()
		return presentObservation(expected.EvidenceSHA256), &record, nil
	case mountapi.StatusUnknown:
		return unknownObservation(errors.New(inspection.Detail)), nil, nil
	default:
		return unknownObservation(fmt.Errorf("unsupported mount status %q", inspection.Status)), nil, nil
	}
}

// validateSnapshotMountAccess prevents a resolver from dropping or changing versioned access authority between verified snapshot receipt and mount creation.
func validateSnapshotMountAccess(value snapshot.Snapshot, specification snapshot.MountSpec) error {
	if specification.Filesystem != snapshot.FilesystemOverlay || specification.SnapshotKey != value.Key || specification.ParentChainID != value.ParentChainID || specification.AttemptID != value.AttemptID || specification.UpperDir != value.UpperDir || specification.WorkDir != value.WorkDir {
		return errors.New("overlay source specification differs from verified snapshot")
	}
	if value.SchemaVersion == 1 {
		if value.RootAccess != nil || specification.RootAccess != nil || value.Quota != nil || specification.Quota != nil {
			return errors.New("legacy snapshot carries root access authority")
		}
		return nil
	}
	if value.SchemaVersion == 3 || value.SchemaVersion == 4 {
		if value.Quota == nil || specification.Quota == nil || value.Quota.Validate() != nil || value.Quota.SchemaVersion != value.SchemaVersion || *value.Quota != *specification.Quota {
			return errors.New("snapshot quota publication changed or is incomplete")
		}
	} else if value.SchemaVersion != 2 || value.Quota != nil || specification.Quota != nil {
		return errors.New("snapshot quota version differs")
	}
	if value.RootAccess == nil || specification.RootAccess == nil || value.RootAccess.Validate() != nil || *value.RootAccess != *specification.RootAccess || value.RootAccess.Upper != value.UpperIdentity || value.RootAccess.Work != value.WorkIdentity {
		return errors.New("snapshot root access authority changed or is incomplete")
	}
	return nil
}

// FilesystemUsage measures only the writable snapshot upper after the same
// adopted snapshot and live OverlayFS receipts verify on both sides of the
// scan; its result deliberately discards every managed path and option value.
func (provider *Provider) FilesystemUsage(ctx context.Context, request providerapi.FilesystemUsageRequest) (providerapi.FilesystemUsageObservation, error) {
	provider.quotaLifecycle.RLock()
	defer provider.quotaLifecycle.RUnlock()
	if err := request.Validate(); err != nil {
		return providerapi.FilesystemUsageObservation{}, err
	}
	snapshotScope := providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Snapshot}
	overlayScope := providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Overlay}
	beforeSnapshot, err := provider.InspectSnapshot(ctx, snapshotScope)
	if err != nil || beforeSnapshot.Presence != providerapi.PresencePresent {
		return providerapi.FilesystemUsageObservation{}, errors.Join(errors.New("filesystem usage requires a verified present snapshot"), err)
	}
	beforeOverlay, beforeMount, err := provider.inspectOverlayMount(ctx, overlayScope)
	if err != nil || beforeOverlay.Presence != providerapi.PresencePresent || beforeMount == nil {
		return providerapi.FilesystemUsageObservation{}, errors.Join(errors.New("filesystem usage requires a verified live OverlayFS mount"), err)
	}
	key := request.Snapshot.Attributes["snapshot_key"]
	measured, err := provider.snapshots.Usage(ctx, key)
	if err != nil {
		return providerapi.FilesystemUsageObservation{}, err
	}
	afterSnapshot, err := provider.InspectSnapshot(ctx, snapshotScope)
	if err != nil || afterSnapshot.Presence != providerapi.PresencePresent || afterSnapshot.EvidenceSHA256 != beforeSnapshot.EvidenceSHA256 {
		return providerapi.FilesystemUsageObservation{}, errors.Join(errors.New("filesystem snapshot identity changed during usage scan"), err)
	}
	afterOverlay, afterMount, err := provider.inspectOverlayMount(ctx, overlayScope)
	if err != nil || afterOverlay.Presence != providerapi.PresencePresent || afterMount == nil ||
		afterOverlay.EvidenceSHA256 != beforeOverlay.EvidenceSHA256 || afterMount.EvidenceSHA256 != beforeMount.EvidenceSHA256 {
		return providerapi.FilesystemUsageObservation{}, errors.Join(errors.New("filesystem mount identity changed during usage scan"), err)
	}
	instanceID, err := providerapi.FilesystemInstanceID(request.Snapshot)
	if err != nil {
		return providerapi.FilesystemUsageObservation{}, err
	}
	result := providerapi.FilesystemUsageObservation{
		FilesystemInstanceID: instanceID,
		Usage: providerapi.FilesystemUsage{
			Method: providerapi.FilesystemUsageMethodUniqueInodeLstatV1, Scope: providerapi.FilesystemUsageScopeOverlayWritableUpper,
			ApparentBytes: measured.ApparentBytes, AllocatedBytes: measured.AllocatedBytes, Inodes: measured.Inodes,
		},
		MountProfile: providerapi.FilesystemMountProfile{
			Filesystem: providerapi.FilesystemUsageOverlay, ReadbackVerified: true,
			LowerdirCount: uint64(len(afterMount.Spec.LowerDirs)), OptionNames: []string{"lowerdir", "upperdir", "workdir"},
		},
	}
	if err := result.ValidateFor(request); err != nil {
		return providerapi.FilesystemUsageObservation{}, err
	}
	return result, nil
}

// RemoveOverlayMount performs only normal owner-scoped unmounts and clears the corresponding dynamic source binding after verified absence.
func (provider *Provider) RemoveOverlayMount(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.CleanupObservation, error) {
	before, err := provider.InspectOverlayMount(ctx, scope)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if before.Presence == providerapi.PresenceUnknown {
		return providerapi.CleanupObservation{}, errors.New(before.Reason)
	}
	// An absent live mount may still have a valid provider intent and empty
	// target left by an external unmount or a crash. UnmountAll owns the exact
	// cleanup contract for both mounted and already-absent intents, so every
	// verified non-unknown path must pass through it before absence is released.
	if _, err := provider.mounts.UnmountAll(ctx, scope.Owner); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	after, err := provider.InspectOverlayMount(ctx, scope)
	if err != nil || after.Presence != providerapi.PresenceAbsent {
		return providerapi.CleanupObservation{}, errors.Join(errors.New("OverlayFS removal did not prove absence"), err)
	}
	provider.removeSource(sourceID(scope.Owner))
	return cleanupObservation(before.Presence), nil
}

// EnsureBundle loads verified OCI config defaults and atomically builds the exact runtime input over the live overlay mount.
func (provider *Provider) EnsureBundle(ctx context.Context, request providerapi.BundleRequest) (ownership.Receipt, error) {
	provider.quotaLifecycle.RLock()
	defer provider.quotaLifecycle.RUnlock()
	if provider.quota != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(errors.New("quota runtime bundle requires namespace retention and execution guard wiring"))
	}
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	snapshotObservation, err := provider.InspectSnapshot(ctx, providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Snapshot})
	if err != nil || snapshotObservation.Presence != providerapi.PresencePresent {
		return ownership.Receipt{}, providerapi.MarkNoEffect(errors.Join(errors.New("bundle requires a verified present snapshot"), err))
	}
	overlayObservation, err := provider.InspectOverlayMount(ctx, providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Overlay})
	if err != nil || overlayObservation.Presence != providerapi.PresencePresent {
		return ownership.Receipt{}, providerapi.MarkNoEffect(errors.Join(errors.New("bundle requires a verified present OverlayFS mount"), err))
	}
	image, _, err := provider.images.EnsureWithInventory(ctx, request.ImageDigest)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	if image.Digest() != request.ImageDigest {
		return ownership.Receipt{}, providerapi.MarkNoEffect(errors.New("image service returned a different manifest digest"))
	}
	defaults, err := provider.imageDefaults(ctx, image)
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	inspection, err := provider.mounts.InspectTarget(ctx, request.Owner, targetID(request.Owner))
	if err != nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(err)
	}
	if inspection.Status != mountapi.StatusMountedOwned || inspection.Record == nil {
		return ownership.Receipt{}, providerapi.MarkNoEffect(errors.New("bundle requires a verified owned OverlayFS mount"))
	}
	key := request.Snapshot.Attributes["snapshot_key"]
	result, err := provider.bundles.Build(ctx, bundle.Input{
		AttemptID: request.AttemptID, ImageDigest: image.Digest(), ChainID: image.ChainID,
		RootFS: bundle.RootFSIdentity{
			SnapshotKey: key, ManagedRoot: filepath.Dir(inspection.Record.Target), Path: inspection.Record.Target,
			EvidenceSHA256: "sha256:" + inspection.Record.EvidenceSHA256,
		},
		Image: defaults, Process: request.Process.Clone(), Limits: request.Limits.Clone(), RootfsView: request.RootfsView.Clone(), Workspace: request.Workspace.Clone(),
		Namespaces: bundle.NamespaceInputs{
			SandboxUTS: request.SandboxNamespaces.UTS.LocalID, SandboxIPC: request.SandboxNamespaces.IPC.LocalID,
			SandboxNetwork: request.SandboxNamespaces.Network.LocalID,
			AttemptPID:     request.PID.LocalID, AttemptMount: request.Mount.LocalID,
		},
		CgroupID: request.Cgroup.LocalID,
	})
	if err != nil {
		return ownership.Receipt{}, err
	}
	attributes := bundleAttributes(request.Owner, request.AttemptID, image, key)
	if request.Workspace != nil {
		attributes["workspace_binding_sha256"], err = request.Workspace.EvidenceDigest()
		if err != nil {
			return ownership.Receipt{}, providerapi.MarkRollbackRequired(err)
		}
	}
	if request.RootfsView != nil {
		attributes["rootfs_view_profile"] = request.RootfsView.Profile
	}
	if err := validateBundleAttributes(request.Owner, attributes, result.Bundle); err != nil {
		return ownership.Receipt{}, err
	}
	return newReceipt(request.Owner, ownership.KindBundle, bundleLocalID, attributes, result.Bundle)
}

// InspectBundle verifies checksum, owner, immutable Image/snapshot identity, and receipt evidence without assuming the mount is live.
func (provider *Provider) InspectBundle(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	if err := validateFilesystemScope(scope, ownership.KindBundle, bundleLocalID); err != nil {
		return providerapi.ResourceObservation{}, err
	}
	attemptID := domain.AttemptID(scope.Receipt.Attributes["attempt_id"])
	if err := attemptID.Validate(); err != nil {
		return unknownObservation(err), nil
	}
	value, err := provider.bundles.Get(ctx, attemptID)
	if errors.Is(err, bundle.ErrNotFound) {
		return absentObservation(), nil
	}
	if err != nil {
		return unknownObservation(err), nil
	}
	if err := validateBundleAttributes(scope.Owner, scope.Receipt.Attributes, value); err != nil {
		return unknownObservation(err), nil
	}
	expected, err := newReceipt(scope.Owner, ownership.KindBundle, bundleLocalID, scope.Receipt.Attributes, value)
	if err != nil || expected.EvidenceSHA256 != scope.Receipt.EvidenceSHA256 {
		return unknownObservation(errors.New("bundle evidence differs from receipt")), nil
	}
	return presentObservation(expected.EvidenceSHA256), nil
}

// RemoveBundle withdraws the exact Attempt bundle after serialized engine
// teardown has removed its dependent in-namespace rootfs and will not resolve it again.
func (provider *Provider) RemoveBundle(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.CleanupObservation, error) {
	before, err := provider.InspectBundle(ctx, scope)
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if before.Presence == providerapi.PresenceUnknown {
		return providerapi.CleanupObservation{}, errors.New(before.Reason)
	}
	attemptID := domain.AttemptID(scope.Receipt.Attributes["attempt_id"])
	value, err := provider.bundles.Get(ctx, attemptID)
	if errors.Is(err, bundle.ErrNotFound) && before.Presence == providerapi.PresenceAbsent {
		return cleanupObservation(before.Presence), nil
	}
	if err != nil {
		return providerapi.CleanupObservation{}, err
	}
	if err := provider.bundles.Remove(ctx, attemptID, bundle.RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: value.ChecksumSHA256}); err != nil {
		return providerapi.CleanupObservation{}, err
	}
	after, err := provider.InspectBundle(ctx, scope)
	if err != nil || after.Presence != providerapi.PresenceAbsent {
		return providerapi.CleanupObservation{}, errors.Join(errors.New("bundle removal did not prove absence"), err)
	}
	provider.removeSource(sourceID(scope.Owner))
	return cleanupObservation(before.Presence), nil
}

// ResolveBundle verifies the realized bundle and its exact live mount before registering the opaque rootfs source for slim.
func (provider *Provider) ResolveBundle(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.ResolvedBundle, error) {
	provider.quotaLifecycle.RLock()
	defer provider.quotaLifecycle.RUnlock()
	resolved, target, err := provider.resolveBundle(ctx, scope)
	if err != nil {
		return providerapi.ResolvedBundle{}, err
	}
	provider.sourceMu.Lock()
	provider.sources[resolved.RootfsSourceID] = sourceBinding{Scope: providerapi.OwnedReceiptRequest{Owner: scope.Owner, Receipt: scope.Receipt.Clone()}, TargetID: target}
	provider.sourceMu.Unlock()
	return resolved, nil
}

// Resolve implements slim.SourceCatalog by translating only a previously
// bundle-verified opaque identity into its freshly verified managed mount path.
func (provider *Provider) Resolve(ctx context.Context, id providerapi.OpaqueID) (isolation.RootfsConfig, error) {
	provider.quotaLifecycle.RLock()
	defer provider.quotaLifecycle.RUnlock()
	if err := id.Validate(); err != nil {
		return isolation.RootfsConfig{}, err
	}
	provider.sourceMu.RLock()
	binding, found := provider.sources[id]
	provider.sourceMu.RUnlock()
	if !found {
		return isolation.RootfsConfig{}, errors.New("M4B rootfs source is not registered by a verified bundle")
	}
	resolved, target, err := provider.resolveBundle(ctx, binding.Scope)
	if err != nil {
		return isolation.RootfsConfig{}, err
	}
	if resolved.RootfsSourceID != id || target != binding.TargetID {
		return isolation.RootfsConfig{}, errors.New("M4B rootfs source binding changed during resolution")
	}
	inspection, err := provider.mounts.InspectTarget(ctx, binding.Scope.Owner, target)
	if err != nil || inspection.Status != mountapi.StatusMountedOwned || inspection.Record == nil {
		return isolation.RootfsConfig{}, errors.Join(errors.New("M4B rootfs mount is not verified present"), err)
	}
	config := isolation.RootfsConfig{AllowedRoot: filepath.Dir(inspection.Record.Target), Rootfs: inspection.Record.Target}
	if err := config.Validate(); err != nil {
		return isolation.RootfsConfig{}, err
	}
	return config, nil
}

// IsManagedSourceID reports whether an opaque source identity belongs to the
// M4B dynamic namespace; it performs no lookup or host observation.
func IsManagedSourceID(id providerapi.OpaqueID) bool {
	value := string(id)
	if !strings.HasPrefix(value, sourcePrefix) || len(value) != len(sourcePrefix)+64 {
		return false
	}
	for _, character := range value[len(sourcePrefix):] {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

// resolveBundle returns a runtime projection only after the bundle receipt and live rootfs mount agree.
func (provider *Provider) resolveBundle(ctx context.Context, scope providerapi.OwnedReceiptRequest) (providerapi.ResolvedBundle, string, error) {
	observation, err := provider.InspectBundle(ctx, scope)
	if err != nil || observation.Presence != providerapi.PresencePresent {
		return providerapi.ResolvedBundle{}, "", errors.Join(errors.New("runtime bundle is not verified present"), err)
	}
	attemptID := domain.AttemptID(scope.Receipt.Attributes["attempt_id"])
	value, err := provider.bundles.Get(ctx, attemptID)
	if err != nil {
		return providerapi.ResolvedBundle{}, "", err
	}
	if err := validateBundleAttributes(scope.Owner, scope.Receipt.Attributes, value); err != nil {
		return providerapi.ResolvedBundle{}, "", err
	}
	verified, err := newReceipt(scope.Owner, ownership.KindBundle, bundleLocalID, scope.Receipt.Attributes, value)
	if err != nil || verified.EvidenceSHA256 != scope.Receipt.EvidenceSHA256 {
		return providerapi.ResolvedBundle{}, "", errors.Join(errors.New("bundle changed during runtime resolution"), err)
	}
	target := scope.Receipt.Attributes["target_id"]
	inspection, err := provider.mounts.InspectTarget(ctx, scope.Owner, target)
	if err != nil || inspection.Status != mountapi.StatusMountedOwned || inspection.Record == nil {
		return providerapi.ResolvedBundle{}, "", errors.Join(errors.New("bundle rootfs mount is not verified present"), err)
	}
	if value.RootFS.Path != inspection.Record.Target || value.RootFS.EvidenceSHA256 != "sha256:"+inspection.Record.EvidenceSHA256 {
		return providerapi.ResolvedBundle{}, "", errors.New("bundle rootfs identity differs from live mount evidence")
	}
	resolved := providerapi.ResolvedBundle{
		Process: value.Process.Clone(), RootfsSourceID: sourceID(scope.Owner), BundleEvidenceSHA256: scope.Receipt.EvidenceSHA256,
		RootfsView: value.RootfsView.Clone(), Workspace: value.Workspace.Clone(),
	}
	if err := resolved.ValidateFor(scope); err != nil {
		return providerapi.ResolvedBundle{}, "", err
	}
	return resolved, target, nil
}

// imageDefaults opens the digest-addressed config once, hashes the exact bytes
// it parses, and converts only the currently supported process subset. Image
// User remains unsupported in the first restricted profile increment, so a
// non-empty value fails closed even when numeric execution security is supplied.
// The original reader must close successfully before defaults are returned; a
// late Close error is joined with any earlier read, hash or config failure.
func (provider *Provider) imageDefaults(ctx context.Context, image domain.Image) (bundle.ImageDefaults, error) {
	return (&ImageResolver{images: provider.images, blobs: provider.blobs}).imageDefaults(ctx, image)
}

// validateFilesystemScope checks generic receipt integrity plus the one deterministic local role identity.
func validateFilesystemScope(scope providerapi.OwnedReceiptRequest, kind ownership.Kind, localID string) error {
	if err := scope.ValidateFor(ownership.ProviderFilesystem, kind); err != nil {
		return err
	}
	if scope.Receipt.LocalID != localID {
		return errors.New("filesystem receipt local identity is not canonical")
	}
	return nil
}

// newReceipt binds component evidence and path-free attributes to the exact acquisition owner.
func newReceipt(owner ownership.OwnerKey, kind ownership.Kind, localID string, attributes map[string]string, component any) (ownership.Receipt, error) {
	digest, err := ownership.EvidenceDigest(struct {
		SchemaVersion uint32             `json:"schema_version"`
		Owner         ownership.OwnerKey `json:"owner"`
		Kind          ownership.Kind     `json:"kind"`
		LocalID       string             `json:"local_id"`
		Attributes    map[string]string  `json:"attributes"`
		Component     any                `json:"component"`
	}{ownership.SchemaVersion, owner, kind, localID, attributes, component})
	if err != nil {
		return ownership.Receipt{}, err
	}
	receipt := ownership.Receipt{
		SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderFilesystem,
		Kind: kind, LocalID: localID, Owner: owner, EvidenceSHA256: digest, Attributes: attributes,
	}
	if err := receipt.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	return receipt, nil
}

// snapshotAttributes returns the complete path-free identity persisted with a snapshot receipt.
func snapshotAttributes(key string, attemptID domain.AttemptID, imageDigest, chainID string) map[string]string {
	return map[string]string{
		"snapshot_key": key, "attempt_id": string(attemptID), "image_digest": imageDigest, "parent_chain_id": chainID,
	}
}

// snapshotIdentity validates and returns the key and Attempt identity encoded by a snapshot receipt.
func snapshotIdentity(receipt ownership.Receipt) (string, domain.AttemptID, error) {
	key := receipt.Attributes["snapshot_key"]
	attemptID := domain.AttemptID(receipt.Attributes["attempt_id"])
	if key == "" || key != snapshotKey(receipt.Owner) {
		return "", "", errors.New("snapshot key differs from receipt owner")
	}
	if err := attemptID.Validate(); err != nil {
		return "", "", err
	}
	if err := domain.ValidateSHA256Digest("snapshot.image_digest", receipt.Attributes["image_digest"]); err != nil {
		return "", "", err
	}
	if err := domain.ValidateSHA256Digest("snapshot.parent_chain_id", receipt.Attributes["parent_chain_id"]); err != nil {
		return "", "", err
	}
	return key, attemptID, nil
}

// bundleAttributes returns the immutable path-free identity required to validate and resolve a bundle receipt.
func bundleAttributes(owner ownership.OwnerKey, attemptID domain.AttemptID, image domain.Image, snapshotKey string) map[string]string {
	return map[string]string{
		"attempt_id": string(attemptID), "target_id": targetID(owner), "snapshot_key": snapshotKey,
		"image_digest": image.Digest(), "chain_id": image.ChainID, "rootfs_source_id": string(sourceID(owner)),
	}
}

// validateBundleAttributes compares every receipt identity with the checksum-validated realized bundle.
func validateBundleAttributes(owner ownership.OwnerKey, attributes map[string]string, value bundle.Bundle) error {
	workspaceSHA, workspacePresent := attributes["workspace_binding_sha256"]
	if value.Workspace == nil {
		if workspacePresent {
			return errors.New("legacy bundle receipt contains Workspace binding")
		}
	} else {
		if err := value.Workspace.ValidateFor(owner, value.Workspace.SandboxID, value.Owner.AttemptID, value.ImageDigest, value.Process); err != nil {
			return err
		}
		digest, err := value.Workspace.EvidenceDigest()
		if err != nil {
			return err
		}
		if !workspacePresent || workspaceSHA != digest {
			return errors.New("bundle Workspace binding differs from receipt")
		}
	}
	profile, present := attributes["rootfs_view_profile"]
	if (value.RootfsView == nil && present) || (value.RootfsView != nil && (!present || profile != value.RootfsView.Profile)) {
		return errors.New("bundle rootfs view differs from receipt identity")
	}
	if attributes["attempt_id"] != string(value.Owner.AttemptID) || attributes["target_id"] != targetID(owner) ||
		attributes["snapshot_key"] != value.RootFS.SnapshotKey || attributes["image_digest"] != value.ImageDigest ||
		attributes["chain_id"] != value.ChainID || attributes["rootfs_source_id"] != string(sourceID(owner)) {
		return errors.New("bundle metadata differs from receipt identity")
	}
	return nil
}

// snapshotKey derives a stable opaque key that carries the complete operation owner token.
func snapshotKey(owner ownership.OwnerKey) string { return owner.Token }

// targetID derives the unique mount target identity for one Container create owner.
func targetID(owner ownership.OwnerKey) string { return owner.Token }

// sourceID derives the only slim-visible opaque rootfs identity for one verified owner bundle.
func sourceID(owner ownership.OwnerKey) providerapi.OpaqueID {
	return providerapi.OpaqueID(sourcePrefix + owner.Token)
}

// removeSource forgets a runtime-only source mapping after its bundle or mount is gone.
func (provider *Provider) removeSource(id providerapi.OpaqueID) {
	provider.sourceMu.Lock()
	delete(provider.sources, id)
	provider.sourceMu.Unlock()
}

// presentObservation returns verified live presence bound to one ownership evidence digest.
func presentObservation(evidence string) providerapi.ResourceObservation {
	return providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: evidence}
}

// absentObservation returns verified absence without retaining stale object evidence.
func absentObservation() providerapi.ResourceObservation {
	return providerapi.ResourceObservation{Presence: providerapi.PresenceAbsent, Verified: true}
}

// unknownObservation bounds an unprovable component diagnostic without authorizing mutation.
func unknownObservation(err error) providerapi.ResourceObservation {
	reason := "filesystem resource observation is unavailable"
	if err != nil && strings.TrimSpace(err.Error()) != "" {
		reason = err.Error()
	}
	return providerapi.ResourceObservation{Presence: providerapi.PresenceUnknown, Reason: reason}
}

// cleanupObservation converts prior verified presence into removed versus already-absent disposition.
func cleanupObservation(before providerapi.Presence) providerapi.CleanupObservation {
	disposition := providerapi.CleanupRemoved
	if before == providerapi.PresenceAbsent {
		disposition = providerapi.CleanupAlreadyAbsent
	}
	return providerapi.CleanupObservation{Disposition: disposition, After: absentObservation()}
}
