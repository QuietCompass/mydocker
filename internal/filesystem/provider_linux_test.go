//go:build linux

package filesystem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"mydocker/internal/bundle"
	"mydocker/internal/content"
	"mydocker/internal/domain"
	imageapi "mydocker/internal/image"
	"mydocker/internal/mount"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/rootfsview"
	"mydocker/internal/security"
	"mydocker/internal/snapshot"
)

// providerCallLog records dependency calls so tests can assert acquisition,
// recovery, and cleanup ordering without performing a real mount.
type providerCallLog struct {
	mu    sync.Mutex
	calls []string
}

// add appends one dependency-boundary call to the deterministic test trace.
func (log *providerCallLog) add(call string) {
	log.mu.Lock()
	defer log.mu.Unlock()
	log.calls = append(log.calls, call)
}

// snapshot returns an independent copy of the current dependency trace.
func (log *providerCallLog) snapshot() []string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]string(nil), log.calls...)
}

// fakeImageStore exposes one immutable Image and records every availability check.
type fakeImageStore struct {
	log       *providerCallLog
	image     domain.Image
	ensureErr error
}

// EnsureWithInventory implements the provider's local-only Image availability boundary.
func (store *fakeImageStore) EnsureWithInventory(_ context.Context, digest string) (domain.Image, imageapi.Inventory, error) {
	store.log.add("image.ensure")
	if store.ensureErr != nil {
		return domain.Image{}, imageapi.Inventory{}, store.ensureErr
	}
	if digest != store.image.Digest() {
		return domain.Image{}, imageapi.Inventory{}, fmt.Errorf("unexpected Image digest %q", digest)
	}
	return store.image.Clone(), imageapi.Inventory{}, nil
}

// fakeBlobReader serves the verified OCI config bytes needed to construct a bundle.
type fakeBlobReader struct {
	log        *providerCallLog
	descriptor content.Descriptor
	payload    []byte
	verifyErr  error
	openErr    error
}

// Open returns a fresh reader for the configured immutable config payload.
func (reader *fakeBlobReader) Open(_ context.Context, digest content.Digest) (io.ReadCloser, error) {
	reader.log.add("blob.open")
	if reader.openErr != nil {
		return nil, reader.openErr
	}
	if digest != reader.descriptor.Digest {
		return nil, content.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(append([]byte(nil), reader.payload...))), nil
}

// Stat returns path-free size evidence for the configured config blob.
func (reader *fakeBlobReader) Stat(_ context.Context, digest content.Digest) (content.Info, error) {
	reader.log.add("blob.stat")
	if digest != reader.descriptor.Digest {
		return content.Info{}, content.ErrNotFound
	}
	return content.Info{Digest: digest, Size: int64(len(reader.payload))}, nil
}

// Verify requires the complete descriptor rather than treating a matching digest as sufficient.
func (reader *fakeBlobReader) Verify(_ context.Context, descriptor content.Descriptor) (content.Info, error) {
	reader.log.add("blob.verify")
	if reader.verifyErr != nil {
		return content.Info{}, reader.verifyErr
	}
	if descriptor != reader.descriptor {
		return content.Info{}, content.ErrContentMismatch
	}
	return content.Info{Digest: descriptor.Digest, Size: descriptor.Size}, nil
}

// fakeSnapshotter owns deterministic in-memory snapshot metadata and structured mount specs.
type fakeSnapshotter struct {
	mu            sync.Mutex
	log           *providerCallLog
	entries       map[string]snapshot.Snapshot
	getHook       func(snapshot.Snapshot) snapshot.Snapshot
	usage         snapshot.Usage
	usageErr      error
	usageHook     func()
	discoverErr   error
	quotaRead     func() (snapshot.QuotaInventory, error)
	removed       []snapshot.MountState
	pending       map[string]bool
	deleting      map[string]bool
	cancelErr     error
	cancellations []snapshotCancelCall
}

// QuotaInventory supplies a complete empty observation unless a recovery test
// injects private originals or drift; it never performs an acquisition effect.
func (snapshotter *fakeSnapshotter) QuotaInventory(context.Context) (snapshot.QuotaInventory, error) {
	if snapshotter.quotaRead != nil {
		return snapshotter.quotaRead()
	}
	return snapshot.QuotaInventory{SchemaVersion: 1, EvidenceSHA256: strings.Repeat("a", 64)}, nil
}

// snapshotCancelCall retains every original cancellation argument so provider
// tests can reject cleanup that substitutes a chain, Attempt or mount precondition.
type snapshotCancelCall struct {
	Key        string
	Chain      string
	Attempt    domain.AttemptID
	MountState snapshot.MountState
}

// Cancel checks the retained original fake graph and never calls Prepare, then
// models the snapshotter's durable cancellation by removing that exact entry.
func (snapshotter *fakeSnapshotter) Cancel(_ context.Context, key, chain string, attempt domain.AttemptID, state snapshot.MountState) error {
	snapshotter.log.add("snapshot.cancel")
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	snapshotter.cancellations = append(snapshotter.cancellations, snapshotCancelCall{key, chain, attempt, state})
	if snapshotter.cancelErr != nil {
		return snapshotter.cancelErr
	}
	if state != snapshot.MountStateAbsent {
		return snapshot.ErrMountStateUnknown
	}
	if value, found := snapshotter.entries[key]; found && (value.ParentChainID != chain || value.AttemptID != attempt) {
		return snapshot.ErrConflict
	}
	delete(snapshotter.entries, key)
	delete(snapshotter.pending, key)
	delete(snapshotter.deleting, key)
	return nil
}

// Prepare publishes one in-memory snapshot with Attempt-exclusive upper/work identities.
func (snapshotter *fakeSnapshotter) Prepare(_ context.Context, key, parentChainID string, attemptID domain.AttemptID) (snapshot.Snapshot, error) {
	snapshotter.log.add("snapshot.prepare")
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	if existing, found := snapshotter.entries[key]; found {
		if existing.ParentChainID != parentChainID || existing.AttemptID != attemptID {
			return snapshot.Snapshot{}, snapshot.ErrConflict
		}
		return existing, nil
	}
	value := snapshot.Snapshot{
		SchemaVersion: 1,
		Key:           key,
		ParentChainID: parentChainID,
		AttemptID:     attemptID,
		State:         snapshot.StatePrepared,
		UpperDir:      filepath.Join("/var/lib/mydocker/snapshots", key, "upper"),
		WorkDir:       filepath.Join("/var/lib/mydocker/snapshots", key, "work"),
		UpperIdentity: snapshot.DirectoryIdentity{Name: "upper", Device: 7, Inode: 11},
		WorkIdentity:  snapshot.DirectoryIdentity{Name: "work", Device: 7, Inode: 12},
	}
	snapshotter.entries[key] = value
	return value, nil
}

// Get returns owner metadata, optionally transformed to simulate durable tampering.
func (snapshotter *fakeSnapshotter) Get(_ context.Context, key string) (snapshot.Snapshot, error) {
	snapshotter.log.add("snapshot.get")
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	value, found := snapshotter.entries[key]
	if !found {
		return snapshot.Snapshot{}, snapshot.ErrNotFound
	}
	if snapshotter.pending[key] || snapshotter.deleting[key] {
		return snapshot.Snapshot{}, snapshot.ErrPending
	}
	if snapshotter.getHook != nil {
		value = snapshotter.getHook(value)
	}
	return value, nil
}

// GetForCleanup exposes only the exact original publication during deletion;
// unpublished pending graphs remain unavailable to receipt-based cleanup.
func (snapshotter *fakeSnapshotter) GetForCleanup(_ context.Context, key string) (snapshot.Snapshot, error) {
	snapshotter.log.add("snapshot.get-for-cleanup")
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	value, found := snapshotter.entries[key]
	if !found {
		return snapshot.Snapshot{}, snapshot.ErrNotFound
	}
	if snapshotter.pending[key] && !snapshotter.deleting[key] {
		return snapshot.Snapshot{}, snapshot.ErrPending
	}
	if snapshotter.getHook != nil {
		value = snapshotter.getHook(value)
	}
	return value, nil
}

// Mounts emits structured paths and clones any explicit root-access source authority without changing legacy nil semantics.
func (snapshotter *fakeSnapshotter) Mounts(_ context.Context, key string) (snapshot.MountSpec, error) {
	snapshotter.log.add("snapshot.mounts")
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	value, found := snapshotter.entries[key]
	if !found {
		return snapshot.MountSpec{}, snapshot.ErrNotFound
	}
	return snapshot.MountSpec{
		Filesystem:    snapshot.FilesystemOverlay,
		SnapshotKey:   value.Key,
		ParentChainID: value.ParentChainID,
		AttemptID:     value.AttemptID,
		LowerDirs:     []string{filepath.Join("/var/lib/mydocker/unpacked", strings.TrimPrefix(value.ParentChainID, "sha256:"), "rootfs")},
		UpperDir:      value.UpperDir,
		WorkDir:       value.WorkDir,
		RootAccess:    value.RootAccess.Clone(),
	}, nil
}

// Usage returns deterministic writable-upper accounting and optionally changes
// a dependency afterward so provider tests can exercise post-scan validation.
func (snapshotter *fakeSnapshotter) Usage(_ context.Context, key string) (snapshot.Usage, error) {
	snapshotter.log.add("snapshot.usage")
	snapshotter.mu.Lock()
	_, found := snapshotter.entries[key]
	usage := snapshotter.usage
	err := snapshotter.usageErr
	hook := snapshotter.usageHook
	snapshotter.mu.Unlock()
	if !found {
		return snapshot.Usage{}, snapshot.ErrNotFound
	}
	if err != nil {
		return snapshot.Usage{}, err
	}
	if hook != nil {
		hook()
	}
	return usage, nil
}

// Remove enforces the authoritative absent-mount precondition and then forgets the snapshot.
func (snapshotter *fakeSnapshotter) Remove(_ context.Context, key string, mountState snapshot.MountState) error {
	snapshotter.log.add("snapshot.remove")
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	snapshotter.removed = append(snapshotter.removed, mountState)
	if mountState != snapshot.MountStateAbsent {
		return snapshot.ErrMountStateUnknown
	}
	delete(snapshotter.entries, key)
	return nil
}

// Discover records a read-only snapshot inventory without invoking recovery.
func (snapshotter *fakeSnapshotter) Discover(_ context.Context) (snapshot.RecoverReport, error) {
	snapshotter.log.add("snapshot.discover")
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	return snapshot.RecoverReport{VerifiedSnapshots: len(snapshotter.entries)}, snapshotter.discoverErr
}

// Recover reports the number of in-memory publications after recording dependency order.
func (snapshotter *fakeSnapshotter) Recover(_ context.Context) (snapshot.RecoverReport, error) {
	snapshotter.log.add("snapshot.recover")
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	return snapshot.RecoverReport{VerifiedSnapshots: len(snapshotter.entries)}, nil
}

// forget removes a snapshot behind the provider to simulate a missing durable publication.
func (snapshotter *fakeSnapshotter) forget(key string) {
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	delete(snapshotter.entries, key)
}

// setGetHook installs a deterministic metadata mutation used by fail-closed tests.
func (snapshotter *fakeSnapshotter) setGetHook(hook func(snapshot.Snapshot) snapshot.Snapshot) {
	snapshotter.mu.Lock()
	defer snapshotter.mu.Unlock()
	snapshotter.getHook = hook
}

// fakeMountManager models a live mount table entirely in memory; it never invokes mount(2).
type fakeMountManager struct {
	mu          sync.Mutex
	log         *providerCallLog
	records     map[string]mount.Record
	inspectHook func(mount.Inspection) mount.Inspection
	unmountErr  error
	recoverOnly []mount.Inspection
}

// MountRootfs records an owned view and fake kernel root readback only when the input requires the new access policy.
func (manager *fakeMountManager) MountRootfs(_ context.Context, owner ownership.OwnerKey, targetID string, specification mount.OverlaySpec) (mount.Record, error) {
	manager.log.add("mount.mount")
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if existing, found := manager.records[targetID]; found {
		return cloneMountRecord(existing), nil
	}
	evidence, err := ownership.EvidenceDigest(struct {
		Owner    ownership.OwnerKey `json:"owner"`
		TargetID string             `json:"target_id"`
		Spec     mount.OverlaySpec  `json:"spec"`
	}{Owner: owner, TargetID: targetID, Spec: specification})
	if err != nil {
		return mount.Record{}, err
	}
	record := mount.Record{
		SchemaVersion:  mount.SchemaVersion,
		TargetID:       targetID,
		Target:         filepath.Join("/var/lib/mydocker/mounts", targetID, "rootfs"),
		Owner:          owner,
		Spec:           specification.Clone(),
		EvidenceSHA256: evidence,
	}
	if specification.RootAccess != nil {
		record.SchemaVersion = mount.RootAccessSchemaVersion
		record.RootIdentity = &mount.MountedRootIdentity{MountIdentity: mount.MountIdentity{MountID: 42, DeviceMinor: 7}, Inode: 100, Mode: 0o40755, UID: uint32(os.Geteuid())}
	}
	if err := record.Validate(); err != nil {
		return mount.Record{}, err
	}
	manager.records[targetID] = record
	return cloneMountRecord(record), nil
}

// InspectTarget combines the in-memory intent and live table, then optionally tampers with the observation.
func (manager *fakeMountManager) InspectTarget(_ context.Context, owner ownership.OwnerKey, targetID string) (mount.Inspection, error) {
	manager.log.add("mount.inspect")
	manager.mu.Lock()
	defer manager.mu.Unlock()
	inspection := mount.Inspection{Owner: owner, TargetID: targetID, Status: mount.StatusAbsent}
	if record, found := manager.records[targetID]; found {
		clone := cloneMountRecord(record)
		inspection.Target = clone.Target
		inspection.Status = mount.StatusMountedOwned
		inspection.Record = &clone
	}
	if manager.inspectHook != nil {
		inspection = manager.inspectHook(inspection)
	}
	return inspection, nil
}

// UnmountAll performs an idempotent normal-unmount simulation for exactly one owner.
func (manager *fakeMountManager) UnmountAll(_ context.Context, owner ownership.OwnerKey) ([]mount.UnmountResult, error) {
	manager.log.add("mount.unmount")
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.unmountErr != nil {
		return nil, manager.unmountErr
	}
	results := make([]mount.UnmountResult, 0, 1)
	for targetID, record := range manager.records {
		if record.Owner != owner {
			continue
		}
		delete(manager.records, targetID)
		results = append(results, mount.UnmountResult{TargetID: targetID, Before: mount.StatusMountedOwned, After: mount.StatusAbsent})
	}
	return results, nil
}

// Recover returns current live observations without taking ownership of unknown mounts.
func (manager *fakeMountManager) Recover(_ context.Context) ([]mount.Inspection, error) {
	manager.log.add("mount.recover")
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.recoverOnly != nil {
		return append([]mount.Inspection(nil), manager.recoverOnly...), nil
	}
	result := make([]mount.Inspection, 0, len(manager.records))
	for targetID, record := range manager.records {
		clone := cloneMountRecord(record)
		result = append(result, mount.Inspection{Owner: record.Owner, TargetID: targetID, Target: record.Target, Status: mount.StatusMountedOwned, Record: &clone})
	}
	return result, nil
}

// setInspectHook installs a controlled live-observation mutation for fail-closed tests.
func (manager *fakeMountManager) setInspectHook(hook func(mount.Inspection) mount.Inspection) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.inspectHook = hook
}

// cloneMountRecord protects retained source and root-readback authority from caller aliases.
func cloneMountRecord(record mount.Record) mount.Record {
	return record.Clone()
}

// fakeBundleBuilder realizes versioned bundles in memory and captures
// runtime-use evidence without mounting or invoking a privileged process.
type fakeBundleBuilder struct {
	mu          sync.Mutex
	log         *providerCallLog
	bundles     map[domain.AttemptID]bundle.Bundle
	getHook     func(bundle.Bundle) bundle.Bundle
	lastInput   bundle.Input
	lastRemoval bundle.RuntimeUsePrecondition
	buildErr    error
	removeErr   error
	recoverOnly *bundle.RecoveryReport
}

// Build preserves explicit security through process merge and publishes an
// in-memory versioned security and rootfs-view bundle for provider contract tests.
func (builder *fakeBundleBuilder) Build(_ context.Context, input bundle.Input) (bundle.BuildResult, error) {
	builder.log.add("bundle.build")
	builder.mu.Lock()
	defer builder.mu.Unlock()
	if builder.buildErr != nil {
		return bundle.BuildResult{}, builder.buildErr
	}
	builder.lastInput = cloneBundleInput(input)
	process, user, err := bundle.MergeProcess(input.Image, input.Process)
	if err != nil {
		return bundle.BuildResult{}, err
	}
	value := bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		Owner:         bundle.Owner{AttemptID: input.AttemptID},
		ImageDigest:   input.ImageDigest,
		ChainID:       input.ChainID,
		RootFS:        input.RootFS,
		Process:       process,
		User:          user,
		Limits:        input.Limits.Clone(),
		Namespaces:    input.Namespaces,
		CgroupID:      input.CgroupID,
	}
	if process.Security != nil {
		policy, err := security.Resolve(*process.Security)
		if err != nil {
			return bundle.BuildResult{}, err
		}
		value.SecurityPolicySHA256, err = policy.EvidenceDigest()
		if err != nil {
			return bundle.BuildResult{}, err
		}
		value.SchemaVersion = bundle.RestrictedSchemaVersion
		value.EffectiveSecurity = &policy
	}
	if input.RootfsView != nil {
		if err := input.RootfsView.ValidateFor(input.ImageDigest, "", process); err != nil {
			return bundle.BuildResult{}, err
		}
		plan, err := rootfsview.Resolve(input.RootfsView.Profile)
		if err != nil {
			return bundle.BuildResult{}, err
		}
		value.RootfsViewSHA256, err = plan.EvidenceDigest()
		if err != nil {
			return bundle.BuildResult{}, err
		}
		value.SchemaVersion = bundle.RootfsViewSchemaVersion
		value.RootfsView = input.RootfsView.Clone()
		value.EffectiveRootfsView = &plan
	}
	value.ChecksumSHA256, err = testBundleChecksum(value)
	if err != nil {
		return bundle.BuildResult{}, err
	}
	if err := value.Validate(); err != nil {
		return bundle.BuildResult{}, err
	}
	if existing, found := builder.bundles[input.AttemptID]; found {
		return bundle.BuildResult{Bundle: cloneTestBundle(existing), Reused: true}, nil
	}
	builder.bundles[input.AttemptID] = cloneTestBundle(value)
	return bundle.BuildResult{Bundle: cloneTestBundle(value)}, nil
}

// Get reopens one checksum-bound bundle, optionally transformed to simulate durable tampering.
func (builder *fakeBundleBuilder) Get(_ context.Context, attemptID domain.AttemptID) (bundle.Bundle, error) {
	builder.log.add("bundle.get")
	builder.mu.Lock()
	defer builder.mu.Unlock()
	value, found := builder.bundles[attemptID]
	if !found {
		return bundle.Bundle{}, bundle.ErrNotFound
	}
	value = cloneTestBundle(value)
	if builder.getHook != nil {
		value = builder.getHook(value)
	}
	return value, nil
}

// Remove requires explicit runtime-not-in-use evidence before withdrawing a bundle.
func (builder *fakeBundleBuilder) Remove(_ context.Context, attemptID domain.AttemptID, precondition bundle.RuntimeUsePrecondition) error {
	builder.log.add("bundle.remove")
	builder.mu.Lock()
	defer builder.mu.Unlock()
	builder.lastRemoval = precondition
	if builder.removeErr != nil {
		return builder.removeErr
	}
	if !precondition.NotInUse || domain.ValidateSHA256Digest("precondition.evidence", precondition.EvidenceSHA256) != nil {
		return bundle.ErrBusy
	}
	delete(builder.bundles, attemptID)
	return nil
}

// Discover exposes retained unknown bundle entries without any cleanup call.
func (builder *fakeBundleBuilder) Discover(_ context.Context) (bundle.RecoveryReport, error) {
	builder.log.add("bundle.discover")
	builder.mu.Lock()
	defer builder.mu.Unlock()
	if builder.recoverOnly != nil {
		return *builder.recoverOnly, nil
	}
	return bundle.RecoveryReport{ValidatedBundles: len(builder.bundles)}, nil
}

// Recover validates the count of in-memory bundle publications in dependency order.
func (builder *fakeBundleBuilder) Recover(_ context.Context) (bundle.RecoveryReport, error) {
	builder.log.add("bundle.recover")
	builder.mu.Lock()
	defer builder.mu.Unlock()
	if builder.recoverOnly != nil {
		return *builder.recoverOnly, nil
	}
	return bundle.RecoveryReport{ValidatedBundles: len(builder.bundles)}, nil
}

// forget removes a bundle behind the provider to simulate a missing publication.
func (builder *fakeBundleBuilder) forget(attemptID domain.AttemptID) {
	builder.mu.Lock()
	defer builder.mu.Unlock()
	delete(builder.bundles, attemptID)
}

// setGetHook installs a deterministic bundle mutation used by tamper tests.
func (builder *fakeBundleBuilder) setGetHook(hook func(bundle.Bundle) bundle.Bundle) {
	builder.mu.Lock()
	defer builder.mu.Unlock()
	builder.getHook = hook
}

// removalPrecondition returns the most recent runtime-use evidence supplied by Provider.
func (builder *fakeBundleBuilder) removalPrecondition() bundle.RuntimeUsePrecondition {
	builder.mu.Lock()
	defer builder.mu.Unlock()
	return builder.lastRemoval
}

// checksum returns the current immutable publication checksum without adding a dependency call.
func (builder *fakeBundleBuilder) checksum(attemptID domain.AttemptID) string {
	builder.mu.Lock()
	defer builder.mu.Unlock()
	return builder.bundles[attemptID].ChecksumSHA256
}

// cloneBundleInput protects captured intent from caller-owned process, limits and rootfs-view aliases.
func cloneBundleInput(input bundle.Input) bundle.Input {
	input.RootfsView = input.RootfsView.Clone()
	input.Process = input.Process.Clone()
	input.Limits = input.Limits.Clone()
	input.Image.Entrypoint = append([]string(nil), input.Image.Entrypoint...)
	input.Image.Cmd = append([]string(nil), input.Image.Cmd...)
	input.Image.Environment = append([]string(nil), input.Image.Environment...)
	return input
}

// cloneTestBundle protects fake publications from caller-owned process,
// resource, effective security policy and rootfs-view slices and pointers.
func cloneTestBundle(value bundle.Bundle) bundle.Bundle {
	value.RootfsView = value.RootfsView.Clone()
	if value.EffectiveRootfsView != nil {
		plan := value.EffectiveRootfsView.Clone()
		value.EffectiveRootfsView = &plan
	}
	value.Process = value.Process.Clone()
	value.Limits = value.Limits.Clone()
	if value.EffectiveSecurity != nil {
		policy := value.EffectiveSecurity.Clone()
		value.EffectiveSecurity = &policy
	}
	return value
}

// testBundleChecksum computes the versioned checksum rule without relying on
// private bundle implementation or omitting effective policy evidence.
func testBundleChecksum(value bundle.Bundle) (string, error) {
	value.ChecksumSHA256 = ""
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// providerFixture contains one complete non-privileged M4B dependency graph.
type providerFixture struct {
	provider   *Provider
	log        *providerCallLog
	images     *fakeImageStore
	blobs      *fakeBlobReader
	snapshots  *fakeSnapshotter
	mounts     *fakeMountManager
	bundles    *fakeBundleBuilder
	owner      ownership.OwnerKey
	sandboxID  domain.SandboxID
	attemptID  domain.AttemptID
	image      domain.Image
	process    domain.ProcessSpec
	limits     domain.ResolvedResourceLimits
	cgroup     ownership.Receipt
	pid        ownership.Receipt
	mount      ownership.Receipt
	namespaces providerapi.SandboxNamespaces
}

// newProviderFixture builds valid Image, config, ownership, and fake host boundaries.
func newProviderFixture(t *testing.T) *providerFixture {
	t.Helper()
	log := &providerCallLog{}
	diffID := testDigest('a')
	configPayload := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["` + diffID + `"]},"config":{"Env":["BASE=image","IMAGE_ONLY=yes"],"Entrypoint":["/bin/image"],"Cmd":["default"],"WorkingDir":"/image-work"}}`)
	configDigest := payloadDigest(configPayload)
	image := domain.Image{
		SchemaVersion: domain.SchemaVersion,
		Manifest: domain.ImageDescriptor{
			MediaType: imageapi.MediaTypeImageManifest,
			Digest:    testDigest('c'),
			Size:      123,
		},
		Config: domain.ImageDescriptor{
			MediaType: imageapi.MediaTypeImageConfig,
			Digest:    configDigest,
			Size:      int64(len(configPayload)),
		},
		Layers: []domain.ImageDescriptor{{
			MediaType: imageapi.MediaTypeLayerTar,
			Digest:    testDigest('b'),
			Size:      321,
		}},
		DiffIDs:      []string{diffID},
		ChainID:      diffID,
		References:   []string{"example.test/m4b:test"},
		OS:           "linux",
		Architecture: "amd64",
		Availability: domain.ImageAvailabilityAvailable,
		CreatedAt:    time.Unix(1, 0).UTC(),
	}
	if err := image.Validate(); err != nil {
		t.Fatalf("test Image.Validate() error = %v", err)
	}
	owner := testContainerOwner(t, "op-filesystem-create", "container-filesystem")
	sandboxID := domain.SandboxID("sandbox-filesystem")
	attemptID := domain.AttemptID("attempt-filesystem")
	sandboxOwner := testSandboxOwner(t, sandboxID)
	process := domain.ProcessSpec{
		Argv:             []string{"/bin/override", "argument"},
		Environment:      []domain.EnvVar{{Name: "BASE", Value: "container"}},
		WorkingDirectory: "/container-work",
	}
	limits := domain.ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: domain.DefaultPidsLimit}
	snapshots := &fakeSnapshotter{
		log: log, entries: make(map[string]snapshot.Snapshot),
		usage: snapshot.Usage{ApparentBytes: 321, AllocatedBytes: 4096, Inodes: 4},
	}
	mounts := &fakeMountManager{log: log, records: make(map[string]mount.Record)}
	bundles := &fakeBundleBuilder{log: log, bundles: make(map[domain.AttemptID]bundle.Bundle)}
	blobs := &fakeBlobReader{
		log: log,
		descriptor: content.Descriptor{
			MediaType: image.Config.MediaType,
			Digest:    content.Digest(image.Config.Digest),
			Size:      image.Config.Size,
		},
		payload: configPayload,
	}
	images := &fakeImageStore{log: log, image: image}
	provider, err := NewProvider(images, blobs, snapshots, mounts, bundles)
	if err != nil {
		t.Fatalf("NewProvider() error = %v", err)
	}
	return &providerFixture{
		provider: provider, log: log, images: images, blobs: blobs, snapshots: snapshots, mounts: mounts, bundles: bundles,
		owner: owner, sandboxID: sandboxID, attemptID: attemptID, image: image, process: process, limits: limits,
		cgroup: testReceipt(t, owner, ownership.ProviderCgroupV2, ownership.KindAttemptCgroup, "attempt-cgroup", false),
		pid:    testReceipt(t, owner, ownership.ProviderLinux, ownership.KindPIDNamespace, "attempt-pid", false),
		mount:  testReceipt(t, owner, ownership.ProviderLinux, ownership.KindMountNamespace, "attempt-mount", false),
		namespaces: providerapi.SandboxNamespaces{
			UTS:     testReceipt(t, sandboxOwner, ownership.ProviderLinux, ownership.KindUTSNamespace, "sandbox-uts", true),
			IPC:     testReceipt(t, sandboxOwner, ownership.ProviderLinux, ownership.KindIPCNamespace, "sandbox-ipc", true),
			Network: testReceipt(t, sandboxOwner, ownership.ProviderLinux, ownership.KindNetworkNamespace, "sandbox-network", true),
		},
	}
}

// acquireSnapshot prepares the first M4B resource and fails the calling test on error.
func (fixture *providerFixture) acquireSnapshot(t *testing.T) ownership.Receipt {
	t.Helper()
	receipt, err := fixture.provider.EnsureSnapshot(context.Background(), cancellationRequest(fixture))
	if err != nil {
		t.Fatalf("EnsureSnapshot() error = %v", err)
	}
	return receipt
}

// acquireOverlay prepares the owner-scoped merged mount from a pending snapshot receipt.
func (fixture *providerFixture) acquireOverlay(t *testing.T, snapshotReceipt ownership.Receipt) ownership.Receipt {
	t.Helper()
	receipt, err := fixture.provider.EnsureOverlayMount(context.Background(), providerapi.OverlayMountRequest{
		Owner: fixture.owner, AttemptID: fixture.attemptID, Snapshot: snapshotReceipt,
	})
	if err != nil {
		t.Fatalf("EnsureOverlayMount() error = %v", err)
	}
	return receipt
}

// filesystemUsageRequest acquires the snapshot and live OverlayFS mount, then
// adopts both receipts to model the authoritative post-create inventory.
func (fixture *providerFixture) filesystemUsageRequest(t *testing.T) providerapi.FilesystemUsageRequest {
	t.Helper()
	snapshotReceipt := fixture.acquireSnapshot(t)
	overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
	var err error
	snapshotReceipt, err = snapshotReceipt.Adopt()
	if err != nil {
		t.Fatalf("Snapshot Receipt.Adopt() error = %v", err)
	}
	overlayReceipt, err = overlayReceipt.Adopt()
	if err != nil {
		t.Fatalf("Overlay Receipt.Adopt() error = %v", err)
	}
	return providerapi.FilesystemUsageRequest{
		Owner: fixture.owner, AttemptID: fixture.attemptID, ImageDigest: fixture.image.Digest(),
		Snapshot: snapshotReceipt, Overlay: overlayReceipt,
	}
}

// acquireBundle realizes the runtime input from the exact snapshot, overlay, cgroup, and namespace receipts.
func (fixture *providerFixture) acquireBundle(t *testing.T, snapshotReceipt, overlayReceipt ownership.Receipt) ownership.Receipt {
	t.Helper()
	receipt, err := fixture.provider.EnsureBundle(context.Background(), providerapi.BundleRequest{
		Owner: fixture.owner, SandboxID: fixture.sandboxID, AttemptID: fixture.attemptID,
		ImageDigest: fixture.image.Digest(), Snapshot: snapshotReceipt, Overlay: overlayReceipt,
		Cgroup: fixture.cgroup, PID: fixture.pid, Mount: fixture.mount, SandboxNamespaces: fixture.namespaces,
		Process: fixture.process, Limits: fixture.limits,
	})
	if err != nil {
		t.Fatalf("EnsureBundle() error = %v", err)
	}
	return receipt
}

// testContainerOwner derives the stable owner used by one Container create operation.
func testContainerOwner(t *testing.T, operationID, containerID string) ownership.OwnerKey {
	t.Helper()
	owner, err := ownership.NewOwnerKey(
		operation.OperationID(operationID),
		operation.Target{Kind: operation.TargetContainer, ID: containerID},
		domain.InitialGeneration,
	)
	if err != nil {
		t.Fatalf("NewOwnerKey() error = %v", err)
	}
	return owner
}

// testSandboxOwner derives the original acquisition owner retained by stable namespace receipts.
func testSandboxOwner(t *testing.T, sandboxID domain.SandboxID) ownership.OwnerKey {
	t.Helper()
	owner, err := ownership.NewOwnerKey(
		"op-filesystem-sandbox",
		operation.Target{Kind: operation.TargetSandbox, ID: string(sandboxID)},
		domain.InitialGeneration,
	)
	if err != nil {
		t.Fatalf("NewOwnerKey() Sandbox error = %v", err)
	}
	return owner
}

// testReceipt creates one structurally valid dependency receipt with deterministic evidence.
func testReceipt(t *testing.T, owner ownership.OwnerKey, provider ownership.Provider, kind ownership.Kind, localID string, adopted bool) ownership.Receipt {
	t.Helper()
	evidence, err := ownership.EvidenceDigest(struct {
		Owner   ownership.OwnerKey `json:"owner"`
		Kind    ownership.Kind     `json:"kind"`
		LocalID string             `json:"local_id"`
	}{Owner: owner, Kind: kind, LocalID: localID})
	if err != nil {
		t.Fatalf("EvidenceDigest() error = %v", err)
	}
	receipt := ownership.Receipt{
		SchemaVersion:  ownership.SchemaVersion,
		Provider:       provider,
		Kind:           kind,
		LocalID:        localID,
		Owner:          owner,
		EvidenceSHA256: evidence,
		Attributes:     map[string]string{"role": localID},
		Adopted:        adopted,
	}
	if err := receipt.Validate(); err != nil {
		t.Fatalf("test Receipt.Validate() error = %v", err)
	}
	return receipt
}

// testDigest returns one canonical SHA-256 identity using a repeated hexadecimal character.
func testDigest(character byte) string {
	return "sha256:" + strings.Repeat(string(character), 64)
}

// payloadDigest returns the canonical SHA-256 identity of one immutable test payload.
func payloadDigest(payload []byte) string {
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:])
}

// TestProviderAcquiresImageFilesystemInOrderAndResolvesDynamicSource verifies
// the complete non-privileged snapshot -> overlay -> bundle -> runtime-source path.
func TestProviderAcquiresImageFilesystemInOrderAndResolvesDynamicSource(t *testing.T) {
	fixture := newProviderFixture(t)
	ctx := context.Background()

	snapshotReceipt := fixture.acquireSnapshot(t)
	assertProviderReceipt(t, snapshotReceipt, fixture.owner, ownership.KindSnapshot)
	overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
	assertProviderReceipt(t, overlayReceipt, fixture.owner, ownership.KindOverlayMount)
	bundleReceipt := fixture.acquireBundle(t, snapshotReceipt, overlayReceipt)
	assertProviderReceipt(t, bundleReceipt, fixture.owner, ownership.KindBundle)

	if snapshotReceipt.EvidenceSHA256 == overlayReceipt.EvidenceSHA256 || overlayReceipt.EvidenceSHA256 == bundleReceipt.EvidenceSHA256 {
		t.Fatal("distinct M4B resources unexpectedly shared ownership evidence")
	}
	for key, value := range bundleReceipt.Attributes {
		if strings.HasPrefix(value, "/") {
			t.Fatalf("bundle receipt attribute %q leaked host path %q", key, value)
		}
	}

	wantAcquisition := []string{
		"image.ensure", "snapshot.prepare",
		"snapshot.get", "snapshot.mounts", "snapshot.get", "mount.mount",
		"snapshot.get", "mount.inspect",
		"image.ensure", "blob.open", "mount.inspect", "bundle.build",
	}
	gotCalls := fixture.log.snapshot()
	if !reflect.DeepEqual(gotCalls, wantAcquisition) {
		t.Fatalf("acquisition calls = %v, want %v", gotCalls, wantAcquisition)
	}

	managedID := sourceID(fixture.owner)
	if !IsManagedSourceID(managedID) {
		t.Fatalf("IsManagedSourceID(%q) = false", managedID)
	}
	if _, err := fixture.provider.Resolve(ctx, managedID); err == nil {
		t.Fatal("Resolve() accepted a dynamic source before bundle verification registered it")
	}

	scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: bundleReceipt}
	resolved, err := fixture.provider.ResolveBundle(ctx, scope)
	if err != nil {
		t.Fatalf("ResolveBundle() error = %v", err)
	}
	wantProcess := fixture.process.Clone()
	wantProcess.Environment = append(wantProcess.Environment, domain.EnvVar{Name: "IMAGE_ONLY", Value: "yes"})
	if resolved.RootfsSourceID != managedID || resolved.BundleEvidenceSHA256 != bundleReceipt.EvidenceSHA256 || !reflect.DeepEqual(resolved.Process, wantProcess) {
		t.Fatalf("ResolveBundle() = %+v, want exact process/source/evidence", resolved)
	}
	rootfs, err := fixture.provider.Resolve(ctx, resolved.RootfsSourceID)
	if err != nil {
		t.Fatalf("Resolve(dynamic source) error = %v", err)
	}
	wantRootfs := filepath.Join("/var/lib/mydocker/mounts", fixture.owner.Token, "rootfs")
	if rootfs.Rootfs != wantRootfs || rootfs.AllowedRoot != filepath.Dir(wantRootfs) {
		t.Fatalf("Resolve(dynamic source) = %+v, want managed rootfs %q", rootfs, wantRootfs)
	}
	if err := rootfs.Validate(); err != nil {
		t.Fatalf("resolved RootfsConfig.Validate() error = %v", err)
	}
}

// TestProviderResolveProcessMergesVerifiedImageDefaults verifies init creation
// receives the same deterministic process that BundleBuilder later persists.
func TestProviderResolveProcessMergesVerifiedImageDefaults(t *testing.T) {
	fixture := newProviderFixture(t)
	override := domain.ProcessSpec{
		Argv:        nil,
		Environment: []domain.EnvVar{{Name: "BASE", Value: "container"}},
	}
	resolved, err := fixture.provider.ResolveProcess(context.Background(), providerapi.ImageProcessRequest{
		ImageDigest: fixture.image.Digest(), Process: override,
	})
	if err != nil {
		t.Fatalf("ResolveProcess() error = %v", err)
	}
	want := domain.ProcessSpec{
		Argv:             []string{"/bin/image", "default"},
		Environment:      []domain.EnvVar{{Name: "BASE", Value: "container"}, {Name: "IMAGE_ONLY", Value: "yes"}},
		WorkingDirectory: "/image-work",
	}
	if !reflect.DeepEqual(resolved, want) {
		t.Fatalf("ResolveProcess() = %+v, want %+v", resolved, want)
	}
	if got := fixture.log.snapshot(); !reflect.DeepEqual(got, []string{"image.ensure", "blob.open"}) {
		t.Fatalf("ResolveProcess() calls = %v, want one digest-addressed Image config open", got)
	}

	fixture.blobs.payload = bytes.Replace(fixture.blobs.payload, []byte("BASE=image"), []byte("BASE=tampr"), 1)
	if _, err := fixture.provider.ResolveProcess(context.Background(), providerapi.ImageProcessRequest{
		ImageDigest: fixture.image.Digest(), Process: override,
	}); err == nil || !providerapi.IsNoEffect(err) || !errors.Is(err, content.ErrContentMismatch) {
		t.Fatalf("ResolveProcess(tampered same-size config) error = %v, want no-effect content mismatch", err)
	}
}

// TestProviderFilesystemUsageReturnsOnlyReceiptBoundPathFreeEvidence verifies
// the provider scans the writable upper between snapshot and live-mount
// readbacks and projects no managed path, key, option value, or receipt detail.
func TestProviderFilesystemUsageReturnsOnlyReceiptBoundPathFreeEvidence(t *testing.T) {
	fixture := newProviderFixture(t)
	request := fixture.filesystemUsageRequest(t)
	before := len(fixture.log.snapshot())

	result, err := fixture.provider.FilesystemUsage(context.Background(), request)
	if err != nil {
		t.Fatalf("FilesystemUsage() error = %v", err)
	}
	if err := result.ValidateFor(request); err != nil {
		t.Fatalf("FilesystemUsage().ValidateFor() error = %v", err)
	}
	if result.Usage.ApparentBytes != 321 || result.Usage.AllocatedBytes != 4096 || result.Usage.Inodes != 4 ||
		result.MountProfile.Filesystem != "overlay" || !result.MountProfile.ReadbackVerified ||
		result.MountProfile.LowerdirCount != 1 || !reflect.DeepEqual(result.MountProfile.OptionNames, []string{"lowerdir", "upperdir", "workdir"}) {
		t.Fatalf("FilesystemUsage() = %+v", result)
	}
	wantCalls := []string{"snapshot.get", "mount.inspect", "snapshot.usage", "snapshot.get", "mount.inspect"}
	if got := fixture.log.snapshot()[before:]; !reflect.DeepEqual(got, wantCalls) {
		t.Fatalf("FilesystemUsage() dependency calls = %v, want %v", got, wantCalls)
	}
	payload, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("json.Marshal(FilesystemUsage) error = %v", err)
	}
	for description, forbidden := range map[string]string{
		"absolute path": "/var/lib/", "snapshot key": request.Snapshot.Attributes["snapshot_key"],
		"owner token": request.Owner.Token, "receipt evidence": request.Snapshot.EvidenceSHA256,
		"receipt attribute name": "snapshot_key", "mount target field": `"target"`,
	} {
		if forbidden != "" && bytes.Contains(payload, []byte(forbidden)) {
			t.Fatalf("FilesystemUsage JSON leaked %s %q: %s", description, forbidden, payload)
		}
	}
}

// TestProviderFilesystemUsageFailsClosed verifies pending/cross-Attempt
// receipts, disappearing live mounts, post-scan snapshot drift, and invalid
// scanner output can never produce an apparently verified usage result.
func TestProviderFilesystemUsageFailsClosed(t *testing.T) {
	t.Run("pending receipts", func(t *testing.T) {
		fixture := newProviderFixture(t)
		snapshotReceipt := fixture.acquireSnapshot(t)
		overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
		_, err := fixture.provider.FilesystemUsage(context.Background(), providerapi.FilesystemUsageRequest{
			Owner: fixture.owner, AttemptID: fixture.attemptID, ImageDigest: fixture.image.Digest(),
			Snapshot: snapshotReceipt, Overlay: overlayReceipt,
		})
		if err == nil {
			t.Fatal("FilesystemUsage() accepted pending acquisition receipts")
		}
	})

	t.Run("attempt mismatch", func(t *testing.T) {
		fixture := newProviderFixture(t)
		request := fixture.filesystemUsageRequest(t)
		request.AttemptID = "attempt-other"
		if _, err := fixture.provider.FilesystemUsage(context.Background(), request); err == nil {
			t.Fatal("FilesystemUsage() accepted a cross-Attempt request")
		}
	})

	t.Run("mount disappears during scan", func(t *testing.T) {
		fixture := newProviderFixture(t)
		request := fixture.filesystemUsageRequest(t)
		fixture.snapshots.usageHook = func() {
			fixture.mounts.mu.Lock()
			delete(fixture.mounts.records, targetID(fixture.owner))
			fixture.mounts.mu.Unlock()
		}
		if _, err := fixture.provider.FilesystemUsage(context.Background(), request); err == nil {
			t.Fatal("FilesystemUsage() accepted a mount that disappeared during the scan")
		}
	})

	t.Run("snapshot changes during scan", func(t *testing.T) {
		fixture := newProviderFixture(t)
		request := fixture.filesystemUsageRequest(t)
		fixture.snapshots.usageHook = func() {
			fixture.snapshots.setGetHook(func(value snapshot.Snapshot) snapshot.Snapshot {
				value.ParentChainID = testDigest('f')
				return value
			})
		}
		if _, err := fixture.provider.FilesystemUsage(context.Background(), request); err == nil {
			t.Fatal("FilesystemUsage() accepted snapshot evidence that changed during the scan")
		}
	})

	t.Run("invalid scanner output", func(t *testing.T) {
		fixture := newProviderFixture(t)
		request := fixture.filesystemUsageRequest(t)
		fixture.snapshots.usage = snapshot.Usage{}
		if _, err := fixture.provider.FilesystemUsage(context.Background(), request); err == nil {
			t.Fatal("FilesystemUsage() accepted usage without the upper root inode")
		}
	})
}

// TestProviderRejectsImageUserWithoutExplicitResolution verifies legacy image
// User remains unsupported rather than silently choosing a workload identity.
func TestProviderRejectsImageUserWithoutExplicitResolution(t *testing.T) {
	fixture := newProviderFixture(t)
	payload := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["` + fixture.image.DiffIDs[0] + `"]},"config":{"Entrypoint":["/bin/image"],"User":"1000:1000"}}`)
	digest := payloadDigest(payload)
	fixture.image.Config.Digest = digest
	fixture.image.Config.Size = int64(len(payload))
	fixture.images.image = fixture.image.Clone()
	fixture.blobs.descriptor.Digest = content.Digest(digest)
	fixture.blobs.descriptor.Size = int64(len(payload))
	fixture.blobs.payload = payload

	_, err := fixture.provider.ResolveProcess(context.Background(), providerapi.ImageProcessRequest{
		ImageDigest: fixture.image.Digest(), Process: domain.ProcessSpec{},
	})
	if err == nil || !providerapi.IsNoEffect(err) || !strings.Contains(err.Error(), "User is unsupported") {
		t.Fatalf("ResolveProcess(Image User) error = %v, want explicit no-effect unsupported failure", err)
	}
}

// TestProviderFailsClosedForMissingOrTamperedEvidence verifies no downstream
// mount, bundle, or runtime source is authorized from incomplete durable facts.
func TestProviderFailsClosedForMissingOrTamperedEvidence(t *testing.T) {
	t.Run("missing snapshot blocks overlay", func(t *testing.T) {
		fixture := newProviderFixture(t)
		snapshotReceipt := fixture.acquireSnapshot(t)
		fixture.snapshots.forget(snapshotReceipt.Attributes["snapshot_key"])
		scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: snapshotReceipt}
		observation, err := fixture.provider.InspectSnapshot(context.Background(), scope)
		if err != nil || observation.Presence != providerapi.PresenceAbsent || !observation.Verified {
			t.Fatalf("InspectSnapshot(missing) = (%+v, %v), want verified absent", observation, err)
		}
		_, err = fixture.provider.EnsureOverlayMount(context.Background(), providerapi.OverlayMountRequest{
			Owner: fixture.owner, AttemptID: fixture.attemptID, Snapshot: snapshotReceipt,
		})
		if err == nil {
			t.Fatal("EnsureOverlayMount() accepted a missing snapshot")
		}
		assertCallAbsent(t, fixture.log.snapshot(), "mount.mount")
	})

	t.Run("tampered snapshot blocks overlay", func(t *testing.T) {
		fixture := newProviderFixture(t)
		snapshotReceipt := fixture.acquireSnapshot(t)
		fixture.snapshots.setGetHook(func(value snapshot.Snapshot) snapshot.Snapshot {
			value.ParentChainID = testDigest('f')
			return value
		})
		scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: snapshotReceipt}
		observation, err := fixture.provider.InspectSnapshot(context.Background(), scope)
		if err != nil || observation.Presence != providerapi.PresenceUnknown || observation.Verified {
			t.Fatalf("InspectSnapshot(tampered) = (%+v, %v), want unverified unknown", observation, err)
		}
		_, err = fixture.provider.EnsureOverlayMount(context.Background(), providerapi.OverlayMountRequest{
			Owner: fixture.owner, AttemptID: fixture.attemptID, Snapshot: snapshotReceipt,
		})
		if err == nil {
			t.Fatal("EnsureOverlayMount() accepted tampered snapshot evidence")
		}
		assertCallAbsent(t, fixture.log.snapshot(), "mount.mount")
	})

	t.Run("tampered overlay blocks bundle", func(t *testing.T) {
		fixture := newProviderFixture(t)
		snapshotReceipt := fixture.acquireSnapshot(t)
		overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
		fixture.mounts.setInspectHook(func(inspection mount.Inspection) mount.Inspection {
			if inspection.Record != nil {
				inspection.Record.Target = filepath.Join("/var/lib/mydocker/mounts", fixture.owner.Token, "tampered")
			}
			return inspection
		})
		scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: overlayReceipt}
		observation, err := fixture.provider.InspectOverlayMount(context.Background(), scope)
		if err != nil || observation.Presence != providerapi.PresenceUnknown || observation.Verified {
			t.Fatalf("InspectOverlayMount(tampered) = (%+v, %v), want unverified unknown", observation, err)
		}
		_, err = fixture.provider.EnsureBundle(context.Background(), providerapi.BundleRequest{
			Owner: fixture.owner, SandboxID: fixture.sandboxID, AttemptID: fixture.attemptID,
			ImageDigest: fixture.image.Digest(), Snapshot: snapshotReceipt, Overlay: overlayReceipt,
			Cgroup: fixture.cgroup, PID: fixture.pid, Mount: fixture.mount, SandboxNamespaces: fixture.namespaces,
			Process: fixture.process, Limits: fixture.limits,
		})
		if err == nil {
			t.Fatal("EnsureBundle() accepted live mount evidence that differed from its overlay receipt")
		}
		assertCallAbsent(t, fixture.log.snapshot(), "bundle.build")
	})

	t.Run("tampered snapshot receipt blocks bundle", func(t *testing.T) {
		fixture := newProviderFixture(t)
		snapshotReceipt := fixture.acquireSnapshot(t)
		overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
		snapshotReceipt.Attributes["image_digest"] = testDigest('f')
		_, err := fixture.provider.EnsureBundle(context.Background(), providerapi.BundleRequest{
			Owner: fixture.owner, SandboxID: fixture.sandboxID, AttemptID: fixture.attemptID,
			ImageDigest: fixture.image.Digest(), Snapshot: snapshotReceipt, Overlay: overlayReceipt,
			Cgroup: fixture.cgroup, PID: fixture.pid, Mount: fixture.mount, SandboxNamespaces: fixture.namespaces,
			Process: fixture.process, Limits: fixture.limits,
		})
		if err == nil {
			t.Fatal("EnsureBundle() accepted snapshot attributes that differed from receipt evidence")
		}
		assertCallAbsent(t, fixture.log.snapshot(), "bundle.build")
	})

	t.Run("missing and tampered bundle block runtime", func(t *testing.T) {
		fixture := newProviderFixture(t)
		snapshotReceipt := fixture.acquireSnapshot(t)
		overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
		bundleReceipt := fixture.acquireBundle(t, snapshotReceipt, overlayReceipt)
		scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: bundleReceipt}

		fixture.bundles.setGetHook(func(value bundle.Bundle) bundle.Bundle {
			value.RootFS.EvidenceSHA256 = testDigest('f')
			return value
		})
		observation, err := fixture.provider.InspectBundle(context.Background(), scope)
		if err != nil || observation.Presence != providerapi.PresenceUnknown || observation.Verified {
			t.Fatalf("InspectBundle(tampered) = (%+v, %v), want unverified unknown", observation, err)
		}
		if _, err := fixture.provider.ResolveBundle(context.Background(), scope); err == nil {
			t.Fatal("ResolveBundle() accepted a tampered bundle")
		}

		fixture.bundles.setGetHook(nil)
		fixture.bundles.forget(fixture.attemptID)
		observation, err = fixture.provider.InspectBundle(context.Background(), scope)
		if err != nil || observation.Presence != providerapi.PresenceAbsent || !observation.Verified {
			t.Fatalf("InspectBundle(missing) = (%+v, %v), want verified absent", observation, err)
		}
		if _, err := fixture.provider.ResolveBundle(context.Background(), scope); err == nil {
			t.Fatal("ResolveBundle() accepted a missing bundle")
		}
	})

	t.Run("tampered receipt evidence cannot authorize discovery", func(t *testing.T) {
		fixture := newProviderFixture(t)
		receipt := fixture.acquireSnapshot(t)
		receipt.EvidenceSHA256 = strings.Repeat("f", 64)
		observation, err := fixture.provider.InspectSnapshot(context.Background(), providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: receipt})
		if err != nil || observation.Presence != providerapi.PresenceUnknown || observation.Verified {
			t.Fatalf("InspectSnapshot(tampered receipt) = (%+v, %v), want unverified unknown", observation, err)
		}
	})
}

// TestProviderCleanupRequiresEvidenceAndPreservesReverseDependencyOrder verifies
// mounted snapshots are busy, bundle removal receives runtime-use evidence, and
// successful cleanup proceeds bundle -> overlay -> snapshot without lazy mounts.
func TestProviderCleanupRequiresEvidenceAndPreservesReverseDependencyOrder(t *testing.T) {
	fixture := newProviderFixture(t)
	ctx := context.Background()
	snapshotReceipt := fixture.acquireSnapshot(t)
	overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
	bundleReceipt := fixture.acquireBundle(t, snapshotReceipt, overlayReceipt)
	bundleScope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: bundleReceipt}
	if _, err := fixture.provider.ResolveBundle(ctx, bundleScope); err != nil {
		t.Fatalf("ResolveBundle() error = %v", err)
	}

	snapshotScope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: snapshotReceipt}
	if _, err := fixture.provider.RemoveSnapshot(ctx, snapshotScope); !errors.Is(err, snapshot.ErrBusy) {
		t.Fatalf("RemoveSnapshot(while mounted) error = %v, want ErrBusy", err)
	}
	assertCallAbsent(t, fixture.log.snapshot(), "snapshot.remove")

	wantBundleUseEvidence := fixture.bundles.checksum(fixture.attemptID)
	cleanupStart := len(fixture.log.snapshot())
	bundleCleanup, err := fixture.provider.RemoveBundle(ctx, bundleScope)
	if err != nil || bundleCleanup.Disposition != providerapi.CleanupRemoved || bundleCleanup.After.Presence != providerapi.PresenceAbsent {
		t.Fatalf("RemoveBundle() = (%+v, %v), want removed/absent", bundleCleanup, err)
	}
	precondition := fixture.bundles.removalPrecondition()
	if !precondition.NotInUse || precondition.EvidenceSHA256 != wantBundleUseEvidence {
		t.Fatalf("bundle removal precondition = %+v, want checksum-bound runtime-not-in-use evidence", precondition)
	}
	if _, err := fixture.provider.Resolve(ctx, sourceID(fixture.owner)); err == nil {
		t.Fatal("Resolve() retained a dynamic source after bundle removal")
	}

	overlayCleanup, err := fixture.provider.RemoveOverlayMount(ctx, providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: overlayReceipt})
	if err != nil || overlayCleanup.Disposition != providerapi.CleanupRemoved || overlayCleanup.After.Presence != providerapi.PresenceAbsent {
		t.Fatalf("RemoveOverlayMount() = (%+v, %v), want removed/absent", overlayCleanup, err)
	}
	snapshotCleanup, err := fixture.provider.RemoveSnapshot(ctx, snapshotScope)
	if err != nil || snapshotCleanup.Disposition != providerapi.CleanupRemoved || snapshotCleanup.After.Presence != providerapi.PresenceAbsent {
		t.Fatalf("RemoveSnapshot() = (%+v, %v), want removed/absent", snapshotCleanup, err)
	}
	cleanupCalls := fixture.log.snapshot()[cleanupStart:]
	assertCallsInOrder(t, cleanupCalls, "bundle.remove", "mount.unmount", "snapshot.remove")
	if len(fixture.snapshots.removed) != 1 || fixture.snapshots.removed[0] != snapshot.MountStateAbsent {
		t.Fatalf("snapshot removal states = %v, want one authoritative absent observation", fixture.snapshots.removed)
	}

	if result, err := fixture.provider.RemoveBundle(ctx, bundleScope); err != nil || result.Disposition != providerapi.CleanupAlreadyAbsent {
		t.Fatalf("idempotent RemoveBundle() = (%+v, %v), want already absent", result, err)
	}
	unmountCallsBeforeRetry := countCall(fixture.log.snapshot(), "mount.unmount")
	if result, err := fixture.provider.RemoveOverlayMount(ctx, providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: overlayReceipt}); err != nil || result.Disposition != providerapi.CleanupAlreadyAbsent {
		t.Fatalf("idempotent RemoveOverlayMount() = (%+v, %v), want already absent", result, err)
	}
	if got := countCall(fixture.log.snapshot(), "mount.unmount"); got != unmountCallsBeforeRetry+1 {
		t.Fatalf("absent overlay cleanup called UnmountAll %d additional times, want 1", got-unmountCallsBeforeRetry)
	}
	if result, err := fixture.provider.RemoveSnapshot(ctx, snapshotScope); err != nil || result.Disposition != providerapi.CleanupAlreadyAbsent {
		t.Fatalf("idempotent RemoveSnapshot() = (%+v, %v), want already absent", result, err)
	}
}

// countCall counts one exact dependency trace entry without accepting prefix matches.
func countCall(calls []string, wanted string) int {
	count := 0
	for _, call := range calls {
		if call == wanted {
			count++
		}
	}
	return count
}

// TestProviderDynamicSourceRevalidatesLiveMount verifies a registered opaque ID
// never becomes durable path authority after the underlying mount evidence changes.
func TestProviderDynamicSourceRevalidatesLiveMount(t *testing.T) {
	fixture := newProviderFixture(t)
	snapshotReceipt := fixture.acquireSnapshot(t)
	overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
	bundleReceipt := fixture.acquireBundle(t, snapshotReceipt, overlayReceipt)
	scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: bundleReceipt}
	resolved, err := fixture.provider.ResolveBundle(context.Background(), scope)
	if err != nil {
		t.Fatalf("ResolveBundle() error = %v", err)
	}
	fixture.mounts.setInspectHook(func(inspection mount.Inspection) mount.Inspection {
		if inspection.Record != nil {
			inspection.Record.EvidenceSHA256 = strings.Repeat("f", 64)
		}
		return inspection
	})
	if _, err := fixture.provider.Resolve(context.Background(), resolved.RootfsSourceID); err == nil {
		t.Fatal("Resolve() trusted a stale dynamic source after live mount evidence changed")
	}
	if IsManagedSourceID("prepared-rootfs") || IsManagedSourceID(providerapi.OpaqueID("m4b-"+strings.Repeat("A", 64))) || IsManagedSourceID(providerapi.OpaqueID("m4b-"+strings.Repeat("a", 63))) {
		t.Fatal("IsManagedSourceID() accepted a foreign or noncanonical source identity")
	}
}

// TestProviderRecoveryPreservesComponentOrder verifies restart reconciliation
// completes snapshot/mount/bundle discovery before any cleanup and preserves
// snapshot-before-bundle mutation order.
func TestProviderRecoveryPreservesComponentOrder(t *testing.T) {
	fixture := newProviderFixture(t)
	snapshotReceipt := fixture.acquireSnapshot(t)
	overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
	fixture.acquireBundle(t, snapshotReceipt, overlayReceipt)
	start := len(fixture.log.snapshot())
	report, err := fixture.provider.Recover(context.Background())
	if err != nil {
		t.Fatalf("Recover() error = %v", err)
	}
	if report.Snapshot.VerifiedSnapshots != 1 || len(report.Mounts) != 1 || report.Bundle.ValidatedBundles != 1 {
		t.Fatalf("Recover() report = %+v, want one verified resource per component", report)
	}
	if got := fixture.log.snapshot()[start:]; !reflect.DeepEqual(got, []string{"snapshot.discover", "mount.recover", "bundle.discover", "snapshot.recover", "mount.recover", "bundle.recover"}) {
		t.Fatalf("Recover() calls = %v, want snapshot -> mount -> bundle", got)
	}
}

// TestProviderRecoverySurfacesUnprovenRuntimeEntries verifies daemon startup
// cannot silently discard preserved mount or bundle diagnostics that require
// operator review before later host mutation.
func TestProviderRecoverySurfacesUnprovenRuntimeEntries(t *testing.T) {
	t.Run("unknown mount", func(t *testing.T) {
		fixture := newProviderFixture(t)
		fixture.mounts.recoverOnly = []mount.Inspection{{TargetID: "unowned-target", Status: mount.StatusUnknown, Detail: "missing owner intent"}}
		report, err := fixture.provider.Recover(context.Background())
		if err == nil || len(report.Mounts) != 1 {
			t.Fatalf("Recover(unknown mount) = (%+v, %v), want surfaced diagnostic", report, err)
		}
	})

	t.Run("preserved bundle staging", func(t *testing.T) {
		fixture := newProviderFixture(t)
		fixture.bundles.recoverOnly = &bundle.RecoveryReport{PreservedStaging: 1}
		report, err := fixture.provider.Recover(context.Background())
		if err == nil || report.Bundle.PreservedStaging != 1 {
			t.Fatalf("Recover(unproven bundle staging) = (%+v, %v), want surfaced diagnostic", report, err)
		}
	})
}

// assertProviderReceipt verifies exact owner/provider/kind binding and canonical evidence.
func assertProviderReceipt(t *testing.T, receipt ownership.Receipt, owner ownership.OwnerKey, kind ownership.Kind) {
	t.Helper()
	if err := receipt.Validate(); err != nil {
		t.Fatalf("Receipt.Validate() error = %v", err)
	}
	if receipt.Owner != owner || receipt.Provider != ownership.ProviderFilesystem || receipt.Kind != kind || receipt.Adopted {
		t.Fatalf("receipt = %+v, want pending filesystem/%s owned by exact operation", receipt, kind)
	}
	if len(receipt.EvidenceSHA256) != 64 || strings.Trim(receipt.EvidenceSHA256, "0123456789abcdef") != "" {
		t.Fatalf("receipt evidence %q is not canonical lowercase SHA-256", receipt.EvidenceSHA256)
	}
}

// assertCallAbsent fails when a forbidden downstream side effect appears in the trace.
func assertCallAbsent(t *testing.T, calls []string, forbidden string) {
	t.Helper()
	for _, call := range calls {
		if call == forbidden {
			t.Fatalf("calls %v unexpectedly contain %q", calls, forbidden)
		}
	}
}

// assertCallsInOrder verifies selected calls occur in order while allowing inspections between them.
func assertCallsInOrder(t *testing.T, calls []string, ordered ...string) {
	t.Helper()
	next := 0
	for _, call := range calls {
		if next < len(ordered) && call == ordered[next] {
			next++
		}
	}
	if next != len(ordered) {
		t.Fatalf("calls %v do not contain ordered subsequence %v", calls, ordered)
	}
}
