package snapshot

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"reflect"

	"mydocker/internal/operation"
	"mydocker/internal/storagequota"
)

// QuotaCleanupRequest identifies an original create rollback or an independent
// delete. It carries no path or claimed reference absence; those must be proved
// by a live caller-owned lifecycle lease throughout deletion and retirement.
type QuotaCleanupRequest struct {
	Preparation QuotaRequest                 `json:"preparation"`
	OperationID operation.OperationID        `json:"operation_id"`
	Type        operation.Type               `json:"type"`
	Fingerprint operation.RequestFingerprint `json:"fingerprint"`
}

// Validate requires exact original rollback or an independent delete identity.
// It cannot establish that the caller has fenced the authoritative lifecycle.
func (request QuotaCleanupRequest) Validate() error {
	if err := request.Preparation.Validate(); err != nil {
		return err
	}
	if err := request.OperationID.Validate(); err != nil {
		return err
	}
	if err := request.Fingerprint.Validate(); err != nil {
		return err
	}
	intent := request.Preparation.Reservation.Intent
	if request.Type == operation.TypeCreate {
		if request.OperationID != intent.OperationID || request.Fingerprint != intent.RequestFingerprint {
			return ErrConflict
		}
	} else if request.Type != operation.TypeDelete || request.OperationID == intent.OperationID {
		return ErrConflict
	}
	return nil
}

// QuotaReferenceEvidence binds the caller's complete original lifecycle and
// strong-identity release observations. Each digest refers to actual retained
// provider evidence, not inferred absence from paths, mount counts or bare PIDs.
// A value alone is never accepted as deletion authority: its live lease must
// repeatedly verify the same evidence while preventing new acquisitions.
type QuotaReferenceEvidence struct {
	SchemaVersion       uint32              `json:"schema_version"`
	Request             QuotaCleanupRequest `json:"request"`
	PublicationChecksum string              `json:"publication_checksum"`
	BootID              string              `json:"boot_id"`
	LifecycleSHA256     string              `json:"lifecycle_sha256"`
	ProcessesSHA256     string              `json:"processes_sha256"`
	MountsSHA256        string              `json:"mounts_sha256"`
	DescriptorsSHA256   string              `json:"descriptors_sha256"`
	LeasesSHA256        string              `json:"leases_sha256"`
}

// QuotaCleanupLease holds the upstream lifecycle freeze, verifies current
// process/FD/mount/lease release, and excludes reacquisition until Close. The
// Snapshotter additionally holds its own lifecycle lock. An upper provider that
// cannot produce this live authority must not offer quota cleanup.
type QuotaCleanupLease interface {
	Verify(context.Context) (QuotaReferenceEvidence, error)
	Close() error
}

// QuotaCleanupFence acquires a real upstream lifecycle lease before any local
// key/lifecycle lock. The global order is upstream freeze, Snapshot key, then
// Snapshot lifecycle. A caller already holding its upstream lock must borrow it
// without recursive acquisition. Verify runs under all three and must not acquire
// outer locks or reenter Snapshot; Close runs after local locks are released.
// The filesystem provider implements only a v4 never-exposed pre-init rollback
// prefix; exposed/post-init references still require a wider verified graph.
// The old MountState API remains rejected.
type QuotaCleanupFence interface {
	Acquire(context.Context, QuotaCleanupRequest, *QuotaPublicationOriginal) (QuotaCleanupLease, error)
}

// QuotaPublishedDeleteOriginal permanently freezes the original directory graph
// and release evidence before the first unlink. Partial deletion never shortens
// these originals or changes the upstream operation/fingerprint.
type QuotaPublishedDeleteOriginal struct {
	SchemaVersion  uint32                             `json:"schema_version"`
	IntentChecksum string                             `json:"intent_checksum"`
	Request        QuotaCleanupRequest                `json:"request"`
	References     QuotaReferenceEvidence             `json:"references"`
	Graph          storagequota.CleanupDirectoryGraph `json:"graph"`
	Location       string                             `json:"location"`
	Checksum       string                             `json:"checksum"`
}

// validQuotaDigest checks the fixed lowercase nonzero SHA-256 evidence shape.
// Trusted provider lease verification, not this shape check, supplies authority.
func validQuotaDigest(value string) bool {
	if len(value) != 64 || !lowerHex(value) {
		return false
	}
	for _, digit := range value {
		if digit != '0' {
			return true
		}
	}
	return false
}

// unavailableQuotaFence rejects both absent and typed-nil internal boundary
// implementations before any callback can panic or claim a held lease.
func unavailableQuotaFence(value any) bool {
	if value == nil {
		return true
	}
	kind := reflect.ValueOf(value).Kind()
	switch kind {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan:
		return reflect.ValueOf(value).IsNil()
	}
	return false
}

// validateQuotaReferences ties a live lease result to this original protocol,
// operation, publication and boot; no caller can substitute a different release.
func validateQuotaReferences(control *stableControl, request QuotaCleanupRequest, value QuotaReferenceEvidence) error {
	if err := request.Validate(); err != nil {
		return err
	}
	wantPublication := ""
	if control.Quota.Publication != nil {
		wantPublication = control.Quota.Publication.Checksum
	}
	if value.SchemaVersion != 1 || value.Request != request || value.PublicationChecksum != wantPublication || value.BootID != request.Preparation.Reservation.Epoch.BootID || !quotaCreationRequestMatches(control, request.Preparation) {
		return ErrConflict
	}
	for _, digest := range []string{value.LifecycleSHA256, value.ProcessesSHA256, value.MountsSHA256, value.DescriptorsSHA256, value.LeasesSHA256} {
		if !validQuotaDigest(digest) {
			return ErrConflict
		}
	}
	return nil
}

// readPublishedQuotaControls validates versioned publication/deletion records;
// private schema-2 records have a disjoint vocabulary and cleanup authority.
func readPublishedQuotaControls(control *stableControl) error {
	var publication QuotaPublicationOriginal
	if err := readStableJSON(filepath.Join(control.Directory, "publication.json"), &publication); err == nil {
		if err := validateQuotaPublication(control, publication); err != nil {
			return err
		}
		control.Quota.Publication = &publication
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var deletion QuotaPublishedDeleteOriginal
	if err := readStableJSON(filepath.Join(control.Directory, "publication-delete.json"), &deletion); err == nil {
		if err := validatePublishedQuotaDelete(control, deletion); err != nil {
			return err
		}
		control.Quota.PublishedDelete = &deletion
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var removed quotaRemovedRecord
	if err := readStableJSON(filepath.Join(control.Directory, "publication-removed.json"), &removed); err == nil {
		want, err := newPublishedQuotaRemoved(control)
		if err != nil || removed != want {
			return errors.Join(ErrCorrupt, err)
		}
		control.Quota.PublishedRemoved = &removed
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var retired quotaRetiredRecord
	if err := readStableJSON(filepath.Join(control.Directory, "publication-retired.json"), &retired); err == nil {
		want, err := newPublishedQuotaRetired(control)
		if err != nil || retired != want {
			return errors.Join(ErrCorrupt, err)
		}
		control.Quota.PublishedRetired = &retired
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	if control.Intent.SchemaVersion == exposureQuotaIntentVersion && (control.Quota.ExposureHead.State == quotaExposed || control.Quota.ExposureNext != nil) && (control.Quota.Publication == nil || control.Quota.PublishedDelete != nil) {
		return ErrCorrupt
	}
	return nil
}

// publishedQuotaGraph derives the complete original prefix without sampling
// new identities. Only a recorded publication permits payloads and final mode.
func publishedQuotaGraph(control *stableControl, from storagequota.AllocationState, binding storagequota.DirectoryBinding, upperMode uint32) (storagequota.CleanupDirectoryGraph, error) {
	graph := storagequota.CleanupDirectoryGraph{SchemaVersion: 1, Layout: storagequota.CleanupExternalControlsV1, FromState: from, Directories: binding}
	for index, birth := range control.Quota.Fresh {
		if birth == nil {
			continue
		}
		if index == 0 {
			graph.Parent = birth.Directory
		} else {
			graph.Leaves[index-1] = birth.Directory
		}
		graph.BirthCount++
	}
	if control.Quota.Publication != nil {
		graph.Layout, graph.UpperMode = storagequota.CleanupPublishedOverlayV1, upperMode
	}
	return graph, graph.ValidateFor(*control.Intent.Quota)
}

// validatePublishedQuotaDelete verifies the exact retained release and original
// graph. The location fixes one path forever, including partial rename recovery.
func validatePublishedQuotaDelete(control *stableControl, record QuotaPublishedDeleteOriginal) error {
	if !publishedQuotaIntent(control) || record.SchemaVersion != 1 || record.IntentChecksum != control.Intent.Checksum {
		return ErrCorrupt
	}
	if err := validateQuotaReferences(control, record.Request, record.References); err != nil {
		return err
	}
	graph, err := publishedQuotaGraph(control, record.Graph.FromState, record.Graph.Directories, record.Graph.UpperMode)
	if err != nil || graph != record.Graph {
		return errors.Join(ErrCorrupt, err)
	}
	if record.Location != "staging" && record.Location != "published" && record.Location != "absent" {
		return ErrCorrupt
	}
	if record.Location == "published" && (control.Quota.Publication == nil || graph.UpperMode != 0o755) || record.Location == "absent" && graph.BirthCount != 0 {
		return ErrCorrupt
	}
	checksum := record.Checksum
	record.Checksum = ""
	want, err := checksumJSON(record)
	if err != nil || checksum != want {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// newPublishedQuotaRemoved binds the complete release originals and completed
// deletion evidence to the allocator's exact retirement proof.
func newPublishedQuotaRemoved(control *stableControl) (quotaRemovedRecord, error) {
	deletion := control.Quota.PublishedDelete
	if deletion == nil {
		return quotaRemovedRecord{}, ErrCorrupt
	}
	references, err := checksumJSON(deletion.References)
	if err != nil {
		return quotaRemovedRecord{}, err
	}
	evidence := quotaRemovalEvidence{SchemaVersion: 1, DeleteChecksum: deletion.Checksum, RemovedBirthCount: deletion.Graph.BirthCount}
	removedDigest, err := checksumJSON(evidence)
	if err != nil {
		return quotaRemovedRecord{}, err
	}
	proof := storagequota.RetirementProof{SchemaVersion: 1, CleanupOperationID: deletion.Request.OperationID, CleanupOperationType: deletion.Request.Type,
		CleanupTarget: control.Intent.Quota.Intent.Target, CleanupFingerprint: deletion.Request.Fingerprint, Directories: deletion.Graph.Directories,
		ReferencesReleasedSHA256: references, DirectoriesRemovedSHA256: removedDigest}
	if err := proof.ValidateFor(*control.Intent.Quota); err != nil {
		return quotaRemovedRecord{}, err
	}
	record := quotaRemovedRecord{Evidence: evidence, Proof: proof}
	record.Checksum, err = checksumJSON(record)
	return record, err
}

// newPublishedQuotaRetired derives a permanent original checkpoint only after
// removal evidence exists; fresh allocator readback is still required on replay.
func newPublishedQuotaRetired(control *stableControl) (quotaRetiredRecord, error) {
	if control.Quota.PublishedRemoved == nil || control.Quota.PublishedDelete == nil {
		return quotaRetiredRecord{}, ErrCorrupt
	}
	record := quotaRetiredRecord{SchemaVersion: 1, RemovedChecksum: control.Quota.PublishedRemoved.Checksum,
		Authority: storagequota.RetirementAuthority{SchemaVersion: 1, Reservation: *control.Intent.Quota,
			Retirement: storagequota.RetirementCheckpoint{FromState: control.Quota.PublishedDelete.Graph.FromState, Proof: control.Quota.PublishedRemoved.Proof}}}
	if err := record.Authority.Validate(); err != nil {
		return quotaRetiredRecord{}, err
	}
	var err error
	record.Checksum, err = checksumJSON(record)
	return record, err
}

// verifyPublishedCleanupAllocation retains the exact frozen allocator stage
// until every data descriptor is closed and durable removal has been recorded.
func verifyPublishedCleanupAllocation(control *stableControl, allocation storagequota.Allocation, live bool) error {
	deletion := control.Quota.PublishedDelete
	if allocation.Directories != deletion.Graph.Directories {
		return ErrConflict
	}
	if allocation.State == storagequota.AllocationRetiring || allocation.State == storagequota.AllocationRetired {
		retired, err := newPublishedQuotaRetired(control)
		if err != nil || live || allocation.Retirement != retired.Authority.Retirement {
			return errors.Join(ErrCorrupt, err)
		}
	} else if allocation.State != deletion.Graph.FromState || allocation.Retirement != (storagequota.RetirementCheckpoint{}) {
		return ErrConflict
	}
	if control.Quota.PublishedRetired != nil && allocation.State != storagequota.AllocationRetired {
		return ErrCorrupt
	}
	return nil
}

// withPublishedCleanupPrefix observes one original fixed prefix and closes all
// owned data FDs before returning. Deletion actions may remove the last leaf or
// parent only; a missing or reappeared suffix cannot be adopted.
func (snapshotter *FileSnapshotter) withPublishedCleanupPrefix(ctx context.Context, control *stableControl, observer QuotaObserver, action func(*os.File, *os.File, []*os.File) error) (count int, resultErr error) {
	deletion := control.Quota.PublishedDelete
	if deletion == nil {
		return 0, ErrCorrupt
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return 0, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	stage, published := snapshotter.stablePaths(control)
	path, other := stage, published
	if deletion.Location == "published" {
		path, other = published, stage
	}
	if err := stablePathAbsent(other); err != nil {
		return 0, err
	}
	root, err := openRootAccessDirectory(filepath.Dir(path))
	if err != nil {
		return 0, err
	}
	files := []*os.File{root}
	var rootIdentity unix.Stat_t
	if err := unix.Fstat(int(root.Fd()), &rootIdentity); err != nil {
		return 0, errors.Join(err, root.Close())
	}
	verifyRoot := func() error {
		var named unix.Stat_t
		if err := unix.Lstat(filepath.Dir(path), &named); err != nil {
			return err
		}
		if named.Dev != rootIdentity.Dev || named.Ino != rootIdentity.Ino || named.Mode != rootIdentity.Mode || named.Uid != rootIdentity.Uid || named.Gid != rootIdentity.Gid {
			return ErrCorrupt
		}
		return nil
	}
	defer func() {
		for index := len(files) - 1; index >= 0; index-- {
			if action == nil {
				resultErr = errors.Join(resultErr, files[index].Close())
			} else {
				resultErr = errors.Join(resultErr, snapshotter.deleteOperations().close(files[index]))
			}
		}
		resultErr = errors.Join(resultErr, witness.verify(control), snapshotter.verifyQuotaOriginals(ctx, control), stablePathAbsent(other), verifyRoot())
	}()
	parent, err := openStableDeleteChild(root, filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		allocation, err := inspectQuotaAllocationWithObserver(ctx, *control.Intent.Quota, observer)
		if err != nil {
			return 0, err
		}
		if err := verifyPublishedCleanupAllocation(control, allocation, false); err != nil {
			return 0, err
		}
		if action != nil {
			if err := verifyRoot(); err != nil {
				return 0, err
			}
			if err := action(root, nil, nil); err != nil {
				return 0, err
			}
		}
		return 0, errors.Join(stablePathAbsent(path), contextError(ctx))
	}
	if err != nil {
		return 0, err
	}
	files = append(files, parent)
	if deletion.Location == "absent" || deletion.Graph.BirthCount == 0 || control.Quota.PublishedRemoved != nil {
		return 0, ErrCorrupt
	}
	if err := verifyRootAccessDirectory(parent, DirectoryIdentity{Name: ".", Device: deletion.Graph.Parent.Device, Inode: deletion.Graph.Parent.Identity.Inode}, 0o700); err != nil {
		return 0, err
	}
	if err := verifyStableDeleteNamed(root, filepath.Base(path), parent); err != nil {
		return 0, err
	}
	names, err := stableDeleteNames(parent, 3)
	if err != nil || len(names) > int(deletion.Graph.BirthCount)-1 {
		return 0, errors.Join(ErrCorrupt, err)
	}
	for index, name := range names {
		if name != stableDirectoryName(index+1) {
			return 0, ErrCorrupt
		}
		leaf, err := openStableDeleteChild(parent, name)
		if err != nil {
			return 0, err
		}
		files = append(files, leaf)
	}
	leaves := files[2:]
	allocation, err := inspectQuotaAllocationWithObserver(ctx, *control.Intent.Quota, observer)
	if err != nil {
		return 0, err
	}
	if err := verifyPublishedCleanupAllocation(control, allocation, true); err != nil {
		return 0, err
	}
	cleanup, ok := observer.(QuotaCleanupObserver)
	if !ok {
		return 0, errors.New("quota cleanup prefix observer unavailable")
	}
	if err := cleanup.InspectCleanupPrefix(ctx, *control.Intent.Quota, deletion.Graph, parent, leaves); err != nil {
		return 0, err
	}
	if err := errors.Join(witness.verify(control), verifyStableDeleteNamed(root, filepath.Base(path), parent), contextError(ctx), verifyRoot()); err != nil {
		return 0, err
	}
	count = 1 + len(leaves)
	if action != nil {
		if err := action(root, parent, leaves); err != nil {
			return 0, err
		}
	}
	return count, nil
}

// validatePublishedQuotaDeletion is read-only and keeps partial deletions and
// retirement response loss recoverable without inferring completed cleanup.
func (snapshotter *FileSnapshotter) validatePublishedQuotaDeletion(ctx context.Context, control *stableControl, observer QuotaObserver) error {
	_, err := snapshotter.withPublishedCleanupPrefix(ctx, control, observer, nil)
	return err
}

// capturePublishedQuotaCleanup takes a short read-only local observation, then
// releases its lock before acquiring any upstream lifecycle authority. The exact
// control inode/byte witness is compared again after both lock layers are held.
func (snapshotter *FileSnapshotter) capturePublishedQuotaCleanup(ctx context.Context, request QuotaCleanupRequest) (*stableControl, string, error) {
	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return nil, "", err
	}
	control, err := snapshotter.readStableControl(ctx, request.Preparation.Key)
	if err != nil {
		return nil, "", err
	}
	if control.Intent.SchemaVersion != exposureQuotaIntentVersion || !quotaCreationRequestMatches(control, request.Preparation) {
		return nil, "", ErrConflict
	}
	if err := requireNeverExposedQuota(control); err != nil {
		return nil, "", err
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	return control, digest, err
}

// RemovePublishedQuota consumes an active upstream lifecycle lease while holding
// the creator lock. It first scans both payload trees, deletes work then upper,
// closes all data FDs, records synchronized removal, and only then retires quota.
// Every failure retains original controls for the exact same cleanup request.
func (snapshotter *FileSnapshotter) RemovePublishedQuota(ctx context.Context, request QuotaCleanupRequest, fence QuotaCleanupFence) (result storagequota.RetirementAuthority, resultErr error) {
	if err := contextError(ctx); err != nil {
		return result, err
	}
	if err := request.Validate(); err != nil {
		return result, err
	}
	if unavailableQuotaFence(fence) {
		return result, errors.New("published quota cleanup requires a live lifecycle reference fence")
	}
	manager, ok := snapshotter.quotaManager.(QuotaRetirer)
	if !ok {
		return result, errors.New("quota manager cannot retire the original allocation")
	}
	defer func() {
		if resultErr != nil {
			result = storagequota.RetirementAuthority{}
		}
	}()
	control, digest, err := snapshotter.capturePublishedQuotaCleanup(ctx, request)
	if err != nil {
		return result, err
	}
	var publication *QuotaPublicationOriginal
	if control.Quota.Publication != nil {
		copy := *control.Quota.Publication
		publication = &copy
	}
	lease, err := fence.Acquire(ctx, request, publication)
	if err != nil {
		if !unavailableQuotaFence(lease) {
			err = errors.Join(err, lease.Close())
		}
		return result, err
	}
	if unavailableQuotaFence(lease) {
		return result, errors.New("quota lifecycle fence returned no held lease")
	}
	defer func() { resultErr = errors.Join(resultErr, lease.Close()) }()
	release := snapshotter.lock(request.Preparation.Key)
	defer release()
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	currentDigest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil || currentDigest != digest {
		return result, errors.Join(ErrConflict, err)
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return result, err
	}
	refs, err := lease.Verify(ctx)
	if err != nil {
		return result, err
	}
	if err := validateQuotaReferences(control, request, refs); err != nil {
		return result, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	verify := func() error {
		if err := errors.Join(contextError(ctx), witness.verify(control), snapshotter.verifyQuotaGate()); err != nil {
			return err
		}
		current, err := lease.Verify(ctx)
		if err != nil || current != refs {
			return errors.Join(ErrConflict, err)
		}
		return errors.Join(witness.verify(control), contextError(ctx))
	}
	if control.Quota.PublishedDelete == nil {
		ready, err := snapshotter.validatePublishedQuota(ctx, control, snapshotter.quotaManager)
		if err != nil {
			return result, err
		}
		allocation, err := snapshotter.inspectQuotaAllocation(ctx, request.Preparation.Reservation)
		if err != nil {
			return result, err
		}
		location, mode := "staging", uint32(0)
		stage, published := snapshotter.stablePaths(control)
		path := stage
		if ready {
			location, path = "published", published
		}
		if control.Quota.Fresh[0] == nil {
			location = "absent"
		}
		if control.Quota.Publication != nil {
			var stat unix.Stat_t
			if err := unix.Lstat(filepath.Join(path, "upper"), &stat); err != nil {
				return result, err
			}
			mode = stat.Mode & 0o7777
		}
		graph, err := publishedQuotaGraph(control, allocation.State, allocation.Directories, mode)
		if err != nil {
			return result, err
		}
		deletion := QuotaPublishedDeleteOriginal{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, Request: request, References: refs, Graph: graph, Location: location}
		deletion.Checksum, err = checksumJSON(deletion)
		if err != nil {
			return result, err
		}
		if err := validatePublishedQuotaDelete(control, deletion); err != nil {
			return result, err
		}
		if err := verify(); err != nil {
			return result, err
		}
		if err := witness.write(snapshotter, control, "publication-delete.json", deletion); err != nil {
			return result, err
		}
		control.Quota.PublishedDelete = &deletion
	} else if control.Quota.PublishedDelete.Request != request || control.Quota.PublishedDelete.References != refs {
		return result, ErrConflict
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	// Inspect both remaining leaf payloads before any unlink. Each later unlink
	// also verifies the upstream lease and original control witness.
	if _, err := snapshotter.withPublishedCleanupPrefix(ctx, control, snapshotter.quotaManager, func(_ *os.File, _ *os.File, leaves []*os.File) error {
		budget := maximumWritableUsageEntries
		for index := len(leaves) - 1; index >= 0; index-- {
			if err := scanStableDeleteTree(ctx, leaves[index], &budget, 0); err != nil {
				return err
			}
		}
		return verify()
	}); err != nil {
		return result, err
	}
	for {
		if err := verify(); err != nil {
			return result, err
		}
		if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
			return result, err
		}
		count, err := snapshotter.withPublishedCleanupPrefix(ctx, control, snapshotter.quotaManager, func(root, parent *os.File, leaves []*os.File) error {
			if err := verify(); err != nil {
				return err
			}
			ops := snapshotter.deleteOperations()
			unlink := ops.unlink
			ops.unlink = func(fd int, name string, flags int) error {
				if err := verify(); err != nil {
					return err
				}
				if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
					return err
				}
				return unlink(fd, name, flags)
			}
			if parent == nil {
				return ops.synchronize(root)
			}
			if len(leaves) > 0 {
				leaf := leaves[len(leaves)-1]
				budget := maximumWritableUsageEntries
				if err := removeStableDeleteContents(ctx, leaf, ops, &budget, 0); err != nil {
					return err
				}
				if err := verifyStableDeleteNamed(parent, stableDirectoryName(len(leaves)), leaf); err != nil {
					return err
				}
				if err := ops.unlink(int(parent.Fd()), stableDirectoryName(len(leaves)), unix.AT_REMOVEDIR); err != nil {
					return err
				}
				return ops.synchronize(parent)
			}
			stage, published := snapshotter.stablePaths(control)
			path := stage
			if control.Quota.PublishedDelete.Location == "published" {
				path = published
			}
			if err := verifyStableDeleteNamed(root, filepath.Base(path), parent); err != nil {
				return err
			}
			if err := ops.unlink(int(root.Fd()), filepath.Base(path), unix.AT_REMOVEDIR); err != nil {
				return err
			}
			return ops.synchronize(root)
		})
		if err != nil {
			return result, err
		}
		if count == 0 {
			break
		}
	}
	if err := verify(); err != nil {
		return result, err
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	if control.Quota.PublishedRemoved == nil {
		removed, err := newPublishedQuotaRemoved(control)
		if err != nil {
			return result, err
		}
		if err := witness.write(snapshotter, control, "publication-removed.json", removed); err != nil {
			return result, err
		}
		control.Quota.PublishedRemoved = &removed
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if err := verify(); err != nil {
		return result, err
	}
	retired, err := newPublishedQuotaRetired(control)
	if err != nil {
		return result, err
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	authority, err := manager.Retire(ctx, request.Preparation.Reservation, control.Quota.PublishedRemoved.Proof)
	if err != nil || authority != retired.Authority {
		return result, errors.Join(ErrConflict, err)
	}
	if err := verify(); err != nil {
		return result, err
	}
	if control.Quota.PublishedRetired == nil {
		if err := witness.write(snapshotter, control, "publication-retired.json", retired); err != nil {
			return result, err
		}
		control.Quota.PublishedRetired = &retired
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if err := snapshotter.validatePublishedQuotaDeletion(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	if err := verify(); err != nil {
		return result, err
	}
	return authority, nil
}
