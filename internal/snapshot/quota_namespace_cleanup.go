package snapshot

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"mydocker/internal/operation"
	"mydocker/internal/storagequota"
	"os"
	"path/filepath"
	"reflect"
)

// QuotaNamespaceRelease binds the live fixed controller's original birth,
// stopped process and descriptor closure, and exact overlay/unpin checkpoints.
// Digests describe retained evidence; only the held original lease is authority.
type QuotaNamespaceRelease struct {
	SchemaVersion     uint32                          `json:"schema_version"`
	Request           QuotaCleanupRequest             `json:"request"`
	BootID            string                          `json:"boot_id"`
	PreparedSHA256    string                          `json:"prepared_sha256"`
	CompleteSHA256    string                          `json:"complete_sha256"`
	OwnerBirthSHA256  string                          `json:"owner_birth_sha256"`
	ChildClosedSHA256 string                          `json:"child_closed_sha256"`
	ReleasedSHA256    string                          `json:"released_sha256"`
	RuntimeRootfs     *QuotaNamespaceRuntimeRootfs    `json:"runtime_rootfs,omitempty"`
	ActorRootfs       *QuotaNamespaceActorRootfs      `json:"actor_rootfs,omitempty"`
	StoppedSource     *QuotaNamespaceSourceCheckpoint `json:"stopped_source,omitempty"`
}

// cloneNamespaceRelease detaches the optional fixed-root metadata observation
// so inventory consumers cannot mutate retained release or deletion originals.
func cloneNamespaceRelease(value QuotaNamespaceRelease) QuotaNamespaceRelease {
	if value.StoppedSource != nil {
		v := *value.StoppedSource
		value.StoppedSource = &v
	}
	if value.RuntimeRootfs != nil {
		copy := *value.RuntimeRootfs
		value.RuntimeRootfs = &copy
	}
	if value.ActorRootfs != nil {
		copy := *value.ActorRootfs
		value.ActorRootfs = &copy
	}
	return value
}

// QuotaNamespaceCleanupLease retains the same-instance acquisition freeze across
// all data deletion and real allocator retirement. Verify cannot reacquire outer
// locks; Close occurs after Snapshot locks and never makes the owner usable again.
type QuotaNamespaceCleanupLease interface {
	Verify(context.Context) (QuotaNamespaceRelease, error)
	Close() error
}

// QuotaNamespaceCleanupFence is implemented by the real private fixed owners.
// It joins exact immutable v2 mount originals while acquiring the outer owner
// lock; values, arbitrary cleanup callbacks and empty cgroups are not admission.
type QuotaNamespaceCleanupFence interface {
	AcquireNamespace(context.Context, QuotaCleanupRequest, QuotaNamespaceExposure, QuotaNamespaceCompletion) (QuotaNamespaceCleanupLease, error)
}

// QuotaNamespaceDeleteOriginal is a disjoint v5 deletion intent. Every partial
// prefix remains read-only on reopen; this version does not resume cleanup.
type QuotaNamespaceDeleteOriginal struct {
	SchemaVersion  uint32                             `json:"schema_version"`
	IntentChecksum string                             `json:"intent_checksum"`
	Request        QuotaCleanupRequest                `json:"request"`
	References     QuotaNamespaceRelease              `json:"references"`
	Graph          storagequota.CleanupDirectoryGraph `json:"graph"`
	Location       string                             `json:"location"`
	Checksum       string                             `json:"checksum"`
}

// validateNamespaceRelease joins a live lease's evidence to the immutable source.
func validateNamespaceRelease(control *stableControl, request QuotaCleanupRequest, refs QuotaNamespaceRelease) error {
	if request.Validate() != nil || !namespaceQuotaIntent(control) || control.Quota == nil || !quotaCreationRequestMatches(control, request.Preparation) || refs.Request != request || refs.BootID != request.Preparation.Reservation.Epoch.BootID {
		return ErrConflict
	}
	for _, digest := range []string{refs.OwnerBirthSHA256, refs.ChildClosedSHA256, refs.ReleasedSHA256} {
		if !validQuotaDigest(digest) {
			return ErrConflict
		}
	}
	if refs.SchemaVersion == 4 || refs.StoppedSource != nil {
		if refs.SchemaVersion != 4 || request.Type != operation.TypeCreate || refs.StoppedSource == nil || refs.CompleteSHA256 != "" || refs.ActorRootfs != nil || refs.RuntimeRootfs != nil || control.Quota.NamespacePrepared != nil || control.Quota.NamespaceComplete != nil || control.Quota.NamespaceActorRootfsIntent != nil || control.Quota.NamespaceActorRootfsReady != nil || control.Quota.NamespaceRootfsIntent != nil || control.Quota.NamespaceRootfsReady != nil {
			return ErrConflict
		}
		return validateStoppedNamespaceCheckpoint(control, *refs.StoppedSource, refs.PreparedSHA256)
	}
	if control.Quota.NamespacePrepared == nil || control.Quota.NamespaceComplete == nil || control.Quota.NamespacePrepared.SchemaVersion != 2 || (refs.SchemaVersion != 1 && refs.SchemaVersion != 2 && refs.SchemaVersion != 3) || refs.PreparedSHA256 != control.Quota.NamespacePrepared.Checksum || refs.CompleteSHA256 != control.Quota.NamespaceComplete.Checksum {
		return ErrConflict
	}
	if !quotaRuntimeRootfsCleanupMatches(control, refs) {
		return ErrConflict
	}
	if (refs.SchemaVersion == 2) != (refs.RuntimeRootfs != nil) || (refs.SchemaVersion == 3) != (refs.ActorRootfs != nil) {
		return ErrConflict
	}
	if refs.RuntimeRootfs != nil && refs.RuntimeRootfs.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete, request.Preparation.Reservation) != nil ||
		refs.ActorRootfs != nil && refs.ActorRootfs.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete, request.Preparation.Reservation) != nil {
		return ErrConflict
	}
	return nil
}

// validateStoppedNamespaceCheckpoint admits only the original never-mounted
// preparation with its actual host namespace and exact original private leaves.
func validateStoppedNamespaceCheckpoint(control *stableControl, checkpoint QuotaNamespaceSourceCheckpoint, digest string) error {
	want, err := checkpoint.EvidenceChecksum()
	if err != nil || digest != want || checkpoint.SchemaVersion != 1 || checkpoint.Key != control.Intent.SnapshotKey || checkpoint.ParentChainID != control.Intent.ParentChainID || control.Quota.NamespaceOrigin == nil || *control.Quota.NamespaceOrigin != checkpoint.Origin || control.Quota.Prepared == nil || *control.Quota.Prepared != checkpoint.Prepared || checkpoint.Limits.Reservation != *control.Intent.Quota || checkpoint.HostNamespace.Device == 0 || checkpoint.HostNamespace.Inode == 0 {
		return errors.Join(ErrConflict, err)
	}
	return validateNamespaceSourceFiles(control, checkpoint.Sources)
}

// namespaceCleanupGraph preserves all original project births and the exact
// bound allocator predecessor, admitting kernel overlay work files only here.
func namespaceCleanupGraph(control *stableControl) (storagequota.CleanupDirectoryGraph, error) {
	if control.Quota.Prepared == nil {
		return storagequota.CleanupDirectoryGraph{}, ErrCorrupt
	}
	graph := storagequota.CleanupDirectoryGraph{SchemaVersion: 1, Layout: storagequota.CleanupNamespaceOverlayV1, FromState: storagequota.AllocationDirectoriesPrepared, Directories: control.Quota.Prepared.Authority.Binding, BirthCount: 3, UpperMode: 0700}
	for i, birth := range control.Quota.Fresh {
		if birth == nil {
			return graph, ErrCorrupt
		}
		if i == 0 {
			graph.Parent = birth.Directory
		} else {
			graph.Leaves[i-1] = birth.Directory
		}
	}
	return graph, graph.ValidateFor(*control.Intent.Quota)
}

// namespaceCleanupGraphForRelease keeps old 0700 evidence untouched and accepts
// the separate 0755 runtime layout only with the complete fixed metadata record.
func namespaceCleanupGraphForRelease(control *stableControl, refs QuotaNamespaceRelease) (storagequota.CleanupDirectoryGraph, error) {
	graph, err := namespaceCleanupGraph(control)
	if err != nil {
		return graph, err
	}
	if refs.SchemaVersion == 4 {
		graph.Layout = storagequota.CleanupExternalControlsV1
		graph.UpperMode = 0
	}
	if refs.SchemaVersion == 2 {
		if refs.RuntimeRootfs == nil || refs.RuntimeRootfs.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete, *control.Intent.Quota) != nil {
			return graph, ErrConflict
		}
		graph.Layout = storagequota.CleanupNamespaceRuntimeRootfsV1
		graph.UpperMode = 0755
	}
	if refs.SchemaVersion == 3 {
		if refs.ActorRootfs == nil || refs.ActorRootfs.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete, *control.Intent.Quota) != nil {
			return graph, ErrConflict
		}
		graph.Layout = storagequota.CleanupNamespaceRuntimeRootfsV1
		graph.UpperMode = 0755
	}
	return graph, graph.ValidateFor(*control.Intent.Quota)
}

// validateNamespaceDelete rejects cross-protocol records and altered release facts.
func validateNamespaceDelete(control *stableControl, value QuotaNamespaceDeleteOriginal) error {
	if value.SchemaVersion != value.References.SchemaVersion || value.IntentChecksum != control.Intent.Checksum || value.Location != "staging" || validateNamespaceRelease(control, value.Request, value.References) != nil {
		return ErrCorrupt
	}
	graph, err := namespaceCleanupGraphForRelease(control, value.References)
	if err != nil || graph != value.Graph {
		return errors.Join(ErrCorrupt, err)
	}
	checksum := value.Checksum
	value.Checksum = ""
	want, err := checksumJSON(value)
	if err != nil || checksum != want {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// readNamespaceCleanup retains valid unknown prefixes without granting effects.
func readNamespaceCleanup(control *stableControl) error {
	var deletion QuotaNamespaceDeleteOriginal
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-delete.json"), &deletion); err == nil {
		if err := validateNamespaceDelete(control, deletion); err != nil {
			return err
		}
		control.Quota.NamespaceDelete = &deletion
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var removed quotaRemovedRecord
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-removed.json"), &removed); err == nil {
		want, e := newNamespaceQuotaRemoved(control)
		if e != nil || removed != want {
			return errors.Join(ErrCorrupt, e)
		}
		control.Quota.NamespaceRemoved = &removed
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var retired quotaRetiredRecord
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-retired.json"), &retired); err == nil {
		want, e := newNamespaceQuotaRetired(control)
		if e != nil || retired != want {
			return errors.Join(ErrCorrupt, e)
		}
		control.Quota.NamespaceRetired = &retired
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// newNamespaceQuotaRemoved binds the complete release originals and completed
// deletion evidence to the allocator's exact retirement proof.
func newNamespaceQuotaRemoved(control *stableControl) (quotaRemovedRecord, error) {
	deletion := control.Quota.NamespaceDelete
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

// newNamespaceQuotaRetired derives a permanent original checkpoint only after
// removal evidence exists; this protocol never authorizes replay after reopen.
func newNamespaceQuotaRetired(control *stableControl) (quotaRetiredRecord, error) {
	if control.Quota.NamespaceRemoved == nil || control.Quota.NamespaceDelete == nil {
		return quotaRetiredRecord{}, ErrCorrupt
	}
	record := quotaRetiredRecord{SchemaVersion: 1, RemovedChecksum: control.Quota.NamespaceRemoved.Checksum,
		Authority: storagequota.RetirementAuthority{SchemaVersion: 1, Reservation: *control.Intent.Quota,
			Retirement: storagequota.RetirementCheckpoint{FromState: control.Quota.NamespaceDelete.Graph.FromState, Proof: control.Quota.NamespaceRemoved.Proof}}}
	if err := record.Authority.Validate(); err != nil {
		return quotaRetiredRecord{}, err
	}
	var err error
	record.Checksum, err = checksumJSON(record)
	return record, err
}

// verifyNamespaceCleanupAllocation retains the exact frozen allocator stage
// until every data descriptor is closed and durable removal has been recorded.
func verifyNamespaceCleanupAllocation(control *stableControl, allocation storagequota.Allocation, live bool) error {
	deletion := control.Quota.NamespaceDelete
	if allocation.Directories != deletion.Graph.Directories {
		return ErrConflict
	}
	if allocation.State == storagequota.AllocationRetiring || allocation.State == storagequota.AllocationRetired {
		retired, err := newNamespaceQuotaRetired(control)
		if err != nil || live || allocation.Retirement != retired.Authority.Retirement {
			return errors.Join(ErrCorrupt, err)
		}
	} else if allocation.State != deletion.Graph.FromState || allocation.Retirement != (storagequota.RetirementCheckpoint{}) {
		return ErrConflict
	}
	if control.Quota.NamespaceRetired != nil && allocation.State != storagequota.AllocationRetired {
		return ErrCorrupt
	}
	return nil
}

// withNamespaceCleanupPrefix observes one original fixed prefix and closes all
// owned data FDs before returning. Deletion actions may remove the last leaf or
// parent only; a missing or reappeared suffix cannot be adopted.
func (snapshotter *FileSnapshotter) withNamespaceCleanupPrefix(ctx context.Context, control *stableControl, observer QuotaObserver, action func(*os.File, *os.File, []*os.File) error) (count int, resultErr error) {
	deletion := control.Quota.NamespaceDelete
	if deletion == nil {
		return 0, ErrCorrupt
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return 0, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	stage, namespace := snapshotter.stablePaths(control)
	path, other := stage, namespace
	if deletion.Location != "staging" {
		return 0, ErrCorrupt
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
		if err := verifyNamespaceCleanupAllocation(control, allocation, false); err != nil {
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
	if deletion.Graph.BirthCount != 3 || control.Quota.NamespaceRemoved != nil {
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
	if err := verifyNamespaceCleanupAllocation(control, allocation, true); err != nil {
		return 0, err
	}
	cleanup, ok := observer.(QuotaCleanupObserver)
	if !ok {
		return 0, errors.New("quota cleanup prefix observer unavailable")
	}
	if deletion.References.StoppedSource != nil {
		for _, leaf := range leaves {
			names, err := stableDeleteNames(leaf, 1)
			if err != nil || len(names) != 0 {
				return 0, errors.Join(ErrConflict, err)
			}
		}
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

// validateNamespaceQuotaDeletion is read-only and keeps partial deletions and
// retirement response loss recoverable without inferring completed cleanup.
func (snapshotter *FileSnapshotter) validateNamespaceQuotaDeletion(ctx context.Context, control *stableControl, observer QuotaObserver) error {
	_, err := snapshotter.withNamespaceCleanupPrefix(ctx, control, observer, nil)
	return err
}

// captureNamespaceQuotaCleanup reads only a completed source born in this exact
// Snapshotter instance. Existing v1, reopened v5 and partial deletion are refused.
func (snapshotter *FileSnapshotter) captureNamespaceQuotaCleanup(ctx context.Context, request QuotaCleanupRequest) (*stableControl, string, error) {
	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return nil, "", err
	}
	control, err := snapshotter.readStableControl(ctx, request.Preparation.Key)
	if err != nil {
		return nil, "", err
	}
	if !namespaceQuotaIntent(control) || !quotaCreationRequestMatches(control, request.Preparation) || control.Quota.NamespacePrepared == nil || control.Quota.NamespacePrepared.SchemaVersion != 2 || control.Quota.NamespaceComplete == nil || control.Quota.NamespaceDelete != nil || snapshotter.namespaceBorn[request.Preparation.Key] != control.Quota.NamespaceComplete.Checksum {
		return nil, "", ErrConflict
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	return control, digest, err
}

// RemoveNamespaceQuota consumes an active upstream lifecycle lease while holding
// the creator lock. It first scans both payload trees, deletes work then upper,
// closes all data FDs, records synchronized removal, and only then retires quota.
// Every failure retains original controls and permanently consumes this instance
// source capability; even the exact same request cannot replay an effect.
func (snapshotter *FileSnapshotter) RemoveNamespaceQuota(ctx context.Context, request QuotaCleanupRequest, fence QuotaNamespaceCleanupFence) (result storagequota.RetirementAuthority, resultErr error) {
	if err := contextError(ctx); err != nil {
		return result, err
	}
	if err := request.Validate(); err != nil {
		return result, err
	}
	if unavailableQuotaFence(fence) {
		return result, errors.New("namespace quota cleanup requires a live lifecycle reference fence")
	}
	manager, ok := snapshotter.quotaManager.(QuotaRetirer)
	if !ok {
		return result, errors.New("quota manager cannot retire the original allocation")
	}
	control, digest, err := snapshotter.captureNamespaceQuotaCleanup(ctx, request)
	if err != nil {
		return result, err
	}
	lease, err := fence.AcquireNamespace(ctx, request, *cloneNamespaceExposure(control.Quota.NamespacePrepared), *control.Quota.NamespaceComplete)
	return snapshotter.removeNamespaceQuotaUnderLease(ctx, request, control, digest, manager, lease, err, nil)
}

// removeNamespaceQuotaUnderLease shares the original directory and quota
// retirement transaction, consuming either the completed mount capability or
// the unique returned stopped source before its first destructive effect.
func (snapshotter *FileSnapshotter) removeNamespaceQuotaUnderLease(ctx context.Context, request QuotaCleanupRequest, control *stableControl, digest string, manager QuotaRetirer, lease QuotaNamespaceCleanupLease, err error, stopped *stoppedNamespacePreparation) (result storagequota.RetirementAuthority, resultErr error) {
	defer func() {
		if resultErr != nil {
			result = storagequota.RetirementAuthority{}
		}
	}()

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
	if stopped != nil {
		if stopped.cleanupAttempted || control.Quota.NamespacePrepared != nil || control.Quota.NamespaceComplete != nil || snapshotter.namespaceBorn[request.Preparation.Key] != "" || stopped.source.owner != snapshotter || stopped.source.witness.digest != digest {
			return result, ErrConflict
		}
		stopped.cleanupAttempted = true
	} else {
		if control.Quota.NamespaceComplete == nil || snapshotter.namespaceBorn[request.Preparation.Key] != control.Quota.NamespaceComplete.Checksum {
			return result, ErrConflict
		}
		delete(snapshotter.namespaceBorn, request.Preparation.Key)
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
	refs = cloneNamespaceRelease(refs)
	if stopped != nil && (refs.StoppedSource == nil || *refs.StoppedSource != stopped.checkpoint) {
		return result, ErrConflict
	}
	if err := validateNamespaceRelease(control, request, refs); err != nil {
		return result, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	verify := func() error {
		if err := errors.Join(contextError(ctx), witness.verify(control), snapshotter.verifyQuotaGate()); err != nil {
			return err
		}
		current, err := lease.Verify(ctx)
		if err != nil || !reflect.DeepEqual(current, refs) {
			return errors.Join(ErrConflict, err)
		}
		return errors.Join(witness.verify(control), contextError(ctx))
	}
	if control.Quota.NamespaceDelete != nil {
		return result, ErrConflict
	}
	graph, err := namespaceCleanupGraphForRelease(control, refs)
	if err != nil {
		return result, err
	}
	allocation, err := snapshotter.inspectQuotaAllocation(ctx, request.Preparation.Reservation)
	if err != nil {
		return result, err
	}
	if allocation.State != graph.FromState || allocation.Directories != graph.Directories || allocation.Retirement != (storagequota.RetirementCheckpoint{}) {
		return result, ErrConflict
	}
	deletion := QuotaNamespaceDeleteOriginal{SchemaVersion: refs.SchemaVersion, IntentChecksum: control.Intent.Checksum, Request: request, References: refs, Graph: graph, Location: "staging"}
	deletion.Checksum, err = checksumJSON(deletion)
	if err != nil {
		return result, err
	}
	if err := validateNamespaceDelete(control, deletion); err != nil {
		return result, err
	}
	if err := verify(); err != nil {
		return result, err
	}
	if err := witness.write(snapshotter, control, "namespace-delete.json", deletion); err != nil {
		return result, err
	}
	control.Quota.NamespaceDelete = &deletion
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	// Inspect both remaining leaf payloads before any unlink. Each later unlink
	// also verifies the upstream lease and original control witness.
	if _, err := snapshotter.withNamespaceCleanupPrefix(ctx, control, snapshotter.quotaManager, func(_ *os.File, _ *os.File, leaves []*os.File) error {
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
		count, err := snapshotter.withNamespaceCleanupPrefix(ctx, control, snapshotter.quotaManager, func(root, parent *os.File, leaves []*os.File) error {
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
				if stopped == nil {
					budget := maximumWritableUsageEntries
					if err := removeStableDeleteContents(ctx, leaf, ops, &budget, 0); err != nil {
						return err
					}
				}
				if err := verifyStableDeleteNamed(parent, stableDirectoryName(len(leaves)), leaf); err != nil {
					return err
				}
				if err := ops.unlink(int(parent.Fd()), stableDirectoryName(len(leaves)), unix.AT_REMOVEDIR); err != nil {
					return err
				}
				return ops.synchronize(parent)
			}
			path, _ := snapshotter.stablePaths(control)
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
	if control.Quota.NamespaceRemoved == nil {
		removed, err := newNamespaceQuotaRemoved(control)
		if err != nil {
			return result, err
		}
		if err := witness.write(snapshotter, control, "namespace-removed.json", removed); err != nil {
			return result, err
		}
		control.Quota.NamespaceRemoved = &removed
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if err := verify(); err != nil {
		return result, err
	}
	retired, err := newNamespaceQuotaRetired(control)
	if err != nil {
		return result, err
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	authority, err := manager.Retire(ctx, request.Preparation.Reservation, control.Quota.NamespaceRemoved.Proof)
	if err != nil || authority != retired.Authority {
		return result, errors.Join(ErrConflict, err)
	}
	if err := verify(); err != nil {
		return result, err
	}
	if control.Quota.NamespaceRetired == nil {
		if err := witness.write(snapshotter, control, "namespace-retired.json", retired); err != nil {
			return result, err
		}
		control.Quota.NamespaceRetired = &retired
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if err := snapshotter.validateNamespaceQuotaDeletion(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	if err := verify(); err != nil {
		return result, err
	}
	return authority, nil
}
