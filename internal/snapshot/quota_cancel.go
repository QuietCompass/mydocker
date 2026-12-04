package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/storagequota"
)

// QuotaCleanupObserver checks the remaining original prefix without usage
// queries or effects. Both active and unactivated quota managers implement it.
type QuotaCleanupObserver interface {
	InspectCleanupPrefix(context.Context, storagequota.Reservation, storagequota.CleanupDirectoryGraph, *os.File, []*os.File) error
}

// QuotaRetirer adds the manager's actual zero-usage retirement protocol. A
// preparation-only manager cannot authorize cancellation or clear limits.
type QuotaRetirer interface {
	QuotaCleanupObserver
	Retire(context.Context, storagequota.Reservation, storagequota.RetirementProof) (storagequota.RetirementAuthority, error)
}

// CancelQuota removes only the original never-published private staging graph
// under the exclusive creator/lifecycle gates. The engine's frozen rollback,
// durable deletion fence and completed FD closes precede quota retirement.
// Missing birth originals or unexpected payloads remain explicit errors.
func (snapshotter *FileSnapshotter) CancelQuota(ctx context.Context, request QuotaCancelRequest) (result storagequota.RetirementAuthority, resultErr error) {
	if err := contextError(ctx); err != nil {
		return result, err
	}
	if err := request.Validate(); err != nil {
		return result, err
	}
	manager, ok := snapshotter.quotaManager.(QuotaRetirer)
	if !ok {
		return result, fmt.Errorf("%w: original quota manager cannot retire this incarnation", ErrConflict)
	}
	request.Cancellation = request.Cancellation.Clone()
	release := snapshotter.lock(request.Preparation.Key)
	defer release()
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	defer func() {
		if resultErr != nil {
			result = storagequota.RetirementAuthority{}
		}
	}()
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return result, err
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	control, err := snapshotter.readStableControl(ctx, request.Preparation.Key)
	if err != nil {
		return result, err
	}
	if !quotaRequestMatches(control, request.Preparation) {
		return result, ErrConflict
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return result, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	if control.Quota.Delete == nil {
		if err := snapshotter.beginQuotaCancellation(ctx, control, request, witness); err != nil {
			return result, err
		}
	} else if !reflect.DeepEqual(control.Quota.Delete.Cancellation, request.Cancellation) {
		return result, fmt.Errorf("%w: quota rollback original changed", ErrConflict)
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	for {
		if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
			return result, err
		}
		if err := witness.verify(control); err != nil {
			return result, err
		}
		count, err := snapshotter.withQuotaCleanupPrefix(ctx, control, snapshotter.quotaManager, func(stageRoot, parent *os.File, leaves []*os.File) error {
			if err := snapshotter.verifyQuotaGate(); err != nil {
				return err
			}
			if err := contextError(ctx); err != nil {
				return err
			}
			entryParent, name := stageRoot, control.Intent.StagingName
			if len(leaves) > 0 {
				entryParent, name = parent, stableDirectoryName(len(leaves))
			}
			if err := snapshotter.deleteOperations().unlink(int(entryParent.Fd()), name, unix.AT_REMOVEDIR); err != nil {
				return err
			}
			if err := snapshotter.verifyQuotaGate(); err != nil {
				return err
			}
			if err := snapshotter.syncCreatorFile(entryParent); err != nil {
				return errors.Join(ErrDurability, err)
			}
			return snapshotter.verifyQuotaGate()
		})
		if err != nil {
			return result, err
		}
		if err := witness.verify(control); err != nil {
			return result, err
		}
		if count == 0 {
			break
		}
	}
	// The helper has now closed every data FD, including each unlinked inode.
	if control.Quota.Removed == nil {
		removed, err := newQuotaRemovedRecord(control)
		if err != nil {
			return result, err
		}
		if err := witness.write(snapshotter, control, "quota-removed.json", removed); err != nil {
			return result, err
		}
		control.Quota.Removed = &removed
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if err := snapshotter.validateQuotaCleanupWithObserver(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return result, err
	}
	if err := witness.verify(control); err != nil {
		return result, err
	}
	authority, err := manager.Retire(ctx, request.Preparation.Reservation, control.Quota.Removed.Proof)
	if err != nil {
		return result, err
	}
	if authority != quotaRetirementAuthority(control) || authority.Validate() != nil {
		return result, ErrCorrupt
	}
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	if err := snapshotter.validateQuotaCleanupWithObserver(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	if control.Quota.Retired == nil {
		retired := quotaRetiredRecord{SchemaVersion: 1, RemovedChecksum: control.Quota.Removed.Checksum, Authority: authority}
		retired.Checksum, err = checksumJSON(retired)
		if err != nil {
			return result, err
		}
		if err := witness.write(snapshotter, control, "quota-retired.json", retired); err != nil {
			return result, err
		}
		control.Quota.Retired = &retired
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if err := snapshotter.validateQuotaCleanupWithObserver(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return result, err
	}
	if err := witness.verify(control); err != nil {
		return result, err
	}
	return authority, nil
}

// beginQuotaCancellation freezes the original allocation stage only after the
// intact creation graph verifies. It neither invents missing control nor labels
// directories to make an interrupted create easier to delete.
func (snapshotter *FileSnapshotter) beginQuotaCancellation(ctx context.Context, control *stableControl, request QuotaCancelRequest, witness *quotaCancellationWitness) error {
	if err := snapshotter.validateQuotaCreation(ctx, control); err != nil {
		return err
	}
	allocation, err := snapshotter.inspectQuotaAllocation(ctx, request.Preparation.Reservation)
	if err != nil {
		return err
	}
	graph, err := quotaOriginalCleanupGraph(control, allocation.State, allocation.Directories)
	if err != nil {
		return err
	}
	deletion := quotaDeleteRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, Cancellation: request.Cancellation.Clone(), Graph: graph}
	deletion.Checksum, err = checksumJSON(deletion)
	if err != nil {
		return err
	}
	if err := validateQuotaDeleteRecord(control, deletion); err != nil {
		return err
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return err
	}
	if err := witness.write(snapshotter, control, "quota-delete.json", deletion); err != nil {
		return err
	}
	control.Quota.Delete = &deletion
	return witness.sync(ctx, snapshotter, control)
}

// validateQuotaCleanupWithObserver retains partial deletion as known pending
// state and checks a retired tombstone against its original ledger checkpoint.
// It never mutates or treats a removed path alone as retirement authority;
// private-schema admission precedes every observation.
func (snapshotter *FileSnapshotter) validateQuotaCleanupWithObserver(ctx context.Context, control *stableControl, observer QuotaObserver) error {
	if !privateQuotaIntent(control) || control.Quota == nil || control.Quota.Delete == nil || quotaObserverUnavailable(observer) {
		return ErrCorrupt
	}
	_, err := snapshotter.withQuotaCleanupPrefix(ctx, control, observer, nil)
	return err
}

// verifyQuotaCleanupAllocation requires the frozen original ledger graph at
// every prefix. Retirement is legal only with durable removal evidence and the
// exact original checkpoint, and it can never coexist with live data directories.
func verifyQuotaCleanupAllocation(control *stableControl, allocation storagequota.Allocation, live bool) error {
	deletion := control.Quota.Delete
	if allocation.Directories != deletion.Graph.Directories {
		return ErrConflict
	}
	switch allocation.State {
	case storagequota.AllocationRetiring, storagequota.AllocationRetired:
		if live || control.Quota.Removed == nil || allocation.Retirement != quotaRetirementAuthority(control).Retirement {
			return ErrCorrupt
		}
	default:
		if allocation.State != deletion.Graph.FromState || allocation.Retirement != (storagequota.RetirementCheckpoint{}) {
			return ErrConflict
		}
	}
	if control.Quota.Retired != nil && allocation.State != storagequota.AllocationRetired {
		return ErrCorrupt
	}
	return nil
}

// withQuotaCleanupPrefix owns all opened descriptors until final checks or the
// single rmdir action finishes. Live entries must be the fixed original prefix;
// absence is accepted only under the immutable deletion fence. No data FD escapes.
func (snapshotter *FileSnapshotter) withQuotaCleanupPrefix(ctx context.Context, control *stableControl, observer QuotaObserver, action func(*os.File, *os.File, []*os.File) error) (count int, resultErr error) {
	if err := contextError(ctx); err != nil {
		return 0, err
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return 0, err
	}
	originalDigest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return 0, err
	}
	stage, published := snapshotter.stablePaths(control)
	if exists, err := stablePathExists(published); err != nil || exists {
		return 0, errors.Join(ErrCorrupt, err)
	}
	stageRoot, err := openRootAccessDirectory(snapshotter.stagingRoot)
	if err != nil {
		return 0, err
	}
	var originalRoot unix.Stat_t
	if err := unix.Fstat(int(stageRoot.Fd()), &originalRoot); err != nil {
		return 0, errors.Join(err, stageRoot.Close())
	}
	files := []*os.File{stageRoot}
	defer func() {
		for i := len(files) - 1; i >= 0; i-- {
			if action != nil {
				resultErr = errors.Join(resultErr, snapshotter.deleteOperations().close(files[i]))
			} else {
				resultErr = errors.Join(resultErr, files[i].Close())
			}
		}
		if resultErr == nil {
			resultErr = snapshotter.verifyQuotaOriginals(ctx, control)
		}
		if resultErr == nil {
			currentDigest, err := stableRecoveryControlDigest(control.Directory)
			if err != nil || currentDigest != originalDigest {
				resultErr = errors.Join(ErrCorrupt, err)
			}
		}
		if resultErr == nil {
			var named unix.Stat_t
			err := unix.Lstat(snapshotter.stagingRoot, &named)
			if err != nil || named.Dev != originalRoot.Dev || named.Ino != originalRoot.Ino || named.Mode != originalRoot.Mode || named.Uid != originalRoot.Uid || named.Gid != originalRoot.Gid {
				resultErr = errors.Join(ErrCorrupt, err)
			}
		}
		if resultErr == nil {
			if exists, err := stablePathExists(published); err != nil || exists {
				resultErr = errors.Join(ErrCorrupt, err)
			}
		}
		if resultErr == nil && count == 0 {
			if exists, err := stablePathExists(stage); err != nil || exists {
				resultErr = errors.Join(ErrCorrupt, err)
			}
		}
		if resultErr == nil {
			resultErr = snapshotter.verifyCreatorGate()
		}
	}()
	parent, err := openQuotaChild(stageRoot, control.Intent.StagingName)
	if errors.Is(err, os.ErrNotExist) {
		allocation, err := inspectQuotaAllocationWithObserver(ctx, *control.Intent.Quota, observer)
		if err != nil {
			return 0, err
		}
		if err := verifyQuotaCleanupAllocation(control, allocation, false); err != nil {
			return 0, err
		}
		if err := snapshotter.verifyQuotaNames(snapshotter.stagingRoot, stageRoot, nil); err != nil {
			return 0, err
		}
		if exists, err := stablePathExists(stage); err != nil || exists {
			return 0, errors.Join(ErrCorrupt, err)
		}
		if exists, err := stablePathExists(published); err != nil || exists {
			return 0, errors.Join(ErrCorrupt, err)
		}
		currentDigest, err := stableRecoveryControlDigest(control.Directory)
		if err != nil || currentDigest != originalDigest {
			return 0, errors.Join(ErrCorrupt, err)
		}
		if action != nil {
			if err := snapshotter.verifyQuotaGate(); err != nil {
				return 0, err
			}
			if err := snapshotter.syncCreatorFile(stageRoot); err != nil {
				return 0, errors.Join(ErrDurability, err)
			}
			if err := snapshotter.verifyQuotaGate(); err != nil {
				return 0, err
			}
		}
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	files = append(files, parent)
	if control.Quota.Removed != nil || control.Quota.Delete.Graph.BirthCount == 0 {
		return 0, ErrCorrupt
	}
	identity := control.Quota.Delete.Graph.Parent
	names, err := recoveryDirectoryNames(stage, 2, &DirectoryIdentity{Name: ".", Device: identity.Device, Inode: identity.Identity.Inode})
	if err != nil {
		return 0, err
	}
	count = len(names) + 1
	if uint32(count) > control.Quota.Delete.Graph.BirthCount {
		return 0, ErrCorrupt
	}
	leaves := make([]*os.File, 0, len(names))
	for index, name := range names {
		if name != stableDirectoryName(index+1) {
			return 0, ErrCorrupt
		}
		leaf, err := openQuotaChild(parent, name)
		if err != nil {
			return 0, err
		}
		leaves, files = append(leaves, leaf), append(files, leaf)
	}
	allocation, err := inspectQuotaAllocationWithObserver(ctx, *control.Intent.Quota, observer)
	if err != nil {
		return 0, err
	}
	if err := verifyQuotaCleanupAllocation(control, allocation, true); err != nil {
		return 0, err
	}
	cleanup, ok := observer.(QuotaCleanupObserver)
	if !ok {
		return 0, ErrCorrupt
	}
	if err := cleanup.InspectCleanupPrefix(ctx, *control.Intent.Quota, control.Quota.Delete.Graph, parent, leaves); err != nil {
		return 0, err
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return 0, err
	}
	currentDigest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil || currentDigest != originalDigest {
		return 0, errors.Join(ErrCorrupt, err)
	}
	if err := snapshotter.verifyQuotaNames(snapshotter.stagingRoot, stageRoot, nil); err != nil {
		return 0, err
	}
	if err := snapshotter.verifyQuotaNames(stage, parent, leaves); err != nil {
		return 0, err
	}
	if err := contextError(ctx); err != nil {
		return 0, err
	}
	if action != nil {
		return count, action(stageRoot, parent, leaves)
	}
	return count, nil
}
