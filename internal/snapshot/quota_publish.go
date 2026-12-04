package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

// QuotaPublicationOriginal is the immutable external schema-3/4 publication
// intent. It binds mount metadata to the original allocator and all original
// directory births. Its existence alone does not prove rename completion.
type QuotaPublicationOriginal struct {
	SchemaVersion        uint32                          `json:"schema_version"`
	IntentChecksum       string                          `json:"intent_checksum"`
	Authority            storagequota.DirectoryAuthority `json:"authority"`
	RootAccess           RootAccessProof                 `json:"root_access"`
	ExposureOriginSHA256 string                          `json:"exposure_origin_sha256,omitempty"`
	Checksum             string                          `json:"checksum"`
}

// Validate checks the self-contained publication binding at downstream receipt
// boundaries. Snapshot discovery additionally compares its creation originals;
// this method alone never establishes live directory or quota authority.
func (publication QuotaPublicationOriginal) Validate() error {
	if (publication.SchemaVersion != 3 && publication.SchemaVersion != 4) || !validQuotaDigest(publication.IntentChecksum) || publication.Authority.Validate() != nil || publication.RootAccess.Validate() != nil {
		return ErrCorrupt
	}
	if publication.SchemaVersion == 3 && publication.ExposureOriginSHA256 != "" || publication.SchemaVersion == 4 && !validQuotaDigest(publication.ExposureOriginSHA256) {
		return ErrCorrupt
	}
	binding := publication.Authority.Binding
	if binding.ParentOwnerSHA256 != publication.IntentChecksum || publication.Authority.Reservation.Intent.Policy.Scope != storagequota.AttemptUpperWork || publication.RootAccess.Parent.Inode != binding.Parent.Inode || publication.RootAccess.Upper.Inode != binding.Leaves[0].Identity.Inode || publication.RootAccess.Work.Inode != binding.Leaves[1].Identity.Inode || publication.RootAccess.Parent.Device != publication.Authority.Reservation.Epoch.Device {
		return ErrCorrupt
	}
	checksum := publication.Checksum
	publication.Checksum = ""
	want, err := checksumJSON(publication)
	if err != nil || checksum != want {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// UnmarshalJSON requires every original member, including explicit zero and
// false values. Downstream mount receipts must not erase quota vocabulary while
// retaining the checksum of a more complete publication.
func (publication *QuotaPublicationOriginal) UnmarshalJSON(payload []byte) error {
	type wire QuotaPublicationOriginal
	var decoded wire
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	value := QuotaPublicationOriginal(decoded)
	if err := value.Validate(); err != nil {
		return err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var actual, expected any
	for _, item := range []struct {
		raw    []byte
		output *any
	}{{payload, &actual}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(item.raw))
		decoder.UseNumber()
		if err := decoder.Decode(item.output); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("quota publication requires every exact non-null original member")
	}
	*publication = value
	return nil
}

// QuotaPublicationManager supplies synchronized limit and label readback before
// exposure. Read-only startup observers intentionally lack this effectful API.
type QuotaPublicationManager interface {
	InspectDirectories(context.Context, storagequota.DirectoryAuthority, *os.File, []*os.File) (storagequota.LimitObservation, error)
}

// newQuotaPublication derives every publication field from durable originals;
// it never adopts current path identities or promotes private schema 2.
func newQuotaPublication(control *stableControl) (QuotaPublicationOriginal, error) {
	if !publishedQuotaIntent(control) || control.Quota == nil || control.Quota.Prepared == nil {
		return QuotaPublicationOriginal{}, ErrConflict
	}
	if err := validateQuotaPreparedRecord(control, *control.Quota.Prepared); err != nil {
		return QuotaPublicationOriginal{}, err
	}
	var identities [3]DirectoryIdentity
	for index, birth := range control.Quota.Fresh {
		identities[index] = DirectoryIdentity{Name: stableDirectoryName(index), Device: birth.Directory.Device, Inode: birth.Directory.Identity.Inode}
	}
	publication := QuotaPublicationOriginal{SchemaVersion: control.Intent.SchemaVersion, IntentChecksum: control.Intent.Checksum, Authority: control.Quota.Prepared.Authority,
		RootAccess: RootAccessProof{Profile: RootAccessProfile, Parent: identities[0], Upper: identities[1], Work: identities[2]}}
	if control.Intent.SchemaVersion == exposureQuotaIntentVersion {
		if control.Quota.ExposureOrigin == nil {
			return QuotaPublicationOriginal{}, ErrCorrupt
		}
		publication.ExposureOriginSHA256 = control.Quota.ExposureOrigin.Checksum
	}
	var err error
	publication.Checksum, err = checksumJSON(publication)
	return publication, err
}

// validateQuotaPublication requires exact complete canonical derived semantics,
// including the reservation, birth journal and fixed root-access policy.
func validateQuotaPublication(control *stableControl, publication QuotaPublicationOriginal) error {
	want, err := newQuotaPublication(control)
	if err != nil || publication != want {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// PreparePublishedQuota is the read-only compatibility entry for an existing
// schema-3 publication. New callers must select the mandatory exposure protocol;
// old keys are never repaired, synchronized, upgraded or newly created here.
func (snapshotter *FileSnapshotter) PreparePublishedQuota(ctx context.Context, request QuotaRequest) (Snapshot, error) {
	if err := request.Validate(); err != nil {
		return Snapshot{}, err
	}
	value, err := snapshotter.Get(ctx, request.Key)
	if err != nil {
		return Snapshot{}, err
	}
	if value.Quota == nil || value.SchemaVersion != publishedQuotaIntentVersion || value.Quota.Authority.Reservation != request.Reservation || value.ParentChainID != request.ParentChainID || value.AttemptID != request.AttemptID {
		return Snapshot{}, ErrConflict
	}
	return value, nil
}

// PrepareExposureTrackedQuota creates schema 4 with a mandatory immutable origin
// and current exposure head born before its creation intent. Exact retries keep
// those originals; missing heads or older schemas never acquire new authority.
func (snapshotter *FileSnapshotter) PrepareExposureTrackedQuota(ctx context.Context, request QuotaRequest) (Snapshot, error) {
	return snapshotter.preparePublishedQuotaVersion(ctx, request, exposureQuotaIntentVersion)
}

// preparePublishedQuotaVersion shares publication mechanics while an explicit
// creator protocol fixes immutable layout. Production creation selects only v4;
// tests may retain historical v3 originals for read-only compatibility checks.
func (snapshotter *FileSnapshotter) preparePublishedQuotaVersion(ctx context.Context, request QuotaRequest, version uint32) (result Snapshot, resultErr error) {
	manager, ok := snapshotter.quotaManager.(QuotaPublicationManager)
	if !ok {
		return result, errors.New("quota publication requires synchronized allocator readback")
	}
	if _, err := snapshotter.prepareQuotaVersion(ctx, request, version); err != nil {
		return result, err
	}
	release := snapshotter.lock(request.Key)
	defer release()
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	defer func() {
		if resultErr != nil {
			result = Snapshot{}
		}
	}()
	if _, _, err := snapshotter.discoverRecovery(ctx); err != nil {
		return result, err
	}
	control, err := snapshotter.readStableControl(ctx, request.Key)
	if err != nil {
		return result, err
	}
	if !quotaCreationRequestMatches(control, request) || control.Intent.SchemaVersion != version || control.Quota.PublishedDelete != nil {
		return result, ErrConflict
	}
	if _, err := snapshotter.validatePublishedQuota(ctx, control, snapshotter.quotaManager); err != nil {
		return result, err
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return result, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	if control.Quota.Publication == nil {
		publication, err := newQuotaPublication(control)
		if err != nil {
			return result, err
		}
		if err := witness.write(snapshotter, control, "publication.json", publication); err != nil {
			return result, err
		}
		control.Quota.Publication = &publication
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	stage, published := snapshotter.stablePaths(control)
	ready, err := snapshotter.validatePublishedQuota(ctx, control, snapshotter.quotaManager)
	if err != nil {
		return result, err
	}
	path := stage
	if ready {
		path = published
	}
	err = snapshotter.withPublishedQuotaFiles(path, control, !ready, func(parent *os.File, leaves []*os.File) error {
		if err := errors.Join(witness.verify(control), snapshotter.verifyQuotaGraph(ctx, control, parent, leaves)); err != nil {
			return err
		}
		if !ready {
			if err := snapshotter.creatorEffect(func() error { return unix.Fchmod(int(leaves[0].Fd()), 0o755) }); err != nil {
				return err
			}
		}
		for _, file := range append(leaves, parent) {
			if err := contextError(ctx); err != nil {
				return err
			}
			if err := errors.Join(snapshotter.syncCreatorFile(file), witness.verify(control)); err != nil {
				return err
			}
		}
		observation, err := manager.InspectDirectories(ctx, control.Quota.Publication.Authority, parent, leaves)
		if err != nil || observation.Reservation != request.Reservation {
			return errors.Join(ErrConflict, err)
		}
		return errors.Join(witness.verify(control), snapshotter.verifyQuotaGraph(ctx, control, parent, leaves))
	})
	if err != nil {
		return result, err
	}
	if err := errors.Join(witness.verify(control), contextError(ctx)); err != nil {
		return result, err
	}
	if !ready {
		if err := snapshotter.creatorEffect(func() error { return snapshotter.publishFn(stage, published) }); err != nil {
			return result, err
		}
	}
	if err := snapshotter.confirmPublishedDurability(); err != nil {
		return result, err
	}
	if err := witness.verify(control); err != nil {
		return result, err
	}
	return snapshotter.getPublishedQuota(ctx, control, false)
}

// withPublishedQuotaFiles holds the original named parent and two leaves until
// all observations complete. Only an unfinished publication may have upper0700;
// published upper is root-owned0755 and work remains root-owned0700.
func (snapshotter *FileSnapshotter) withPublishedQuotaFiles(path string, control *stableControl, pending bool, action func(*os.File, []*os.File) error) (resultErr error) {
	parent, err := openRootAccessDirectory(path)
	if err != nil {
		return err
	}
	files := []*os.File{parent}
	defer func() {
		for index := len(files) - 1; index >= 0; index-- {
			resultErr = errors.Join(resultErr, files[index].Close())
		}
	}()
	for _, name := range []string{"upper", "work"} {
		leaf, err := openStableDeleteChild(parent, name)
		if err != nil {
			return err
		}
		files = append(files, leaf)
	}
	verify := func() error {
		for index, file := range files {
			original := control.Quota.Fresh[index].Directory
			var stat, named unix.Stat_t
			if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
				return err
			}
			if index == 0 {
				err = unix.Lstat(path, &named)
			} else {
				err = unix.Fstatat(int(parent.Fd()), stableDirectoryName(index), &named, unix.AT_SYMLINK_NOFOLLOW)
			}
			mode := uint32(unix.S_IFDIR | 0o700)
			if index == 1 && (!pending || stat.Mode == unix.S_IFDIR|0o755) {
				mode = unix.S_IFDIR | 0o755
			}
			if err != nil || stat.Ino != original.Identity.Inode || uint64(stat.Dev) != original.Device || stat.Mode != mode || stat.Uid != original.UID || stat.Gid != original.GID || named.Dev != stat.Dev || named.Ino != stat.Ino || named.Mode != stat.Mode || named.Uid != stat.Uid || named.Gid != stat.Gid {
				return errors.Join(ErrCorrupt, err)
			}
		}
		names, err := stableDeleteNames(parent, 3)
		if err != nil || len(names) != 2 || names[0] != "upper" || names[1] != "work" {
			return errors.Join(ErrCorrupt, err)
		}
		if pending {
			for _, leaf := range files[1:] {
				names, err := stableDeleteNames(leaf, 1)
				if err != nil || len(names) != 0 {
					return errors.Join(ErrCorrupt, err)
				}
			}
		}
		return snapshotter.verifyCreatorGate()
	}
	if err := verify(); err != nil {
		return err
	}
	if err := action(parent, files[1:]); err != nil {
		return err
	}
	return verify()
}

// validatePublishedQuota observes the entire versioned publication graph without quota usage
// queries, synchronization or repair. Pending rename and cleanup remain explicit;
// only one fully published, unfenced original returns ready=true.
func (snapshotter *FileSnapshotter) validatePublishedQuota(ctx context.Context, control *stableControl, observer QuotaObserver) (ready bool, resultErr error) {
	if !publishedQuotaIntent(control) || control.Quota == nil || quotaObserverUnavailable(observer) {
		return false, ErrCorrupt
	}
	if control.Quota.PublishedDelete != nil {
		return false, snapshotter.validatePublishedQuotaDeletion(ctx, control, observer)
	}
	if control.Quota.Publication == nil {
		return false, snapshotter.validateQuotaCreationWithObserver(ctx, control, observer)
	}
	if err := snapshotter.verifyQuotaOriginals(ctx, control); err != nil {
		return false, err
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return false, err
	}
	witness := &quotaCancellationWitness{digest: digest}
	defer func() {
		resultErr = errors.Join(resultErr, witness.verify(control), snapshotter.verifyQuotaOriginals(ctx, control))
		if resultErr != nil {
			ready = false
		}
	}()
	if _, err := snapshotter.resolveParent(ctx, control.Intent.ParentChainID); err != nil {
		return false, err
	}
	stage, published := snapshotter.stablePaths(control)
	stageExists, err := stablePathExists(stage)
	if err != nil {
		return false, err
	}
	pubExists, err := stablePathExists(published)
	if err != nil || stageExists == pubExists {
		return false, errors.Join(ErrCorrupt, err)
	}
	path := stage
	if pubExists {
		path = published
	}
	if err := snapshotter.withPublishedQuotaFiles(path, control, !pubExists, func(parent *os.File, leaves []*os.File) error {
		return snapshotter.verifyQuotaGraphWithObserver(ctx, control, parent, leaves, observer)
	}); err != nil {
		return false, err
	}
	if err := stablePathAbsent(map[bool]string{true: stage, false: published}[pubExists]); err != nil {
		return false, err
	}
	return pubExists, contextError(ctx)
}

// publishedQuotaSnapshot projects only immutable external originals, never live
// observations that could replace a missing birth. Returned proofs are detached.
func (snapshotter *FileSnapshotter) publishedQuotaSnapshot(control *stableControl) Snapshot {
	_, path := snapshotter.stablePaths(control)
	publication := *control.Quota.Publication
	return Snapshot{SchemaVersion: control.Intent.SchemaVersion, Key: control.Intent.SnapshotKey, ParentChainID: control.Intent.ParentChainID, AttemptID: control.Intent.AttemptID,
		State: StatePrepared, UpperDir: filepath.Join(path, "upper"), WorkDir: filepath.Join(path, "work"), UpperIdentity: publication.RootAccess.Upper,
		WorkIdentity: publication.RootAccess.Work, RootAccess: publication.RootAccess.Clone(), Quota: &publication}
}

// getPublishedQuota distinguishes usable publication from cleanup-only historic
// metadata; a deletion fence can never be mistaken for executable presence.
func (snapshotter *FileSnapshotter) getPublishedQuota(ctx context.Context, control *stableControl, cleanup bool) (Snapshot, error) {
	ready, err := snapshotter.validatePublishedQuota(ctx, control, snapshotter.quotaManager)
	if err != nil {
		return Snapshot{}, err
	}
	if control.Quota.PublishedRetired != nil {
		return Snapshot{}, ErrNotFound
	}
	if ready {
		return snapshotter.publishedQuotaSnapshot(control), nil
	}
	if cleanup && control.Quota.PublishedDelete != nil && control.Quota.PublishedDelete.Location == "published" && control.Quota.Publication != nil {
		return snapshotter.publishedQuotaSnapshot(control), nil
	}
	return Snapshot{}, ErrPending
}

// inspectQuotaMount performs synchronized enforcement readback on exactly the
// original published leaves before Mounts may expose paths to the mount owner.
func (snapshotter *FileSnapshotter) inspectQuotaMount(ctx context.Context, key string) error {
	control, err := snapshotter.readStableControl(ctx, key)
	if err != nil {
		return err
	}
	if !publishedQuotaIntent(control) {
		return nil
	}
	manager, ok := snapshotter.quotaManager.(QuotaPublicationManager)
	if !ok {
		return fmt.Errorf("%w: quota mount lacks allocator readback", ErrConflict)
	}
	if _, err := snapshotter.getPublishedQuota(ctx, control, false); err != nil {
		return err
	}
	_, path := snapshotter.stablePaths(control)
	return snapshotter.withPublishedQuotaFiles(path, control, false, func(parent *os.File, leaves []*os.File) error {
		observation, err := manager.InspectDirectories(ctx, control.Quota.Publication.Authority, parent, leaves)
		if err != nil || observation.Reservation != *control.Intent.Quota {
			return errors.Join(ErrConflict, err)
		}
		_, err = snapshotter.getPublishedQuota(ctx, control, false)
		return err
	})
}
