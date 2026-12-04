package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"mydocker/internal/storagequota"
)

const quotaNeverExposed = "never_exposed"
const quotaExposed = "exposed"

// QuotaExposureOrigin binds the mandatory exposure protocol to the complete
// allocator reservation and original private control inode. IntentChecksum also
// binds the immutable Snapshot key, parent chain, Attempt and staging name.
type QuotaExposureOrigin struct {
	SchemaVersion  uint32                   `json:"schema_version"`
	IntentChecksum string                   `json:"intent_checksum"`
	Reservation    storagequota.Reservation `json:"reservation"`
	Control        DirectoryIdentity        `json:"control"`
	Checksum       string                   `json:"checksum"`
}

// QuotaExposureHead is the mandatory current state, never an optional marker.
// Losing it is corruption even when the immutable origin survives. Exposed is
// terminal until a separate complete namespace-reference protocol is defined.
type QuotaExposureHead struct {
	SchemaVersion uint32 `json:"schema_version"`
	OriginSHA256  string `json:"origin_sha256"`
	State         string `json:"state"`
	Checksum      string `json:"checksum"`
}

// Validate checks complete original values without inferring live authority.
func (origin QuotaExposureOrigin) Validate() error {
	checksum := origin.Checksum
	origin.Checksum = ""
	want, err := checksumJSON(origin)
	if err != nil || checksum != want || origin.SchemaVersion != 1 || !validQuotaDigest(origin.IntentChecksum) || origin.Reservation.Validate() != nil || origin.Control.Name != "." || origin.Control.Device != origin.Reservation.Epoch.Device || origin.Control.Inode == 0 || origin.Control.Inode == origin.Reservation.Root.Inode {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// Validate checks either exact head state and its immutable origin binding;
// callers must additionally retain the mandatory original and current control.
func (head QuotaExposureHead) Validate(origin QuotaExposureOrigin) error {
	if origin.Validate() != nil || head.State != quotaNeverExposed && head.State != quotaExposed {
		return ErrCorrupt
	}
	want, err := newQuotaExposureHead(origin, head.State)
	if err != nil || head != want {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// NeverExposed identifies only the initial validated state. An exported value
// alone is no lifecycle authority; the creator must reread it under its lock.
func (head QuotaExposureHead) NeverExposed(origin QuotaExposureOrigin) bool {
	return head.Validate(origin) == nil && head.State == quotaNeverExposed
}

// newQuotaExposureOrigin derives birth authority only from a v4 intent which
// was constructed for this new control directory, never from current data paths.
func newQuotaExposureOrigin(control *stableControl) (QuotaExposureOrigin, error) {
	if control.Intent.SchemaVersion != exposureQuotaIntentVersion || validateCreateIntent(control.Intent) != nil {
		return QuotaExposureOrigin{}, ErrCorrupt
	}
	origin := QuotaExposureOrigin{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, Reservation: *control.Intent.Quota, Control: control.Intent.Control}
	var err error
	origin.Checksum, err = checksumJSON(origin)
	return origin, err
}

// newQuotaExposureHead derives one of two canonical states with no mutable
// timestamps or adopted directory facts.
func newQuotaExposureHead(origin QuotaExposureOrigin, state string) (QuotaExposureHead, error) {
	head := QuotaExposureHead{SchemaVersion: 1, OriginSHA256: origin.Checksum, State: state}
	var err error
	head.Checksum, err = checksumJSON(head)
	return head, err
}

// createQuotaExposure runs only during first control birth, before intent.json
// is written. An interruption leaves unknown controls; retry never fills a lost
// head or origin, and no Snapshot directory can yet have been created.
func (snapshotter *FileSnapshotter) createQuotaExposure(control *stableControl) error {
	origin, err := newQuotaExposureOrigin(control)
	if err != nil {
		return err
	}
	head, err := newQuotaExposureHead(origin, quotaNeverExposed)
	if err != nil {
		return err
	}
	if err := snapshotter.writeStableRecord(filepath.Join(control.Directory, "exposure-origin.json"), origin); err != nil {
		return err
	}
	if err := snapshotter.writeStableRecord(filepath.Join(control.Directory, "exposure-head.json"), head); err != nil {
		return err
	}
	control.Quota.ExposureOrigin, control.Quota.ExposureHead = &origin, &head
	return nil
}

// readQuotaExposure requires both birth originals and validates a pending
// transition without promoting it. Missing head, foreign origin or a transition
// after terminal exposed state is always corruption rather than never-exposed.
func readQuotaExposure(control *stableControl) error {
	origin, err := newQuotaExposureOrigin(control)
	if err != nil {
		return err
	}
	var actual QuotaExposureOrigin
	if err := readStableJSON(filepath.Join(control.Directory, "exposure-origin.json"), &actual); err != nil || actual != origin {
		return errors.Join(ErrCorrupt, err)
	}
	var head QuotaExposureHead
	if err := readStableJSON(filepath.Join(control.Directory, "exposure-head.json"), &head); err != nil || head.Validate(origin) != nil {
		return errors.Join(ErrCorrupt, err)
	}
	control.Quota.ExposureOrigin, control.Quota.ExposureHead = &origin, &head
	var next QuotaExposureHead
	if err := readStableJSON(filepath.Join(control.Directory, "exposure-next.json"), &next); err == nil {
		if head.State != quotaNeverExposed || next.Validate(origin) != nil || next.State != quotaExposed {
			return ErrCorrupt
		}
		control.Quota.ExposureNext = &next
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// requireNeverExposedQuota is the creator's cleanup admission. Any uncertain
// transition or recorded exposure rejects retirement, including host absence.
func requireNeverExposedQuota(control *stableControl) error {
	if control.Intent.SchemaVersion != exposureQuotaIntentVersion || control.Quota == nil || control.Quota.ExposureOrigin == nil || control.Quota.ExposureHead == nil || control.Quota.ExposureNext != nil || !control.Quota.ExposureHead.NeverExposed(*control.Quota.ExposureOrigin) {
		return errors.New("quota cleanup requires the exact mandatory never-exposed original")
	}
	return nil
}

// RecordQuotaMountExposure durably advances the v4 head before MountManager's
// first kernel mount effect while that manager excludes new acquisition. It is
// idempotent only for the same immutable publication; it never clears exposure.
// Failed persistence grants no mount permission, even when rename took effect.
func (snapshotter *FileSnapshotter) RecordQuotaMountExposure(ctx context.Context, publication QuotaPublicationOriginal) (resultErr error) {
	if err := contextError(ctx); err != nil {
		return err
	}
	if publication.Validate() != nil || publication.SchemaVersion != exposureQuotaIntentVersion {
		return ErrConflict
	}
	key := publication.Authority.Reservation.Intent.OwnerToken
	release := snapshotter.lock(key)
	defer release()
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return err
	}
	control, err := snapshotter.readStableControl(ctx, key)
	if err != nil {
		return err
	}
	if control.Quota == nil || control.Quota.Publication == nil || *control.Quota.Publication != publication || control.Quota.PublishedDelete != nil {
		return ErrConflict
	}
	if ready, err := snapshotter.validatePublishedQuota(ctx, control, snapshotter.quotaManager); err != nil || !ready {
		return errors.Join(ErrConflict, err)
	}
	if err := snapshotter.inspectQuotaMount(ctx, key); err != nil {
		return err
	}
	if control.Quota.ExposureHead.State == quotaExposed {
		digest, err := stableRecoveryControlDigest(control.Directory)
		if err != nil {
			return err
		}
		return (&quotaCancellationWitness{digest: digest}).sync(ctx, snapshotter, control)
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return err
	}
	witness := &quotaCancellationWitness{digest: digest}
	next, err := newQuotaExposureHead(*control.Quota.ExposureOrigin, quotaExposed)
	if err != nil {
		return err
	}
	if control.Quota.ExposureNext == nil {
		if err := witness.write(snapshotter, control, "exposure-next.json", next); err != nil {
			return err
		}
		control.Quota.ExposureNext = &next
	}
	if err := witness.sync(ctx, snapshotter, control); err != nil {
		return err
	}
	unchanged, err := stableRecoveryControlDigestExcept(control.Directory, "exposure-head.json", "exposure-next.json")
	if err != nil {
		return err
	}
	directory, err := openRootAccessDirectory(control.Directory)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, directory.Close()) }()
	pending, err := openQuotaExposureNext(directory, control.Directory, next)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, pending.file.Close()) }()
	renameErr := func() error {
		if err := errors.Join(witness.verify(control), identityMatches(control.Directory, control.Intent.Control), contextError(ctx)); err != nil {
			return err
		}
		var stat unix.Stat_t
		if err := unix.Fstat(int(directory.Fd()), &stat); err != nil || uint64(stat.Dev) != control.Intent.Control.Device || stat.Ino != control.Intent.Control.Inode {
			return errors.Join(ErrCorrupt, err)
		}
		return snapshotter.creatorEffect(func() error {
			rename := unix.Renameat
			if snapshotter.exposureRenameFn != nil {
				rename = snapshotter.exposureRenameFn
			}
			if err := pending.verify(directory, control.Directory, "exposure-next.json"); err != nil {
				return err
			}
			return rename(int(directory.Fd()), "exposure-next.json", int(directory.Fd()), "exposure-head.json")
		})
	}()
	if renameErr != nil {
		return renameErr
	}
	if err := pending.verify(directory, control.Directory, "exposure-head.json"); err != nil {
		return err
	}
	var nextName unix.Stat_t
	if err := unix.Fstatat(int(directory.Fd()), "exposure-next.json", &nextName, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.Join(ErrCorrupt, err)
	}
	current, err := stableRecoveryControlDigestExcept(control.Directory, "exposure-head.json", "exposure-next.json")
	if err != nil || current != unchanged {
		return errors.Join(ErrCorrupt, err)
	}
	control.Quota.ExposureHead, control.Quota.ExposureNext = &next, nil
	witness.digest, err = stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return err
	}
	return witness.sync(ctx, snapshotter, control)
}

// quotaExposureNextOriginal keeps the actual next inode alive across rename;
// canonical bytes alone cannot identify which file was durably advanced.
type quotaExposureNextOriginal struct {
	file *os.File
	stat unix.Stat_t
	raw  []byte
}

// openQuotaExposureNext retains the no-follow next descriptor and its exact
// canonical bytes before replacement. Any capture failure closes the owned FD.
func openQuotaExposureNext(directory *os.File, path string, next QuotaExposureHead) (original *quotaExposureNextOriginal, resultErr error) {
	raw, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(directory.Fd()), "exposure-next.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "exposure-next.json")
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, file.Close())
			original = nil
		}
	}()
	original = &quotaExposureNextOriginal{file: file, raw: append(raw, '\n')}
	if err := unix.Fstat(fd, &original.stat); err != nil {
		return nil, err
	}
	return original, original.verify(directory, path, "exposure-next.json")
}

// verify requires the same held and named private inode and exact bytes. Rename
// may change ctime, so identity comparison excludes only that timestamp; mode,
// owner, link count, length and mtime must still match the original next record.
func (original *quotaExposureNextOriginal) verify(directory *os.File, path, name string) error {
	var held, named unix.Stat_t
	if err := unix.Fstat(int(original.file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(int(directory.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameQuotaExposureInode(original.stat, held) || !sameQuotaExposureInode(original.stat, named) {
		return ErrCorrupt
	}
	raw, err := readMetadataBytes(filepath.Join(path, name))
	if err != nil || !bytes.Equal(raw, original.raw) {
		return errors.Join(ErrCorrupt, err)
	}
	observed := make([]byte, len(original.raw))
	n, err := original.file.ReadAt(observed, 0)
	if err != nil || n != len(original.raw) || !bytes.Equal(observed, original.raw) {
		return errors.Join(ErrCorrupt, err)
	}
	if err := unix.Fstat(int(original.file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Fstatat(int(directory.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameQuotaExposureInode(original.stat, held) || !sameQuotaExposureInode(original.stat, named) {
		return ErrCorrupt
	}
	return nil
}

// sameQuotaExposureInode allows only rename's ctime change on a retained next
// file. Equal contents in a replacement inode cannot pass this comparison.
func sameQuotaExposureInode(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim
}
