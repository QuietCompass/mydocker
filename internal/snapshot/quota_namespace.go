package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

// namespaceQuotaIntent admits only the fresh namespace protocol. It cannot
// acquire historical private cancellation or host publication authority.
func namespaceQuotaIntent(control *stableControl) bool {
	return control != nil && control.Intent.SchemaVersion == namespaceQuotaIntentVersion && control.Intent.Profile == storagequota.Profile && control.Intent.Quota != nil
}

// QuotaNamespaceOrigin is written before the v5 intent and every data mkdir.
// It records a creation protocol, not proof that a mount or reference is gone.
type QuotaNamespaceOrigin struct {
	SchemaVersion  uint32                   `json:"schema_version"`
	IntentChecksum string                   `json:"intent_checksum"`
	Reservation    storagequota.Reservation `json:"reservation"`
	Control        DirectoryIdentity        `json:"control"`
	Profile        string                   `json:"profile"`
	Checksum       string                   `json:"checksum"`
}

// QuotaNamespaceOwnerOriginal carries the pin owner's complete original records.
// Only the trusted slim caller validates those private records under its live
// pin lock; these bytes alone never grant a mount or reference-release right.
type QuotaNamespaceOwnerOriginal struct {
	BootID            string                           `json:"boot_id"`
	Init              isolation.ProcessEvidence        `json:"init"`
	Namespace         isolation.MountNamespaceIdentity `json:"namespace"`
	Root              isolation.MountRootIdentity      `json:"root"`
	Allocation        storagequota.AllocationIntent    `json:"allocation"`
	PinBirth          json.RawMessage                  `json:"pin_birth"`
	PrivateCheckpoint json.RawMessage                  `json:"private_checkpoint"`
}

// QuotaNamespaceFileIdentity records original live source and target descriptors.
// Unique mount ID and ext4 generation prevent same-inode or rebind substitution;
// this evidence is meaningful only while the original file descriptors are held.
type QuotaNamespaceFileIdentity struct {
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	Generation    uint32 `json:"generation"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	Magic         int64  `json:"magic"`
}

// QuotaNamespaceMount records a positively read back overlay in one namespace.
// It deliberately provides neither public mount receipt nor cleanup authority.
type QuotaNamespaceMount struct {
	Target    string                     `json:"target"`
	Identity  QuotaNamespaceFileIdentity `json:"identity"`
	MountInfo string                     `json:"mountinfo_record"`
}

// QuotaNamespaceExposure is the immutable one-shot effect gate. Presence means
// mounting may have happened, even when its caller returned an error. Recovery
// must preserve it and never remount or infer absence from a missing completion.
type QuotaNamespaceExposure struct {
	SchemaVersion uint32                             `json:"schema_version"`
	OriginSHA256  string                             `json:"origin_sha256"`
	Authority     storagequota.DirectoryAuthority    `json:"authority"`
	Limits        storagequota.LimitObservation      `json:"limits"`
	Owner         QuotaNamespaceOwnerOriginal        `json:"owner"`
	HostNamespace isolation.MountNamespaceIdentity   `json:"host_namespace"`
	Session       isolation.BorrowedMountObservation `json:"session"`
	Sources       [3]QuotaNamespaceFileIdentity      `json:"sources_lower_upper_work"`
	Borrowed      *QuotaNamespaceBorrowedSources     `json:"borrowed_sources,omitempty"`
	Target        string                             `json:"target"`
	BareTarget    QuotaNamespaceFileIdentity         `json:"bare_target"`
	Checksum      string                             `json:"checksum"`
}

// QuotaNamespaceBorrowedSources binds aliases opened in the original session to
// the unchanged host originals. Nil preserves historical exposure-v1 bytes;
// only fresh exposure-v2 writers may supply this additional evidence.
type QuotaNamespaceBorrowedSources struct {
	Sources   [3]QuotaNamespaceFileIdentity `json:"sources_lower_upper_work"`
	MountInfo string                        `json:"mountinfo"`
}

// QuotaNamespaceCompletion exists only after the synchronous pin borrow and
// every temporary source descriptor have closed successfully. The persistent pin
// and overlay intentionally remain; this is not last-reference release.
type QuotaNamespaceCompletion struct {
	SchemaVersion  uint32              `json:"schema_version"`
	PreparedSHA256 string              `json:"prepared_sha256"`
	Mount          QuotaNamespaceMount `json:"mount"`
	Checksum       string              `json:"checksum"`
}

// newQuotaNamespaceOrigin derives the fresh-only discriminator from the complete
// original creation intent without observing or adopting any current data path.
func newQuotaNamespaceOrigin(control *stableControl) (QuotaNamespaceOrigin, error) {
	if !namespaceQuotaIntent(control) || validateCreateIntent(control.Intent) != nil {
		return QuotaNamespaceOrigin{}, ErrCorrupt
	}
	origin := QuotaNamespaceOrigin{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, Reservation: *control.Intent.Quota, Control: control.Intent.Control, Profile: "namespace-only-v1"}
	var err error
	origin.Checksum, err = checksumJSON(origin)
	return origin, err
}

// createQuotaNamespaceOrigin runs before intent publication; a lost intent or
// partial origin remains an unknown retained control and cannot be initialized.
func (snapshotter *FileSnapshotter) createQuotaNamespaceOrigin(control *stableControl) error {
	origin, err := newQuotaNamespaceOrigin(control)
	if err != nil {
		return err
	}
	if err := snapshotter.writeStableRecord(filepath.Join(control.Directory, "namespace-origin.json"), origin); err != nil {
		return err
	}
	control.Quota.NamespaceOrigin = &origin
	return nil
}

// validateNamespaceOwner checks transport completeness and original quota scope;
// semantic pin validation remains the slim owner's live, serialized obligation.
func validateNamespaceOwner(owner QuotaNamespaceOwnerOriginal, reservation storagequota.Reservation) error {
	if owner.Init.Validate() != nil || owner.BootID != owner.Init.BootID || owner.BootID != reservation.Epoch.BootID || owner.Allocation != reservation.Intent || owner.Namespace.Device == 0 || owner.Namespace.Inode == 0 || owner.Root.Device == 0 || owner.Root.Inode == 0 || owner.Root.MountID == 0 {
		return ErrCorrupt
	}
	for _, raw := range []json.RawMessage{owner.PinBirth, owner.PrivateCheckpoint} {
		if len(raw) == 0 || len(raw) > 32768 || !json.Valid(raw) {
			return ErrCorrupt
		}
		var fields map[string]json.RawMessage
		if strictjson.Decode(raw, &fields) != nil {
			return ErrCorrupt
		}
		var compact bytes.Buffer
		if json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), raw) || raw[0] != '{' {
			return ErrCorrupt
		}
	}
	if bytes.Equal(owner.PinBirth, owner.PrivateCheckpoint) {
		return ErrCorrupt
	}
	return nil
}

// validateNamespaceFile rejects incomplete descriptor evidence; live checks also
// compare file type, owner, names and ext4 quota identity before mounting.
func validateNamespaceFile(id QuotaNamespaceFileIdentity) bool {
	return id.Device != 0 && id.Inode != 0 && id.MountID != 0 && id.UniqueMountID != 0 && id.Mode != 0 && id.Magic != 0
}

// validateQuotaNamespaceExposure links all prepared originals without granting
// recovery effects. The mount helper's actual session must match the pin owner.
func validateQuotaNamespaceExposure(control *stableControl, prepared QuotaNamespaceExposure) error {
	checksum := prepared.Checksum
	prepared.Checksum = ""
	want, err := checksumJSON(prepared)
	if err != nil || checksum != want || (prepared.SchemaVersion != 1 && prepared.SchemaVersion != 2) || control.Quota.NamespaceOrigin == nil || control.Quota.Prepared == nil || prepared.OriginSHA256 != control.Quota.NamespaceOrigin.Checksum || prepared.Authority != control.Quota.Prepared.Authority || prepared.Limits.Reservation != *control.Intent.Quota || validateNamespaceOwner(prepared.Owner, *control.Intent.Quota) != nil {
		return errors.Join(ErrCorrupt, err)
	}
	if prepared.HostNamespace.Device == 0 || prepared.HostNamespace.Inode == 0 || prepared.HostNamespace == prepared.Owner.Namespace || prepared.Session.Namespace != prepared.Owner.Namespace || prepared.Session.Root != prepared.Owner.Root || prepared.Session.ThreadID <= 0 || !filepath.IsAbs(prepared.Target) || filepath.Clean(prepared.Target) != prepared.Target || prepared.Target == "/" || !validateNamespaceFile(prepared.BareTarget) {
		return ErrCorrupt
	}
	if err := validateNamespaceSourceFiles(control, prepared.Sources); err != nil {
		return err
	}
	if prepared.SchemaVersion == 1 {
		if prepared.Borrowed != nil {
			return ErrCorrupt
		}
	} else if prepared.Borrowed == nil || validateQuotaBorrowedSources(prepared.Sources, *prepared.Borrowed, prepared.Session.Root) != nil {
		return ErrCorrupt
	}
	return nil
}

// validateNamespaceSourceFiles joins the three live source identities to
// the original ext4 births for exposed and never-mounted preparations.
func validateNamespaceSourceFiles(control *stableControl, sources [3]QuotaNamespaceFileIdentity) error {
	for _, id := range sources {
		if !validateNamespaceFile(id) {
			return ErrCorrupt
		}
	}
	for index, id := range sources[1:] {
		if control.Quota.Fresh[index+1] == nil {
			return ErrCorrupt
		}
		birth := control.Quota.Fresh[index+1].Directory
		if id.Device != birth.Device || id.Inode != birth.Identity.Inode || id.Generation != birth.Identity.Generation || id.MountID != birth.MountID || id.UniqueMountID != control.Intent.Quota.Epoch.UniqueMountID || id.Magic != unix.EXT4_SUPER_MAGIC || id.Mode != birth.Mode || id.UID != birth.UID || id.GID != birth.GID {
			return ErrCorrupt
		}
	}
	return nil
}

// validateQuotaNamespaceCompletion rejects fabricated success shapes and binds
// the complete mounted observation to the single immutable prepared record.
func validateQuotaNamespaceCompletion(control *stableControl, complete QuotaNamespaceCompletion) error {
	checksum := complete.Checksum
	complete.Checksum = ""
	want, err := checksumJSON(complete)
	if err != nil || checksum != want || complete.SchemaVersion != 1 || control.Quota.NamespacePrepared == nil || complete.PreparedSHA256 != control.Quota.NamespacePrepared.Checksum || complete.Mount.Target != control.Quota.NamespacePrepared.Target || !validateNamespaceFile(complete.Mount.Identity) || complete.Mount.Identity == control.Quota.NamespacePrepared.BareTarget || len(complete.Mount.MountInfo) == 0 || len(complete.Mount.MountInfo) > 65536 {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// readQuotaNamespaceControl recognizes all v5 partial states read-only. Missing
// origin is corruption; prepared without complete is preserved as unknown, never
// repaired, activated, converted to v4 or removed by generic recovery.
func readQuotaNamespaceControl(control *stableControl) error {
	expected, err := newQuotaNamespaceOrigin(control)
	if err != nil {
		return err
	}
	var origin QuotaNamespaceOrigin
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-origin.json"), &origin); err != nil || origin != expected {
		return errors.Join(ErrCorrupt, err)
	}
	control.Quota.NamespaceOrigin = &origin
	var prepared QuotaNamespaceExposure
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-prepared.json"), &prepared); err == nil {
		if err := validateQuotaNamespaceExposure(control, prepared); err != nil {
			return err
		}
		control.Quota.NamespacePrepared = &prepared
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	var complete QuotaNamespaceCompletion
	if err := readStableJSON(filepath.Join(control.Directory, "namespace-complete.json"), &complete); err == nil {
		if err := validateQuotaNamespaceCompletion(control, complete); err != nil {
			return err
		}
		control.Quota.NamespaceComplete = &complete
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	if err := readNamespaceRootfs(control); err != nil {
		return err
	}
	if err := readNamespaceActorRootfs(control); err != nil {
		return err
	}
	return readNamespaceCleanup(control)
}

// rejectNamespaceQuotaActivation retains every v5 incarnation for its future
// owner-recovery protocol. Neither complete nor never-mounted is activation or
// permission to reopen a source capability after controller restart.
func (snapshotter *FileSnapshotter) rejectNamespaceQuotaActivation(ctx context.Context, inventory recoveryInventory) error {
	for name := range inventory.Controls {
		var intent snapshotCreateIntent
		if err := readStableJSON(filepath.Join(snapshotter.intentRoot, name, "intent.json"), &intent); err != nil {
			return err
		}
		if intent.SchemaVersion == namespaceQuotaIntentVersion {
			return fmt.Errorf("%w: namespace quota incarnation requires owner recovery", ErrConflict)
		}
	}
	return contextError(ctx)
}

// cloneNamespaceExposure separates raw pin originals when exposing read-only
// inventory; mutation of a returned slice must never rewrite the captured graph.
func cloneNamespaceExposure(original *QuotaNamespaceExposure) *QuotaNamespaceExposure {
	if original == nil {
		return nil
	}
	copy := *original
	copy.Owner.PinBirth = append(json.RawMessage(nil), original.Owner.PinBirth...)
	copy.Owner.PrivateCheckpoint = append(json.RawMessage(nil), original.Owner.PrivateCheckpoint...)
	if original.Borrowed != nil {
		binding := *original.Borrowed
		copy.Borrowed = &binding
	}
	return &copy
}
