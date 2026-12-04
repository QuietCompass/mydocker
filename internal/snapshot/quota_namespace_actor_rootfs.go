package snapshot

import (
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
	"mydocker/internal/storagequota"
)

// QuotaNamespaceActorRootfsTarget is the namespace-private scratch target of
// the actual filesystem actor. It is never a host mount-catalog path.
const QuotaNamespaceActorRootfsTarget = "/tmp/mydocker-executor/rootfs"

// QuotaNamespaceActorRootfsIntent describes the one permitted actor metadata
// transition. Its original host upper and borrowed overlay identities remain
// distinct; the immutable source completion is never rewritten to allow 0755.
// A valid value alone cannot authorize an effect, I/O borrow or cleanup.
type QuotaNamespaceActorRootfsIntent struct {
	SchemaVersion   uint32                     `json:"schema_version"`
	Profile         string                     `json:"profile"`
	PreparedSHA256  string                     `json:"prepared_sha256"`
	CompleteSHA256  string                     `json:"complete_sha256"`
	OriginalOverlay QuotaNamespaceFileIdentity `json:"original_overlay"`
	OriginalUpper   QuotaNamespaceFileIdentity `json:"original_upper"`
	Target          string                     `json:"target"`
	Checksum        string                     `json:"checksum"`
}

// NewQuotaNamespaceActorRootfsIntent derives the exact actor transition from
// complete v2 borrowed-source originals; old fixed-command rootfs profiles and
// other targets cannot be converted into this protocol.
func NewQuotaNamespaceActorRootfsIntent(prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion) (QuotaNamespaceActorRootfsIntent, error) {
	out := QuotaNamespaceActorRootfsIntent{SchemaVersion: 1, Profile: "storage-actor-rootfs-v1", PreparedSHA256: prepared.Checksum, CompleteSHA256: complete.Checksum, OriginalOverlay: complete.Mount.Identity, OriginalUpper: prepared.Sources[1], Target: QuotaNamespaceActorRootfsTarget}
	if prepared.SchemaVersion != 2 || prepared.Borrowed == nil || prepared.Target != out.Target || complete.Mount.Target != out.Target || complete.PreparedSHA256 != prepared.Checksum || !validQuotaDigest(prepared.Checksum) || !validQuotaDigest(complete.Checksum) || !validateNamespaceFile(out.OriginalOverlay) || !validateNamespaceFile(out.OriginalUpper) || out.OriginalOverlay.Mode != unix.S_IFDIR|0700 || out.OriginalOverlay.UID != 0 || out.OriginalOverlay.GID != 0 || out.OriginalOverlay.Magic != unix.OVERLAYFS_SUPER_MAGIC || out.OriginalUpper.Mode != unix.S_IFDIR|0700 || out.OriginalUpper.UID != 0 || out.OriginalUpper.GID != 0 || out.OriginalUpper.Magic != unix.EXT4_SUPER_MAGIC {
		return QuotaNamespaceActorRootfsIntent{}, ErrConflict
	}
	var err error
	out.Checksum, err = checksumJSON(out)
	return out, err
}

// ValidateFor compares the complete derivation, including the original host
// mount IDs. Rechecking a checksum cannot replace either predecessor.
func (value QuotaNamespaceActorRootfsIntent) ValidateFor(prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion) error {
	want, err := NewQuotaNamespaceActorRootfsIntent(prepared, complete)
	if err != nil || value != want {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

// QuotaNamespaceActorRootfs retains actual post-transition observations. Anchors
// are, in order, /run, /run/mydocker-executor, its control directory and oldroot.
// Every anchor is root-owned on the original overlay; the last two are 0700.
// The actor must retain the corresponding actual owners through reverse pivot.
type QuotaNamespaceActorRootfs struct {
	SchemaVersion   uint32                          `json:"schema_version"`
	Intent          QuotaNamespaceActorRootfsIntent `json:"intent"`
	Root            QuotaNamespaceFileIdentity      `json:"root"`
	Upper           QuotaNamespaceFileIdentity      `json:"upper"`
	Anchors         [4]QuotaNamespaceFileIdentity   `json:"anchors"`
	RootAttributes  [28]byte                        `json:"root_attributes"`
	UpperAttributes [28]byte                        `json:"upper_attributes"`
	Limits          storagequota.LimitObservation   `json:"limits"`
	MountInfo       string                          `json:"mountinfo"`
	Checksum        string                          `json:"checksum"`
}

// ValidateFor permits only the mode change to 0755 on the two original views
// and requires exact project inheritance. It does not prove that oldroot is
// hidden from E/C or that references have drained; those are later real owners.
func (value QuotaNamespaceActorRootfs) ValidateFor(prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion, reservation storagequota.Reservation) error {
	if err := value.ValidateBorrowedFor(prepared, complete, reservation); err != nil {
		return err
	}
	upper := value.Intent.OriginalUpper
	upper.Mode = unix.S_IFDIR | 0755
	if value.Upper != upper || value.Limits.Reservation != reservation || !quotaActorProjectMatches(value.UpperAttributes, reservation.ProjectID) {
		return ErrConflict
	}
	want := value
	want.Checksum = ""
	sum, err := checksumJSON(want)
	if err != nil || sum != value.Checksum {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// ValidateBorrowedFor checks only the namespace backend's actual observation.
// The creator must still independently read its original host upper, close all
// temporary FDs and seal the combined record before it can publish readiness.
func (value QuotaNamespaceActorRootfs) ValidateBorrowedFor(prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion, reservation storagequota.Reservation) error {
	if value.SchemaVersion != 1 || value.Intent.ValidateFor(prepared, complete) != nil || prepared.Authority.Reservation != reservation {
		return ErrConflict
	}
	root := value.Intent.OriginalOverlay
	root.Mode = unix.S_IFDIR | 0755
	if value.Root != root || value.MountInfo != complete.Mount.MountInfo || !quotaActorProjectMatches(value.RootAttributes, reservation.ProjectID) {
		return ErrConflict
	}
	seen := map[uint64]bool{root.Inode: true}
	for i, anchor := range value.Anchors {
		if !validateNamespaceFile(anchor) || anchor.Device != root.Device || anchor.MountID != root.MountID || anchor.UniqueMountID != root.UniqueMountID || anchor.Magic != root.Magic || anchor.UID != 0 || anchor.GID != 0 || anchor.Mode&unix.S_IFMT != unix.S_IFDIR || anchor.Mode&0022 != 0 || seen[anchor.Inode] || i >= 2 && anchor.Mode != unix.S_IFDIR|0700 {
			return ErrConflict
		}
		seen[anchor.Inode] = true
	}
	return nil
}

// quotaActorProjectMatches requires the original project and inherit bit while
// retaining the complete raw fsxattr bytes in the surrounding observation.
func quotaActorProjectMatches(raw [28]byte, project uint32) bool {
	return project != 0 && binary.LittleEndian.Uint32(raw[12:16]) == project && binary.LittleEndian.Uint32(raw[:4])&0x200 != 0
}

// SealQuotaNamespaceActorRootfs checks complete backend observations before
// persistence. The same-instance creator and actor retain all effect authority.
func SealQuotaNamespaceActorRootfs(value QuotaNamespaceActorRootfs, prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion, reservation storagequota.Reservation) (QuotaNamespaceActorRootfs, error) {
	value.Checksum = ""
	var err error
	value.Checksum, err = checksumJSON(value)
	if err != nil {
		return QuotaNamespaceActorRootfs{}, err
	}
	if err = value.ValidateFor(prepared, complete, reservation); err != nil {
		return QuotaNamespaceActorRootfs{}, err
	}
	return value, nil
}
