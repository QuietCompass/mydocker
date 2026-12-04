package snapshot

import (
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"mydocker/internal/storagequota"
)

// QuotaNamespaceRootfsIntent is the fixed trusted metadata predecessor. It
// describes the original overlay and intended permissions; its value alone is
// neither permission to mutate nor a namespace/domain release capability.
type QuotaNamespaceRootfsIntent struct {
	SchemaVersion  uint32                     `json:"schema_version"`
	Profile        string                     `json:"profile"`
	PreparedSHA256 string                     `json:"prepared_sha256"`
	CompleteSHA256 string                     `json:"complete_sha256"`
	Original       QuotaNamespaceFileIdentity `json:"original"`
	Target         string                     `json:"target"`
	Checksum       string                     `json:"checksum"`
}

// NewQuotaNamespaceRootfsIntent derives the sole supported metadata contract
// without performing effects. The real owner must persist it before calling the
// borrowed-session preparation backend; historical complete bytes are unchanged.
func NewQuotaNamespaceRootfsIntent(prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion) (QuotaNamespaceRootfsIntent, error) {
	out := QuotaNamespaceRootfsIntent{SchemaVersion: 1, Profile: "fixed-command-rootfs-v1", PreparedSHA256: prepared.Checksum, CompleteSHA256: complete.Checksum, Original: complete.Mount.Identity, Target: "/workspace"}
	if prepared.SchemaVersion != 2 || prepared.Borrowed == nil || prepared.Target != out.Target || complete.Mount.Target != out.Target || complete.PreparedSHA256 != prepared.Checksum || !validQuotaDigest(prepared.Checksum) || !validQuotaDigest(complete.Checksum) || out.Original.Mode != unix.S_IFDIR|0700 || out.Original.UID != 0 || out.Original.GID != 0 || out.Original.Magic != unix.OVERLAYFS_SUPER_MAGIC {
		return QuotaNamespaceRootfsIntent{}, ErrConflict
	}
	var err error
	out.Checksum, err = checksumJSON(out)
	return out, err
}

// ValidateFor rejects weakened metadata intent or attachment to different
// immutable v2 originals. A valid intent still requires the held live owner.
func (value QuotaNamespaceRootfsIntent) ValidateFor(prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion) error {
	want, err := NewQuotaNamespaceRootfsIntent(prepared, complete)
	if err != nil || value != want {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

// QuotaNamespaceRuntimeRootfs preserves actual post-metadata originals without
// rewriting the old 0700 completion. It authorizes no effects independently and
// is accepted for deletion only through the fixed controller's live lease.
type QuotaNamespaceRuntimeRootfs struct {
	SchemaVersion  uint32                     `json:"schema_version"`
	Intent         QuotaNamespaceRootfsIntent `json:"intent"`
	Root           QuotaNamespaceFileIdentity `json:"root"`
	Data           QuotaNamespaceFileIdentity `json:"data"`
	RootAttributes [28]byte                   `json:"root_attributes"`
	DataAttributes [28]byte                   `json:"data_attributes"`
	MountInfo      string                     `json:"mountinfo"`
	Checksum       string                     `json:"checksum"`
}

// ValidateFor requires the fixed root permission transition, the exact original
// mount, a fresh fixed data directory and real inherited quota attributes. It
// deliberately does not equate these observations with closed references.
func (value QuotaNamespaceRuntimeRootfs) ValidateFor(prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion, reservation storagequota.Reservation) error {
	if value.SchemaVersion != 1 || value.Intent.ValidateFor(prepared, complete) != nil || prepared.Authority.Reservation != reservation {
		return ErrConflict
	}
	root := complete.Mount.Identity
	root.Mode = unix.S_IFDIR | 0755
	if value.Root != root || value.Data.Device != root.Device || value.Data.MountID != root.MountID || value.Data.UniqueMountID != root.UniqueMountID || value.Data.Generation != 0 || value.Data.Inode == 0 || value.Data.Inode == root.Inode || value.Data.Mode != unix.S_IFDIR|0700 || value.Data.UID != 65532 || value.Data.GID != 65532 || value.Data.Magic != unix.OVERLAYFS_SUPER_MAGIC || value.MountInfo != complete.Mount.MountInfo {
		return ErrConflict
	}
	for _, raw := range [][28]byte{value.RootAttributes, value.DataAttributes} {
		if binary.LittleEndian.Uint32(raw[12:16]) != reservation.ProjectID || binary.LittleEndian.Uint32(raw[:4])&0x200 == 0 {
			return ErrConflict
		}
	}
	want := value
	want.Checksum = ""
	sum, err := checksumJSON(want)
	if err != nil || sum != value.Checksum {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// SealQuotaNamespaceRuntimeRootfs binds a complete backend observation. It does
// not grant authority; only the real owner can persist and use its live lease.
func SealQuotaNamespaceRuntimeRootfs(value QuotaNamespaceRuntimeRootfs, prepared QuotaNamespaceExposure, complete QuotaNamespaceCompletion, reservation storagequota.Reservation) (QuotaNamespaceRuntimeRootfs, error) {
	value.Checksum = ""
	var err error
	value.Checksum, err = checksumJSON(value)
	if err != nil {
		return QuotaNamespaceRuntimeRootfs{}, err
	}
	if err = value.ValidateFor(prepared, complete, reservation); err != nil {
		return QuotaNamespaceRuntimeRootfs{}, err
	}
	return value, nil
}
