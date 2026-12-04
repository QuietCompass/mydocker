// Package snapshot owns durable per-Attempt writable filesystem state derived
// from one verified immutable unpacked chain. It does not perform mounts.
package snapshot

import (
	"context"
	"errors"

	"mydocker/internal/domain"
	"mydocker/internal/unpack"
)

const (
	// FilesystemOverlay identifies the only rootfs mount shape emitted by the M4B snapshotter.
	FilesystemOverlay = "overlay"
	// StatePrepared means the snapshot metadata, upper directory, and work directory were atomically published.
	StatePrepared State = "prepared"
	// MountStateUnknown means the caller cannot prove whether a snapshot still participates in a mount.
	MountStateUnknown MountState = "unknown"
	// MountStateMounted means the caller observed a live mount that retains the snapshot.
	MountStateMounted MountState = "mounted"
	// MountStateAbsent means the caller proved all mounts retaining the snapshot are absent.
	MountStateAbsent MountState = "absent"
	// metadataSchemaVersion writes fresh traversable-root snapshots; schema 1 retains its exact private-upper policy.
	metadataSchemaVersion uint32 = 2
)

var (
	// ErrNotFound reports a requested snapshot with no published durable record.
	ErrNotFound = errors.New("snapshot not found")
	// ErrPending reports a known original creation or deletion that is not a
	// published snapshot or confirmed terminal absence; callers must not adopt it.
	ErrPending = errors.New("snapshot lifecycle is pending")
	// ErrConflict reports reuse of a snapshot key for a different parent chain or Attempt owner.
	ErrConflict = errors.New("snapshot identity conflicts with requested specification")
	// ErrCorrupt reports a managed snapshot whose layout, metadata, or directory identity no longer verifies.
	ErrCorrupt = errors.New("snapshot is corrupt")
	// ErrBusy reports removal while a caller has proved that a retaining mount is still present.
	ErrBusy = errors.New("snapshot is retained by a mount")
	// ErrMountStateUnknown reports removal without an authoritative absent-mount observation.
	ErrMountStateUnknown = errors.New("snapshot mount state is unknown")
	// ErrDurability reports a synchronization failure after a filesystem mutation may have become visible.
	ErrDurability = errors.New("snapshot durability is uncertain")
	// ErrUnsafeStaging reports a recovery entry that could not be proven to belong to this snapshotter.
	ErrUnsafeStaging = errors.New("snapshot staging ownership is unproven")
	// ErrUsageLimit reports a writable-layer scan that exceeded its hard traversal budget.
	ErrUsageLimit = errors.New("snapshot usage scan limit exceeded")
)

// State is the bounded durable lifecycle vocabulary for one published snapshot.
type State string

// MountState is the caller-provided result of authoritative mount inspection used to gate deletion.
type MountState string

// ChainStore is the narrow verified-parent boundary implemented by unpack.FileUnpacker.
type ChainStore interface {
	Verify(context.Context, string) error
	Get(context.Context, string) (unpack.Chain, error)
}

// DirectoryIdentity binds a managed relative directory name to its Unix device and inode.
type DirectoryIdentity struct {
	Name   string `json:"name"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// Snapshot describes one fully verified, published writable snapshot without exposing staging paths.
type Snapshot struct {
	SchemaVersion uint32
	Key           string
	ParentChainID string
	AttemptID     domain.AttemptID
	State         State
	UpperDir      string
	WorkDir       string
	UpperIdentity DirectoryIdentity
	WorkIdentity  DirectoryIdentity
	RootAccess    *RootAccessProof          `json:"root_access,omitempty"`
	Quota         *QuotaPublicationOriginal `json:"quota,omitempty"`
}

// MountOption represents one structured filesystem option without shell encoding or comma concatenation.
type MountOption struct {
	Name  string
	Value string
}

// MountSpec describes the verified paths needed for one OverlayFS root without selecting a mount target.
type MountSpec struct {
	Filesystem    string
	SnapshotKey   string
	ParentChainID string
	AttemptID     domain.AttemptID
	LowerDirs     []string
	UpperDir      string
	WorkDir       string
	Options       []MountOption
	RootAccess    *RootAccessProof
	Quota         *QuotaPublicationOriginal `json:"quota,omitempty"`
}

// Usage reports unique-inode writable storage and deliberately excludes the shared immutable lower chain.
type Usage struct {
	ApparentBytes  uint64
	AllocatedBytes uint64
	Inodes         uint64
}

// RecoverReport separates removed owned staging, retained unsafe staging, and verified published snapshots.
type RecoverReport struct {
	RemovedStaging    int
	SkippedStaging    int
	VerifiedSnapshots int
}
