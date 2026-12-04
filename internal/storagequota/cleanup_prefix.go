package storagequota

import "fmt"

// CleanupDirectoryLayout fixes names and payload/permission rules inside a
// private data parent; an observer never silently ignores creator control records.
type CleanupDirectoryLayout string

const (
	// CleanupExternalControlsV1 requires all creator control records outside the
	// parent. The parent contains only data, or upper/work, in fixed scope order.
	CleanupExternalControlsV1 CleanupDirectoryLayout = "external_controls_v1"
	// CleanupPublishedOverlayV1 permits payloads only under the fixed prepared
	// upper/work graph; caller-held lifecycle and reference fences remain required.
	CleanupPublishedOverlayV1 CleanupDirectoryLayout = "published_overlay_external_controls_v1"
	// CleanupNamespaceOverlayV1 permits only a fully prepared private v5 overlay
	// graph after the original owner has unmounted and released its namespace.
	CleanupNamespaceOverlayV1 CleanupDirectoryLayout = "namespace_overlay_external_controls_v1"
	// CleanupNamespaceRuntimeRootfsV1 requires a separately authorized original
	// runtime root metadata checkpoint; it never upgrades old 0700 namespace data.
	CleanupNamespaceRuntimeRootfsV1 CleanupDirectoryLayout = "namespace_runtime_rootfs_external_controls_v1"
)

// CleanupDirectoryGraph is the creator's immutable original deletion graph.
// BirthCount includes Parent, followed by data or upper then work. Deleted slots
// retain their full original birth facts, and a bound Directories value is never
// shortened. The trusted creator validates its durable owner, birth and cleanup
// records; this value alone grants neither deletion nor reference-release rights.
type CleanupDirectoryGraph struct {
	SchemaVersion uint32                 `json:"schema_version"`
	Layout        CleanupDirectoryLayout `json:"layout"`
	FromState     AllocationState        `json:"from_state"`
	Directories   DirectoryBinding       `json:"directories"`
	Parent        FreshDirectoryFacts    `json:"parent"`
	Leaves        [2]FreshDirectoryFacts `json:"leaves"`
	BirthCount    uint32                 `json:"birth_count"`
	UpperMode     uint32                 `json:"upper_mode,omitempty"`
}

// ValidateFor requires the complete original birth prefix and exact original
// ledger stage. Empty slots are explicit zero values; only an unbound allocation
// may have incomplete births. It does not inspect live paths or release leases.
func (graph CleanupDirectoryGraph) ValidateFor(reservation Reservation) error {
	if err := reservation.Validate(); err != nil {
		return err
	}
	count := directoryCount(reservation.Intent.Policy.Scope)
	if graph.SchemaVersion != 1 || (graph.Layout != CleanupExternalControlsV1 && graph.Layout != CleanupPublishedOverlayV1 && graph.Layout != CleanupNamespaceOverlayV1 && graph.Layout != CleanupNamespaceRuntimeRootfsV1) || graph.BirthCount > uint32(count+1) {
		return fmt.Errorf("%w: unsupported original cleanup directory graph", ErrUnknown)
	}
	if graph.Layout == CleanupNamespaceOverlayV1 && graph.UpperMode != 0700 || graph.Layout == CleanupNamespaceRuntimeRootfsV1 && graph.UpperMode != 0755 {
		return fmt.Errorf("%w: namespace upper mode differs", ErrUnknown)
	}
	if graph.Layout == CleanupPublishedOverlayV1 || graph.Layout == CleanupNamespaceOverlayV1 || graph.Layout == CleanupNamespaceRuntimeRootfsV1 {
		if reservation.Intent.Policy.Scope != AttemptUpperWork || graph.FromState != AllocationDirectoriesPrepared || graph.BirthCount != 3 || (graph.UpperMode != 0o700 && graph.UpperMode != 0o755) {
			return fmt.Errorf("%w: published cleanup requires complete prepared overlay graph and frozen upper mode", ErrUnknown)
		}
	} else if graph.UpperMode != 0 {
		return fmt.Errorf("%w: private cleanup contains published mode vocabulary", ErrUnknown)
	}
	switch graph.FromState {
	case AllocationReserved, AllocationLimitsPrepared:
		if graph.Directories != (DirectoryBinding{}) {
			return fmt.Errorf("%w: unbound cleanup graph contains a ledger binding", ErrUnknown)
		}
	case AllocationDirectoriesBound, AllocationDirectoriesPrepared:
		if graph.BirthCount != uint32(count+1) {
			return fmt.Errorf("%w: bound cleanup graph lacks original births", ErrUnknown)
		}
		if err := graph.Directories.ValidateFor(reservation); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: cleanup graph is not from a live preparation stage", ErrConflict)
	}
	facts := [3]FreshDirectoryFacts{graph.Parent, graph.Leaves[0], graph.Leaves[1]}
	for i, original := range facts {
		if uint32(i) >= graph.BirthCount {
			if original != (FreshDirectoryFacts{}) {
				return fmt.Errorf("%w: unborn cleanup slot contains facts", ErrUnknown)
			}
			continue
		}
		if original.FilesystemUUID != reservation.Root.FilesystemUUID || original.Device != reservation.Epoch.Device || original.MountID != reservation.Epoch.MountID || original.Identity.Inode == 0 || original.Identity.Inode == reservation.Root.Inode || original.Mode != 0040000|0o700 || original.ProjectID != 0 || original.Flags & ^directoryAllowedInitialFlags != 0 {
			return fmt.Errorf("%w: cleanup birth is not an original private default-project inode", ErrUnknown)
		}
		if original.UID != graph.Parent.UID || original.GID != graph.Parent.GID {
			return fmt.Errorf("%w: cleanup births differ in original ownership", ErrUnknown)
		}
		for j := 0; j < i; j++ {
			if original.Identity.Inode == facts[j].Identity.Inode {
				return fmt.Errorf("%w: cleanup births reuse an inode", ErrUnknown)
			}
		}
	}
	if graph.Directories != (DirectoryBinding{}) {
		if graph.Directories.Parent != graph.Parent.Identity {
			return fmt.Errorf("%w: cleanup parent differs from the original ledger binding", ErrUnknown)
		}
		for i := 0; i < count; i++ {
			want := FreshDirectory{Identity: graph.Leaves[i].Identity, InitialFlags: graph.Leaves[i].Flags}
			if graph.Directories.Leaves[i] != want {
				return fmt.Errorf("%w: cleanup leaf differs from the original ledger binding", ErrUnknown)
			}
		}
	}
	return nil
}
