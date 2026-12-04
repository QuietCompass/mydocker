package storagequota

// FreshDirectoryFacts are read-only observations of one original private ext4
// inode before quota labeling. They do not establish mkdir ownership or replace
// the creator's durable intent; zero generation and project ID are explicit facts.
type FreshDirectoryFacts struct {
	FilesystemUUID string            `json:"filesystem_uuid"`
	Identity       DirectoryIdentity `json:"identity"`
	Device         uint64            `json:"device"`
	MountID        uint64            `json:"mount_id"`
	UID            uint32            `json:"uid"`
	GID            uint32            `json:"gid"`
	Mode           uint32            `json:"mode"`
	ProjectID      uint32            `json:"project_id"`
	Flags          uint32            `json:"flags"`
}

// FreshDirectoryObservation captures the entire fixed data or upper/work graph
// under the original reservation's boot/mount epoch. Only the trusted creator may
// persist these birth facts after its own mkdir; retry must compare its existing
// original record, never replace a missing journal with a newly sampled graph.
// Workspace leaves the second slot explicitly zero. This is not quota authority.
type FreshDirectoryObservation struct {
	Reservation Reservation            `json:"reservation"`
	Parent      FreshDirectoryFacts    `json:"parent"`
	Leaves      [2]FreshDirectoryFacts `json:"leaves"`
}

// directoryBinding projects observed inode/flags for comparison with already
// durable creator evidence. It deliberately supplies neither journal digest nor
// schema, so this projection cannot pass as a complete DirectoryBinding.
func (observation FreshDirectoryObservation) directoryBinding() DirectoryBinding {
	binding := DirectoryBinding{Parent: observation.Parent.Identity}
	for i := 0; i < directoryCount(observation.Reservation.Intent.Policy.Scope); i++ {
		binding.Leaves[i] = FreshDirectory{Identity: observation.Leaves[i].Identity, InitialFlags: observation.Leaves[i].Flags}
	}
	return binding
}
