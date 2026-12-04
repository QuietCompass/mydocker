package storagequota

// FreshDirectoryPrefixObservation records a creator's original parent and the
// currently born prefix of its fixed leaves. Snapshot order is upper then work;
// Workspace has only data. Unborn slots are explicitly zero, and LeafCount is
// the number of observed leaves, excluding Parent. The creator must persist each
// birth before the next mkdir and compare later reads with those original facts.
// These observations grant neither mkdir ownership nor quota labeling authority.
type FreshDirectoryPrefixObservation struct {
	Reservation Reservation            `json:"reservation"`
	Parent      FreshDirectoryFacts    `json:"parent"`
	Leaves      [2]FreshDirectoryFacts `json:"leaves"`
	LeafCount   uint32                 `json:"leaf_count"`
}
