//go:build linux && amd64

package storagequota

import "os"

// DirectoryObservation is read-only ext4 identity evidence for cooperating
// storage adapters. UUID/inode/generation identify the directory; Device and
// MountID are current-kernel observations, not cross-boot ownership authority.
// This value does not authorize quota allocation, publication or deletion.
type DirectoryObservation struct {
	FilesystemUUID string
	Inode          uint64
	Generation     uint32
	Device         uint64
	MountID        uint64
	UID            uint32
	GID            uint32
	Mode           uint32
}

// ObserveDirectory borrows a readable directory descriptor and performs the
// same bounded, double-checked ext4 UUID/generation readback used by the quota
// manager. It neither closes the descriptor nor changes quota or metadata.
func ObserveDirectory(file *os.File) (DirectoryObservation, error) {
	identity, err := readDirectoryIdentity(file)
	if err != nil {
		return DirectoryObservation{}, err
	}
	return DirectoryObservation(identity), nil
}
