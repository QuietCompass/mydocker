package ownership

import "errors"

// IORuntimeJoin preserves both independently observed mounts of one retained
// ext4 directory. The init's original FD belongs to its cloned mount namespace;
// the host alias belongs to the daemon's source inventory. This durable record
// is evidence only and never authorizes reopening a numeric PID or descriptor.
type IORuntimeJoin struct {
	Original       IOObjectIdentity `json:"original"`
	HostAlias      IOObjectIdentity `json:"host_alias"`
	FilesystemUUID string           `json:"filesystem_uuid"`
	Generation     uint32           `json:"generation"`
}

// Validate requires a complete same-inode ext4 join with distinct mount
// originals. Action-time code must additionally retain and reverify both FDs.
func (join IORuntimeJoin) Validate() error {
	if join.Original.Validate() != nil || join.HostAlias.Validate() != nil || !isLowerHex(join.FilesystemUUID, 32) {
		return errors.New("I/O runtime join lacks two complete ext4 originals")
	}
	original, alias := join.Original, join.HostAlias
	if original.Mode != 0o40700 || original.UID != 0 || original.MountID == alias.MountID || original.UniqueMountID == alias.UniqueMountID {
		return errors.New("I/O runtime mounts are not separate private originals")
	}
	alias.MountID, alias.UniqueMountID = original.MountID, original.UniqueMountID
	if alias != original {
		return errors.New("I/O runtime mount originals do not join the same inode")
	}
	return nil
}

// UnmarshalJSON preserves mandatory zero generation and rejects omitted,
// null, duplicated or foreign vocabulary before checking the exact join.
func (join *IORuntimeJoin) UnmarshalJSON(raw []byte) error {
	type wire IORuntimeJoin
	var value wire
	if err := decodeWorkspaceKernelJSON(raw, &value); err != nil {
		return err
	}
	*join = IORuntimeJoin(value)
	return join.Validate()
}
