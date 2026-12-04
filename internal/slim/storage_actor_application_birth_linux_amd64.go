//go:build linux && amd64

package slim

import (
	"errors"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
)

// validateApplicationSpool binds slot 10 to the actual Streams owner, approved
// application policy and leased identity. Version 1 has no application slot.
func (input storageActorBirthInput) validateApplicationSpool() error {
	policy := input.Request.Executor.ApplicationSpool
	record := input.ApplicationSpool
	if policy == nil {
		if input.SchemaVersion != 1 || record != nil || input.ProjectionMounts != nil {
			return errors.New("legacy storage actor birth acquired an application source")
		}
		return nil
	}
	switch input.SchemaVersion {
	case 2:
		if input.ProjectionMounts != nil {
			return errors.New("historical birth includes projection trees")
		}
	case 3, 4:
		m := input.ProjectionMounts
		if m == nil || m[0] == 0 || m[1] == 0 || m[0] == m[1] {
			return errors.New("birth requires two distinct original projection mounts")
		}
	default:
		return errors.New("unsupported application birth version")
	}
	if record == nil || record.SchemaVersion != 1 || record.Policy != *policy || record.UID != input.Request.Executor.UID || record.GID != input.Request.Executor.GID {
		return errors.New("storage actor application birth policy or lease differs")
	}
	if err := record.Reference.ValidateFor(input.Incarnation, input.Request); err != nil {
		return err
	}
	if !reflect.DeepEqual(record.Streams, input.Request.Streams) || !storageActorArtifactDirectory(record.Parent) || record.Parent.Magic != unix.EXT4_SUPER_MAGIC {
		return errors.New("storage actor application birth has another original Streams directory")
	}
	leaf := record.Leaf
	if leaf.Inode == 0 || leaf.Inode == record.Parent.Inode || leaf.Mode != unix.S_IFDIR|0700 || leaf.UID != record.UID || leaf.GID != record.GID || !storageActorSpoolSameFilesystem(leaf, record.Parent) {
		return errors.New("storage actor application leaf differs from the protected source")
	}
	return nil
}

// verifyApplicationSpoolFD reads only the held descriptor. Both sender and
// joined PID1 compare generation and both mount IDs to the sealed original.
func (input storageActorBirthInput) verifyApplicationSpoolFD(file *os.File, identity func(*os.File) (quotaPinIdentity, error)) error {
	if input.ApplicationSpool == nil && file == nil {
		return nil
	}
	if input.ApplicationSpool == nil || file == nil || identity == nil {
		return errors.New("storage actor application descriptor presence differs from birth")
	}
	actual, err := identity(file)
	if err != nil || actual != input.ApplicationSpool.Leaf {
		return errors.Join(errors.New("storage actor application descriptor identity changed"), err)
	}
	return nil
}

// verifyApplicationSpoolAck requires the trusted PID1 observation immediately
// before newborn readiness to match the original generation and mount.
func (input storageActorBirthInput) verifyApplicationSpoolAck(observed storageActorNewbornObservation) error {
	if input.SchemaVersion == 4 {
		if observed.CgroupOriginal == nil || *observed.CgroupOriginal != input.Cgroup {
			return errors.New("PID1 cgroup descriptor differs from actor clone original")
		}
	} else if observed.CgroupOriginal != nil {
		return errors.New("unexpected PID1 cgroup descriptor in historical observation")
	}
	if input.ApplicationSpool == nil {
		if observed.SchemaVersion != 2 || observed.ApplicationSpool != nil || observed.ProjectionMounts != nil {
			return errors.New("legacy storage actor observation has another application slot")
		}
		return nil
	}
	version := uint32(3)
	if input.SchemaVersion == 3 || input.SchemaVersion == 4 {
		version = input.SchemaVersion + 1
	}
	if observed.SchemaVersion != version || !reflect.DeepEqual(input.ProjectionMounts, observed.ProjectionMounts) || observed.ApplicationSpool == nil || *observed.ApplicationSpool != input.ApplicationSpool.Leaf {
		return errors.New("storage actor application newborn acknowledgement differs")
	}
	return nil
}

// protectStorageActorRoleFD sets and reads back FD_CLOEXEC on a retained
// trusted PID1 original after namespace reexec and before spawning children.
func protectStorageActorRoleFD(file *os.File) error {
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	err = conn.Control(func(fd uintptr) {
		var flags int
		flags, opErr = unix.FcntlInt(fd, unix.F_GETFD, 0)
		if opErr == nil {
			_, opErr = unix.FcntlInt(fd, unix.F_SETFD, flags|unix.FD_CLOEXEC)
		}
		if opErr == nil {
			flags, opErr = unix.FcntlInt(fd, unix.F_GETFD, 0)
			if opErr == nil && flags&unix.FD_CLOEXEC == 0 {
				opErr = errors.New("storage actor inherited original is still executable across exec")
			}
		}
	})
	return errors.Join(err, opErr)
}
