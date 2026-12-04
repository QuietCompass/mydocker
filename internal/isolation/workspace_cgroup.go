package isolation

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

// workspaceCgroupReadOps permits only bounded descriptor-relative cgroup reads.
type workspaceCgroupReadOps interface{ readWorkspaceCgroupProcs(int) ([]byte, error) }

// ReadWorkspaceCgroupIdentity observes one borrowed directory FD without
// transferring ownership; mandatory statx/fstat and cgroup2 identity are required.
func ReadWorkspaceCgroupIdentity(ctx context.Context, ops Ops, fd int) (MountRootIdentity, error) {
	if err := validateContext(ctx); err != nil {
		return MountRootIdentity{}, err
	}
	if err := requireOps(ops); err != nil {
		return MountRootIdentity{}, err
	}
	reader, ok := ops.(rootfsViewOps)
	if !ok {
		return MountRootIdentity{}, errors.New("Workspace cgroup requires descriptor statx reader")
	}
	object, err := reader.readViewObject(fd)
	if err != nil {
		return MountRootIdentity{}, err
	}
	st, err := ops.Fstat(fd)
	if err != nil {
		return MountRootIdentity{}, err
	}
	if object.FilesystemMagic != Cgroup2FSMagic || object.Mode&0170000 != 0040000 || object.Inode == 0 || object.MountID == 0 || !st.IsDirectory() || st.Ino != object.Inode || st.Dev == 0 {
		return MountRootIdentity{}, ErrUnsafeIdentity
	}
	if err := validateContext(ctx); err != nil {
		return MountRootIdentity{}, err
	}
	return MountRootIdentity{Device: st.Dev, Inode: object.Inode, MountID: object.MountID}, nil
}

// WorkspaceCgroupContainsPID checks only membership in a borrowed cgroup2 FD;
// the caller must bracket this read with strong process identity verification.
// Numeric PID input is never used for signalling, migration or process adoption.
func WorkspaceCgroupContainsPID(ctx context.Context, ops Ops, fd, pid int) error {
	if pid <= 0 {
		return errors.New("Workspace cgroup membership needs an already verified positive PID")
	}
	before, err := ReadWorkspaceCgroupIdentity(ctx, ops, fd)
	if err != nil {
		return err
	}
	reader, ok := ops.(workspaceCgroupReadOps)
	if !ok {
		return errors.New("Workspace cgroup requires bounded fd-relative membership reader")
	}
	data, err := reader.readWorkspaceCgroupProcs(fd)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return errors.New("Workspace cgroup membership is empty or incomplete")
	}
	found := false
	seen := map[int]bool{}
	for _, line := range strings.Split(string(data[:len(data)-1]), "\n") {
		value, err := strconv.Atoi(line)
		if err != nil || value <= 0 || strconv.Itoa(value) != line || seen[value] {
			return errors.New("Workspace cgroup membership is malformed or duplicate")
		}
		seen[value] = true
		if value == pid {
			found = true
		}
	}
	if !found {
		return errors.New("verified init is not in the retained Workspace cgroup")
	}
	after, err := ReadWorkspaceCgroupIdentity(ctx, ops, fd)
	if err != nil {
		return err
	}
	if before != after {
		return ErrUnsafeIdentity
	}
	return nil
}
