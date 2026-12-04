package slim

import (
	"context"

	"mydocker/internal/isolation"
	"mydocker/internal/provider"
)

// workspaceCgroupIdentityReader exposes real same-FD identity without adding
// mutable fields to the legacy launcher or persisting descriptor numbers.
type workspaceCgroupIdentityReader interface {
	workspaceCgroupIdentity(int) (provider.WorkspaceCgroupIdentity, error)
}

// workspaceCgroupMembershipReader reads only the exact retained cgroup2 FD;
// callers bracket it with strong init identity verification.
type workspaceCgroupMembershipReader interface{ workspaceCgroupContainsPID(int, int) error }

// workspaceCgroupIdentity projects independent isolation statx/fstat evidence
// into the backend's private pin journal; it performs no cgroup mutation.
func (runtime systemNamespaceRuntime) workspaceCgroupIdentity(fd int) (provider.WorkspaceCgroupIdentity, error) {
	actual, err := isolation.ReadWorkspaceCgroupIdentity(context.Background(), runtime.ops, fd)
	if err != nil {
		return provider.WorkspaceCgroupIdentity{}, err
	}
	return provider.WorkspaceCgroupIdentity{Device: actual.Device, Inode: actual.Inode, MountID: actual.MountID}, nil
}

// workspaceCgroupContainsPID reads kernel membership beneath the same retained
// directory; it cannot authorize a process action from the supplied number.
func (runtime systemNamespaceRuntime) workspaceCgroupContainsPID(fd, pid int) error {
	return isolation.WorkspaceCgroupContainsPID(context.Background(), runtime.ops, fd, pid)
}
