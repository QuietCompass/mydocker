//go:build linux

package isolation

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// readWorkspaceCgroupProcs opens the kernel membership file from a retained
// directory, verifies cgroup2, and treats read or close failure as unknown.
func (systemOps) readWorkspaceCgroupProcs(fd int) (_ []byte, resultErr error) {
	opened, err := unix.Openat(fd, "cgroup.procs", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(opened), "workspace-cgroup.procs")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(opened, &fs); err != nil {
		return nil, err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, ErrUnsafeIdentity
	}
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("Workspace cgroup membership exceeds bound")
	}
	return data, nil
}
