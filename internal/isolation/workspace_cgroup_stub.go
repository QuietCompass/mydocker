//go:build !linux

package isolation

// readWorkspaceCgroupProcs cannot fabricate Linux cgroup2 membership off Linux.
func (systemOps) readWorkspaceCgroupProcs(int) ([]byte, error) { return nil, ErrUnsupportedPlatform }
