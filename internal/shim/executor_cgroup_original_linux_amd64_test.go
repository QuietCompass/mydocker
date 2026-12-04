//go:build linux && amd64

package shim

import (
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
)

// TestExternalExecutorHeldCgroup requires the exact sealed original and
// thread membership. The test uses no sysfs mount or process creation.
func TestExternalExecutorHeldCgroup(t *testing.T) {
	membership := "/mydocker/sandbox-one/attempt-one"
	id := iobinding.ObjectIdentity{Device: 1, Inode: 41, MountID: 77, UniqueMountID: 701, Mode: unix.S_IFDIR | 0755}
	group := ExecutorCgroupOriginal{HostPath: "/sys/fs/cgroup" + membership, Identity: id}
	if !group.matches(membership, id, unix.CGROUP2_SUPER_MAGIC, unix.FD_CLOEXEC) {
		t.Fatal("sealed original refused")
	}
	for name, change := range map[string]func(*iobinding.ObjectIdentity){
		"device":       func(i *iobinding.ObjectIdentity) { i.Device++ },
		"inode":        func(i *iobinding.ObjectIdentity) { i.Inode++ },
		"mount":        func(i *iobinding.ObjectIdentity) { i.MountID++ },
		"unique mount": func(i *iobinding.ObjectIdentity) { i.UniqueMountID++ },
		"mode":         func(i *iobinding.ObjectIdentity) { i.Mode = unix.S_IFREG | 0755 },
		"owner":        func(i *iobinding.ObjectIdentity) { i.UID++ },
	} {
		t.Run(name, func(t *testing.T) {
			other := id
			change(&other)
			if group.matches(membership, other, unix.CGROUP2_SUPER_MAGIC, unix.FD_CLOEXEC) {
				t.Fatal("changed owner observation accepted")
			}
		})
	}
	if group.matches(membership, id, unix.CGROUP2_SUPER_MAGIC, 0) || group.matches(membership, id, unix.TMPFS_MAGIC, unix.FD_CLOEXEC) || group.matches("/mydocker/another", id, unix.CGROUP2_SUPER_MAGIC, unix.FD_CLOEXEC) {
		t.Fatal("inheritable, foreign or misplaced directory accepted")
	}
	if _, err := group.verify(membership); err == nil {
		t.Fatal("missing original became a path lookup")
	}
}
