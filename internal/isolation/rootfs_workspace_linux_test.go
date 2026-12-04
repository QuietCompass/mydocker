//go:build linux

package isolation

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// workspaceSystemRootPolicyOps models the pivot and root facts but delegates
// the general filesystem-root refusal to actual Linux ops without privileged calls.
type workspaceSystemRootPolicyOps struct {
	*fakeWorkspaceOps
}

// OpenDirectoryNoSymlink exercises the real root-path guard only for the fixed
// root; all synthetic pre-pivot owned paths remain inside the ordinary model.
func (ops *workspaceSystemRootPolicyOps) OpenDirectoryNoSymlink(path string) (int, error) {
	if path == "/" {
		return (systemOps{}).OpenDirectoryNoSymlink(path)
	}
	return ops.fakeWorkspaceOps.OpenDirectoryNoSymlink(path)
}

// TestWorkspaceRootfsUsesPrivateCurrentRoot catches the original production
// root refusal while all pivot, namespace and mount actions remain injected.
func TestWorkspaceRootfsUsesPrivateCurrentRoot(t *testing.T) {
	ops := &workspaceSystemRootPolicyOps{fakeWorkspaceOps: newFakeWorkspaceOps()}
	boot := testPID1ChildBootstrap(ops.fakeOps)
	err := runPID1Child(context.Background(), ops, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, boot, func(ctx context.Context, helper *LockedHelper) error {
		_, _, err := helper.PrepareRootWithWorkspace(ctx, boot.Rootfs, -1, nil, strings.Repeat("a", 64))
		return err
	})
	if err != nil {
		t.Fatalf("private post-pivot root preparation failed: %v", err)
	}
	calls := strings.Join(ops.calls, "\n")
	if strings.Count(calls, "workspace-open-root") != 1 || strings.Index(calls, "workspace-open-root") < strings.Index(calls, "pivot:") {
		t.Fatalf("private root was not opened exactly once after pivot: %s", calls)
	}
}

// TestWorkspaceCurrentRootDescriptorKeepsOwnershipGuard reads only the current
// root descriptor and flags, proving the private primitive never weakens the
// public owned-path guard or obtains a writable descriptor. No namespace,
// mount, ioctl, permission change or filesystem mutation is performed.
func TestWorkspaceCurrentRootDescriptorKeepsOwnershipGuard(t *testing.T) {
	ops := systemOps{}
	if fd, err := ops.OpenDirectoryNoSymlink("/"); err == nil {
		_ = ops.Close(fd)
		t.Fatal("general ownership-path opener accepted the filesystem root")
	}
	fd, err := ops.openMountFSLocation(true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ops.Close(fd); err != nil {
			t.Errorf("close private current-root descriptor: %v", err)
		}
	}()
	var actual, root unix.Stat_t
	if err := unix.Fstat(fd, &actual); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat("/", &root); err != nil {
		t.Fatal(err)
	}
	if actual.Mode&unix.S_IFMT != unix.S_IFDIR || actual.Dev != root.Dev || actual.Ino != root.Ino {
		t.Fatal("private descriptor does not name this process's current root")
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("private root descriptor is not close-on-exec: flags=%x err=%v", flags, err)
	}
	status, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil || status&unix.O_PATH == 0 || status&unix.O_DIRECTORY == 0 || status&unix.O_NOFOLLOW == 0 {
		t.Fatalf("private root lacks bounded O_PATH directory flags: flags=%x err=%v", status, err)
	}
}
