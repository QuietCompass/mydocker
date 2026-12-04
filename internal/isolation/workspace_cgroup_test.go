package isolation

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeWorkspaceCgroupOps supplies only an exact held-directory identity and
// kernel membership text through fake seams; it never opens host cgroup files.
type fakeWorkspaceCgroupOps struct {
	*fakeViewOps
	data    []byte
	readErr error
}

// readWorkspaceCgroupProcs returns independent fixture bytes or an explicit read failure.
func (f *fakeWorkspaceCgroupOps) readWorkspaceCgroupProcs(int) ([]byte, error) {
	return append([]byte(nil), f.data...), f.readErr
}

// TestWorkspaceCgroupMembershipRequiresHeldIdentity proves empty, partial,
// duplicate and foreign membership cannot bind a pin to another cgroup object.
func TestWorkspaceCgroupMembershipRequiresHeldIdentity(t *testing.T) {
	for _, name := range []string{"valid", "empty", "truncated", "duplicate", "foreign PID", "read error", "wrong filesystem", "wrong inode", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			f := &fakeWorkspaceCgroupOps{fakeViewOps: newFakeViewOps(), data: []byte("42\n100\n")}
			f.objects[950] = RootfsViewObjectIdentity{MountID: 40, Inode: 50, Mode: 0040755, FilesystemMagic: Cgroup2FSMagic}
			f.fdStats[950] = FileInfo{Dev: 60, Ino: 50, Mode: 0040755}
			ctx := context.Background()
			switch name {
			case "empty":
				f.data = nil
			case "truncated":
				f.data = []byte("42")
			case "duplicate":
				f.data = []byte("42\n42\n")
			case "foreign PID":
				f.data = []byte("100\n")
			case "read error":
				f.readErr = errors.New("read interrupted")
			case "wrong filesystem":
				v := f.objects[950]
				v.FilesystemMagic = tmpfsFilesystemMagic
				f.objects[950] = v
			case "wrong inode":
				v := f.fdStats[950]
				v.Ino++
				f.fdStats[950] = v
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := WorkspaceCgroupContainsPID(ctx, f, 950, 42)
			if (err == nil) != (name == "valid") {
				t.Fatalf("membership result %v", err)
			}
			if strings.Contains(strings.Join(f.calls, "\n"), "close:950") {
				t.Fatal("borrowed cgroup FD closed")
			}
		})
	}
}
