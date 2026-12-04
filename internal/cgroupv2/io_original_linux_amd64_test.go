//go:build linux && amd64

package cgroupv2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
)

// originalIOTestHandle records each protocol-owned descriptor independently;
// these pure tests do not open, inspect or remove real host cgroups.
type originalIOTestHandle struct {
	role     string
	closed   int
	closeErr error
}

// Fd is deliberately unusable: the pure private seam must never issue a syscall.
func (handle *originalIOTestHandle) Fd() uintptr { return ^uintptr(0) }

// Close records single ownership consumption and may inject uncertain closure.
func (handle *originalIOTestHandle) Close() error {
	handle.closed++
	return handle.closeErr
}

// originalIOFixture supplies deterministic original/foreign mount and boot
// observations without adding any production injection entry point.
type originalIOFixture struct {
	manager            *Manager
	ops                originalIOOps
	expected           IOControlIdentity
	parent             IOControlIdentity
	leaf               IOControlIdentity
	boot               string
	currentBoot        string
	present            bool
	parentMissing      bool
	members            string
	groupType          string
	removeErr          error
	readErr            error
	inventoryErr       error
	closeErr           error
	replaceAfterRemove bool
	removed            int
	opened             []*originalIOTestHandle
	leafReads          int
	bootReads          int
	driftLeaf          bool
	driftBoot          bool
	driftParent        bool
}

// newOriginalIOFixture creates a live, empty original leaf under its real
// deterministic manager name; individual cases vary only an observed fact.
func newOriginalIOFixture(t *testing.T) *originalIOFixture {
	t.Helper()
	f := &originalIOFixture{
		manager:  &Manager{config: Config{Root: "/test-cgroup/owned"}},
		expected: IOControlIdentity{Device: 10, Inode: 20, MountID: 30, UniqueMountID: 40, Mode: unix.S_IFDIR | 0755},
		boot:     "11111111-2222-4333-8444-555555555555", present: true, groupType: "domain\n",
	}
	f.currentBoot, f.leaf, f.parent = f.boot, f.expected, f.expected
	f.parent.Inode = 19
	path, err := f.manager.AttemptPath("sandbox", "attempt")
	if err != nil {
		t.Fatal(err)
	}
	parentPath := filepath.Dir(path)
	newHandle := func(role string) DirectoryHandle {
		handle := &originalIOTestHandle{role: role, closeErr: f.closeErr}
		f.opened = append(f.opened, handle)
		return handle
	}
	f.ops = originalIOOps{
		boot: func() (string, error) {
			f.bootReads++
			if f.driftBoot && f.bootReads > 1 {
				return "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", nil
			}
			return f.currentBoot, nil
		},
		open: func(name string) (DirectoryHandle, error) {
			if name == path {
				if !f.present {
					return nil, os.ErrNotExist
				}
				return newHandle("leaf"), nil
			}
			if name == parentPath && f.parentMissing {
				return nil, os.ErrNotExist
			}
			if name != parentPath && name != filepath.Dir(parentPath) {
				t.Fatalf("unexpected absolute open %q", name)
			}
			return newHandle("parent"), nil
		},
		child: func(_ DirectoryHandle, name string) (DirectoryHandle, error) {
			if name != filepath.Base(path) {
				t.Fatalf("unexpected child %q", name)
			}
			if !f.present {
				return nil, os.ErrNotExist
			}
			return newHandle("leaf"), nil
		},
		identity: func(handle DirectoryHandle) (IOControlIdentity, error) {
			if handle.(*originalIOTestHandle).role == "parent" {
				value := f.parent
				if f.driftParent && len(f.opened) > 2 {
					value.Inode++
				}
				return value, nil
			}
			f.leafReads++
			value := f.leaf
			if f.driftLeaf && f.leafReads > 1 {
				value.Inode++
			}
			return value, nil
		},
		read: func(_ DirectoryHandle, name string) ([]byte, error) {
			if f.readErr != nil {
				return nil, f.readErr
			}
			if name == "cgroup.type" {
				return []byte(f.groupType), nil
			}
			if name != "cgroup.procs" {
				t.Fatalf("unexpected read %q", name)
			}
			return []byte(f.members), nil
		},
		inventory: func(DirectoryHandle) error { return f.inventoryErr },
		remove: func(_ DirectoryHandle, name string) error {
			if name != filepath.Base(path) {
				t.Fatalf("unexpected remove %q", name)
			}
			f.removed++
			if f.removeErr != nil {
				return f.removeErr
			}
			f.present = f.replaceAfterRemove
			return nil
		},
	}
	return f
}

// TestIOOriginalOwnerLifecycle covers original-object presence, reboot,
// population and unknown-effect boundaries; no success is inferred from a
// logical pathname, foreign inode, replacement mount or failed close.
func TestIOOriginalOwnerLifecycle(t *testing.T) {
	failure := errors.New("injected original-object failure")
	for _, test := range []struct {
		name         string
		change       func(*originalIOFixture)
		remove       bool
		wantPresent  bool
		wantErr      bool
		wantRemovals int
	}{
		{name: "observe-live", change: func(f *originalIOFixture) { f.members = "123\n" }, wantPresent: true},
		{name: "remove-empty", remove: true, wantPresent: true, wantRemovals: 1},
		{name: "already-absent", change: func(f *originalIOFixture) { f.present = false }, remove: true},
		{name: "missing-parent", change: func(f *originalIOFixture) { f.present, f.parentMissing = false, true }, remove: true},
		{name: "reboot-absent", change: func(f *originalIOFixture) {
			f.currentBoot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
			f.present = false
			f.parent.MountID++
		}, remove: true},
		{name: "reboot-present", change: func(f *originalIOFixture) { f.currentBoot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" }, remove: true, wantPresent: true, wantErr: true},
		{name: "populated", change: func(f *originalIOFixture) { f.members = "123\n" }, remove: true, wantPresent: true, wantErr: true},
		{name: "children-or-overflow", change: func(f *originalIOFixture) { f.inventoryErr = failure }, remove: true, wantPresent: true, wantErr: true},
		{name: "threaded", change: func(f *originalIOFixture) { f.groupType = "threaded\n" }, remove: true, wantPresent: true, wantErr: true},
		{name: "read-unknown", change: func(f *originalIOFixture) { f.readErr = failure }, remove: true, wantPresent: true, wantErr: true},
		{name: "foreign-inode", change: func(f *originalIOFixture) { f.leaf.Inode++ }, remove: true, wantPresent: true, wantErr: true},
		{name: "foreign-ordinary-mount", change: func(f *originalIOFixture) { f.leaf.MountID++ }, remove: true, wantPresent: true, wantErr: true},
		{name: "foreign-unique-mount", change: func(f *originalIOFixture) { f.leaf.UniqueMountID++ }, remove: true, wantPresent: true, wantErr: true},
		{name: "hidden-original-mount", change: func(f *originalIOFixture) { f.parent.UniqueMountID++; f.present = false }, remove: true, wantErr: true},
		{name: "named-leaf-race", change: func(f *originalIOFixture) { f.driftLeaf = true }, remove: true, wantPresent: true, wantErr: true},
		{name: "named-parent-race", change: func(f *originalIOFixture) { f.driftParent = true }, remove: true, wantPresent: true, wantErr: true},
		{name: "boot-race", change: func(f *originalIOFixture) { f.driftBoot = true }, remove: true, wantPresent: true, wantErr: true},
		{name: "rmdir-unknown", change: func(f *originalIOFixture) { f.removeErr = failure }, remove: true, wantPresent: true, wantErr: true, wantRemovals: 1},
		{name: "replacement-after-rmdir", change: func(f *originalIOFixture) { f.replaceAfterRemove = true }, remove: true, wantPresent: true, wantErr: true, wantRemovals: 1},
		{name: "close-before-rmdir", change: func(f *originalIOFixture) { f.closeErr = failure }, remove: true, wantPresent: true, wantErr: true},
		{name: "original-close-after-rmdir", change: func(f *originalIOFixture) {
			original := f.ops.identity
			f.ops.identity = func(handle DirectoryHandle) (IOControlIdentity, error) {
				if handle.(*originalIOTestHandle).role == "leaf" && f.leafReads == 0 {
					handle.(*originalIOTestHandle).closeErr = failure
				}
				return original(handle)
			}
		}, remove: true, wantPresent: true, wantErr: true, wantRemovals: 1},
		{name: "absent-close-unknown", change: func(f *originalIOFixture) { f.closeErr = failure; f.present = false }, remove: true, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newOriginalIOFixture(t)
			if test.change != nil {
				test.change(f)
			}
			present, err := f.manager.originalCgroup(context.Background(), "sandbox", "attempt", f.boot, nil, f.expected, test.remove, f.ops)
			if present != test.wantPresent || (err != nil) != test.wantErr || f.removed != test.wantRemovals {
				t.Fatalf("present=%v error=%v removes=%d", present, err, f.removed)
			}
			for _, handle := range f.opened {
				if handle.closed != 1 {
					t.Fatalf("%s descriptor close count=%d", handle.role, handle.closed)
				}
			}
		})
	}
}

// TestIOOriginalRejectsMissingAuthority verifies malformed input and canceled
// work cannot open an object, remove a leaf or guess an absent identity.
func TestIOOriginalRejectsMissingAuthority(t *testing.T) {
	for _, scenario := range []string{"nil-context", "canceled", "boot", "inode", "mount", "unique", "device", "owner", "mode", "attempt"} {
		t.Run(scenario, func(t *testing.T) {
			f := newOriginalIOFixture(t)
			ctx := context.Background()
			attempt := "attempt"
			switch scenario {
			case "nil-context":
				ctx = nil
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			case "boot":
				f.boot = ""
			case "inode":
				f.expected.Inode = 0
			case "mount":
				f.expected.MountID = 0
			case "unique":
				f.expected.UniqueMountID = 0
			case "device":
				f.expected.Device = 0
			case "owner":
				f.expected.UID = 1000
			case "mode":
				f.expected.Mode = unix.S_IFREG | 0600
			case "attempt":
				attempt = ""
			}
			if _, err := f.manager.originalCgroup(ctx, "sandbox", domain.AttemptID(attempt), f.boot, nil, f.expected, true, f.ops); err == nil {
				t.Fatal("missing original authority was accepted")
			}
			if len(f.opened) != 0 || f.removed != 0 {
				t.Fatal("invalid call reached filesystem")
			}
		})
	}
}

// TestExecutorOriginalCgroupRemoval verifies the final Executor inverse and
// its read-only replay against both captured directory identities. A change
// before the effect cannot authorize removal, even on the same cgroup mount.
func TestExecutorOriginalCgroupRemoval(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*originalIOFixture)
	}{
		{"ordinary", nil},
		{"other-parent-inode", func(f *originalIOFixture) { f.parent.Inode++ }},
		{"other-parent-mount", func(f *originalIOFixture) { f.parent.UniqueMountID++ }},
		{"parent-gone", func(f *originalIOFixture) { f.parentMissing = true }},
		{"different-boot", func(f *originalIOFixture) { f.currentBoot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" }},
		{"different-leaf", func(f *originalIOFixture) { f.leaf.Inode++ }},
		{"live-member", func(f *originalIOFixture) { f.members = "23\n" }},
		{"child-present", func(f *originalIOFixture) { f.inventoryErr = ErrBusy }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOriginalIOFixture(t)
			parent := f.parent
			if tc.change != nil {
				tc.change(f)
			}
			act := func(remove bool) (bool, error) {
				return f.manager.originalCgroup(context.Background(), "sandbox", "attempt", f.boot, &parent, f.expected, remove, f.ops)
			}
			present, err := act(true)
			if tc.change != nil {
				if err == nil || f.removed != 0 {
					t.Fatalf("unexpected removal count %d, error %v", f.removed, err)
				}
				return
			}
			if err != nil || !present || f.removed != 1 {
				t.Fatal(present, f.removed, err)
			}
			if present, err := act(false); err != nil || present || f.removed != 1 {
				t.Fatal("unconfirmed replay", present, f.removed, err)
			}
			f.parent.Inode++
			if _, err := act(false); err == nil {
				t.Fatal("replay accepted absence under a different parent")
			}
			for _, handle := range f.opened {
				if handle.closed != 1 {
					t.Fatal("descriptor was not closed exactly once", handle)
				}
			}
		})
	}
}

// TestRetiredAttemptAbsenceRequiresOriginalRootAndParent exercises the
// recovery-only read after DeleteSandbox, including a parent replaced between
// two ENOENT checks. Each scenario must close all descriptors and perform no removal.
func TestRetiredAttemptAbsenceRequiresOriginalRootAndParent(t *testing.T) {
	for _, tc := range []struct {
		name          string
		missingParent bool
		wantError     bool
	}{
		{"parent-remains", false, false},
		{"parent-deleted", true, false},
		{"parent-reappears", true, true},
		{"parent-replaced", false, true},
		{"leaf-reappears", false, true},
		{"root-replaced", true, true},
		{"root-unavailable", true, true},
		{"root-mount-replaced", true, true},
		{"wrong-boot", true, true},
		{"boot-drift", true, true},
		{"close-error", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOriginalIOFixture(t)
			path, err := f.manager.AttemptPath("sandbox", "attempt")
			if err != nil {
				t.Fatal(err)
			}
			parentPath := filepath.Dir(path)
			rootPath := filepath.Dir(parentPath)
			parentID := f.parent
			rootID := parentID
			rootID.Inode--
			namedRoot := rootID
			f.present = tc.name == "leaf-reappears"
			switch tc.name {
			case "parent-replaced":
				f.parent.Inode++
			case "root-replaced":
				namedRoot.Inode++
			case "root-mount-replaced":
				namedRoot.UniqueMountID++
			case "wrong-boot":
				f.currentBoot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
			case "boot-drift":
				f.driftBoot = true
			case "close-error":
				f.closeErr = errors.New("root close failed")
			}
			open, identity, child := f.ops.open, f.ops.identity, f.ops.child
			f.ops.open = func(name string) (DirectoryHandle, error) {
				if name == rootPath && tc.name == "root-unavailable" {
					return nil, os.ErrNotExist
				}
				h, err := open(name)
				if err == nil && name == rootPath {
					h.(*originalIOTestHandle).role = "root"
				}
				return h, err
			}
			f.ops.identity = func(h DirectoryHandle) (IOControlIdentity, error) {
				if h.(*originalIOTestHandle).role == "root" {
					return namedRoot, nil
				}
				return identity(h)
			}
			parentReads := 0
			f.ops.child = func(dir DirectoryHandle, name string) (DirectoryHandle, error) {
				if dir.(*originalIOTestHandle).role != "root" {
					return child(dir, name)
				}
				if name != filepath.Base(parentPath) {
					t.Fatalf("unexpected parent %q", name)
				}
				parentReads++
				if tc.missingParent && !(tc.name == "parent-reappears" && parentReads > 1) {
					return nil, os.ErrNotExist
				}
				return open(parentPath)
			}
			err = confirmRetiredAttemptAbsent(context.Background(), path, f.boot, rootID, parentID, f.ops)
			if (err != nil) != tc.wantError || f.removed != 0 {
				t.Fatalf("got err=%v, removals=%d", err, f.removed)
			}
			for _, h := range f.opened {
				if h.closed != 1 {
					t.Fatalf("%s closed %d times", h.role, h.closed)
				}
			}
		})
	}
}
