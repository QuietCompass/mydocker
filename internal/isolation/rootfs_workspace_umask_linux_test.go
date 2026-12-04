//go:build linux

package isolation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const workspaceUmaskChildEnvironment = "MYDOCKER_TEST_WORKSPACE_UMASK_CHILD"

// TestWorkspaceMkdirRawInheritedUmask reproduces the original 0077-to-0700
// kernel behavior in a separate ordinary process. Only its borrowed temporary
// directory is changed; the test runner's umask and namespaces remain untouched.
func TestWorkspaceMkdirRawInheritedUmask(t *testing.T) {
	before, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestWorkspaceMkdirUmaskChild$", "-test.count=1")
	command.ExtraFiles = []*os.File{root}
	command.Env = append(os.Environ(), workspaceUmaskChildEnvironment+"=1")
	output, err := command.CombinedOutput()
	if err != nil || strings.Count(string(output), "WORKSPACE_MKDIR_UMASK 0077 0700\n") != 1 {
		t.Fatalf("ordinary child did not reproduce inherited umask: %v\n%s", err, output)
	}
	after, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	if workspaceTestUmaskLine(before) == "" || workspaceTestUmaskLine(before) != workspaceTestUmaskLine(after) {
		t.Fatal("ordinary child changed the parent test runner's umask")
	}
	t.Log("raw mkdir regression reproduced: inherited 0077 creates 0700")
}

// TestWorkspaceMkdirScopedMaskSyscalls checks the actual mask setter and
// restoration in a separate unprivileged process; fs_struct unshare remains
// injected in the full-helper tests and is never executed on the host.
func TestWorkspaceMkdirScopedMaskSyscalls(t *testing.T) {
	root, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestWorkspaceMkdirUmaskChild$", "-test.count=1")
	command.ExtraFiles = []*os.File{root}
	command.Env = append(os.Environ(), workspaceUmaskChildEnvironment+"=canonical")
	output, err := command.CombinedOutput()
	if err != nil || strings.Count(string(output), "WORKSPACE_MKDIR_UMASK 0077 0755\n") != 1 {
		t.Fatalf("ordinary child did not enforce and restore canonical umask: %v\n%s", err, output)
	}
}

// TestWorkspaceMkdirUmaskChild is invoked only by the isolated subprocess test;
// it uses real mkdir/stat/umask on FD 3 and never performs privileged syscalls.
func TestWorkspaceMkdirUmaskChild(t *testing.T) {
	mode := os.Getenv(workspaceUmaskChildEnvironment)
	if mode != "1" && mode != "canonical" {
		return
	}
	var root unix.Stat_t
	if err := unix.Fstat(3, &root); err != nil || root.Mode&unix.S_IFMT != unix.S_IFDIR || root.Uid != uint32(os.Geteuid()) {
		t.Fatalf("child lacks its borrowed owned temporary directory: %v", err)
	}
	previous := unix.Umask(0077)
	defer unix.Umask(previous)
	expected := uint32(0700)
	if mode == "canonical" {
		old, err := (systemOps{}).setWorkspaceUmask(0022)
		if err != nil || old != 0077 {
			t.Fatalf("set scoped mask: previous=%04o err=%v", old, err)
		}
		defer func() {
			observed, err := (systemOps{}).setWorkspaceUmask(old)
			if err != nil || observed != 0022 {
				t.Errorf("restore scoped mask: observed=%04o err=%v", observed, err)
			}
			status, err := os.ReadFile("/proc/self/status")
			if err != nil || workspaceTestUmaskLine(status) != "Umask:\t0077" {
				t.Errorf("mask restore readback failed: %v", err)
			}
		}()
		expected = 0755
	}
	if err := (systemOps{}).mkdirWorkspaceAt(3); err != nil {
		t.Fatal(err)
	}
	var target unix.Stat_t
	if err := unix.Fstatat(3, "workspace", &target, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	if target.Mode != unix.S_IFDIR|expected {
		t.Fatalf("mkdir produced mode %#o, want directory %#o", target.Mode, expected)
	}
	fmt.Printf("WORKSPACE_MKDIR_UMASK 0077 %04o\n", expected)
}

// workspaceTestUmaskLine compares the kernel's read-only mask observation
// without using umask itself to inspect or modify the parent test process.
func workspaceTestUmaskLine(status []byte) string {
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Umask:\t") {
			return line
		}
	}
	return ""
}

// workspaceUmaskModel separates the helper's copied fs_struct from another
// shim thread and derives fresh directory modes from the active synthetic mask.
type workspaceUmaskModel struct {
	*fakeWorkspaceOps
	mask, peerMask int
	private        bool
	maskCalls      int
	maskErrors     map[int]error
	afterUnshare   func()
	afterMask      func(int)
	beforeMkdir    func()
}

// newWorkspaceUmaskModel starts with shared process filesystem state, even
// though RunPID1Child marks its helper fsPrivate based on the earlier fork.
func newWorkspaceUmaskModel(mask int) *workspaceUmaskModel {
	return &workspaceUmaskModel{fakeWorkspaceOps: newFakeWorkspaceOps(), mask: mask, peerMask: mask, maskErrors: make(map[int]error)}
}

// unshare copies only this helper's filesystem attributes after the injected
// syscall succeeds; no test unshares any real host execution context.
func (f *workspaceUmaskModel) unshare(flags int) error {
	if err := f.fakeOps.unshare(flags); err != nil {
		return err
	}
	if flags != filesystemContextFlag() {
		return errors.New("workspace mkdir requested an unexpected unshare")
	}
	f.private = true
	if f.afterUnshare != nil {
		f.afterUnshare()
	}
	return nil
}

// setWorkspaceUmask models per-fs_struct masks and injectable set/restore
// failures; a caller that omits unshare would visibly change peerMask too.
func (f *workspaceUmaskModel) setWorkspaceUmask(mask int) (int, error) {
	f.maskCalls++
	f.record(fmt.Sprintf("workspace-umask:%04o", mask), true)
	if err := f.maskErrors[f.maskCalls]; err != nil {
		return 0, err
	}
	previous := f.mask
	f.mask = mask
	if !f.private {
		f.peerMask = mask
	}
	if f.afterMask != nil {
		f.afterMask(f.maskCalls)
	}
	return previous, nil
}

// mkdirWorkspaceAt gives only a newly created directory its umask-derived
// mode; EEXIST and other failures leave the original object completely intact.
func (f *workspaceUmaskModel) mkdirWorkspaceAt(fd int) error {
	if f.beforeMkdir != nil {
		f.beforeMkdir()
	}
	if err := f.fakeWorkspaceOps.mkdirWorkspaceAt(fd); err != nil {
		return err
	}
	target := f.objects[911]
	target.Mode = unix.S_IFDIR | uint32(0755 & ^f.mask)
	f.objects[911] = target
	return nil
}

// runWorkspaceUmaskModel exercises the complete PID1 rootfs path with fake
// namespace/mount/umask operations and returns the independently read-back ACK.
func runWorkspaceUmaskModel(ctx context.Context, f *workspaceUmaskModel, locker *fakeThreadLocker) (WorkspaceRootfsEvidence, error) {
	boot := testPID1ChildBootstrap(f.fakeOps)
	var actual WorkspaceRootfsEvidence
	err := runPID1Child(ctx, f, locker, defaultNamespaceCleanupTimeout, boot, func(ctx context.Context, helper *LockedHelper) error {
		if !helper.fsPrivate {
			return errors.New("fixture did not exercise the inherited fsPrivate marker")
		}
		var err error
		actual, _, err = helper.PrepareRootWithWorkspace(ctx, boot.Rootfs, -1, nil, strings.Repeat("a", 64))
		return err
	})
	return actual, err
}

// TestWorkspaceMkdirCanonicalMask requires canonical fresh modes despite a
// restrictive inherited mask, explicit fs_struct separation and restoration
// before any target inspection. The tainted helper must never be unlocked.
func TestWorkspaceMkdirCanonicalMask(t *testing.T) {
	for _, mask := range []int{0022, 0027, 0077, 0777} {
		t.Run(fmt.Sprintf("%04o", mask), func(t *testing.T) {
			f := newWorkspaceUmaskModel(mask)
			locker := &fakeThreadLocker{}
			actual, err := runWorkspaceUmaskModel(context.Background(), f, locker)
			if err != nil || actual.Target.Mode != unix.S_IFDIR|0755 {
				t.Fatalf("inherited mask did not produce canonical workspace: %+v %v", actual, err)
			}
			if !f.private || f.mask != mask || f.peerMask != mask || f.maskCalls != 2 || locker.unlocks != 0 {
				t.Fatalf("filesystem state leaked: private=%t mask=%04o peer=%04o calls=%d unlocks=%d", f.private, f.mask, f.peerMask, f.maskCalls, locker.unlocks)
			}
			calls := strings.Join(f.calls, "\n")
			sequence := fmt.Sprintf("unshare:%d\nworkspace-umask:0022\nworkspace-mkdir:910\nworkspace-umask:%04o\nworkspace-open-target", filesystemContextFlag(), mask)
			if !strings.Contains(calls, sequence) {
				t.Fatalf("private mask scope differs from the required order:\n%s", calls)
			}
		})
	}
}

// TestWorkspaceMkdirMaskFailuresNeverACK checks ordinary injected syscall,
// readback, close and panic failures, including EEXIST combined with a failed
// mask restoration. Every changed thread is discarded and no peer mask changes.
func TestWorkspaceMkdirMaskFailuresNeverACK(t *testing.T) {
	injected := errors.New("injected workspace mask failure")
	cases := []struct {
		name      string
		configure func(*workspaceUmaskModel)
		wantMasks int
		wantMkdir bool
		wantMask  int
	}{
		{"unshare", func(f *workspaceUmaskModel) { f.fail["unshare"] = injected }, 0, false, 0077},
		{"set", func(f *workspaceUmaskModel) { f.maskErrors[1] = injected }, 1, false, 0077},
		{"restore", func(f *workspaceUmaskModel) { f.maskErrors[2] = injected }, 2, true, 0022},
		{"mkdir", func(f *workspaceUmaskModel) { f.mkdirErr = injected }, 2, true, 0077},
		{"mkdir_existing_and_error", func(f *workspaceUmaskModel) { f.mkdirErr = errors.Join(unix.EEXIST, injected) }, 2, true, 0077},
		{"existing_restore", func(f *workspaceUmaskModel) { f.mkdirErr = unix.EEXIST; f.maskErrors[2] = injected }, 2, true, 0022},
		{"panic", func(f *workspaceUmaskModel) { f.beforeMkdir = func() { panic(injected) } }, 2, false, 0077},
		{"wrong_thread_before_mask", func(f *workspaceUmaskModel) { f.afterUnshare = func() { f.tid++ } }, 0, false, 0077},
		{"wrong_thread_after_mask", func(f *workspaceUmaskModel) {
			f.afterMask = func(n int) {
				if n == 1 {
					f.tid++
				}
			}
		}, 1, false, 0022},
		{"mask_drift", func(f *workspaceUmaskModel) { f.beforeMkdir = func() { f.mask = 0077 } }, 2, true, 0077},
		{"target_open", func(f *workspaceUmaskModel) { f.fail["workspace-open-target"] = injected }, 2, true, 0077},
		{"readback", func(f *workspaceUmaskModel) { f.fail["view-object:911:1"] = injected }, 2, true, 0077},
		{"target_close", func(f *workspaceUmaskModel) { f.fail["close:911"] = injected }, 2, true, 0077},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := newWorkspaceUmaskModel(0077)
			test.configure(f)
			locker := &fakeThreadLocker{}
			actual, err := runWorkspaceUmaskModel(context.Background(), f, locker)
			if err == nil || !reflect.DeepEqual(actual, WorkspaceRootfsEvidence{}) {
				t.Fatalf("failed preparation returned usable evidence: %+v %v", actual, err)
			}
			calledMkdir := strings.Contains(strings.Join(f.calls, "\n"), "workspace-mkdir:910")
			if f.maskCalls != test.wantMasks || calledMkdir != test.wantMkdir || f.mask != test.wantMask || f.peerMask != 0077 || locker.unlocks != 0 {
				t.Fatalf("failure leaked filesystem state: mask=%04o peer=%04o calls=%d mkdir=%t unlocks=%d", f.mask, f.peerMask, f.maskCalls, calledMkdir, locker.unlocks)
			}
		})
	}
}

// TestWorkspaceMkdirMaskCancellation restores the private mask after late
// cancellation while an already canceled or unshared-only action never sets it.
func TestWorkspaceMkdirMaskCancellation(t *testing.T) {
	for _, point := range []string{"before", "after_unshare", "after_mask", "during_mkdir"} {
		t.Run(point, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := newWorkspaceUmaskModel(0077)
			wantMasks := 0
			switch point {
			case "before":
				cancel()
			case "after_unshare":
				f.afterUnshare = cancel
			case "after_mask":
				f.afterMask = func(n int) {
					if n == 1 {
						cancel()
					}
				}
				wantMasks = 2
			case "during_mkdir":
				f.beforeMkdir = cancel
				wantMasks = 2
			}
			locker := &fakeThreadLocker{}
			actual, err := runWorkspaceUmaskModel(ctx, f, locker)
			if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(actual, WorkspaceRootfsEvidence{}) || f.maskCalls != wantMasks || f.mask != 0077 || f.peerMask != 0077 || locker.unlocks != 0 {
				t.Fatalf("cancellation did not preserve the original mask and empty ACK: %+v mask=%04o peer=%04o calls=%d err=%v", actual, f.mask, f.peerMask, f.maskCalls, err)
			}
			if point != "during_mkdir" && strings.Contains(strings.Join(f.calls, "\n"), "workspace-mkdir:910") {
				t.Fatal("mkdir occurred after cancellation was observable")
			}
		})
	}
}

// TestWorkspaceMkdirExistingTargetsAreNotRepaired preserves the exact existing
// object on EEXIST, accepting only its safe empty 0755 readback and issuing no
// chmod/chown operations to widen image-provided directory permissions.
func TestWorkspaceMkdirExistingTargetsAreNotRepaired(t *testing.T) {
	for _, mode := range []uint32{unix.S_IFDIR | 0755, unix.S_IFDIR | 0700, unix.S_IFDIR | 0750, unix.S_IFLNK | 0777} {
		t.Run(fmt.Sprintf("%#o", mode), func(t *testing.T) {
			f := newWorkspaceUmaskModel(0077)
			f.mkdirErr = unix.EEXIST
			original := f.objects[911]
			original.Mode = mode
			f.objects[911] = original
			actual, err := runWorkspaceUmaskModel(context.Background(), f, &fakeThreadLocker{})
			if mode == unix.S_IFDIR|0755 {
				if err != nil || actual.Target != original {
					t.Fatalf("safe existing target rejected: %+v %v", actual, err)
				}
			} else if err == nil || !reflect.DeepEqual(actual, WorkspaceRootfsEvidence{}) {
				t.Fatalf("unsafe existing target accepted: %+v %v", actual, err)
			}
			if f.objects[911] != original || f.mask != 0077 || f.peerMask != 0077 {
				t.Fatal("existing target or caller mask was modified")
			}
			calls := strings.Join(f.calls, "\n")
			for _, mutation := range []string{"chmod:/workspace", "chown:/workspace"} {
				if strings.Contains(calls, mutation) {
					t.Fatalf("existing target was repaired: %s", calls)
				}
			}
		})
	}
}
