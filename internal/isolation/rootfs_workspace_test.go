package isolation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"mydocker/internal/rootfsview"
)

const testWorkspaceDNSRow = "90 30 253:17 /runtime/.mydocker-resolv.conf.mount-source//deleted /etc/resolv.conf ro,nosuid,nodev,noexec,relatime - ext4 /dev/vdb1 rw,dax=never\n"

const testWorkspaceRootMountInfo = "30 1 0:30 / / rw,nosuid,nodev,relatime - overlay overlay rw,lowerdir=/lower,upperdir=/upper,workdir=/work\n"

// fakeWorkspaceOps extends the existing pure pivot model with descriptor-bound
// actual root and target observations; no test enters a host namespace.
type fakeWorkspaceOps struct {
	*fakeViewOps
	directoryErr error
	mkdirErr     error
}

// newFakeWorkspaceOps distinguishes the final root from the pre-pivot source
// and provides a complete mount inventory including optional devpts.
func newFakeWorkspaceOps() *fakeWorkspaceOps {
	f := &fakeWorkspaceOps{fakeViewOps: newFakeViewOps()}
	f.objects[910] = RootfsViewObjectIdentity{MountID: 30, DeviceMinor: 30, Inode: 1, Mode: 0040755, FilesystemMagic: 0x794c7630}
	f.objects[911] = RootfsViewObjectIdentity{MountID: 30, DeviceMinor: 30, Inode: 42, Mode: 0040755, FilesystemMagic: 0x794c7630}
	f.files["/proc/thread-self/mountinfo"] = []byte(testWorkspaceRootMountInfo + testViewMountInfo)
	return f
}

// OpenDirectoryNoSymlink preserves the general ownership-path rejection of the
// filesystem root, so the model cannot hide a caller using the wrong primitive.
func (f *fakeWorkspaceOps) OpenDirectoryNoSymlink(path string) (int, error) {
	if path == "/" {
		return -1, errors.New("refusing filesystem root")
	}
	return f.fakeViewOps.OpenDirectoryNoSymlink(path)
}

// openMountFSLocation supplies the post-pivot root only through the existing
// private root/cwd primitive; Workspace preparation never requests cwd.
func (f *fakeWorkspaceOps) openMountFSLocation(root bool) (int, error) {
	if !root {
		return -1, errors.New("Workspace preparation requested cwd instead of root")
	}
	f.record("workspace-open-root", false)
	return 910, f.failure("workspace-open-root")
}

// OpenDirectoryAt rejects a synthetic target-open failure without following links.
func (f *fakeWorkspaceOps) OpenDirectoryAt(fd int, path string) (int, error) {
	if fd != 910 || path != "workspace" {
		return f.fakeViewOps.OpenDirectoryAt(fd, path)
	}
	f.record("workspace-open-target", false)
	return 911, f.failure("workspace-open-target")
}

// mkdirWorkspaceAt records exactly one fixed-target attempt and preserves EEXIST.
func (f *fakeWorkspaceOps) mkdirWorkspaceAt(fd int) error {
	f.record(fmt.Sprintf("workspace-mkdir:%d", fd), true)
	if err := f.failure("workspace-mkdir"); err != nil {
		return err
	}
	return f.mkdirErr
}

// setWorkspaceUmask supplies the ordinary canonical mask for legacy rootfs
// fixtures; dedicated umask tests model copied filesystem state and failures.
func (f *fakeWorkspaceOps) setWorkspaceUmask(mask int) (int, error) {
	f.record(fmt.Sprintf("workspace-umask:%04o", mask), true)
	return 0022, nil
}

// workspaceDirectoryEmpty models a completed enumeration or a planted image entry.
func (f *fakeWorkspaceOps) workspaceDirectoryEmpty(fd int) error {
	f.record("workspace-empty", false)
	if err := f.failure("workspace-empty"); err != nil {
		return err
	}
	return f.directoryErr
}

// readWorkspaceProc supplies bounded fake data through the same production seam.
func (f *fakeWorkspaceOps) readWorkspaceProc(path string, limit int64) ([]byte, error) {
	data, err := f.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("oversized fake proc")
	}
	return data, nil
}

// runFakeWorkspace exercises the public one-shot PID1 path and never calls systemOps.
func runFakeWorkspace(f *fakeWorkspaceOps, view bool) (WorkspaceRootfsEvidence, *RootfsViewEvidence, error) {
	boot := testPID1ChildBootstrap(f.fakeOps)
	var actual WorkspaceRootfsEvidence
	var got *RootfsViewEvidence
	var plan *rootfsview.Plan
	if view {
		v, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
		plan = &v
	}
	err := runPID1Child(context.Background(), f, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, boot, func(ctx context.Context, h *LockedHelper) error {
		var err error
		actual, got, err = h.PrepareRootWithWorkspace(ctx, boot.Rootfs, -1, plan, strings.Repeat("a", 64))
		return err
	})
	return actual, got, err
}

// TestWorkspaceRootfsActualReadbackPreservesOptionalView binds the actual fresh
// root/target while preserving optional devpts and safe existing empty targets.
func TestWorkspaceRootfsActualReadbackPreservesOptionalView(t *testing.T) {
	for _, view := range []bool{false, true} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("view=%t/existing=%t", view, existing), func(t *testing.T) {
				f := newFakeWorkspaceOps()
				if existing {
					f.mkdirErr = syscall.EEXIST
				}
				actual, got, err := runFakeWorkspace(f, view)
				if err != nil {
					t.Fatal(err)
				}
				if (got != nil) != view || actual.Root.MountID != 30 || actual.Target.Inode != 42 || actual.MountNamespaceDevice != 2 {
					t.Fatalf("wrong actual inventory: %+v %+v", actual, got)
				}
				calls := strings.Join(f.calls, "\n")
				if strings.Index(calls, "workspace-open-root") < strings.Index(calls, "pivot:") {
					t.Fatalf("root observed before pivot: %s", calls)
				}
				for _, fd := range []int{910, 911, 800, 801, 803} {
					if !strings.Contains(calls, fmt.Sprintf("close:%d", fd)) {
						t.Fatalf("descriptor %d not closed", fd)
					}
				}
				clone := actual.Clone()
				clone.RootMount.MountOptions[0] = "foreign"
				if actual.RootMount.MountOptions[0] == "foreign" {
					t.Fatal("clone aliases mount options")
				}
			})
		}
	}
}

// TestWorkspaceRootfsFailuresCannotACKOrRepivot covers effect, namespace,
// inventory and close failures, including the existing outer pivot descriptors.
func TestWorkspaceRootfsFailuresCannotACKOrRepivot(t *testing.T) {
	for _, point := range []string{"workspace-open-root", "workspace-mkdir", "workspace-open-target", "workspace-empty", "view-object:910:1", "view-object:911:1", "view-object:910:2", "view-object:911:2", "read:/proc/thread-self/mountinfo", "close:910", "close:911", "close:800", "close:801", "close:803"} {
		t.Run(point, func(t *testing.T) {
			f := newFakeWorkspaceOps()
			f.fail[point] = errors.New("injected workspace failure")
			boot := testPID1ChildBootstrap(f.fakeOps)
			err := runPID1Child(context.Background(), f, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, boot, func(ctx context.Context, h *LockedHelper) error {
				e, view, err := h.PrepareRootWithWorkspace(ctx, boot.Rootfs, -1, nil, strings.Repeat("a", 64))
				if err == nil || !reflect.DeepEqual(e, WorkspaceRootfsEvidence{}) || view != nil || h.rootfsPrepared {
					return fmt.Errorf("failure returned usable ACK: %+v %v", e, err)
				}
				count := len(f.mutations)
				delete(f.fail, point)
				_, _, err = h.PrepareRootWithWorkspace(ctx, boot.Rootfs, -1, nil, strings.Repeat("a", 64))
				if !errors.Is(err, ErrUnsafeIdentity) || len(f.mutations) != count {
					return errors.New("failed preparation allowed repivot")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestWorkspaceRootfsRejectsUnsafeImageTargetOrKernelInventory proves every
// preexisting unsafe object and incomplete or contradictory mount dump fails closed.
func TestWorkspaceRootfsRejectsUnsafeImageTargetOrKernelInventory(t *testing.T) {
	changes := map[string]func(*fakeWorkspaceOps){
		"nonempty":       func(f *fakeWorkspaceOps) { f.directoryErr = errors.New("not empty") },
		"symlink":        func(f *fakeWorkspaceOps) { f.fail["workspace-open-target"] = syscall.ELOOP },
		"unsafe root":    func(f *fakeWorkspaceOps) { v := f.objects[910]; v.Mode = 0040700; f.objects[910] = v },
		"unsafe target":  func(f *fakeWorkspaceOps) { v := f.objects[911]; v.Mode = 0040777; f.objects[911] = v },
		"foreign owner":  func(f *fakeWorkspaceOps) { v := f.objects[911]; v.UID = 65532; f.objects[911] = v },
		"covered target": func(f *fakeWorkspaceOps) { v := f.objects[911]; v.MountID = 31; f.objects[911] = v },
		"mounted target": func(f *fakeWorkspaceOps) {
			f.files["/proc/thread-self/mountinfo"] = []byte(testWorkspaceRootMountInfo + "31 30 8:1 / /workspace rw - ext4 /dev/vda1 rw\n")
		},
		"incomplete": func(f *fakeWorkspaceOps) {
			f.files["/proc/thread-self/mountinfo"] = []byte(strings.TrimSuffix(testWorkspaceRootMountInfo, "\n"))
		},
		"foreign unrelated": func(f *fakeWorkspaceOps) {
			f.files["/proc/thread-self/mountinfo"] = []byte(testWorkspaceRootMountInfo + "malformed\n")
		},
		"shared root": func(f *fakeWorkspaceOps) {
			f.files["/proc/thread-self/mountinfo"] = []byte(strings.Replace(testWorkspaceRootMountInfo, " - overlay", " shared:5 - overlay", 1))
		},
		"namespace drift": func(f *fakeWorkspaceOps) {
			f.afterRead = func(fd, count int) {
				if fd == 910 && count == 2 {
					f.currentNS[NamespaceMount]++
				}
			}
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newFakeWorkspaceOps()
			change(f)
			actual, _, err := runFakeWorkspace(f, false)
			if err == nil || !reflect.DeepEqual(actual, WorkspaceRootfsEvidence{}) {
				t.Fatalf("unsafe workspace accepted: %+v %v", actual, err)
			}
		})
	}
}

// TestWorkspaceRootfsJSONRequiresCompleteFacts rejects missing or null zero
// ownership facts, false unmounted proof, aliases, duplicates and trailing input.
func TestWorkspaceRootfsJSONRequiresCompleteFacts(t *testing.T) {
	e, _, err := runFakeWorkspace(newFakeWorkspaceOps(), false)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(e)
	if err := ValidateWorkspaceRootfsEvidenceJSON(data, e); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(string(data), `"uid":0,`, "", 1), strings.Replace(string(data), `"uid":0`, `"uid":null`, 1), strings.Replace(string(data), `"uid":0`, `"UID":0`, 1), strings.Replace(string(data), `"uid":0`, `"uid":0,"uid":0`, 1), strings.Replace(string(data), `"target_unmounted":true`, `"target_unmounted":false`, 1), string(data) + `{}`, `null`} {
		if err := ValidateWorkspaceRootfsEvidenceJSON([]byte(bad), e); err == nil {
			t.Fatalf("incomplete evidence accepted: %s", bad)
		}
	}
}

// TestExecutorWorkspaceChecksOriginalBeforeMkdir checks a retained root, a
// substituted root or resolver, and drift during final readback. Only a
// complete observation of both originals produces the Workspace ACK.
func TestExecutorWorkspaceChecksOriginalBeforeMkdir(t *testing.T) {
	for _, fault := range []string{"", "replaced-root", "changed-original", "missing-dns", "changed-dns"} {
		t.Run(fault, func(t *testing.T) {
			held, err := os.CreateTemp(t.TempDir(), "held")
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			resolver, err := os.CreateTemp(t.TempDir(), "resolver")
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			dnsFD := int(resolver.Fd())
			fd := int(held.Fd())
			f := newFakeWorkspaceOps()
			f.files["/proc/thread-self/mountinfo"] = append(f.files["/proc/thread-self/mountinfo"], testWorkspaceDNSRow...)
			f.objects[dnsFD] = RootfsViewObjectIdentity{MountID: 90, DeviceMajor: 253, DeviceMinor: 17, Mode: 0o100600, Inode: 99, FilesystemMagic: 0xef53}
			if fault == "missing-dns" {
				resolver = nil
			}
			f.objects[fd] = f.objects[910]
			f.afterRead = func(current, count int) {
				if current == 910 && fault == "replaced-root" || current == fd && count == 2 && fault == "changed-original" || current == dnsFD && count == 2 && fault == "changed-dns" {
					v := f.objects[current]
					v.Inode++
					f.objects[current] = v
				}
			}
			bootstrap := testPID1ChildBootstrap(f.fakeOps)
			var actual WorkspaceRootfsEvidence
			err = runPID1Child(context.Background(), f, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, bootstrap, func(ctx context.Context, h *LockedHelper) error {
				var err error
				actual, err = h.PrepareExecutorWorkspaceTarget(ctx, held, resolver, strings.Repeat("a", 64))
				return err
			})
			mkdir := strings.Contains(strings.Join(f.calls, " "), "workspace-mkdir")
			if fault == "" {
				if err != nil || !mkdir || actual.Target.Inode != 42 || actual.Root != f.objects[fd] || actual.MountInfoSHA256 != fmt.Sprintf("%x", sha256.Sum256(f.files["/proc/thread-self/mountinfo"])) {
					t.Fatal("original Executor target was not read back", actual, err)
				}
			} else if err == nil || actual.Target.Inode != 0 || mkdir != (fault == "changed-original" || fault == "changed-dns") {
				t.Fatal("changed Executor overlay produced evidence or received mkdir", actual, mkdir, err)
			}
		})
	}
}

// TestExecutorWorkspaceInventoryWithOriginalDNS keeps the resolver exception
// bound to one private mount and keeps generic Workspace and attached targets strict.
func TestExecutorWorkspaceInventoryWithOriginalDNS(t *testing.T) {
	root := RootfsViewObjectIdentity{MountID: 30, DeviceMinor: 30}
	dns := RootfsViewObjectIdentity{MountID: 90, DeviceMajor: 253, DeviceMinor: 17, Mode: 0o100600, Inode: 99, FilesystemMagic: 0xef53}
	rule, err := managedDNSRoot(dns)
	if err != nil {
		t.Fatal(err)
	}
	payload := testWorkspaceRootMountInfo + testWorkspaceDNSRow
	if _, err := inspectWorkspaceRootMounts([]byte(payload), root, nil); err == nil {
		t.Fatal("ordinary Workspace accepted an unbound deleted resolver")
	}
	if actual, err := inspectWorkspaceRootMounts([]byte(payload), root, rule); err != nil || actual.MountID != root.MountID {
		t.Fatal("original overlay and managed resolver rejected", actual, err)
	}
	for name, changed := range map[string]string{
		"absent":             testWorkspaceRootMountInfo,
		"different id":       strings.Replace(payload, "90 30", "91 30", 1),
		"different parent":   strings.Replace(payload, "90 30", "90 29", 1),
		"different device":   strings.Replace(payload, "253:17", "253:33", 1),
		"different target":   strings.Replace(payload, "/etc/resolv.conf", "/etc/other", 1),
		"foreign row":        payload + "91 30 253:17 /unrelated//deleted /other ro - ext4 /dev/vdb1 rw\n",
		"duplicate resolver": payload + strings.Replace(testWorkspaceDNSRow, "90 30", "91 30", 1),
		"shared resolver":    strings.Replace(payload, " - ext4", " shared:5 - ext4", 1),
		"lost flags":         strings.Replace(payload, "ro,nosuid,nodev,noexec", "ro,nosuid,nodev", 1),
		"linked resolver":    strings.Replace(payload, "//deleted", "", 1),
		"attached Workspace": payload + "91 30 253:33 /data /workspace rw - ext4 /dev/vdc1 rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := inspectWorkspaceRootMounts([]byte(changed), root, rule); err == nil {
				t.Fatal("changed original inventory accepted")
			}
		})
	}
	bad := strings.Replace(payload, ".mydocker-resolv.conf.mount-source//deleted", strings.Repeat("z", 300)+"//deleted", 1)
	_, err = inspectWorkspaceRootMounts([]byte(bad), root, rule)
	if err == nil || !strings.Contains(err.Error(), `Workspace mount ID "90" root`) || !strings.Contains(err.Error(), `target "/etc/resolv.conf"`) || strings.Contains(err.Error(), strings.Repeat("z", 260)) {
		t.Fatalf("invalid private mount diagnostic: %v", err)
	}

}
