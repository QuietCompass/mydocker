package isolation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/rootfsview"
)

const testViewMountInfo = "20 1 0:20 / /dev rw,nosuid,noexec,relatime - tmpfs tmpfs rw,size=4096k,nr_inodes=1024,mode=755\n" +
	"21 20 0:21 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,mode=600,ptmxmode=666,max=32\n"

// fakeViewOps models covered and newly mounted descriptors separately, so a
// pre-mount FD cannot accidentally satisfy the successful readback contract.
type fakeViewOps struct {
	*fakeOps
	objects      map[int]RootfsViewObjectIdentity
	ptsOpens     int
	objectReads  map[int]int
	afterRead    func(int, int)
	linkOverride string
}

// newFakeViewOps supplies a fresh private tmpfs, its covered child, and one
// independent devpts mount without performing any filesystem or namespace work.
func newFakeViewOps() *fakeViewOps {
	ops := &fakeViewOps{fakeOps: newFakeOps(), objects: make(map[int]RootfsViewObjectIdentity), objectReads: make(map[int]int)}
	ops.pid = 1
	ops.objects[900] = RootfsViewObjectIdentity{MountID: 20, DeviceMinor: 20, Inode: 1, Mode: 0040755, FilesystemMagic: tmpfsFilesystemMagic}
	ops.objects[901] = RootfsViewObjectIdentity{MountID: 20, DeviceMinor: 20, Inode: 8, Mode: 0040755, FilesystemMagic: tmpfsFilesystemMagic}
	ops.objects[902] = RootfsViewObjectIdentity{MountID: 21, DeviceMinor: 21, Inode: 1, Mode: 0040755, FilesystemMagic: devptsFilesystemMagic}
	ops.objects[903] = RootfsViewObjectIdentity{MountID: 21, DeviceMinor: 21, Inode: 2, Mode: 0020666, RDeviceMajor: 5, RDeviceMinor: 2, FilesystemMagic: devptsFilesystemMagic}
	ops.files["/proc/thread-self/mountinfo"] = []byte(testViewMountInfo)
	return ops
}

// OpenDirectoryNoSymlink returns the independent fresh /dev handle while
// preserving the existing fake rootfs descriptor resolution behavior.
func (ops *fakeViewOps) OpenDirectoryNoSymlink(path string) (int, error) {
	if path != "/dev" {
		return ops.fakeOps.OpenDirectoryNoSymlink(path)
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	ops.record("view-open:/dev", false)
	return 900, ops.failure("view-open:/dev")
}

// OpenDirectoryAt distinguishes the covered mountpoint from a reopened devpts
// root and never substitutes one descriptor for the other.
func (ops *fakeViewOps) OpenDirectoryAt(fd int, relative string) (int, error) {
	if fd != 900 || relative != "pts" {
		return ops.fakeOps.OpenDirectoryAt(fd, relative)
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	ops.ptsOpens++
	name := fmt.Sprintf("view-open:pts:%d", ops.ptsOpens)
	ops.record(name, false)
	if err := ops.failure(name); err != nil {
		return -1, err
	}
	if ops.ptsOpens == 1 {
		return 901, nil
	}
	return 902, nil
}

// OpenFileAt returns a synthetic O_PATH ptmx descriptor without allocating a PTY.
func (ops *fakeViewOps) OpenFileAt(fd int, relative string) (int, error) {
	if fd != 902 || relative != "ptmx" {
		return ops.fakeOps.OpenFileAt(fd, relative)
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	ops.record("view-open:ptmx", false)
	return 903, ops.failure("view-open:ptmx")
}

// symlinkAt records a fixed link mutation and allows a planted replacement to
// be modeled independently from the requested target for readback tests.
func (ops *fakeViewOps) symlinkAt(target string, fd int, name string) error {
	ops.mu.Lock()
	defer ops.mu.Unlock()
	ops.record(fmt.Sprintf("view-symlink:%d:%s:%s", fd, name, target), true)
	if err := ops.failure("view-symlink"); err != nil {
		return err
	}
	if ops.linkOverride != "" {
		target = ops.linkOverride
	}
	ops.links[fmt.Sprintf("/proc/self/fd/%d/%s", fd, name)] = target
	return nil
}

// readViewObject supplies descriptor-derived facts and deterministic changes
// or errors at a particular observation boundary.
func (ops *fakeViewOps) readViewObject(fd int) (RootfsViewObjectIdentity, error) {
	ops.mu.Lock()
	defer ops.mu.Unlock()
	ops.objectReads[fd]++
	name := fmt.Sprintf("view-object:%d:%d", fd, ops.objectReads[fd])
	ops.record(name, false)
	if err := ops.failure(name); err != nil {
		return RootfsViewObjectIdentity{}, err
	}
	if ops.afterRead != nil {
		ops.afterRead(fd, ops.objectReads[fd])
	}
	object, exists := ops.objects[fd]
	if !exists {
		return RootfsViewObjectIdentity{}, errors.New("missing fake view descriptor")
	}
	return object, nil
}

// runFakeView prepares the complete rootfs as a synthetic verified PID 1 and
// reports only the evidence returned by the public fixed-view entry point.
func runFakeView(ops *fakeViewOps) (RootfsViewEvidence, error) {
	plan, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	bootstrap := testPID1ChildBootstrap(ops.fakeOps)
	var evidence RootfsViewEvidence
	err = runPID1Child(context.Background(), ops, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, bootstrap, func(ctx context.Context, helper *LockedHelper) error {
		var prepareErr error
		evidence, prepareErr = helper.PrepareRootWithView(ctx, bootstrap.Rootfs, -1, plan)
		return prepareErr
	})
	return evidence, err
}

// TestPrepareRootWithViewVerifiesFreshDescriptorInventory proves a separate
// fixed devpts mount is created after /dev and bound into immutable evidence.
func TestPrepareRootWithViewVerifiesFreshDescriptorInventory(t *testing.T) {
	ops := newFakeViewOps()
	evidence, err := runFakeView(ops)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err := evidence.ValidateFor(plan, ops.currentNS[NamespaceMount]); err != nil {
		t.Fatal(err)
	}
	if evidence.Devpts == ops.objects[901] || ops.ptsOpens != 2 {
		t.Fatalf("covered descriptor used as mounted evidence: %+v", evidence)
	}
	wantMount := fmt.Sprintf("mount:devpts:/proc/self/fd/901:devpts:%d:mode=600,ptmxmode=666,max=32", privateDevptsMountFlags())
	calls := strings.Join(ops.calls, "\n")
	if !strings.Contains(calls, wantMount) || strings.Index(calls, wantMount) < strings.Index(calls, "mount:tmpfs:/dev") ||
		strings.Index(calls, "view-open:pts:2") < strings.Index(calls, wantMount) {
		t.Fatalf("wrong devpts sequence:\n%s", calls)
	}
	for _, fd := range []int{900, 901, 902, 903} {
		if !strings.Contains(calls, fmt.Sprintf("close:%d", fd)) {
			t.Fatalf("view descriptor %d was not closed", fd)
		}
	}
	digest, err := evidence.EvidenceDigest()
	if err != nil || len(digest) != 64 {
		t.Fatalf("evidence digest %q: %v", digest, err)
	}
	clone := evidence.Clone()
	clone.Mount.MountOptions[0] = "nodev"
	if reflect.DeepEqual(clone, evidence) || evidence.Mount.MountOptions[0] != "noexec" {
		t.Fatal("evidence Clone aliases option storage")
	}
}

// TestPrepareRootWithViewFailuresSealWrapper covers every new mutation and
// descriptor/readback/close failure; none may return an ACK or permit a pivot retry.
func TestPrepareRootWithViewFailuresSealWrapper(t *testing.T) {
	for _, failure := range []string{"view-open:/dev", "view-object:900:1", "mkdir:/proc/self/fd/900/pts", "chmod:/proc/self/fd/900/pts",
		"view-open:pts:1", "view-object:901:1", "mount:/proc/self/fd/901", "view-symlink", "view-open:pts:2", "view-open:ptmx",
		"view-object:902:1", "view-object:903:1", "readlink:/proc/self/fd/900/ptmx", "read:/proc/thread-self/mountinfo",
		"view-object:900:2", "close:900", "close:901", "close:902", "close:903"} {
		t.Run(failure, func(t *testing.T) {
			ops := newFakeViewOps()
			fault := errors.New("injected view failure")
			ops.fail[failure] = fault
			plan, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
			bootstrap := testPID1ChildBootstrap(ops.fakeOps)
			err := runPID1Child(context.Background(), ops, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, bootstrap, func(ctx context.Context, helper *LockedHelper) error {
				evidence, err := helper.PrepareRootWithView(ctx, bootstrap.Rootfs, -1, plan)
				if err == nil || !reflect.DeepEqual(evidence, RootfsViewEvidence{}) || helper.rootfsPrepared {
					return fmt.Errorf("view failure produced success: %+v, %v", evidence, err)
				}
				mutations := len(ops.mutations)
				delete(ops.fail, failure)
				_, replayErr := helper.PrepareRootWithView(ctx, bootstrap.Rootfs, -1, plan)
				if !errors.Is(replayErr, ErrUnsafeIdentity) || len(ops.mutations) != mutations {
					return fmt.Errorf("view failure permitted replay: %v", replayErr)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestPrepareRootWithViewRejectsForeignReadback proves descriptor, namespace,
// link and mount substitutions cannot be converted into owned success evidence.
func TestPrepareRootWithViewRejectsForeignReadback(t *testing.T) {
	cases := map[string]func(*fakeViewOps){
		"wrong filesystem": func(ops *fakeViewOps) {
			object := ops.objects[902]
			object.FilesystemMagic = tmpfsFilesystemMagic
			ops.objects[902] = object
		},
		"covered mount":    func(ops *fakeViewOps) { ops.objects[902] = ops.objects[901] },
		"wrong ptmx mode":  func(ops *fakeViewOps) { object := ops.objects[903]; object.Mode = 0020600; ops.objects[903] = object },
		"wrong ptmx rdev":  func(ops *fakeViewOps) { object := ops.objects[903]; object.RDeviceMinor = 0; ops.objects[903] = object },
		"wrong ptmx owner": func(ops *fakeViewOps) { object := ops.objects[903]; object.UID = 65532; ops.objects[903] = object },
		"wrong link":       func(ops *fakeViewOps) { ops.linkOverride = "/host/pts/ptmx" },
		"namespace drift": func(ops *fakeViewOps) {
			ops.afterRead = func(fd, count int) {
				if fd == 900 && count == 2 {
					ops.currentNS[NamespaceMount]++
				}
			}
		},
		"device drift": func(ops *fakeViewOps) {
			ops.afterRead = func(fd, count int) {
				if fd == 900 && count == 2 {
					object := ops.objects[fd]
					object.Inode++
					ops.objects[fd] = object
				}
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			ops := newFakeViewOps()
			change(ops)
			evidence, err := runFakeView(ops)
			if err == nil || !reflect.DeepEqual(evidence, RootfsViewEvidence{}) {
				t.Fatalf("foreign readback accepted: %+v, %v", evidence, err)
			}
		})
	}
}

// TestPrivateDevptsMountInfoRejectsIncompleteAndForeignShapes exercises real
// kernel text framing, numeric permission canonicalization and strict identities.
func TestPrivateDevptsMountInfoRejectsIncompleteAndForeignShapes(t *testing.T) {
	ops := newFakeViewOps()
	plan, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	for _, valid := range []string{testViewMountInfo, strings.ReplaceAll(strings.ReplaceAll(testViewMountInfo, "mode=600", "mode=0600"), "ptmxmode=666", "ptmxmode=0666")} {
		mount, err := inspectPrivateDevptsMounts([]byte(valid), ops.objects[900], ops.objects[902], plan)
		if err != nil || !reflect.DeepEqual(mount.SuperOptions, []string{"max=32", "mode=600", "ptmxmode=666", "rw"}) {
			t.Fatalf("kernel option spelling rejected: %+v, %v", mount, err)
		}
	}
	cases := map[string]string{
		"incomplete":          strings.TrimSuffix(testViewMountInfo, "\n"),
		"missing dev":         strings.SplitAfter(testViewMountInfo, "\n")[1],
		"duplicate mount":     testViewMountInfo + strings.SplitAfter(testViewMountInfo, "\n")[1],
		"wrong parent":        strings.Replace(testViewMountInfo, "21 20 0:21", "21 1 0:21", 1),
		"wrong device":        strings.Replace(testViewMountInfo, "21 20 0:21", "21 20 0:22", 1),
		"propagation":         strings.Replace(testViewMountInfo, " - devpts", " shared:2 - devpts", 1),
		"foreign submount":    testViewMountInfo + "22 21 0:22 / /dev/pts/ptmx rw - tmpfs tmpfs rw\n",
		"ptmx bind":           testViewMountInfo + "22 20 0:22 / /dev/ptmx rw - tmpfs tmpfs rw\n",
		"unknown option":      strings.Replace(testViewMountInfo, "max=32", "max=32,gid=5", 1),
		"duplicate option":    strings.Replace(testViewMountInfo, "max=32", "max=32,max=33", 1),
		"bad octal":           strings.Replace(testViewMountInfo, "mode=600", "mode=688", 1),
		"signed mode":         strings.Replace(testViewMountInfo, "mode=600", "mode=+600", 1),
		"leading count zero":  strings.Replace(testViewMountInfo, "max=32", "max=032", 1),
		"malformed unrelated": testViewMountInfo + "invalid unrelated mount\n",
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if mount, err := inspectPrivateDevptsMounts([]byte(payload), ops.objects[900], ops.objects[902], plan); err == nil {
				t.Fatalf("unsafe mountinfo accepted: %+v", mount)
			}
		})
	}
}

// TestRootfsViewEvidenceRejectsPolicyAndIdentitySubstitution validates retained
// evidence independently from the mutator, including policy-effective fields.
func TestRootfsViewEvidenceRejectsPolicyAndIdentitySubstitution(t *testing.T) {
	evidence, err := runFakeView(newFakeViewOps())
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	for name, change := range map[string]func(*RootfsViewEvidence){
		"plan":         func(value *RootfsViewEvidence) { value.PlanSHA256 = strings.Repeat("0", 64) },
		"namespace":    func(value *RootfsViewEvidence) { value.MountNamespaceInode++ },
		"mount source": func(value *RootfsViewEvidence) { value.Mount.Source = "foreign" },
		"nodev":        func(value *RootfsViewEvidence) { value.Mount.MountOptions = append(value.Mount.MountOptions, "nodev") },
		"rw changed":   func(value *RootfsViewEvidence) { value.Mount.MountOptions[3] = "ro" },
		"quota":        func(value *RootfsViewEvidence) { value.Mount.SuperOptions[0] = "max=33" },
		"slave mode":   func(value *RootfsViewEvidence) { value.Mount.SuperOptions[1] = "mode=666" },
		"ptmx mode":    func(value *RootfsViewEvidence) { value.Mount.SuperOptions[2] = "ptmxmode=600" },
	} {
		t.Run(name, func(t *testing.T) {
			other := evidence.Clone()
			change(&other)
			if err := other.ValidateFor(plan, evidence.MountNamespaceInode); err == nil {
				t.Fatal("substituted evidence accepted")
			}
		})
	}
}

// TestPrepareRootWithViewGuardsBeforeMutation verifies the new public entry
// cannot bypass input, PID1, namespace, context or dedicated-thread authority.
func TestPrepareRootWithViewGuardsBeforeMutation(t *testing.T) {
	for _, scenario := range []string{"invalid plan", "invalid DNS", "not PID1", "missing mount", "changed mount", "wrong thread", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			ops := newFakeViewOps()
			plan, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
			bootstrap := testPID1ChildBootstrap(ops.fakeOps)
			err := runPID1Child(context.Background(), ops, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, bootstrap, func(ctx context.Context, helper *LockedHelper) error {
				dnsFD := -1
				switch scenario {
				case "invalid plan":
					plan.PTYLimit++
				case "invalid DNS":
					dnsFD = -2
				case "not PID1":
					helper.pid1Child = false
				case "missing mount":
					delete(helper.created, NamespaceMount)
				case "changed mount":
					helper.created[NamespaceMount]++
				case "wrong thread":
					ops.tid++
				case "cancelled":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				}
				evidence, err := helper.PrepareRootWithView(ctx, bootstrap.Rootfs, dnsFD, plan)
				if err == nil || !reflect.DeepEqual(evidence, RootfsViewEvidence{}) || len(ops.mutations) != 0 {
					return fmt.Errorf("invalid view entry had effects: %+v, %v, %v", evidence, err, ops.mutations)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestPrepareRootWithViewCancellationStopsNewEffects verifies cancellation
// during descriptor observation cannot proceed to the next devpts mutation.
func TestPrepareRootWithViewCancellationStopsNewEffects(t *testing.T) {
	for _, boundary := range []struct{ fd, count int }{{900, 1}, {901, 1}, {900, 2}} {
		t.Run(fmt.Sprintf("fd%d-read%d", boundary.fd, boundary.count), func(t *testing.T) {
			ops := newFakeViewOps()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ops.afterRead = func(fd, count int) {
				if fd == boundary.fd && count == boundary.count {
					cancel()
				}
			}
			plan, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
			bootstrap := testPID1ChildBootstrap(ops.fakeOps)
			err := runPID1Child(ctx, ops, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, bootstrap, func(ctx context.Context, helper *LockedHelper) error {
				evidence, err := helper.PrepareRootWithView(ctx, bootstrap.Rootfs, -1, plan)
				if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(evidence, RootfsViewEvidence{}) || helper.rootfsPrepared {
					return fmt.Errorf("cancelled view succeeded: %+v, %v", evidence, err)
				}
				if boundary.fd == 900 && boundary.count == 1 && containsCall(ops.mutations, "mkdir:/proc/self/fd/900/pts") {
					return errors.New("cancelled observation created a devpts target")
				}
				if boundary.fd == 901 && containsCall(ops.mutations, "mount:devpts:") {
					return errors.New("cancelled observation mounted devpts")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestPrepareRootWithViewKeepsDNSAndLegacyBehavior proves the opt-in path
// retains descriptor-backed DNS while a legacy entry never consumes view Ops.
func TestPrepareRootWithViewKeepsDNSAndLegacyBehavior(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("view=%t", explicit), func(t *testing.T) {
			ops := newFakeViewOps()
			const dnsFD = 950
			ops.fdStats[dnsFD] = FileInfo{Mode: 0100000, Dev: 1, Ino: 12}
			bootstrap := testPID1ChildBootstrap(ops.fakeOps)
			plan, _ := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
			err := runPID1Child(context.Background(), ops, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, bootstrap, func(ctx context.Context, helper *LockedHelper) error {
				if explicit {
					_, err := helper.PrepareRootWithView(ctx, bootstrap.Rootfs, dnsFD, plan)
					return err
				}
				return helper.PrepareRootWithDNS(ctx, bootstrap.Rootfs, dnsFD)
			})
			if err != nil {
				t.Fatal(err)
			}
			calls := strings.Join(ops.calls, "\n")
			if !strings.Contains(calls, "mount:/proc/self/fd/950:") || strings.Contains(calls, "view-open:/dev") != explicit ||
				strings.Contains(calls, "close:950") {
				t.Fatalf("view changed DNS descriptor ownership or legacy effects:\n%s", calls)
			}
		})
	}
}

// TestRootfsViewEvidenceJSONRequiresExplicitZeroFacts prevents retained ACKs
// from supplying omitted owner/device fields through Go's zero-value decoding.
func TestRootfsViewEvidenceJSONRequiresExplicitZeroFacts(t *testing.T) {
	evidence, err := runFakeView(newFakeViewOps())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateRootfsViewEvidenceJSON(payload, evidence); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string]string{
		"missing zero owner": strings.Replace(string(payload), `"uid":0,`, "", 1),
		"null zero owner":    strings.Replace(string(payload), `"uid":0`, `"uid":null`, 1),
		"aliased owner":      strings.Replace(string(payload), `"uid":0`, `"UID":0`, 1),
		"duplicate owner":    strings.Replace(string(payload), `"uid":0`, `"uid":0,"uid":0`, 1),
		"unknown field":      strings.Replace(string(payload), `"uid":0`, `"uid":0,"unknown":false`, 1),
		"trailing document":  string(payload) + `{}`,
		"null document":      "null",
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateRootfsViewEvidenceJSON([]byte(invalid), evidence); err == nil {
				t.Fatal("incomplete or ambiguous inventory accepted")
			}
		})
	}
}
