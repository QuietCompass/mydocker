//go:build mydocker_rootful && linux && amd64

package shim

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

const devTreeTestStage = "/run/mydocker-executor/session-dev-test"
const devTreeTestBaseline = "10 1 8:1 / / rw,relatime - ext4 /dev/vda1 rw\n11 10 0:11 / /run rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw\n20 10 0:20 / /dev rw,nosuid,relatime - devtmpfs udev rw,mode=755\n21 20 0:21 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=000\n30 10 0:30 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n31 30 0:31 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"

type fakeNativeDevTree struct {
	fds            map[int]isolation.RootfsViewObjectIdentity
	closed         map[int]int
	calls          []string
	next, failAt   int
	moved          bool
	namespaceInode uint64
	drift          string
}

// newFakeNativeDevTree models the real overmounted-proc baseline without any
// filesystem, namespace or mount operation on the machine running the test.
func newFakeNativeDevTree() *fakeNativeDevTree {
	return &fakeNativeDevTree{fds: map[int]isolation.RootfsViewObjectIdentity{}, closed: map[int]int{}, next: 100, namespaceInode: 1234}
}

// action records operation order and injects a single exact failure boundary.
func (ops *fakeNativeDevTree) action(name string) error {
	ops.calls = append(ops.calls, name)
	if len(ops.calls) == ops.failAt {
		return fmt.Errorf("injected %s", name)
	}
	return nil
}

// objectFor supplies distinct original mount, staging and uncovered identities.
func (ops *fakeNativeDevTree) objectFor(path string) isolation.RootfsViewObjectIdentity {
	value := isolation.RootfsViewObjectIdentity{MountID: 11, DeviceMinor: 11, Inode: 2, Mode: unix.S_IFDIR | 0700, FilesystemMagic: unix.TMPFS_MAGIC}
	switch path {
	case "/dev":
		value = devTreeTestOriginal()
		if ops.moved {
			value.MountID = 10
			value.DeviceMinor = 0
			value.DeviceMajor = 8
			value.Inode = 3
			value.FilesystemMagic = unix.EXT4_SUPER_MAGIC
		}
	case devTreeTestStage + "/original":
		value.Inode = 4
		if ops.moved {
			value = devTreeTestOriginal()
		}
	case "/dev/pts":
		value.MountID = 21
		value.DeviceMinor = 21
		value.Inode = 1
		value.Mode = unix.S_IFDIR | 0755
		value.FilesystemMagic = unix.DEVPTS_SUPER_MAGIC
	case "/dev/pts/ptmx":
		value.MountID = 21
		value.DeviceMinor = 21
		value.Inode = 2
		value.Mode = unix.S_IFCHR | 0666
		value.FilesystemMagic = unix.DEVPTS_SUPER_MAGIC
		value.RDeviceMajor = 5
		value.RDeviceMinor = 2
	}
	return value
}

// devTreeTestOriginal supplies a root-owned devtmpfs mount-root identity.
func devTreeTestOriginal() isolation.RootfsViewObjectIdentity {
	return isolation.RootfsViewObjectIdentity{MountID: 20, DeviceMinor: 20, Inode: 1, Mode: unix.S_IFDIR | 0755, FilesystemMagic: unix.TMPFS_MAGIC}
}

// allocate creates an independently closeable synthetic descriptor.
func (ops *fakeNativeDevTree) allocate(value isolation.RootfsViewObjectIdentity) int {
	ops.next++
	ops.fds[ops.next] = value
	return ops.next
}

// namespace models a typed nsfs open and never silently closes the owned FD.
func (ops *fakeNativeDevTree) namespace() (int, uint64, error) {
	if err := ops.action("namespace"); err != nil {
		return -1, 0, err
	}
	return ops.allocate(isolation.RootfsViewObjectIdentity{Inode: ops.namespaceInode}), ops.namespaceInode, nil
}

// directory rejects injected opens before creating an owned synthetic handle.
func (ops *fakeNativeDevTree) directory(path string) (int, error) {
	if err := ops.action("open:" + path); err != nil {
		return -1, err
	}
	return ops.allocate(ops.objectFor(path)), nil
}

// path reuses the synthetic O_PATH opening semantics without a real device.
func (ops *fakeNativeDevTree) path(path string) (int, error) { return ops.directory(path) }

// object fails reads of consumed descriptors as the kernel would.
func (ops *fakeNativeDevTree) object(fd int) (isolation.RootfsViewObjectIdentity, error) {
	if err := ops.action("object"); err != nil {
		return isolation.RootfsViewObjectIdentity{}, err
	}
	value, ok := ops.fds[fd]
	if !ok || ops.closed[fd] != 0 {
		return value, errors.New("fake descriptor unavailable")
	}
	return value, nil
}

// stage creates the one synthetic exclusive staging name.
func (ops *fakeNativeDevTree) stage() (string, error) { return devTreeTestStage, ops.action("stage") }

// mkdir records creation of the empty original-tree slot.
func (ops *fakeNativeDevTree) mkdir(path string) error { return ops.action("mkdir:" + path) }

// move models the actual one-step move effect only after a successful syscall.
func (ops *fakeNativeDevTree) move(source, target string) error {
	if err := ops.action("move"); err != nil {
		return err
	}
	if !strings.HasPrefix(source, "/proc/thread-self/fd/") || !strings.HasPrefix(target, "/proc/thread-self/fd/") {
		return errors.New("move reopened paths")
	}
	ops.moved = !ops.moved
	return nil
}

// mountinfo supplies independently constructed original or relocated raw rows.
func (ops *fakeNativeDevTree) mountinfo() ([]byte, error) {
	if err := ops.action("mountinfo"); err != nil {
		return nil, err
	}
	raw := devTreeTestBaseline
	if ops.moved {
		raw = strings.Replace(raw, "20 10 0:20 / /dev ", "20 11 0:20 / "+devTreeTestStage+"/original ", 1)
		raw = strings.Replace(raw, "21 20 0:21 / /dev/pts ", "21 20 0:21 / "+devTreeTestStage+"/original/pts ", 1)
	}
	return []byte(raw + ops.drift), nil
}

// remove records only normal empty-directory removal, with no recursive delete.
func (ops *fakeNativeDevTree) remove(path string) error { return ops.action("remove:" + path) }

// close consumes even an erroring synthetic FD and records forbidden retries.
func (ops *fakeNativeDevTree) close(fd int) error {
	err := ops.action("close")
	ops.closed[fd]++
	if ops.closed[fd] != 1 {
		return errors.New("descriptor close retried")
	}
	return err
}

// TestExecutorSessionDevTreeRestoresExactOriginal verifies original FD moves,
// complete raw baseline restoration, ordered directory removal and one Close.
func TestExecutorSessionDevTreeRestoresExactOriginal(t *testing.T) {
	ops := newFakeNativeDevTree()
	tree, err := prepareNativeSessionDevTree(1234, ops)
	if err != nil {
		t.Fatal(err)
	}
	if !tree.record.Moved || tree.record.Original != devTreeTestOriginal() || strings.Contains(tree.record.MovedMountinfo, " /dev ") {
		t.Fatalf("bad relocation: %+v", tree.record)
	}
	if err := tree.restore(); err != nil {
		t.Fatal(err)
	}
	if err := tree.closeHandles(); err != nil {
		t.Fatal(err)
	}
	count := len(ops.calls)
	if err := tree.closeHandles(); err != nil || len(ops.calls) != count {
		t.Fatal("Close was retried", err)
	}
	if !tree.record.Restored || !tree.record.StageRemoved || !tree.record.HandlesClosed || tree.record.OwnedHandles < 5 || tree.record.ClosedHandles != tree.record.OwnedHandles || tree.record.RestoredMountinfo != devTreeTestBaseline || ops.moved {
		t.Fatalf("incomplete restoration: %+v", tree.record)
	}
	for fd := range ops.fds {
		if ops.closed[fd] != 1 {
			t.Fatalf("fd %d close count %d", fd, ops.closed[fd])
		}
	}
}

// TestExecutorSessionDevTreePartialPreparationPreservesUnknown injects every
// syscall boundary, preserves actual move effects and consumes retained FDs.
func TestExecutorSessionDevTreePartialPreparationPreservesUnknown(t *testing.T) {
	baseline := newFakeNativeDevTree()
	_, err := prepareNativeSessionDevTree(1234, baseline)
	if err != nil {
		t.Fatal(err)
	}
	for at := 1; at <= len(baseline.calls); at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			ops := newFakeNativeDevTree()
			ops.failAt = at
			tree, err := prepareNativeSessionDevTree(1234, ops)
			if err == nil || tree == nil || tree.record.Error == "" || tree.record.Restored || tree.record.Moved != ops.moved {
				t.Fatalf("partial setup promoted: %+v %v", tree, err)
			}
			if err := tree.closeHandles(); err != nil && !strings.Contains(err.Error(), "injected close") {
				t.Fatal(err)
			}
			for fd := range ops.fds {
				if ops.closed[fd] != 1 {
					t.Fatalf("partial fd %d close count %d", fd, ops.closed[fd])
				}
			}
		})
	}
}

// TestExecutorSessionDevTreeRestoreFailuresNeverRetry checks every restore
// boundary, including post-move uncertainty and cached Close errors.
func TestExecutorSessionDevTreeRestoreFailuresNeverRetry(t *testing.T) {
	baseline := newFakeNativeDevTree()
	tree, err := prepareNativeSessionDevTree(1234, baseline)
	if err != nil {
		t.Fatal(err)
	}
	start := len(baseline.calls)
	if err := tree.restore(); err != nil {
		t.Fatal(err)
	}
	steps := len(baseline.calls) - start
	for step := 1; step <= steps; step++ {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			ops := newFakeNativeDevTree()
			tree, err := prepareNativeSessionDevTree(1234, ops)
			if err != nil {
				t.Fatal(err)
			}
			ops.failAt = len(ops.calls) + step
			if err := tree.restore(); err == nil || tree.record.StageRemoved {
				t.Fatal("restore failure became complete", err)
			}
			count := len(ops.calls)
			if err := tree.restore(); err == nil || len(ops.calls) != count {
				t.Fatal("ambiguous restore retried", err)
			}
			if err := tree.closeHandles(); err != nil && !strings.Contains(err.Error(), "injected close") {
				t.Fatal(err)
			}
		})
	}
	ops := newFakeNativeDevTree()
	tree, err = prepareNativeSessionDevTree(1234, ops)
	if err != nil {
		t.Fatal(err)
	}
	ops.failAt = len(ops.calls) + 1
	if err := tree.closeHandles(); err == nil || tree.record.HandlesClosed || tree.record.ClosedHandles != tree.record.OwnedHandles-1 {
		t.Fatal("Close failure hidden", err)
	}
	count := len(ops.calls)
	if err := tree.closeHandles(); err == nil || len(ops.calls) != count {
		t.Fatal("failed Close retried", err)
	}
}

// TestExecutorSessionDevTreeRejectsDrift requires exact namespace, held mount
// and full-tree inventory before a move, including unrelated and hidden rows.
func TestExecutorSessionDevTreeRejectsDrift(t *testing.T) {
	for name, change := range map[string]func(*nativeSessionDevTree, *fakeNativeDevTree){
		"namespace": func(_ *nativeSessionDevTree, ops *fakeNativeDevTree) { ops.namespaceInode++ },
		"held original": func(tree *nativeSessionDevTree, ops *fakeNativeDevTree) {
			value := ops.fds[tree.original]
			value.Inode++
			ops.fds[tree.original] = value
		},
		"unrelated extra mount": func(_ *nativeSessionDevTree, ops *fakeNativeDevTree) {
			ops.drift = "99 10 0:99 / /foreign rw - tmpfs tmpfs rw\n"
		},
		"replacement bare dev": func(tree *nativeSessionDevTree, ops *fakeNativeDevTree) { tree.bareObject.Inode++ },
	} {
		t.Run(name, func(t *testing.T) {
			ops := newFakeNativeDevTree()
			tree, err := prepareNativeSessionDevTree(1234, ops)
			if err != nil {
				t.Fatal(err)
			}
			change(tree, ops)
			if err := tree.restore(); err == nil || !ops.moved || tree.record.Restored {
				t.Fatal("foreign restoration allowed", err)
			}
			_ = tree.closeHandles()
		})
	}
	for name, raw := range map[string]string{
		"truncated":           strings.TrimSuffix(devTreeTestBaseline, "\n"),
		"duplicate mount":     devTreeTestBaseline + "20 10 0:99 / /other rw - tmpfs tmpfs rw\n",
		"hidden dev":          devTreeTestBaseline + "22 10 0:22 / /dev rw - tmpfs tmpfs rw\n",
		"outside subtree":     strings.Replace(devTreeTestBaseline, "/dev/pts ", "/elsewhere ", 1),
		"propagated old tree": strings.Replace(devTreeTestBaseline, " - devtmpfs", " shared:1 - devtmpfs", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := nativeDevTreeProjection(raw, devTreeTestOriginal(), devTreeTestStage+"/original", 11); err == nil {
				t.Fatal("unsafe baseline accepted")
			}
		})
	}
}

// TestExecutorSessionDevTreeCapturesBeforeStrictObservation retains real
// prefixes and objects despite read or Close errors, without success promotion.
func TestExecutorSessionDevTreeCapturesBeforeStrictObservation(t *testing.T) {
	ops := newFakeNativeDevTree()
	record := NativeSessionDevptsRecord{}
	if err := captureNativeSessionDevpts(&nativeSessionDevTree{ops: ops}, &record); err != nil {
		t.Fatal(err)
	}
	if record.PreparedMountinfo != devTreeTestBaseline || len(record.ObservedObjects) != 3 || record.Prepared != nil {
		t.Fatalf("diagnostic became authority: %+v", record)
	}
	for at := 1; at <= len(ops.calls); at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			failed := newFakeNativeDevTree()
			failed.failAt = at
			actual := NativeSessionDevptsRecord{}
			if err := captureNativeSessionDevpts(&nativeSessionDevTree{ops: failed}, &actual); err == nil || actual.Prepared != nil {
				t.Fatal("failed diagnostic became success", err)
			}
			if at > 1 && actual.PreparedMountinfo != devTreeTestBaseline {
				t.Fatal("available raw prefix lost")
			}
			for fd := range failed.fds {
				if failed.closed[fd] != 1 {
					t.Fatal("diagnostic descriptor not consumed once")
				}
			}
		})
	}
	if !reflect.DeepEqual(record.ObservedObjects["/dev"], devTreeTestOriginal()) {
		t.Fatal("original object altered")
	}
}
