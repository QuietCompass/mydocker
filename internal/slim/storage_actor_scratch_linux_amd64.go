//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const storageActorScratchAnchor = "/tmp"
const storageActorViewParent = "/tmp/mydocker-executor"
const storageActorRootfsTarget = "/tmp/mydocker-executor/rootfs"
const storageActorScratchBytes uint64 = 4 << 20
const storageActorScratchInodes uint64 = 64

// storageActorScratch records the bootstrap-only metadata tmpfs and its fresh
// private rootfs target. Its 4 MiB/64-inode limits are not workload quota or
// performance measurements. The actor must join this record to its original pin.
type storageActorScratch struct {
	MountAttempted       bool             `json:"mount_attempted"`
	ParentMkdirAttempted bool             `json:"parent_mkdir_attempted"`
	TargetMkdirAttempted bool             `json:"target_mkdir_attempted"`
	Before               quotaPinIdentity `json:"anchor_before"`
	Anchor               quotaPinIdentity `json:"anchor"`
	Parent               quotaPinIdentity `json:"managed_parent"`
	Target               quotaPinIdentity `json:"rootfs_target"`
	BeforeMountInfo      string           `json:"mountinfo_before"`
	MountInfo            string           `json:"mountinfo"`
	CapacityBytes        uint64           `json:"capacity_bytes"`
	CapacityInodes       uint64           `json:"capacity_inodes"`
}

// storageActorScratchOps keeps the exact native effect path injectable for
// ordinary fault tests; API callers cannot supply a mount function or pathname.
type storageActorScratchOps struct {
	namespaces func() (map[string]uint64, error)
	mounts     func() ([]byte, error)
	open       func(string) (*os.File, error)
	identity   func(*os.File) (quotaPinIdentity, error)
	mount      func(*os.File) error
	unmount    func() error
	mkdir      func(*os.File, string) error
	child      func(*os.File, string) (*os.File, error)
	capacity   func(*os.File) (uint64, uint64, error)
	close      func(*os.File) error
}

// systemStorageActorScratch binds only the fixed existing /tmp anchor. Every
// mkdir occurs after the new namespace's tmpfs was positively read back.
func systemStorageActorScratch() storageActorScratchOps {
	return storageActorScratchOps{
		namespaces: storageActorNamespaceIDs,
		mounts:     func() ([]byte, error) { return readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20) },
		open: func(path string) (*os.File, error) {
			fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "actor-scratch-anchor"), nil
		},
		identity: readQuotaPinIdentity,
		mount: func(anchor *os.File) error {
			return unix.Mount("tmpfs", fmt.Sprintf("/proc/thread-self/fd/%d", anchor.Fd()), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=0700,size=4194304,nr_inodes=64")
		},
		unmount: func() error { return unix.Unmount(storageActorScratchAnchor, 0) },
		mkdir:   func(parent *os.File, name string) error { return unix.Mkdirat(int(parent.Fd()), name, 0700) },
		child: func(parent *os.File, name string) (*os.File, error) {
			fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "actor-scratch-child"), nil
		},
		capacity: func(file *os.File) (uint64, uint64, error) {
			var stat unix.Statfs_t
			if err := unix.Fstatfs(int(file.Fd()), &stat); err != nil {
				return 0, 0, err
			}
			if stat.Type != unix.TMPFS_MAGIC || stat.Bsize <= 0 || stat.Blocks > storageActorScratchBytes/uint64(stat.Bsize) {
				return 0, 0, errors.New("actor scratch tmpfs capacity invalid")
			}
			return stat.Blocks * uint64(stat.Bsize), stat.Files, nil
		},
		close: func(file *os.File) error { return file.Close() },
	}
}

// prepareStorageActorScratch requires the actual new private mount namespace,
// overlays the existing anchor, then creates only namespace-private metadata.
// Failure preserves the actual mount frontier; no blind unmount or host mkdir
// occurs. Every temporary original must close before any successful ACK.
func prepareStorageActorScratch(ctx context.Context, parentMount uint64, ops storageActorScratchOps) (result storageActorScratch, resultErr error) {
	if ctx == nil || ctx.Err() != nil || parentMount == 0 || ops.namespaces == nil || ops.mounts == nil || ops.open == nil || ops.identity == nil || ops.mount == nil || ops.mkdir == nil || ops.child == nil || ops.capacity == nil || ops.close == nil {
		return result, errors.New("actor scratch operations incomplete")
	}
	current, err := ops.namespaces()
	if err != nil || current["mnt"] == 0 || current["mnt"] == parentMount {
		return result, errors.Join(errors.New("actor scratch requires original new mount namespace"), err)
	}
	raw, err := ops.mounts()
	if err != nil {
		return result, err
	}
	if err := verifyQuotaPinPrivate(raw); err != nil {
		return result, err
	}
	beforeRows, err := parseQuotaPinMounts(raw)
	if err != nil {
		return result, err
	}
	for _, row := range beforeRows {
		if row.Target == storageActorScratchAnchor || strings.HasPrefix(row.Target, storageActorScratchAnchor+"/") {
			return result, errors.New("actor scratch anchor already has a mount")
		}
	}
	result.BeforeMountInfo = string(raw)
	var files []*os.File
	defer func() {
		for index := len(files) - 1; index >= 0; index-- {
			resultErr = errors.Join(resultErr, ops.close(files[index]))
		}
	}()
	before, err := ops.open(storageActorScratchAnchor)
	if err != nil {
		return result, err
	}
	files = append(files, before)
	result.Before, err = ops.identity(before)
	if err != nil {
		return result, err
	}
	if result.Before.Mode&unix.S_IFMT != unix.S_IFDIR || result.Before.UID != 0 || result.Before.GID != 0 {
		return result, errors.New("actor scratch anchor is not an original root directory")
	}
	result.MountAttempted = true
	if err := ops.mount(before); err != nil {
		return result, err
	}
	anchor, err := ops.open(storageActorScratchAnchor)
	if err != nil {
		return result, err
	}
	files = append(files, anchor)
	result.Anchor, err = ops.identity(anchor)
	if err != nil {
		return result, err
	}
	result.CapacityBytes, result.CapacityInodes, err = ops.capacity(anchor)
	if err != nil {
		return result, err
	}
	raw, err = ops.mounts()
	if err != nil {
		return result, err
	}
	result.MountInfo = string(raw)
	if err := validateStorageActorScratchMount(result); err != nil {
		return result, err
	}
	result.ParentMkdirAttempted = true
	if err := ops.mkdir(anchor, "mydocker-executor"); err != nil {
		return result, err
	}
	parent, err := ops.child(anchor, "mydocker-executor")
	if err != nil {
		return result, err
	}
	files = append(files, parent)
	result.Parent, err = ops.identity(parent)
	if err != nil {
		return result, err
	}
	result.TargetMkdirAttempted = true
	if err := ops.mkdir(parent, "rootfs"); err != nil {
		return result, err
	}
	target, err := ops.child(parent, "rootfs")
	if err != nil {
		return result, err
	}
	files = append(files, target)
	result.Target, err = ops.identity(target)
	if err != nil {
		return result, err
	}
	if err := validateStorageActorScratch(result); err != nil {
		return result, err
	}
	after, err := ops.namespaces()
	if err != nil || after["mnt"] != current["mnt"] {
		return result, errors.Join(errors.New("actor scratch changed mount namespace"), err)
	}
	raw, err = ops.mounts()
	if err != nil || string(raw) != result.MountInfo {
		return result, errors.Join(errors.New("actor scratch mount inventory changed"), err)
	}
	for index, file := range []*os.File{before, anchor, parent, target} {
		actual, err := ops.identity(file)
		want := []quotaPinIdentity{result.Before, result.Anchor, result.Parent, result.Target}[index]
		if err != nil || actual != want {
			return result, errors.Join(errors.New("actor scratch original changed"), err)
		}
	}
	return result, ctx.Err()
}

// validateStorageActorScratchMount gates all directory effects on a fresh,
// private, correctly limited tmpfs observed at the fixed original anchor.
func validateStorageActorScratchMount(value storageActorScratch) error {
	beforeRows, err := parseQuotaPinMounts([]byte(value.BeforeMountInfo))
	if err != nil {
		return err
	}
	for _, row := range beforeRows {
		if len(row.Optional) != 0 || row.Target == storageActorScratchAnchor || strings.HasPrefix(row.Target, storageActorScratchAnchor+"/") {
			return errors.New("actor scratch original inventory was not an unmounted private anchor")
		}
	}
	id := value.Anchor
	if value.Before.Device == 0 || value.Before.Inode == 0 || value.Before.MountID == 0 || value.Before.UniqueMountID == 0 || id.Device == 0 || id.Inode == 0 || id.MountID == 0 || id.UniqueMountID == 0 || id.Device == value.Before.Device || id.MountID == value.Before.MountID || id.UniqueMountID == value.Before.UniqueMountID || id.Mode != unix.S_IFDIR|0700 || id.UID != 0 || id.GID != 0 || id.Magic != unix.TMPFS_MAGIC || value.CapacityBytes != storageActorScratchBytes || value.CapacityInodes != storageActorScratchInodes {
		return errors.New("actor scratch tmpfs identity or limits differ")
	}
	rows, err := parseQuotaPinMounts([]byte(value.MountInfo))
	if err != nil {
		return err
	}
	count := 0
	for _, row := range rows {
		if len(row.Optional) != 0 {
			return errors.New("actor scratch inventory is not private")
		}
		if strings.HasPrefix(row.Target, storageActorScratchAnchor+"/") {
			return errors.New("actor scratch inherited an unexpected nested mount")
		}
		if row.Target == storageActorScratchAnchor {
			count++
			if row.ID != id.MountID || row.Device != id.Device || row.Filesystem != "tmpfs" || row.Root != "/" {
				return errors.New("actor scratch mount row differs")
			}
			for _, option := range []string{"rw", "nosuid", "nodev", "noexec"} {
				if !quotaPinOption(row.Options, option) {
					return errors.New("actor scratch mandatory mount flag missing")
				}
			}
		}
	}
	if count != 1 {
		return errors.New("actor scratch mount absent or duplicated")
	}
	var unchanged []string
	for _, line := range strings.Split(strings.TrimSuffix(value.MountInfo, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return errors.New("actor scratch mount row incomplete")
		}
		if fields[4] != storageActorScratchAnchor {
			unchanged = append(unchanged, line)
		}
	}
	if strings.Join(unchanged, "\n") != strings.TrimSuffix(value.BeforeMountInfo, "\n") {
		return errors.New("actor scratch changed an unrelated complete mount row")
	}
	return nil
}

// removeStorageActorScratch consumes only a fully observed, still empty-of-
// mounts newborn scratch. Every verifying temporary FD closes before one normal
// unmount; a late error never retries the effect or reports successful removal.
// This is a PID1 pre-finalization primitive, not a workload reference proof.
func removeStorageActorScratch(ctx context.Context, namespace uint64, value storageActorScratch, ops storageActorScratchOps) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || namespace == 0 || ops.namespaces == nil || ops.mounts == nil || ops.open == nil || ops.child == nil || ops.identity == nil || ops.close == nil || ops.unmount == nil {
		return errors.New("actor scratch removal operations incomplete")
	}
	if err := validateStorageActorScratch(value); err != nil {
		return err
	}
	current, err := ops.namespaces()
	if err != nil || current["mnt"] != namespace {
		return errors.Join(errors.New("actor scratch removal namespace differs"), err)
	}
	raw, err := ops.mounts()
	if err != nil || string(raw) != value.MountInfo {
		return errors.Join(errors.New("actor scratch removal inventory differs"), err)
	}
	var files []*os.File
	closeFiles := func() error {
		var all error
		for len(files) > 0 {
			last := len(files) - 1
			file := files[last]
			files = files[:last]
			all = errors.Join(all, ops.close(file))
		}
		return all
	}
	defer func() { resultErr = errors.Join(resultErr, closeFiles()) }()
	anchor, err := ops.open(storageActorScratchAnchor)
	if err != nil {
		return err
	}
	files = append(files, anchor)
	parent, err := ops.child(anchor, "mydocker-executor")
	if err != nil {
		return err
	}
	files = append(files, parent)
	target, err := ops.child(parent, "rootfs")
	if err != nil {
		return err
	}
	files = append(files, target)
	for index, file := range files {
		actual, err := ops.identity(file)
		want := []quotaPinIdentity{value.Anchor, value.Parent, value.Target}[index]
		if err != nil || actual != want {
			return errors.Join(errors.New("actor scratch removal original differs"), err)
		}
	}
	raw, err = ops.mounts()
	if err != nil || string(raw) != value.MountInfo {
		return errors.Join(errors.New("actor scratch changed during removal validation"), err)
	}
	if err := closeFiles(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ops.unmount(); err != nil {
		return err
	}
	actualAnchor, err := ops.open(storageActorScratchAnchor)
	if err != nil {
		return err
	}
	files = append(files, actualAnchor)
	actual, err := ops.identity(actualAnchor)
	if err != nil || actual != value.Before {
		return errors.Join(errors.New("actor scratch underlying original was not restored"), err)
	}
	raw, err = ops.mounts()
	if err != nil || string(raw) != value.BeforeMountInfo {
		return errors.Join(errors.New("actor scratch underlying mount inventory was not restored"), err)
	}
	current, err = ops.namespaces()
	if err != nil || current["mnt"] != namespace {
		return errors.Join(errors.New("actor scratch removal changed namespace"), err)
	}
	return ctx.Err()
}

// validateStorageActorScratch joins fresh parent/target inodes to that exact
// tmpfs; parent directory names are fixed by the actual bootstrap implementation.
func validateStorageActorScratch(value storageActorScratch) error {
	if err := validateStorageActorScratchMount(value); err != nil {
		return err
	}
	for _, id := range []quotaPinIdentity{value.Parent, value.Target} {
		if id.Device != value.Anchor.Device || id.MountID != value.Anchor.MountID || id.UniqueMountID != value.Anchor.UniqueMountID || id.Magic != unix.TMPFS_MAGIC || id.Mode != unix.S_IFDIR|0700 || id.UID != 0 || id.GID != 0 || id.Inode == 0 || id.Inode == value.Anchor.Inode {
			return errors.New("actor scratch child differs from original private tmpfs")
		}
	}
	if value.Parent.Inode == value.Target.Inode {
		return errors.New("actor scratch parent and target alias")
	}
	return nil
}

// retainStorageActorBareTarget takes the actual pre-Overlay target original
// through its private scratch ancestors. The child retains it for reverse pivot;
// the record or a later pathname cannot replace this original descriptor.
func retainStorageActorBareTarget(value storageActorScratch, ops storageActorScratchOps) (target *os.File, resultErr error) {
	if validateStorageActorScratch(value) != nil || ops.open == nil || ops.child == nil || ops.identity == nil || ops.close == nil {
		return nil, errors.New("actor bare target predecessor unavailable")
	}
	var temporary []*os.File
	defer func() {
		for i := len(temporary) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, ops.close(temporary[i]))
		}
	}()
	anchor, err := ops.open(storageActorScratchAnchor)
	if err != nil {
		return nil, err
	}
	temporary = append(temporary, anchor)
	parent, err := ops.child(anchor, "mydocker-executor")
	if err != nil {
		return nil, err
	}
	temporary = append(temporary, parent)
	target, err = ops.child(parent, "rootfs")
	if err != nil {
		return target, err
	}
	for i, file := range []*os.File{anchor, parent, target} {
		actual, err := ops.identity(file)
		expected := []quotaPinIdentity{value.Anchor, value.Parent, value.Target}[i]
		if err != nil || actual != expected {
			return target, errors.Join(errors.New("actor pre-overlay target original changed"), err)
		}
	}
	return target, nil
}
