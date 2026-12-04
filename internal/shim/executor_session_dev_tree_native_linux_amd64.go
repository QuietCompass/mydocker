//go:build mydocker_rootful && linux && amd64

package shim

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// NativeSessionDevTreeRecord preserves original tree relocation and descriptor
// closure independently of session success. It is never runtime authority.
type NativeSessionDevTreeRecord struct {
	Namespace             uint64                             `json:"namespace_inode"`
	Original              isolation.RootfsViewObjectIdentity `json:"original_dev"`
	Stage                 string                             `json:"stage_path"`
	MovedMountinfo        string                             `json:"moved_mountinfo_raw"`
	RestoreCheckMountinfo string                             `json:"restore_check_mountinfo_raw"`
	RestoredMountinfo     string                             `json:"restored_mountinfo_raw"`
	Moved                 bool                               `json:"moved"`
	Restored              bool                               `json:"restored"`
	StageRemoved          bool                               `json:"stage_removed"`
	OwnedHandles          int                                `json:"owned_handles"`
	ClosedHandles         int                                `json:"closed_handles"`
	HandlesClosed         bool                               `json:"handles_closed"`
	Error                 string                             `json:"error,omitempty"`
}

// nativeDevTreeOps confines fault injection to this tagged fixture's actual
// namespace, directory, move and close operations; tests perform no mounts.
type nativeDevTreeOps interface {
	namespace() (int, uint64, error)
	directory(string) (int, error)
	path(string) (int, error)
	object(int) (isolation.RootfsViewObjectIdentity, error)
	stage() (string, error)
	mkdir(string) error
	move(string, string) error
	mountinfo() ([]byte, error)
	remove(string) error
	close(int) error
}

type nativeDevTreeSystem struct{}

// namespace opens the calling locked thread's real mount namespace and retains
// its nsfs descriptor only after its filesystem and namespace type agree.
func (nativeDevTreeSystem) namespace() (fd int, inode uint64, result error) {
	fd, result = unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if result != nil {
		return -1, 0, result
	}
	var stat unix.Stat_t
	var fs unix.Statfs_t
	result = errors.Join(unix.Fstat(fd, &stat), unix.Fstatfs(fd, &fs))
	kind, err := unix.IoctlRetInt(fd, unix.NS_GET_NSTYPE)
	result = errors.Join(result, err)
	if result == nil && (fs.Type != unix.NSFS_MAGIC || kind != unix.CLONE_NEWNS || stat.Ino == 0) {
		result = errors.New("session dev tree namespace original invalid")
	}
	return fd, stat.Ino, result
}

// directory retains only a no-follow original directory, never a stream/device.
func (nativeDevTreeSystem) directory(path string) (int, error) {
	return unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// path retains a no-follow O_PATH original, including ptmx without device I/O.
func (nativeDevTreeSystem) path(path string) (int, error) {
	return unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// object uses the same statx/fstat/statfs identity as strict rootfs readback.
func (nativeDevTreeSystem) object(fd int) (isolation.RootfsViewObjectIdentity, error) {
	return isolation.ReadRootfsViewObject(fd)
}

// stage creates an exclusive root-private directory inside the fixture root.
func (nativeDevTreeSystem) stage() (string, error) {
	return os.MkdirTemp("/run/mydocker-executor", "session-dev-")
}

// mkdir creates the one empty target without replacing an existing directory.
func (nativeDevTreeSystem) mkdir(path string) error { return os.Mkdir(path, 0700) }

// move relocates the exact retained mount tree with no detach or forced unmount.
func (nativeDevTreeSystem) move(source, target string) error {
	return unix.Mount(source, target, "", unix.MS_MOVE, "")
}

// mountinfo reads a bounded complete inventory from the actual calling thread.
func (nativeDevTreeSystem) mountinfo() ([]byte, error) {
	return anchorKernelFile("/proc/thread-self/mountinfo", unix.PROC_SUPER_MAGIC, 1<<20)
}

// remove deletes only an identity-checked empty fixture staging directory.
func (nativeDevTreeSystem) remove(path string) error { return unix.Rmdir(path) }

// close consumes an owned descriptor exactly once; errors are not retried.
func (nativeDevTreeSystem) close(fd int) error { return unix.Close(fd) }

type nativeSessionDevTree struct {
	ops                                 nativeDevTreeOps
	record                              NativeSessionDevTreeRecord
	baseline                            string
	fds                                 []int
	original, stage, slot, bare         int
	stageObject, slotObject, bareObject isolation.RootfsViewObjectIdentity
	closed                              bool
	restoreAttempted                    bool
	closeErr                            error
}

// hold adds each newly owned descriptor once, including partial-open failures.
func (tree *nativeSessionDevTree) hold(fd int) int {
	if fd >= 0 {
		tree.fds = append(tree.fds, fd)
		tree.record.OwnedHandles++
	}
	return fd
}

// open retains a directory before reading its complete descriptor identity.
func (tree *nativeSessionDevTree) open(path string) (int, isolation.RootfsViewObjectIdentity, error) {
	fd, err := tree.ops.directory(path)
	if err != nil {
		return -1, isolation.RootfsViewObjectIdentity{}, err
	}
	tree.hold(fd)
	object, err := tree.ops.object(fd)
	return fd, object, err
}

// checkPath brackets each pathname use with the still-held original and closes
// the temporary readback descriptor once; Close failure prevents mutation.
func (tree *nativeSessionDevTree) checkPath(path string, fd int, want isolation.RootfsViewObjectIdentity) error {
	held, err := tree.ops.object(fd)
	if err != nil || held != want {
		return errors.Join(errors.New("session dev tree held object drift"), err)
	}
	current, err := tree.ops.directory(path)
	if err != nil {
		return err
	}
	actual, readErr := tree.ops.object(current)
	tree.record.OwnedHandles++
	closeErr := tree.closeTemporary(current)
	if actual != want {
		readErr = errors.Join(readErr, errors.New("session dev tree pathname original differs"))
	}
	return errors.Join(readErr, closeErr)
}

// checkNamespace compares a fresh typed nsfs original with the retained birth
// namespace before every move and inventory readback.
func (tree *nativeSessionDevTree) checkNamespace() error {
	fd, inode, err := tree.ops.namespace()
	if fd >= 0 {
		tree.record.OwnedHandles++
		err = errors.Join(err, tree.closeTemporary(fd))
	}
	if inode != tree.record.Namespace {
		err = errors.Join(err, errors.New("session dev tree namespace changed"))
	}
	return err
}

// prepareNativeSessionDevTree moves only the original /dev tree out of the
// strict private view, preserving all original submounts for a later exact move
// back. Any partial failure returns its owner and actual effects, never success.
func prepareNativeSessionDevTree(namespace uint64, ops nativeDevTreeOps) (tree *nativeSessionDevTree, result error) {
	tree = &nativeSessionDevTree{ops: ops, original: -1, stage: -1, slot: -1, bare: -1}
	defer func() {
		if result != nil {
			tree.record.Error = result.Error()
		}
	}()
	fd, actual, err := ops.namespace()
	tree.hold(fd)
	tree.record.Namespace = actual
	if err != nil || actual == 0 || actual != namespace {
		return tree, errors.Join(errors.New("session dev tree namespace mismatch"), err)
	}
	raw, err := ops.mountinfo()
	tree.baseline = string(raw)
	if err != nil {
		return tree, err
	}
	tree.original, tree.record.Original, err = tree.open("/dev")
	if err != nil {
		return tree, err
	}
	// Verify the old root really is a mount root in the complete original tree.
	if _, err := nativeDevTreeProjection(tree.baseline, tree.record.Original, "/dev", tree.record.Original.MountID); err != nil {
		return tree, err
	}
	tree.record.Stage, err = ops.stage()
	if err != nil {
		return tree, err
	}
	tree.stage, tree.stageObject, err = tree.open(tree.record.Stage)
	if err != nil {
		return tree, err
	}
	if tree.stageObject.Mode != unix.S_IFDIR|0700 || tree.stageObject.UID != 0 || tree.stageObject.GID != 0 {
		return tree, errors.New("session dev staging directory is not root private")
	}
	if err := ops.mkdir(tree.record.Stage + "/original"); err != nil {
		return tree, err
	}
	tree.slot, tree.slotObject, err = tree.open(tree.record.Stage + "/original")
	if err != nil {
		return tree, err
	}
	if tree.slotObject.Mode != unix.S_IFDIR|0700 || tree.slotObject.UID != 0 || tree.slotObject.GID != 0 || tree.slotObject.MountID != tree.stageObject.MountID {
		return tree, errors.New("session dev staging target differs")
	}
	if err := tree.checkNamespace(); err != nil {
		return tree, err
	}
	if err := tree.checkPath("/dev", tree.original, tree.record.Original); err != nil {
		return tree, err
	}
	if err := tree.checkPath(tree.record.Stage, tree.stage, tree.stageObject); err != nil {
		return tree, err
	}
	if err := tree.checkPath(tree.record.Stage+"/original", tree.slot, tree.slotObject); err != nil {
		return tree, err
	}
	if err := ops.move(nativeDevFDPath(tree.original), nativeDevFDPath(tree.slot)); err != nil {
		return tree, err
	}
	tree.record.Moved = true
	if err := tree.verifyMoved(); err != nil {
		return tree, err
	}
	tree.bare, tree.bareObject, err = tree.open("/dev")
	if err != nil {
		return tree, err
	}
	if tree.bareObject.MountID == tree.record.Original.MountID {
		return tree, errors.New("session original dev did not leave its mountpoint")
	}
	return tree, nil
}

// nativeDevFDPath addresses a retained descriptor rather than reopening a
// mutable mount source or destination pathname for MS_MOVE.
func nativeDevFDPath(fd int) string { return "/proc/thread-self/fd/" + strconv.Itoa(fd) }

// verifyMoved binds every relocated mount row to the untouched baseline and
// rejects unrelated drift, propagation, substituted trees or namespace changes.
func (tree *nativeSessionDevTree) verifyMoved() error {
	if err := tree.checkNamespace(); err != nil {
		return err
	}
	if err := tree.checkPath(tree.record.Stage, tree.stage, tree.stageObject); err != nil {
		return err
	}
	if err := tree.checkPath(tree.record.Stage+"/original", tree.original, tree.record.Original); err != nil {
		return err
	}
	raw, err := tree.ops.mountinfo()
	if tree.restoreAttempted {
		tree.record.RestoreCheckMountinfo = string(raw)
	} else {
		tree.record.MovedMountinfo = string(raw)
	}
	if err != nil {
		return err
	}
	expected, err := nativeDevTreeProjection(tree.baseline, tree.record.Original, tree.record.Stage+"/original", tree.slotObject.MountID)
	if err != nil {
		return err
	}
	actual, err := nativeDevTreeRows(string(raw))
	if err != nil || !reflect.DeepEqual(actual, expected) {
		return errors.Join(errors.New("session relocated dev tree inventory differs"), err)
	}
	return nil
}

// restore runs only after the caller has normally unmounted its new devpts/dev.
// It never retries an ambiguous move and requires the whole original baseline.
func (tree *nativeSessionDevTree) restore() error {
	if !tree.record.Moved || tree.restoreAttempted || tree.closed {
		return errors.New("session dev tree restore state invalid")
	}
	tree.restoreAttempted = true
	if err := tree.verifyMoved(); err != nil {
		return err
	}
	if err := tree.checkPath("/dev", tree.bare, tree.bareObject); err != nil {
		return err
	}
	if err := tree.ops.move(nativeDevFDPath(tree.original), nativeDevFDPath(tree.bare)); err != nil {
		return err
	}
	if err := tree.checkNamespace(); err != nil {
		return err
	}
	if err := tree.checkPath("/dev", tree.original, tree.record.Original); err != nil {
		return err
	}
	raw, err := tree.ops.mountinfo()
	tree.record.RestoredMountinfo = string(raw)
	if err != nil || string(raw) != tree.baseline {
		return errors.Join(errors.New("session original dev tree baseline differs"), err)
	}
	tree.record.Restored = true
	if err := tree.checkPath(tree.record.Stage, tree.stage, tree.stageObject); err != nil {
		return err
	}
	if err := tree.checkPath(tree.record.Stage+"/original", tree.slot, tree.slotObject); err != nil {
		return err
	}
	if err := tree.ops.remove(tree.record.Stage + "/original"); err != nil {
		return err
	}
	if err := tree.ops.remove(tree.record.Stage); err != nil {
		return err
	}
	tree.record.StageRemoved = true
	return nil
}

// closeTemporary accounts for every transient owned original and permanently
// retains a Close failure; a later successful close cannot erase uncertainty.
func (tree *nativeSessionDevTree) closeTemporary(fd int) error {
	err := tree.ops.close(fd)
	tree.closeErr = errors.Join(tree.closeErr, err)
	if err == nil {
		tree.record.ClosedHandles++
	}
	return err
}

// closeHandles consumes all retained descriptors even on partial setup failure.
// It does not restore unknown mounts, retry Close, or claim runtime cleanup.
func (tree *nativeSessionDevTree) closeHandles() error {
	if tree.closed {
		return tree.closeErr
	}
	tree.closed = true
	for i := len(tree.fds) - 1; i >= 0; i-- {
		_ = tree.closeTemporary(tree.fds[i])
	}
	tree.record.HandlesClosed = tree.closeErr == nil && tree.record.ClosedHandles == tree.record.OwnedHandles
	if tree.closeErr != nil {
		tree.record.Error = tree.closeErr.Error()
	}
	return tree.closeErr
}

// nativeDevTreeRows retains every complete raw mount row by canonical identity;
// stacked unrelated targets remain valid, while duplicate identities fail.
func nativeDevTreeRows(raw string) (map[uint64][]string, error) {
	if len(raw) == 0 || len(raw) > 1<<20 || raw[len(raw)-1] != '\n' || strings.ContainsRune(raw, 0) {
		return nil, errors.New("session mount inventory incomplete")
	}
	rows := map[uint64][]string{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || strings.Join(fields, " ") != line || len(rows) >= 1024 {
			return nil, errors.New("session mount inventory framing invalid")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 || strconv.FormatUint(id, 10) != fields[0] || rows[id] != nil {
			return nil, errors.New("session mount inventory identity invalid")
		}
		parent, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || parent == 0 || strconv.FormatUint(parent, 10) != fields[1] {
			return nil, errors.New("session mount inventory parent invalid")
		}
		rows[id] = fields
	}
	return rows, nil
}

// nativeDevTreeProjection derives only the exact expected relocation of the
// original parent-linked /dev subtree. Every other byte and mount stays bound.
func nativeDevTreeProjection(raw string, original isolation.RootfsViewObjectIdentity, target string, parent uint64) (map[uint64][]string, error) {
	rows, err := nativeDevTreeRows(raw)
	if err != nil {
		return nil, err
	}
	root := rows[original.MountID]
	if root == nil || root[3] != "/" || root[4] != "/dev" || root[2] != fmt.Sprintf("%d:%d", original.DeviceMajor, original.DeviceMinor) {
		return nil, errors.New("session original dev mount row differs")
	}
	subtree := map[uint64]bool{original.MountID: true}
	for changed := true; changed; {
		changed = false
		for id, row := range rows {
			p, _ := strconv.ParseUint(row[1], 10, 64)
			if !subtree[id] && subtree[p] {
				subtree[id] = true
				changed = true
			}
		}
	}
	for id, row := range rows {
		under := row[4] == "/dev" || strings.HasPrefix(row[4], "/dev/")
		if under != subtree[id] {
			return nil, errors.New("session original dev subtree is ambiguous")
		}
		if subtree[id] {
			sep := -1
			for i := 6; i < len(row); i++ {
				if row[i] == "-" {
					sep = i
					break
				}
			}
			if sep != 6 {
				return nil, errors.New("session original dev tree is propagated or malformed")
			}
			row[4] = target + strings.TrimPrefix(row[4], "/dev")
		}
	}
	if target != "/dev" {
		root[1] = strconv.FormatUint(parent, 10)
	}
	return rows, nil
}

// captureNativeSessionDevpts preserves real pre-validation raw inventory and
// descriptor observations even when the following strict observer will reject.
// These facts never replace ObservePrivateDevpts or authorize session release.
func captureNativeSessionDevpts(tree *nativeSessionDevTree, record *NativeSessionDevptsRecord) (result error) {
	ops := tree.ops
	raw, err := ops.mountinfo()
	record.PreparedMountinfo = string(raw)
	result = errors.Join(result, err)
	record.ObservedObjects = map[string]isolation.RootfsViewObjectIdentity{}
	for _, path := range []string{"/dev", "/dev/pts", "/dev/pts/ptmx"} {
		// PTMX is read through O_PATH without opening the device itself.
		fd, openErr := ops.path(path)
		if openErr != nil {
			result = errors.Join(result, openErr)
			continue
		}
		tree.record.OwnedHandles++
		object, readErr := ops.object(fd)
		if readErr == nil {
			record.ObservedObjects[path] = object
		}
		result = errors.Join(result, readErr, tree.closeTemporary(fd))
	}
	return result
}
