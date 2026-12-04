//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ExecutorProjectionTree binds a borrowed mount FD to its sealed, nonreusable
// mount ID. The storage actor owns the FD until it hands the scoped copy to PID1.
type ExecutorProjectionTree struct {
	File          *os.File
	UniqueMountID uint64
}

// CloneExecutorProjectionTree takes a nonrecursive detached copy in the source's
// own mount namespace. Only the copy acquires private propagation and the fixed
// executable or spool attributes. The caller owns the returned FD on success.
func CloneExecutorProjectionTree(source *os.File, spool bool) (_ ExecutorProjectionTree, resultErr error) {
	var empty ExecutorProjectionTree
	var fd int
	err := executorFileControl(source, func(s uintptr) error {
		var err error
		fd, err = unix.OpenTree(int(s), "", unix.AT_EMPTY_PATH|unix.OPEN_TREE_CLOEXEC|unix.OPEN_TREE_CLONE)
		return err
	})
	if err != nil {
		return empty, fmt.Errorf("clone original projection: %w", err)
	}
	tree := ExecutorProjectionTree{File: os.NewFile(uintptr(fd), "executor-detached-projection")}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, tree.File.Close())
		}
	}()
	set := uint64(unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV)
	if spool {
		set |= unix.MOUNT_ATTR_NOEXEC
	} else {
		set |= unix.MOUNT_ATTR_RDONLY
	}
	if err := unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: set, Propagation: unix.MS_PRIVATE}); err != nil {
		return empty, fmt.Errorf("restrict detached projection: %w", err)
	}
	obj, err := readExecutorArtifactObject(tree.File)
	if err != nil {
		return empty, err
	}
	tree.UniqueMountID = obj.UniqueMountID
	if _, err := tree.Verify(source, spool); err != nil {
		return empty, err
	}
	return tree, nil
}

// Verify compares the held source inode, sealed mount ID, type and exact policy
// flags before PID1 may attach a tree. It never resolves an object by name.
func (tree ExecutorProjectionTree) Verify(source *os.File, spool bool) (ExecutorArtifactObject, error) {
	src, err := readExecutorArtifactObject(source)
	if err != nil {
		return ExecutorArtifactObject{}, err
	}
	obj, err := readExecutorArtifactObject(tree.File)
	if err != nil {
		return ExecutorArtifactObject{}, err
	}
	var fs unix.Statfs_t
	if err := executorFileControl(tree.File, func(fd uintptr) error { return unix.Fstatfs(int(fd), &fs) }); err != nil {
		return ExecutorArtifactObject{}, err
	}
	if err := verifyExecutorProjectionTree(src, obj, tree.UniqueMountID, fs.Flags, spool); err != nil {
		return ExecutorArtifactObject{}, err
	}
	return obj, nil
}

// verifyExecutorProjectionTree validates two observed kernel objects without
// conflating the original source inode with the independently restricted mount.
func verifyExecutorProjectionTree(src, obj ExecutorArtifactObject, unique uint64, flags int64, spool bool) error {
	kind := uint32(unix.S_IFREG)
	want, forbid := int64(unix.ST_NOSUID|unix.ST_NODEV|unix.ST_RDONLY), int64(unix.ST_NOEXEC)
	if spool {
		kind = unix.S_IFDIR
		want, forbid = unix.ST_NOSUID|unix.ST_NODEV|unix.ST_NOEXEC, unix.ST_RDONLY
	}
	if unique == 0 || obj.UniqueMountID != unique || src.UniqueMountID == 0 || src.UniqueMountID == unique ||
		src.Object.MountID == 0 || obj.Object.MountID == 0 || src.Object.MountID == obj.Object.MountID ||
		obj.Object.Mode&unix.S_IFMT != kind || !sameExecutorArtifactFile(src, obj) || flags&want != want || flags&forbid != 0 {
		return errors.New("Executor projection source, sealed mount identity or restrictions differ")
	}
	return nil
}

// attach moves the verified detached tree onto the held, prevalidated image
// slot. The caller checks the resulting named projection against the returned
// identity before continuing, including both kernel mount IDs.
func (tree ExecutorProjectionTree) attach(source, target *os.File, spool bool) (ExecutorArtifactObject, error) {
	observed, err := tree.Verify(source, spool)
	if err != nil {
		return ExecutorArtifactObject{}, err
	}
	err = executorFileControl(tree.File, func(s uintptr) error {
		return executorFileControl(target, func(t uintptr) error {
			return unix.MoveMount(int(s), "", int(t), "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
		})
	})
	return observed, err
}
