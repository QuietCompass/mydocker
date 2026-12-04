//go:build linux

package workspace

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
)

const executorRestoredOverlay = "/tmp/mydocker-executor/rootfs"

type retiredExecutorView struct {
	initial, overlay ownership.WorkspacePathIdentity
}
type retiredExecutorViewKey struct{}

// WithReapedExecutorRoot scopes the attachment readback to the original
// restored management root and its still-mounted overlay. Only the original
// actor's completed reverse-pivot and sole-reap observations supply these IDs.
func WithReapedExecutorRoot(ctx context.Context, initial, overlay ownership.WorkspacePathIdentity) (context.Context, error) {
	if ctx == nil || ctx.Err() != nil || initial.Validate() != nil || overlay.Validate() != nil || initial.MountID == overlay.MountID {
		return nil, ErrUnknown
	}
	return context.WithValue(ctx, retiredExecutorViewKey{}, retiredExecutorView{initial, overlay}), nil
}

// executorMountPath returns the fixed target in the current namespace root.
// The source owner's intent always keeps the workload-facing /workspace name.
func executorMountPath(ctx context.Context) string {
	if _, ok := ctx.Value(retiredExecutorViewKey{}).(retiredExecutorView); ok {
		return executorRestoredOverlay + "/workspace"
	}
	return "/workspace"
}

// withReapedOverlay verifies the actual management root and securely opens
// the fixed underlying overlay on both sides of the attachment action. Mount
// inventory reads still cover the full namespace in its current root.
func withReapedOverlay(ctx context.Context, s *isolation.BorrowedMountSession, view retiredExecutorView, expected ownership.WorkspacePathIdentity, action func(int) error) error {
	if expected != view.overlay {
		return ErrConflict
	}
	return s.WithRoot(ctx, isolation.MountRootIdentity{Device: view.initial.Device, Inode: view.initial.Inode, MountID: view.initial.MountID}, func(root int) (resultErr error) {
		open := func() (*os.File, error) {
			fd, err := unix.Openat2(root, executorRestoredOverlay[1:], &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS})
			if err != nil {
				return nil, err
			}
			file := os.NewFile(uintptr(fd), "original-Workspace-overlay")
			id, err := readAttachmentIdentity(file)
			if err != nil || id.pathIdentity() != expected || id.Magic != unix.OVERLAYFS_SUPER_MAGIC || id.UID != 0 || id.GID != 0 || id.Mode != unix.S_IFDIR|0755 {
				return nil, errors.Join(ErrConflict, err, file.Close())
			}
			return file, nil
		}
		file, err := open()
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
		actionErr := action(int(file.Fd()))
		again, err := open()
		if err != nil {
			return errors.Join(actionErr, err)
		}
		return errors.Join(actionErr, again.Close(), ctx.Err())
	})
}
