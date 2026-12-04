//go:build linux

package isolation

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// readMountProcTask reads only stat below the retained task FD, with bounded
// procfs validation and checked Close. PID/TID and start time identify that task.
func (systemOps) readMountProcTask(ctx context.Context, taskFD int) (int, uint64, error) {
	raw, err := readBorrowedMountInfo(ctx, taskFD, 8192, mountInfoIO{
		open: func(fd int) (int, error) {
			return unix.Openat(fd, "stat", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		},
		validate: validateMountInfoFile, read: unix.Read, close: unix.Close,
	})
	if err != nil {
		return 0, 0, err
	}
	open := strings.IndexByte(string(raw), '(')
	if open <= 0 {
		return 0, 0, ErrUnsafeIdentity
	}
	tid, err := strconv.Atoi(strings.TrimSpace(string(raw[:open])))
	start, startErr := parseProcStatStartTime(raw)
	if tid <= 0 || err != nil || startErr != nil {
		return 0, 0, errors.Join(ErrUnsafeIdentity, err, startErr)
	}
	return tid, start, nil
}

// openMountProcFDs opens only the real fd directory below the original task;
// symlinks, an entered rootfs's /proc and caller-provided paths are excluded.
func (systemOps) openMountProcFDs(taskFD int) (int, error) {
	return unix.Openat(taskFD, "fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}

// openMountProcFD follows one fixed decimal kernel magic link to check that the
// retained original task file table resolves the independently held duplicate.
func (systemOps) openMountProcFD(directory, fd int) (int, error) {
	if directory < 0 || fd < 3 {
		return -1, ErrUnsafeIdentity
	}
	return unix.Openat(directory, strconv.Itoa(fd), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// changeMountCWD changes only the already private disposable helper fs_struct.
// Its caller verifies the held directory before and actual cwd after each call.
func (systemOps) changeMountCWD(fd int) error { return unix.Fchdir(fd) }
