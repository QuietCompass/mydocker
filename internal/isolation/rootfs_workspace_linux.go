//go:build linux

package isolation

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// mkdirWorkspaceAt creates only the fixed child of an already verified root;
// EEXIST is returned for separate strict inspection and never causes replacement.
func (systemOps) mkdirWorkspaceAt(rootFD int) error { return unix.Mkdirat(rootFD, "workspace", 0755) }

// setWorkspaceUmask is used only on a locked helper thread after its explicit
// CLONE_FS unshare. It preserves syscall denial errors instead of interpreting
// an intercepted umask failure as a valid previous mask.
func (systemOps) setWorkspaceUmask(mask int) (int, error) {
	previous, _, errno := unix.RawSyscall(unix.SYS_UMASK, uintptr(mask), 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(previous), nil
}

// workspaceDirectoryEmpty reads one entry from a new descriptor for the same
// directory and rejects every nonempty target; the borrowed O_PATH FD remains open.
func (systemOps) workspaceDirectoryEmpty(fd int) (resultErr error) {
	opened, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(opened), "workspace-target")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	var before, after unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return err
	}
	if err := unix.Fstat(opened, &after); err != nil {
		return err
	}
	if before.Dev != after.Dev || before.Ino != after.Ino {
		return ErrUnsafeIdentity
	}
	names, err := file.Readdirnames(1)
	if len(names) != 0 {
		return errors.New("workspace target directory is not empty")
	}
	if err != io.EOF {
		return errors.Join(errors.New("workspace target enumeration did not prove EOF"), err)
	}
	return nil
}

// readWorkspaceProc opens the actual fresh procfs before each bounded read,
// rejects another filesystem and joins close errors into the observation result.
func (systemOps) readWorkspaceProc(path string, limit int64) (_ []byte, resultErr error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return nil, err
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, ErrUnsafeIdentity
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("workspace proc inventory exceeds read bound")
	}
	return data, nil
}
