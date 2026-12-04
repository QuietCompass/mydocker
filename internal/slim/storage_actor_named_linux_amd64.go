//go:build linux && amd64

package slim

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// storageActorNamedFileOps isolates temporary read/Close fault injection from
// the native, nonblocking path-original check used by real actor readers.
type storageActorNamedFileOps struct {
	open     func(int, string) (*os.File, error)
	identity func(*os.File) (quotaPinIdentity, error)
	stat     func(*os.File) (unix.Stat_t, error)
	close    func(*os.File) error
}

// verifyStorageActorNamedFile compares a newly opened named path with its held
// original including both mount IDs. A same-inode bind cannot substitute for
// the original path, and an uncertain temporary Close prevents publication.
func verifyStorageActorNamedFile(parent *os.File, name string, expected quotaPinIdentity, stat unix.Stat_t) error {
	ops := storageActorNamedFileOps{open: func(fd int, name string) (*os.File, error) {
		value, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(value), "actor-named-original"), nil
	}, identity: readQuotaPinIdentity, stat: func(file *os.File) (out unix.Stat_t, err error) {
		err = unix.Fstat(int(file.Fd()), &out)
		return out, err
	}, close: func(file *os.File) error { return file.Close() }}
	return verifyStorageActorNamedFileWith(parent, name, expected, stat, ops)
}

// verifyStorageActorNamedFileWith checks regular type/metadata before any data
// read and consumes its one temporary FD even when the identity check fails.
func verifyStorageActorNamedFileWith(parent *os.File, name string, expected quotaPinIdentity, stat unix.Stat_t, ops storageActorNamedFileOps) (resultErr error) {
	if parent == nil || name == "" || name == "." || name == ".." || filepath.Base(name) != name || expected.Mode != unix.S_IFREG|0600 || expected.UID != 0 || expected.GID != 0 || stat.Nlink != 1 || stat.Size <= 0 || ops.open == nil || ops.identity == nil || ops.stat == nil || ops.close == nil {
		return errors.New("actor named original request unsafe")
	}
	file, err := ops.open(int(parent.Fd()), name)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, ops.close(file)) }()
	actual, err := ops.identity(file)
	if err != nil || actual != expected {
		return errors.Join(errors.New("actor named file mount identity differs"), err)
	}
	named, err := ops.stat(file)
	if err != nil {
		return err
	}
	if named.Dev != stat.Dev || named.Ino != stat.Ino || named.Mode != stat.Mode || named.Uid != stat.Uid || named.Gid != stat.Gid || named.Nlink != 1 || named.Size != stat.Size || named.Mtim != stat.Mtim || named.Ctim != stat.Ctim {
		return errors.New("actor named file metadata changed")
	}
	after, err := ops.identity(file)
	if err != nil || after != expected {
		return errors.Join(errors.New("actor named file changed during verification"), err)
	}
	return nil
}
