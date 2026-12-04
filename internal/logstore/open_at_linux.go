//go:build linux

package logstore

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// OpenAt opens one Attempt log relative to its previously acquired private
// owner directory. It borrows ownerDir, accepts one filename, and returns a
// Store owning only the log descriptor. A nil quota selects the legacy format.
func OpenAt(ownerDir *os.File, leaf string, identity Identity, quota *QuotaBinding) (store *Store, result error) {
	if err := identity.Validate(); err != nil {
		return nil, err
	}
	if quota != nil {
		binding := *quota
		if err := binding.Validate(); err != nil {
			return nil, err
		}
		if binding.Identity != identity {
			return nil, ErrIdentityMismatch
		}
		quota = &binding
	}
	if ownerDir == nil || leaf == "" || leaf == "." || leaf == ".." || strings.ContainsAny(leaf, "/\x00") {
		return nil, fmt.Errorf("%w: a private directory and one log filename are required", ErrUnsafePath)
	}
	dir, err := openLogBeneath(ownerDir, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open original log directory: %w", ErrUnsafePath, err)
	}
	var original *os.File
	defer func() {
		var closeErr error
		if original != nil {
			closeErr = original.Close()
		}
		if err := errors.Join(closeErr, dir.Close()); err != nil {
			if store != nil {
				err = errors.Join(err, store.Close())
				store = nil
			}
			result = errors.Join(result, err)
		}
	}()
	if err := validateLogDirectory(dir); err != nil {
		return nil, err
	}
	// Pin an existing file across the writable open and recovery. When absent,
	// O_EXCL prevents a simultaneous creation from being adopted as ours.
	original, err = openLogBeneath(dir, leaf, unix.O_PATH, 0)
	flags := unix.O_RDWR | unix.O_APPEND | unix.O_NONBLOCK
	var mode uint64
	var before os.FileInfo
	switch {
	case errors.Is(err, os.ErrNotExist):
		flags |= unix.O_CREAT | unix.O_EXCL
		mode = 0o600
	case err != nil:
		return nil, fmt.Errorf("%w: inspect original log entry: %w", ErrUnsafePath, err)
	default:
		before, err = original.Stat()
		if err != nil {
			return nil, err
		}
		if err := validateOwnedMode(before, 0o600, false); err != nil {
			return nil, fmt.Errorf("%w: original log entry: %w", ErrUnsafePath, err)
		}
	}
	file, err := openLogBeneath(dir, leaf, flags, mode)
	if err != nil {
		return nil, fmt.Errorf("open workload log relative to original directory: %w", err)
	}
	verify := func() error {
		if err := validateLogDirectory(dir); err != nil {
			return err
		}
		return validateOpenedLog(file, before, func() (os.FileInfo, error) {
			entry, err := openLogBeneath(dir, leaf, unix.O_PATH, 0)
			if err != nil {
				return nil, err
			}
			info, err := entry.Stat()
			return info, errors.Join(err, entry.Close())
		})
	}
	syncParent := func() error {
		if err := dir.Sync(); err != nil {
			return fmt.Errorf("synchronize original workload log parent: %w", err)
		}
		return verify()
	}
	store, err = openWriter(file, leaf, before, identity, quota, verify, syncParent)
	if err != nil {
		return nil, err
	}
	if err := verify(); err != nil {
		return nil, errors.Join(err, store.Close())
	}
	return store, nil
}

// openLogBeneath pins the borrowed descriptor during openat2. Every lookup
// stays on the same mount and beneath that directory, with no symlink traversal.
func openLogBeneath(dir *os.File, name string, flags int, mode uint64) (*os.File, error) {
	raw, err := dir.SyscallConn()
	if err != nil {
		return nil, err
	}
	var file *os.File
	var openErr error
	err = raw.Control(func(parent uintptr) {
		var fd int
		fd, openErr = unix.Openat2(int(parent), name, &unix.OpenHow{
			Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Mode: mode,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
		})
		if openErr == nil {
			file = os.NewFile(uintptr(fd), name)
		}
	})
	if err := errors.Join(openErr, err); err != nil {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
		return nil, err
	}
	return file, nil
}

// validateLogDirectory checks the held directory's current owner and exact
// private permissions before either opening a child or accepting its identity.
func validateLogDirectory(dir *os.File) error {
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if err := validateOwnedMode(info, os.ModeDir|0o700, true); err != nil {
		return fmt.Errorf("%w: original log directory: %w", ErrUnsafePath, err)
	}
	return nil
}
