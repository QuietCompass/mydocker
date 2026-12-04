//go:build linux && amd64

package storagequota

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// InitializeFreshManager borrows the operator's preflight directory and locks an
// independent open description of that directory. The configured path is checked
// against the locked original before owner/history writes. Only an empty ext4
// root (except empty lost+found) is admitted; partial history is never resumed.
func InitializeFreshManager(ctx context.Context, path string, original *os.File, config ManagerConfig) (*Manager, error) {
	if os.Geteuid() != 0 || original == nil {
		return nil, errors.New("fresh project quota initialization requires rootful execution and the preflight root")
	}
	return openManagerModeWithOps(ctx, path, config, true, original, readDirectoryIdentity, readManagerEpoch, nativeQuotaABI(), nativeJournalIO())
}

// openFreshManagerRoot acquires a separate flock-owning file description of the
// borrowed original. A rename or overmount of path cannot redirect mutations.
func openFreshManagerRoot(ctx context.Context, original *os.File, path string) (*os.File, error) {
	fd := -1
	err := withQuotaFD(ctx, original, func(originalFD int) error {
		var err error
		fd, err = unix.Openat(originalFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
