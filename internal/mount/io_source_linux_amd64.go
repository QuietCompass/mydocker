//go:build linux && amd64

package mount

import (
	"context"
	"errors"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
)

// WithIORoot retains this manager's actual mutation lock and original private
// targets FD while borrowing an already-owned overlay root. Only that one
// verified mount crossing is allowed; ancestor paths are never reopened.
func (manager *Manager) WithIORoot(ctx context.Context, original Record, action func(*os.File) error) (resultErr error) {
	if action == nil {
		return errors.New("I/O overlay borrower absent")
	}
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if err := manager.validateOwnerTargetCall(ctx, original.Owner, original.TargetID); err != nil {
		return err
	}
	if original.RootIdentity == nil || original.Spec.Quota != nil {
		return errors.New("I/O overlay requires original non-quota traversable root")
	}
	verify := func() error {
		entries, err := manager.readMountEntries(ctx)
		if err != nil {
			return err
		}
		intent, err := readIntent(manager.intentDir, original.TargetID)
		if err != nil {
			return err
		}
		if intent.Owner != original.Owner {
			return ErrForeignOwner
		}
		inspected, err := manager.inspectKnownIntent(ctx, intent, entries)
		if err != nil {
			return err
		}
		if inspected.Record == nil || !reflect.DeepEqual(inspected.Record, &original) {
			return errors.New("I/O overlay differs from original record")
		}
		return nil
	}
	if err := verify(); err != nil {
		return err
	}
	fd, err := unix.Openat2(int(manager.targetDir.Fd()), original.TargetID, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return err
	}
	root := os.NewFile(uintptr(fd), "io-overlay-original")
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	identity, err := iobinding.ReadObjectIdentity(root)
	if err != nil {
		return err
	}
	want := original.RootIdentity
	if identity.Device != unix.Mkdev(want.MountIdentity.DeviceMajor, want.MountIdentity.DeviceMinor) || identity.Inode != want.Inode || identity.MountID != want.MountIdentity.MountID || identity.Mode != want.Mode || identity.UID != want.UID {
		return errors.New("I/O opened overlay FD differs from original mounted-root record")
	}
	effectErr := action(root)
	after, err := iobinding.ReadObjectIdentity(root)
	if err == nil && after != identity {
		err = errors.New("I/O original overlay FD changed")
	}
	return errors.Join(effectErr, err, verify())
}
