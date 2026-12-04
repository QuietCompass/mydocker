//go:build linux

package mount

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// controlMountHost supplies the private held-FD readback needed only when an
// operator mounted one of the three fixed directories before construction.
type controlMountHost interface {
	readControlMountIdentity(context.Context, *os.File) (MountIdentity, error)
}

// controlDirectory binds one operator-configured pathname to its retained FD
// and original inode; none of these descriptors is runtime mount authority.
type controlDirectory struct {
	path     string
	file     *os.File
	identity directoryIdentity
}

// controlDirectories returns the fixed constructor-owned inventory in stable
// order; arbitrary descendants can never become operator mount exceptions.
func (manager *Manager) controlDirectories() [3]controlDirectory {
	return [3]controlDirectory{
		{manager.root, manager.rootDir, manager.rootIdentity},
		{manager.targetRoot, manager.targetDir, manager.targetIdentity},
		{filepath.Join(manager.root, "intents"), manager.intentDir, manager.intentIdentity},
	}
}

// readControlMountIdentity reads the borrowed descriptor's actual mount ID,
// avoiding the same-inode self-bind ambiguity of pathname readback alone.
func (LinuxHostOps) readControlMountIdentity(ctx context.Context, directory *os.File) (MountIdentity, error) {
	return readControlMountIdentityWith(ctx, directory, unix.Statx)
}

// readControlMountIdentityWith keeps the FD alive through statx and accepts a
// deterministic syscall injection for ordinary tests; it never closes the FD.
func readControlMountIdentityWith(ctx context.Context, directory *os.File, statx func(int, string, int, int, *unix.Statx_t) error) (MountIdentity, error) {
	if err := contextError(ctx); err != nil {
		return MountIdentity{}, err
	}
	if directory == nil || statx == nil {
		return MountIdentity{}, errors.New("missing retained control directory or statx boundary")
	}
	raw, err := directory.SyscallConn()
	if err != nil {
		return MountIdentity{}, err
	}
	var stat unix.Statx_t
	var readErr error
	mask := unix.STATX_TYPE | unix.STATX_MNT_ID
	if err := raw.Control(func(fd uintptr) {
		readErr = statx(int(fd), "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT|unix.AT_SYMLINK_NOFOLLOW, mask, &stat)
	}); err != nil {
		return MountIdentity{}, errors.Join(readErr, err)
	}
	if err := errors.Join(readErr, contextError(ctx)); err != nil {
		return MountIdentity{}, err
	}
	if stat.Mask&uint32(mask) != uint32(mask) || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return MountIdentity{}, errors.New("held control directory lacks type and mount ID")
	}
	identity := MountIdentity{MountID: stat.Mnt_id, DeviceMajor: stat.Dev_major, DeviceMinor: stat.Dev_minor}
	if err := identity.Validate(); err != nil {
		return MountIdentity{}, err
	}
	return identity, nil
}

// verifyControlMount joins full mountinfo identity to both the named path and
// retained mount object. Its read errors never authorize adopting a replacement.
func (manager *Manager) verifyControlMount(ctx context.Context, directory controlDirectory, entry mountInfoEntry) error {
	host, ok := manager.host.(controlMountHost)
	if !ok {
		return errors.New("host lacks retained control mount identity readback")
	}
	if err := verifyPrivateDirectoryIdentity("held operator control", directory.file, directory.identity); err != nil {
		return err
	}
	held, err := host.readControlMountIdentity(ctx, directory.file)
	if err != nil {
		return err
	}
	named, err := manager.host.ReadMountIdentity(ctx, directory.path)
	if err != nil {
		return err
	}
	if err := held.Validate(); err != nil {
		return err
	}
	if err := named.Validate(); err != nil {
		return err
	}
	if held != entry.Identity || named != held || held.DeviceMajor != unix.Major(directory.identity.Device) || held.DeviceMinor != unix.Minor(directory.identity.Device) {
		return errors.New("operator mountinfo, retained mount, named mount and directory device disagree")
	}
	if err := verifyPrivateDirectoryIdentity("held operator control", directory.file, directory.identity); err != nil {
		return err
	}
	return contextError(ctx)
}

// captureControlMounts records at most one pre-existing mount per fixed path.
// The baseline is local to this Manager, never a persisted cross-boot proof.
func (manager *Manager) captureControlMounts(ctx context.Context) error {
	if err := manager.validateContextOnly(ctx); err != nil {
		return err
	}
	entries, err := manager.readMountEntries(ctx)
	if err != nil {
		return err
	}
	for index, directory := range manager.controlDirectories() {
		matches := entriesAt(entries, directory.path)
		if len(matches) > 1 {
			return fmt.Errorf("operator directory %s has stacked mounts", directory.path)
		}
		if len(matches) == 0 {
			continue
		}
		if err := manager.verifyControlMount(ctx, directory, matches[0]); err != nil {
			return fmt.Errorf("operator directory %s: %w", directory.path, err)
		}
		original := matches[0]
		manager.controlMounts[index] = &original
	}
	if err := manager.validateContextOnly(ctx); err != nil {
		return err
	}
	again, err := manager.readMountEntries(ctx)
	if err != nil {
		return err
	}
	if unknown := manager.inspectControlMounts(ctx, again); len(unknown) != 0 {
		return fmt.Errorf("operator mounts changed during construction: %s", unknown[0].Detail)
	}
	return manager.validateContextOnly(ctx)
}

// inspectControlMounts rejects appearance, disappearance, replacement and
// stacking without claiming ownership of an unchanged operator mount.
func (manager *Manager) inspectControlMounts(ctx context.Context, entries []mountInfoEntry) []Inspection {
	var unknown []Inspection
	for index, directory := range manager.controlDirectories() {
		original := manager.controlMounts[index]
		matches := entriesAt(entries, directory.path)
		detail := ""
		switch {
		case original == nil && len(matches) == 0:
			continue
		case original == nil:
			detail = "operator control mount appeared after construction"
		case len(matches) != 1:
			detail = "original operator control mount is absent or stacked"
		case matches[0].controlFields != original.controlFields:
			detail = "original operator control mount fields changed"
		default:
			if err := manager.verifyControlMount(ctx, directory, matches[0]); err != nil {
				detail = err.Error()
			}
		}
		if detail != "" {
			unknown = append(unknown, recoveryUnknown(filepath.Base(directory.path), directory.path, detail))
		}
	}
	return unknown
}

// isControlPath recognizes only the three fixed operator directories; every
// other mount under the managed root must retain original target authority.
func (manager *Manager) isControlPath(path string) bool {
	for _, directory := range manager.controlDirectories() {
		if path == directory.path {
			return true
		}
	}
	return false
}
