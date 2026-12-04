//go:build linux

package mount

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// maximumRecoveryEntries bounds a complete control directory listing; exceeding
// the limit is an error rather than permission to validate only a prefix.
const maximumRecoveryEntries = 65536

// discoverRecovery scans every managed name and mount while the caller holds
// the manager lock. Unknown entries are retained; no recovery writes are made.
func (manager *Manager) discoverRecovery(ctx context.Context) ([]Inspection, error) {
	if err := manager.validateContextOnly(ctx); err != nil {
		return nil, err
	}
	mounts, err := manager.readMountEntries(ctx)
	if err != nil {
		return nil, err
	}
	rootEntries, err := recoveryDirectoryEntries(ctx, manager.rootDir)
	if err != nil {
		return nil, err
	}
	intentEntries, err := recoveryDirectoryEntries(ctx, manager.intentDir)
	if err != nil {
		return nil, err
	}
	targetEntries, err := recoveryDirectoryEntries(ctx, manager.targetDir)
	if err != nil {
		return nil, err
	}
	inspections := manager.inspectControlMounts(ctx, mounts)
	for _, entry := range rootEntries {
		if entry.Name() != "intents" && entry.Name() != "targets" {
			inspections = append(inspections, recoveryUnknown(entry.Name(), filepath.Join(manager.root, entry.Name()), "unexpected managed-root entry"))
		}
	}
	known := make(map[string]bool)
	for _, entry := range intentEntries {
		if err := contextError(ctx); err != nil {
			return nil, err
		}
		name := entry.Name()
		targetID := strings.TrimSuffix(name, ".json")
		if !strings.HasSuffix(name, ".json") || validateTargetID(targetID) != nil {
			inspections = append(inspections, recoveryUnknown(name, filepath.Join(manager.root, "intents", name), "unconfirmed or invalid intent filename"))
			continue
		}
		known[targetID] = true
		// Reject special files before opening: a FIFO must not block discovery.
		var stat unix.Stat_t
		if err := unix.Fstatat(int(manager.intentDir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			inspections = append(inspections, recoveryUnknown(targetID, manager.targetPath(targetID), err.Error()))
			continue
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG {
			inspections = append(inspections, recoveryUnknown(targetID, manager.targetPath(targetID), "intent is not a regular non-symlink file"))
			continue
		}
		intent, err := readIntent(manager.intentDir, targetID)
		if err != nil {
			inspections = append(inspections, recoveryUnknown(targetID, manager.targetPath(targetID), err.Error()))
			continue
		}
		inspection, err := manager.inspectKnownIntent(ctx, intent, mounts)
		if err != nil {
			return nil, err
		}
		inspections = append(inspections, inspection)
	}
	for _, entry := range targetEntries {
		if err := contextError(ctx); err != nil {
			return nil, err
		}
		if !known[entry.Name()] {
			inspections = append(inspections, recoveryUnknown(entry.Name(), manager.targetPath(entry.Name()), "managed target has no valid owner intent"))
		}
	}
	for _, entry := range mounts {
		if err := contextError(ctx); err != nil {
			return nil, err
		}
		if entry.MountPoint != manager.root && !strings.HasPrefix(entry.MountPoint, manager.root+string(filepath.Separator)) {
			continue
		}
		if manager.isControlPath(entry.MountPoint) {
			continue
		}
		targetID := filepath.Base(entry.MountPoint)
		if filepath.Dir(entry.MountPoint) == manager.targetRoot && known[targetID] {
			// The complete stacked-mount and original-evidence checks already ran.
			continue
		}
		inspections = append(inspections, recoveryUnknown(targetID, entry.MountPoint,
			fmt.Sprintf("mount %d has no exact managed-target authority", entry.Identity.MountID)))
	}
	if err := manager.validateContextOnly(ctx); err != nil {
		return nil, err
	}
	again, err := manager.readMountEntries(ctx)
	if err != nil {
		return nil, err
	}
	// Recheck only configuration mounts here; runtime entries above are from
	// the original complete observation, never an invented atomic host snapshot.
	for _, unknown := range manager.inspectControlMounts(ctx, again) {
		found := false
		for _, existing := range inspections {
			if existing.Target == unknown.Target && existing.Status == StatusUnknown {
				found = true
				break
			}
		}
		if !found {
			inspections = append(inspections, unknown)
		}
	}
	if err := manager.validateContextOnly(ctx); err != nil {
		return nil, err
	}
	sort.Slice(inspections, func(left, right int) bool {
		if inspections[left].TargetID != inspections[right].TargetID {
			return inspections[left].TargetID < inspections[right].TargetID
		}
		if inspections[left].Target != inspections[right].Target {
			return inspections[left].Target < inspections[right].Target
		}
		return inspections[left].Detail < inspections[right].Detail
	})
	return inspections, nil
}

// recoveryUnknown exposes an unowned observation without inventing an OwnerKey
// or treating its diagnostic path as authority for cleanup.
func recoveryUnknown(id, path, detail string) Inspection {
	return Inspection{TargetID: id, Target: path, Status: StatusUnknown, Detail: detail}
}

// recoveryDirectoryEntries reads all names through a fresh retained-directory
// descriptor, preserving enumeration/Close errors and the caller's file offset.
func recoveryDirectoryEntries(ctx context.Context, directory *os.File) ([]os.DirEntry, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "mount-recovery-inventory")
	if file == nil {
		return nil, errors.Join(errors.New("retain recovery inventory descriptor"), unix.Close(fd))
	}
	entries, readErr := file.ReadDir(maximumRecoveryEntries + 1)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if len(entries) > maximumRecoveryEntries {
		readErr = fmt.Errorf("%w: directory exceeds recovery entry limit", ErrUnknownMount)
	}
	if err := errors.Join(readErr, file.Close(), contextError(ctx)); err != nil {
		return nil, err
	}
	return entries, nil
}
