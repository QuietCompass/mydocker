//go:build linux

package mount

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// recoveryFileObservation binds a control object's original inode and bytes.
// Atime is intentionally absent so discovery does not invalidate its own reads.
type recoveryFileObservation struct {
	Device   uint64
	Inode    uint64
	Mode     uint32
	UID      uint32
	GID      uint32
	Links    uint64
	Size     int64
	Modified unix.Timespec
	Changed  unix.Timespec
	Payload  [sha256.Size]byte
}

// recoveryFingerprintInventory contains complete managed names and only relevant
// live mount records. Target data and mutable target directory attributes are
// excluded: the mounted root is bound by device/inode and existing mount proof.
type recoveryFingerprintInventory struct {
	Controls map[string]recoveryFileObservation
	Intents  map[string]recoveryFileObservation
	Targets  map[string]directoryIdentity
	Mounts   []string
}

// RecoveryFingerprint returns a deterministic digest of two agreeing complete
// recovery observations for quiescent daemon startup. Original intent bytes and
// inode/stat evidence accompany semantic mount validation; unknown state is an
// error. It never syncs, creates, mounts or removes anything and closes all its
// readers. Callers compare their retained first digest at later effect boundaries.
func (manager *Manager) RecoveryFingerprint(ctx context.Context) (string, error) {
	if manager == nil {
		return "", ErrClosed
	}
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	first, err := manager.recoveryFingerprintLocked(ctx)
	if err != nil {
		return "", err
	}
	again, err := manager.recoveryFingerprintLocked(ctx)
	if err != nil {
		return "", err
	}
	if first != again {
		return "", fmt.Errorf("%w: mount inventory changed during fingerprint discovery", ErrUnknownMount)
	}
	return first, nil
}

// recoveryFingerprintLocked brackets complete existing recovery semantics with
// native file/mount observations. It cannot substitute a newly parsed equivalent
// intent for the original bytes or inode, and ignores unrelated host mounts.
func (manager *Manager) recoveryFingerprintLocked(ctx context.Context) (string, error) {
	before, err := manager.captureRecoveryFingerprint(ctx)
	if err != nil {
		return "", err
	}
	inspections, err := manager.discoverRecovery(ctx)
	if err != nil {
		return "", err
	}
	for _, inspection := range inspections {
		if inspection.Status == StatusUnknown {
			return "", fmt.Errorf("%w: recovery target %q: %s", ErrUnknownMount, inspection.TargetID, inspection.Detail)
		}
	}
	after, err := manager.captureRecoveryFingerprint(ctx)
	if err != nil {
		return "", err
	}
	if !reflect.DeepEqual(before, after) {
		return "", fmt.Errorf("%w: original mount inventory changed during validation", ErrUnknownMount)
	}
	payload, err := json.Marshal(struct {
		Inventory   recoveryFingerprintInventory
		Inspections []Inspection
	}{before, inspections})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(payload)), nil
}

// captureRecoveryFingerprint reads bounded names and intent bytes through the
// retained controls. It does not traverse mounted workload content or freeze
// unrelated mountinfo rows. Errors never yield partial inventory authority.
func (manager *Manager) captureRecoveryFingerprint(ctx context.Context) (recoveryFingerprintInventory, error) {
	inventory := recoveryFingerprintInventory{
		Controls: make(map[string]recoveryFileObservation), Intents: make(map[string]recoveryFileObservation),
		Targets: make(map[string]directoryIdentity), Mounts: make([]string, 0),
	}
	if err := manager.validateContextOnly(ctx); err != nil {
		return inventory, err
	}
	mounts, err := manager.readMountEntries(ctx)
	if err != nil {
		return inventory, err
	}
	for _, entry := range mounts {
		if entry.MountPoint == manager.root || strings.HasPrefix(entry.MountPoint, manager.root+string(filepath.Separator)) {
			inventory.Mounts = append(inventory.Mounts, entry.controlFields)
		}
	}
	sort.Strings(inventory.Mounts)
	for _, control := range manager.controlDirectories() {
		observed, err := observeRecoveryFile(control.file)
		if err != nil {
			return inventory, err
		}
		inventory.Controls[control.path] = observed
		entries, err := recoveryDirectoryEntries(ctx, control.file)
		if err != nil {
			return inventory, err
		}
		for _, entry := range entries {
			if err := contextError(ctx); err != nil {
				return inventory, err
			}
			switch control.file {
			case manager.rootDir:
				if entry.Name() != "intents" && entry.Name() != "targets" {
					return inventory, fmt.Errorf("%w: unexpected root entry %q", ErrUnknownMount, entry.Name())
				}
			case manager.intentDir:
				id := strings.TrimSuffix(entry.Name(), ".json")
				if !strings.HasSuffix(entry.Name(), ".json") || validateTargetID(id) != nil {
					return inventory, fmt.Errorf("%w: unexpected intent entry %q", ErrUnknownMount, entry.Name())
				}
				object, err := readRecoveryIntent(control.file, entry.Name())
				if err != nil {
					return inventory, err
				}
				inventory.Intents[entry.Name()] = object
			case manager.targetDir:
				identity, err := readRecoveryTarget(control.file, entry.Name())
				if err != nil {
					return inventory, err
				}
				inventory.Targets[entry.Name()] = identity
			}
		}
		after, err := observeRecoveryFile(control.file)
		if err != nil || after != observed {
			return inventory, errors.Join(fmt.Errorf("%w: control directory changed during discovery", ErrUnknownMount), err)
		}
	}
	return inventory, manager.validateContextOnly(ctx)
}

// observeRecoveryFile reads scalar evidence from a borrowed native descriptor;
// ownership and format validation remain the existing recovery parser's job.
func observeRecoveryFile(file *os.File) (recoveryFileObservation, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return recoveryFileObservation{}, err
	}
	return recoveryFileObservation{Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, UID: stat.Uid,
		GID: stat.Gid, Links: uint64(stat.Nlink), Size: stat.Size, Modified: stat.Mtim, Changed: stat.Ctim}, nil
}

// readRecoveryIntent opens only a bounded regular nofollow file, captures raw
// whitespace as well as content, verifies the held original after reading, and
// propagates Close errors before returning scalar evidence.
func readRecoveryIntent(directory *os.File, name string) (object recoveryFileObservation, resultErr error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return object, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	object, err = observeRecoveryFile(file)
	if err != nil {
		return object, err
	}
	if object.Mode&unix.S_IFMT != unix.S_IFREG || object.Size < 0 || object.Size > maximumIntentBytes {
		return object, fmt.Errorf("%w: unsafe recovery intent %q", ErrCorruptIntent, name)
	}
	payload, err := io.ReadAll(io.LimitReader(file, maximumIntentBytes+1))
	if err != nil || len(payload) > maximumIntentBytes || int64(len(payload)) != object.Size {
		return object, errors.Join(fmt.Errorf("%w: incomplete bounded intent read", ErrCorruptIntent), err)
	}
	after, err := observeRecoveryFile(file)
	if err != nil || after != object {
		return object, errors.Join(fmt.Errorf("%w: intent changed during read", ErrCorruptIntent), err)
	}
	object.Payload = sha256.Sum256(payload)
	return object, nil
}

// readRecoveryTarget binds only the named target directory's device/inode. It
// never enumerates the live rootfs, whose payload and timestamps may change while
// a supervised workload runs, and drains its O_PATH descriptor on every return.
func readRecoveryTarget(directory *os.File, name string) (_ directoryIdentity, resultErr error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return directoryIdentity{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, unix.Close(fd)) }()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return directoryIdentity{}, err
	}
	return directoryIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}, nil
}
