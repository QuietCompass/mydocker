//go:build linux && amd64

// Package iobinding observes the actual backing disks of retained ext4 storage
// descriptors. It never chooses storage from an API-supplied device number.
package iobinding

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"sort"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/storagequota"
)

// Source names an operator-managed original directory descriptor. The caller
// must already have established its ownership and must provide every storage
// source reachable by the workload; this observer cannot discover omitted roots.
type Source struct {
	ID   string
	File *os.File
}

// NamespaceIdentity is an nsfs descriptor observation within one boot.
type NamespaceIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// Disk identifies the current physical whole-disk sysfs object and generation.
// DiskSequence and Device are boot-local. No field is a cross-boot disk ID.
type Disk struct {
	Device       cgroupv2.IODevice `json:"device"`
	DiskSequence uint64            `json:"disk_sequence"`
	SysfsDevice  uint64            `json:"sysfs_device"`
	SysfsInode   uint64            `json:"sysfs_inode"`
	SysfsPath    string            `json:"sysfs_path"`
}

// SourceIdentity binds the ext4 original to its exact current mount and whole
// disk. MountDigest covers the complete mountinfo entry, including root/options.
type SourceIdentity struct {
	ID            string                            `json:"id"`
	Directory     storagequota.DirectoryObservation `json:"directory"`
	UniqueMountID uint64                            `json:"unique_mount_id"`
	MountDigest   string                            `json:"mount_digest"`
	Disk          Disk                              `json:"disk"`
}

// Inventory is diagnostic binding evidence. Retained descriptors and Verify,
// not a deserialized Inventory, authorize observations of the same live roots.
type Inventory struct {
	Version   uint32            `json:"version"`
	BootID    string            `json:"boot_id"`
	Namespace NamespaceIdentity `json:"namespace"`
	Sources   []SourceIdentity  `json:"sources"`
}

// Lease owns duplicate directory FDs and an immutable complete inventory. The
// lifecycle owner must keep its external mount/storage mutation locks while
// verifying and using a plan; Verify alone is not a concurrency lock.
type Lease struct {
	mu        sync.Mutex
	sources   []Source
	inventory Inventory
	reader    hostReader
	closed    bool
}

// hostReader isolates read-only kernel evidence for deterministic race/fault
// tests. It cannot create mounts, alter cgroups or open a device for writing.
type hostReader struct {
	epoch     func() (string, NamespaceIdentity, error)
	mountinfo func() ([]byte, error)
	directory func(*os.File) (storagequota.DirectoryObservation, uint64, error)
	disk      func(cgroupv2.IODevice) (Disk, error)
}

// Capture duplicates the supplied original descriptors before two complete
// inventory rounds on one OS thread. Failure closes every owned duplicate;
// the caller's descriptors and all host resources remain untouched.
func Capture(ctx context.Context, sources []Source) (*Lease, error) {
	return capture(ctx, sources, nativeReader())
}

// capture supplies the same descriptor ownership and identity checks to the
// production reader and deterministic injected-reader tests.
func capture(ctx context.Context, sources []Source, reader hostReader) (_ *Lease, resultErr error) {
	if ctx == nil || len(sources) == 0 || len(sources) > 64 || reader.epoch == nil || reader.mountinfo == nil || reader.directory == nil || reader.disk == nil {
		return nil, errors.New("I/O binding requires context, 1..64 sources and complete observers")
	}
	seen := make(map[string]bool)
	for _, source := range sources {
		if !validSourceID(source.ID) || source.File == nil || seen[source.ID] {
			return nil, errors.New("I/O binding source identity is missing, duplicate or invalid")
		}
		seen[source.ID] = true
	}
	lease := &Lease{reader: reader}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, lease.Close())
		}
	}()
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		file, err := duplicateDirectory(source.File)
		if err != nil {
			return nil, err
		}
		lease.sources = append(lease.sources, Source{ID: source.ID, File: file})
	}
	sort.Slice(lease.sources, func(i, j int) bool { return lease.sources[i].ID < lease.sources[j].ID })
	inventory, err := observeStable(ctx, lease.sources, reader)
	if err != nil {
		return nil, err
	}
	lease.inventory = inventory
	return lease, nil
}

// validSourceID confines internal source keys to bounded path-free identifiers.
func validSourceID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, char := range id {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' || char == '.') {
			return false
		}
	}
	return id != "." && id != ".."
}

// duplicateDirectory holds the os.File reference while duplicating it with
// CLOEXEC, rejecting O_PATH/writable/non-directory descriptors first.
func duplicateDirectory(file *os.File) (*os.File, error) {
	connection, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	fd := -1
	var inner error
	err = connection.Control(func(raw uintptr) {
		flags, flagErr := unix.FcntlInt(raw, unix.F_GETFL, 0)
		if flagErr != nil || flags&unix.O_PATH != 0 || flags&unix.O_ACCMODE != unix.O_RDONLY {
			inner = errors.Join(flagErr, errors.New("I/O source requires readable read-only directory FD"))
			return
		}
		var st unix.Stat_t
		if inner = unix.Fstat(int(raw), &st); inner != nil {
			return
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Nlink == 0 {
			inner = errors.New("I/O source is not a linked directory")
			return
		}
		fd, inner = unix.FcntlInt(raw, unix.F_DUPFD_CLOEXEC, 0)
	})
	if err = errors.Join(err, inner); err != nil {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), "managed-io-source"), nil
}

// observeStable brackets two full source inventories with boot and mount
// namespace identity. Disk/mount changes in any source reject the whole result.
func observeStable(ctx context.Context, sources []Source, reader hostReader) (Inventory, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before, err := observeOnce(ctx, sources, reader)
	if err != nil {
		return Inventory{}, err
	}
	after, err := observeOnce(ctx, sources, reader)
	if err != nil {
		return Inventory{}, err
	}
	if !reflect.DeepEqual(before, after) {
		return Inventory{}, errors.New("managed I/O inventory changed between complete observations")
	}
	return before, nil
}

// observeOnce correlates each retained FD to one exact mountinfo entry and
// whole-disk sysfs identity, rejecting missing/unsupported sources as a group.
func observeOnce(ctx context.Context, sources []Source, reader hostReader) (Inventory, error) {
	if err := ctx.Err(); err != nil {
		return Inventory{}, err
	}
	boot, namespace, err := reader.epoch()
	if err != nil || !canonicalUUID(boot) || namespace.Device == 0 || namespace.Inode == 0 {
		return Inventory{}, errors.Join(err, errors.New("I/O binding boot or mount namespace unavailable"))
	}
	raw, err := reader.mountinfo()
	if err != nil {
		return Inventory{}, err
	}
	mounts, err := parseMounts(raw)
	if err != nil {
		return Inventory{}, err
	}
	result := Inventory{Version: 1, BootID: boot, Namespace: namespace}
	disks := make(map[cgroupv2.IODevice]Disk)
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return Inventory{}, err
		}
		directory, unique, err := reader.directory(source.File)
		if err != nil {
			return Inventory{}, fmt.Errorf("I/O source %s: %w", source.ID, err)
		}
		device := cgroupv2.IODevice{Major: unix.Major(directory.Device), Minor: unix.Minor(directory.Device)}
		if directory.Inode == 0 || unique == 0 || directory.MountID == 0 || directory.Mode&unix.S_IFMT != unix.S_IFDIR || device.Validate() != nil || !canonicalHexUUID(directory.FilesystemUUID) {
			return Inventory{}, errors.New("I/O source lacks complete ext4 identity")
		}
		mount, ok := mounts[directory.MountID]
		if !ok || mount.device != device || mount.filesystem != "ext4" {
			return Inventory{}, errors.New("I/O source has no exact ext4 mountinfo identity")
		}
		if !mount.daxNever {
			return Inventory{}, errors.New("I/O binding requires explicit ext4 dax=never")
		}
		disk, err := reader.disk(device)
		if err != nil {
			return Inventory{}, err
		}
		if disk.Device.Validate() != nil || disk.DiskSequence == 0 || disk.SysfsDevice == 0 || disk.SysfsInode == 0 || !physicalSysfsPath(disk.SysfsPath) {
			return Inventory{}, errors.New("I/O source lacks physical whole-disk identity")
		}
		if previous, exists := disks[disk.Device]; exists && previous != disk {
			return Inventory{}, errors.New("sources disagree about one whole disk identity")
		}
		disks[disk.Device] = disk
		result.Sources = append(result.Sources, SourceIdentity{ID: source.ID, Directory: directory, UniqueMountID: unique, MountDigest: mount.digest, Disk: disk})
	}
	afterBoot, afterNamespace, err := reader.epoch()
	if err != nil || boot != afterBoot || namespace != afterNamespace {
		return Inventory{}, errors.Join(err, errors.New("I/O source boot or mount namespace changed"))
	}
	if err := ctx.Err(); err != nil {
		return Inventory{}, err
	}
	return result, nil
}

// Verify re-observes all original FDs and current backing disks. A closed lease,
// changed mount, reused major/minor or changed diskseq cannot yield a usable plan.
func (lease *Lease) Verify(ctx context.Context) error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	return lease.verifyLocked(ctx)
}

// verifyLocked requires the lease mutex so Close cannot recycle a retained FD
// while either of the two complete evidence rounds is in progress.
func (lease *Lease) verifyLocked(ctx context.Context) error {
	if ctx == nil || lease.closed {
		return errors.New("I/O binding lease is closed or context is missing")
	}
	now, err := observeStable(ctx, lease.sources, lease.reader)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(now, lease.inventory) {
		return errors.New("I/O binding differs from retained original inventory")
	}
	return nil
}

// Inventory returns a detached diagnostic copy; callers cannot alter the lease
// or recreate its live descriptor authority by modifying this result.
func (lease *Lease) Inventory() Inventory {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	result := lease.inventory
	result.Sources = append([]SourceIdentity(nil), result.Sources...)
	return result
}

// Plan verifies all retained sources before mapping the same limits onto every
// unique whole disk. A partition never becomes an io.max key. The caller must
// hold lifecycle/storage locks through controller use.
func (lease *Lease) Plan(ctx context.Context, limits cgroupv2.IOLimits) ([]cgroupv2.IODeviceLimit, error) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if err := lease.verifyLocked(ctx); err != nil {
		return nil, err
	}
	seen := make(map[cgroupv2.IODevice]bool)
	var rows []cgroupv2.IODeviceLimit
	for _, source := range lease.inventory.Sources {
		device := source.Disk.Device
		if !seen[device] {
			seen[device] = true
			rows = append(rows, cgroupv2.IODeviceLimit{Device: device, Limits: limits})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].Device.Major < rows[j].Device.Major || rows[i].Device.Major == rows[j].Device.Major && rows[i].Device.Minor < rows[j].Device.Minor
	})
	return rows, nil
}

// Close closes only the observer's duplicated descriptors and is idempotent.
// It never releases storage ownership, deletes data or changes controller state.
func (lease *Lease) Close() error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.closed {
		return nil
	}
	lease.closed = true
	var result error
	for _, source := range lease.sources {
		result = errors.Join(result, source.File.Close())
	}
	lease.sources = nil
	return result
}
