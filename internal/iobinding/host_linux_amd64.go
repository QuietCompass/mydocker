//go:build linux && amd64

package iobinding

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/storagequota"
)

// nativeReader uses only fixed kernel files and borrowed/duplicated directory
// descriptors. No host commands, writable block FDs or cgroup writes occur.
func nativeReader() hostReader {
	return hostReader{epoch: readEpoch, mountinfo: readMountInfo, directory: readDirectory, disk: readDisk}
}

// readBounded opens one read-only non-symlink final component, retains Close
// failures and rejects excess input instead of silently truncating evidence.
func readBounded(path string, maximum int64) (_ []byte, resultErr error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.Join(err, errors.New("I/O identity read failed or exceeded bound"))
	}
	return raw, nil
}

// readMountInfo reads the pinned OS thread's namespace view, not another Go
// thread's namespace. observeStable keeps that thread pinned across both rounds.
func readMountInfo() ([]byte, error) {
	return readBounded("/proc/thread-self/mountinfo", 4<<20)
}

// canonicalUUID accepts exactly one nonzero lowercase kernel UUID spelling.
func canonicalUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	return canonicalHexUUID(value[:8] + value[9:13] + value[14:18] + value[19:23] + value[24:])
}

// canonicalHexUUID validates ext4's full 16-byte UUID without a shortened fsid.
func canonicalHexUUID(value string) bool {
	if len(value) != 32 || value != strings.ToLower(value) {
		return false
	}
	raw, err := hex.DecodeString(value)
	return err == nil && !bytes.Equal(raw, make([]byte, 16))
}

// readEpoch brackets an opened nsfs mount namespace with the canonical boot ID.
// The proc namespace link is deliberately followed, then verified as nsfs.
func readEpoch() (_ string, _ NamespaceIdentity, resultErr error) {
	before, err := readBounded("/proc/sys/kernel/random/boot_id", 37)
	if err != nil || len(before) != 37 || before[36] != '\n' || !canonicalUUID(string(before[:36])) {
		return "", NamespaceIdentity{}, errors.Join(err, errors.New("invalid I/O boot identity"))
	}
	file, err := os.Open("/proc/thread-self/ns/mnt")
	if err != nil {
		return "", NamespaceIdentity{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	var st unix.Stat_t
	var fs unix.Statfs_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return "", NamespaceIdentity{}, err
	}
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil || fs.Type != unix.NSFS_MAGIC || st.Ino == 0 || st.Dev == 0 {
		return "", NamespaceIdentity{}, errors.Join(err, errors.New("I/O mount namespace is not nsfs"))
	}
	after, err := readBounded("/proc/sys/kernel/random/boot_id", 37)
	if err != nil || !bytes.Equal(before, after) {
		return "", NamespaceIdentity{}, errors.Join(err, errors.New("I/O boot identity changed"))
	}
	return string(before[:36]), NamespaceIdentity{Device: uint64(st.Dev), Inode: st.Ino}, nil
}

// readDirectory combines the existing ext4 UUID/generation observer with a
// separate STATX_MNT_ID_UNIQUE read, bracketing it by unchanged full identities.
func readDirectory(file *os.File) (storagequota.DirectoryObservation, uint64, error) {
	before, err := storagequota.ObserveDirectory(file)
	if err != nil {
		return storagequota.DirectoryObservation{}, 0, err
	}
	if err := verifyExt4SingleDevice(file, before.Device); err != nil {
		return storagequota.DirectoryObservation{}, 0, err
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return storagequota.DirectoryObservation{}, 0, err
	}
	var unique unix.Statx_t
	var inner error
	const mask = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_INO | unix.STATX_UID | unix.STATX_GID | unix.STATX_MNT_ID_UNIQUE
	err = connection.Control(func(fd uintptr) {
		inner = unix.Statx(int(fd), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, mask, &unique)
	})
	if err = errors.Join(err, inner); err != nil {
		return storagequota.DirectoryObservation{}, 0, err
	}
	if unique.Mask&mask != mask || unique.Mask&unix.STATX_MNT_ID != 0 || unique.Mnt_id == 0 || unique.Ino != before.Inode || unix.Mkdev(unique.Dev_major, unique.Dev_minor) != before.Device || uint32(unique.Mode) != before.Mode || unique.Uid != before.UID || unique.Gid != before.GID {
		return storagequota.DirectoryObservation{}, 0, errors.New("I/O unique mount ID lacks matching directory facts")
	}
	after, err := storagequota.ObserveDirectory(file)
	if err != nil || before != after {
		return storagequota.DirectoryObservation{}, 0, errors.Join(err, errors.New("I/O directory changed across unique mount read"))
	}
	return before, unique.Mnt_id, nil
}

// mountEntry retains the exact mount identity and digest of all kernel fields.
type mountEntry struct {
	device     cgroupv2.IODevice
	filesystem string
	digest     string
	daxNever   bool
}

// parseUnsigned accepts only canonical decimal kernel values with no signs or
// leading zero aliases; zero is validated separately for each field's meaning.
func parseUnsigned(raw string, bits int) (uint64, error) {
	value, err := strconv.ParseUint(raw, 10, bits)
	if err != nil || strconv.FormatUint(value, 10) != raw {
		return 0, errors.New("noncanonical kernel identity number")
	}
	return value, nil
}

// parseDevice preserves full Linux device widths and allows anonymous mountinfo
// devices; callers separately reject anonymous devices as enforcement targets.
func parseDevice(raw string) (cgroupv2.IODevice, error) {
	parts := strings.Split(raw, ":")
	if len(parts) != 2 {
		return cgroupv2.IODevice{}, errors.New("invalid kernel device pair")
	}
	major, a := parseUnsigned(parts[0], 32)
	minor, b := parseUnsigned(parts[1], 32)
	if a != nil || b != nil || major > 4095 || minor > 1048575 {
		return cgroupv2.IODevice{}, errors.New("kernel device pair outside Linux encoding")
	}
	return cgroupv2.IODevice{Major: uint32(major), Minor: uint32(minor)}, nil
}

// parseMounts parses the entire bounded kernel inventory and rejects duplicate
// mount IDs anywhere, including entries unrelated to the requested source.
func parseMounts(raw []byte) (map[uint64]mountEntry, error) {
	if len(raw) == 0 || len(raw) > 4<<20 || raw[len(raw)-1] != '\n' || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("incomplete or invalid I/O mountinfo inventory")
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) > 65536 {
		return nil, errors.New("I/O mount inventory exceeds entry bound")
	}
	result := make(map[uint64]mountEntry)
	for _, line := range lines {
		fields := strings.Split(line, " ")
		separator := -1
		for i, field := range fields {
			if field == "" {
				return nil, errors.New("empty mountinfo field")
			}
			if field == "-" {
				if separator >= 0 {
					return nil, errors.New("duplicate mountinfo separator")
				}
				separator = i
			}
		}
		if separator < 6 || separator+4 != len(fields) || !strings.HasPrefix(fields[4], "/") {
			return nil, errors.New("invalid mountinfo field shape")
		}
		id, a := parseUnsigned(fields[0], 64)
		parent, b := parseUnsigned(fields[1], 64)
		device, c := parseDevice(fields[2])
		if a != nil || b != nil || c != nil || id == 0 || parent == 0 {
			return nil, errors.New("invalid mountinfo identity")
		}
		if !inventoryMountRoot(fields[3], fields[separator+1], fields[separator+2], device) {
			return nil, errors.New("invalid I/O mountinfo root field")
		}
		if _, exists := result[id]; exists {
			return nil, errors.New("duplicate I/O mount ID")
		}
		digest := sha256.Sum256([]byte(line))
		result[id] = mountEntry{device: device, filesystem: fields[separator+1], digest: hex.EncodeToString(digest[:]), daxNever: explicitDAXNever(fields[separator+3])}
	}
	return result, nil
}

// inventoryMountRoot permits the kernel's nsfs mount-namespace label only for
// an anonymous nsfs row. It is retained as raw evidence, never used as a path or
// source authority; observeOnce still requires each original source to be ext4.
func inventoryMountRoot(root, filesystem, source string, device cgroupv2.IODevice) bool {
	if strings.HasPrefix(root, "/") {
		return true
	}
	if filesystem != "nsfs" || source != "nsfs" || device.Major != 0 || !strings.HasPrefix(root, "mnt:[") || !strings.HasSuffix(root, "]") {
		return false
	}
	inode, err := parseUnsigned(strings.TrimSuffix(strings.TrimPrefix(root, "mnt:["), "]"), 32)
	return err == nil && inode != 0
}

// explicitDAXNever requires one unambiguous filesystem-wide policy. A directory
// without S_DAX cannot establish that descendants will avoid DAX I/O bypass.
func explicitDAXNever(options string) bool {
	count := 0
	for _, option := range strings.Split(options, ",") {
		if option == "dax" || strings.HasPrefix(option, "dax=") {
			if option != "dax=never" {
				return false
			}
			count++
		}
	}
	return count == 1
}

// physicalSysfsPath excludes software block stacks such as dm/md/loop, which
// need their own proven resolution protocol before they can be admitted.
func physicalSysfsPath(path string) bool {
	return filepath.Clean(path) == path && strings.HasPrefix(path, "/sys/devices/") && !strings.HasPrefix(path, "/sys/devices/virtual/") && path != "/sys/devices/virtual"
}

// readDisk resolves a filesystem device or partition to a physical whole disk,
// using two matching sysfs observations. Linux io.max rejects partition keys.
func readDisk(device cgroupv2.IODevice) (Disk, error) {
	return resolveDisk(device, filepath.EvalSymlinks, readDiskPath)
}

// resolveDisk checks the permitted sysfs symlink and complete disk evidence in
// two rounds. Injected read-only functions exercise replacement races in tests.
func resolveDisk(device cgroupv2.IODevice, resolve func(string) (string, error), inspect func(string, cgroupv2.IODevice) (Disk, error)) (Disk, error) {
	if err := device.Validate(); err != nil {
		return Disk{}, err
	}
	link := filepath.Join("/sys/dev/block", device.String())
	resolved, err := resolve(link)
	if err != nil {
		return Disk{}, err
	}
	if !physicalSysfsPath(resolved) {
		return Disk{}, errors.New("I/O backing device is not physical sysfs")
	}
	first, err := inspect(resolved, device)
	if err != nil {
		return Disk{}, err
	}
	resolvedAgain, err := resolve(link)
	if err != nil || resolvedAgain != resolved {
		return Disk{}, errors.Join(err, errors.New("I/O sysfs device link changed"))
	}
	second, err := inspect(resolved, device)
	if err != nil || first != second {
		return Disk{}, errors.Join(err, errors.New("I/O physical disk identity changed"))
	}
	return first, nil
}

// readDiskPath checks the original filesystem-device node and its whole-disk
// parent. Only absent partition metadata selects the whole-disk case; permission
// errors or malformed partition values never silently change the resolution.
func readDiskPath(path string, device cgroupv2.IODevice) (Disk, error) {
	return inspectDiskPath(path, device, openDiskNode)
}

// diskNode retains a sysfs directory and read-only bounded child operations.
// Close belongs to the observer and every error invalidates the whole result.
type diskNode struct {
	read     func(string, int64) ([]byte, error)
	identity func() (uint64, uint64, error)
	close    func() error
}

// openDiskNode adapts an original sysfs directory FD to deterministic inspection.
func openDiskNode(path string) (diskNode, error) {
	file, err := openSysfsDirectory(path)
	if err != nil {
		return diskNode{}, err
	}
	return diskNode{read: func(name string, maximum int64) ([]byte, error) { return readSysfsFile(file, name, maximum) }, identity: func() (uint64, uint64, error) {
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			return 0, 0, err
		}
		return uint64(stat.Dev), stat.Ino, nil
	}, close: file.Close}, nil
}

// inspectDiskPath keeps both original nodes open across all attribute reads.
// An absent partition field is the only supported route to a whole disk.
func inspectDiskPath(path string, device cgroupv2.IODevice, open func(string) (diskNode, error)) (_ Disk, resultErr error) {
	source, err := open(path)
	if err != nil {
		return Disk{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, source.close()) }()
	observed, err := readNodeDevice(source)
	if err != nil || observed != device {
		return Disk{}, errors.Join(err, errors.New("I/O source sysfs dev differs"))
	}
	wholePath := path
	partition, err := source.read("partition", 32)
	if err == nil {
		number, parseErr := parseUnsigned(strings.TrimSuffix(string(partition), "\n"), 32)
		if parseErr != nil || number == 0 || len(partition) == 0 || partition[len(partition)-1] != '\n' {
			return Disk{}, errors.New("invalid I/O partition number")
		}
		wholePath = filepath.Dir(path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return Disk{}, err
	}
	if !physicalSysfsPath(wholePath) {
		return Disk{}, errors.New("I/O whole-disk path is not physical")
	}
	whole, err := open(wholePath)
	if err != nil {
		return Disk{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, whole.close()) }()
	if _, err := whole.read("partition", 32); !errors.Is(err, os.ErrNotExist) {
		return Disk{}, errors.Join(err, errors.New("I/O target is a partition or unknown"))
	}
	actual, err := readNodeDevice(whole)
	if err != nil || actual.Validate() != nil {
		return Disk{}, errors.Join(err, errors.New("invalid I/O whole disk device"))
	}
	if wholePath == path && actual != device {
		return Disk{}, errors.New("I/O whole disk number changed")
	}
	rawSequence, err := whole.read("diskseq", 32)
	if err != nil || len(rawSequence) == 0 || rawSequence[len(rawSequence)-1] != '\n' {
		return Disk{}, errors.Join(err, errors.New("missing I/O disk sequence"))
	}
	sequence, err := parseUnsigned(string(rawSequence[:len(rawSequence)-1]), 64)
	if err != nil || sequence == 0 {
		return Disk{}, errors.New("invalid I/O disk sequence")
	}
	sysdev, inode, err := whole.identity()
	if err != nil || sysdev == 0 || inode == 0 {
		return Disk{}, errors.Join(err, errors.New("missing sysfs node identity"))
	}
	return Disk{Device: actual, DiskSequence: sequence, SysfsDevice: sysdev, SysfsInode: inode, SysfsPath: wholePath}, nil
}

// openSysfsDirectory opens only a resolved physical directory and confirms the
// kernel filesystem magic; a substituted ordinary directory cannot supply facts.
func openSysfsDirectory(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil || fs.Type != unix.SYSFS_MAGIC {
		return nil, errors.Join(err, errors.New("I/O identity directory is not sysfs"), file.Close())
	}
	return file, nil
}

// readSysfsFile uses an original directory FD and a single fixed child name;
// proc path reopening and symlink-following attribute reads are not used.
func readSysfsFile(directory *os.File, name string, maximum int64) (_ []byte, resultErr error) {
	if name != "dev" && name != "partition" && name != "diskseq" {
		return nil, errors.New("unsupported I/O sysfs attribute")
	}
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.Join(err, errors.New("oversized I/O sysfs attribute"))
	}
	return raw, nil
}

// readNodeDevice validates one complete newline-terminated sysfs dev record.
func readNodeDevice(directory diskNode) (cgroupv2.IODevice, error) {
	raw, err := directory.read("dev", 32)
	if err != nil || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return cgroupv2.IODevice{}, errors.Join(err, fmt.Errorf("incomplete I/O sysfs dev"))
	}
	return parseDevice(string(raw[:len(raw)-1]))
}
