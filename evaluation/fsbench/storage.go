package fsbench

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	v1 "mydocker/api/runtime/v1"
)

const (
	maximumStorageMountInfoBytes = 4 << 20
	maximumStorageMountEntries   = 65536
	maximumStorageModelBytes     = 4096
)

type storageDirectoryObservation struct {
	major   uint32
	minor   uint32
	inode   uint64
	mountID uint64
}

type storageMountEntry struct {
	mountID            uint64
	filesystem         string
	options            []string
	superOptionsSHA256 string
	major              uint32
	minor              uint32
}

// InspectStorage returns the same path-free filesystem/device identity used by
// daemon managed-storage provenance while retaining no caller-supplied path.
func InspectStorage(path string) (v1.ManagedStorageLocationIdentity, error) {
	before, err := inspectStorageDirectory(path)
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, err
	}
	payload, err := readStorageMountInfo()
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, errors.New("cannot read filesystem mount identity")
	}
	entries, err := parseStorageMountInfo(payload)
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, err
	}
	entry, found := selectStorageMountEntry(entries, before.mountID)
	if !found || entry.major != before.major || entry.minor != before.minor {
		return v1.ManagedStorageLocationIdentity{}, errors.New("filesystem mount identity is inconsistent")
	}
	model, source, err := readStorageDeviceModel(entry.major, entry.minor)
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, errors.New("filesystem device identity is unavailable")
	}
	after, err := inspectStorageDirectory(path)
	if err != nil || after != before {
		return v1.ManagedStorageLocationIdentity{}, errors.New("filesystem directory identity changed during inspection")
	}
	afterPayload, err := readStorageMountInfo()
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, errors.New("cannot reread filesystem mount identity")
	}
	afterEntries, err := parseStorageMountInfo(afterPayload)
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, err
	}
	afterEntry, found := selectStorageMountEntry(afterEntries, before.mountID)
	if !found || !sameStorageMountFacts(entry, afterEntry) {
		return v1.ManagedStorageLocationIdentity{}, errors.New("filesystem mount facts changed during inspection")
	}
	identity := v1.ManagedStorageLocationIdentity{
		Filesystem:         entry.filesystem,
		MountOptions:       append([]string(nil), entry.options...),
		SuperOptionsSHA256: entry.superOptionsSHA256,
		Device: v1.ManagedStorageDeviceIdentity{
			Major: entry.major, Minor: entry.minor, Model: model, ModelSource: source,
		},
	}
	if err := identity.Validate("storage"); err != nil {
		return v1.ManagedStorageLocationIdentity{}, errors.New("filesystem identity violates the public contract")
	}
	return identity, nil
}

// sameStorageMountFacts compares every path-free field exported to benchmark
// evidence so a concurrent remount cannot qualify using a mixed observation.
func sameStorageMountFacts(left, right storageMountEntry) bool {
	if left.mountID != right.mountID || left.filesystem != right.filesystem || left.superOptionsSHA256 != right.superOptionsSHA256 || left.major != right.major || left.minor != right.minor || len(left.options) != len(right.options) {
		return false
	}
	for index := range left.options {
		if left.options[index] != right.options[index] {
			return false
		}
	}
	return true
}

// inspectStorageDirectory opens every absolute component without following a
// symlink and correlates the retained directory descriptor with a mount ID.
func inspectStorageDirectory(path string) (storageDirectoryObservation, error) {
	if path == "" || strings.ContainsRune(path, '\x00') || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return storageDirectoryObservation{}, errors.New("storage root must be a clean absolute non-root path")
	}
	currentFD, err := unix.Open(string(filepath.Separator), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return storageDirectoryObservation{}, errors.New("cannot open storage path root")
	}
	defer func() { _ = unix.Close(currentFD) }()
	for _, component := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		if component == "" || component == "." || component == ".." {
			return storageDirectoryObservation{}, errors.New("storage root has an invalid component")
		}
		nextFD, openErr := unix.Openat(currentFD, component, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			return storageDirectoryObservation{}, errors.New("storage root contains a symlink or unavailable directory")
		}
		if closeErr := unix.Close(currentFD); closeErr != nil {
			_ = unix.Close(nextFD)
			return storageDirectoryObservation{}, errors.New("cannot close storage path component")
		}
		currentFD = nextFD
	}
	var ordinary unix.Stat_t
	if err := unix.Fstat(currentFD, &ordinary); err != nil || ordinary.Mode&unix.S_IFMT != unix.S_IFDIR {
		return storageDirectoryObservation{}, errors.New("storage root is not an opened directory")
	}
	var extended unix.Statx_t
	if err := unix.Statx(currentFD, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &extended); err != nil {
		return storageDirectoryObservation{}, errors.New("storage mount identity is unavailable")
	}
	if extended.Mask&unix.STATX_MNT_ID == 0 || extended.Mode&unix.S_IFMT != unix.S_IFDIR ||
		extended.Dev_major != uint32(unix.Major(uint64(ordinary.Dev))) || extended.Dev_minor != uint32(unix.Minor(uint64(ordinary.Dev))) || extended.Ino != ordinary.Ino {
		return storageDirectoryObservation{}, errors.New("storage descriptor observations disagree")
	}
	return storageDirectoryObservation{major: extended.Dev_major, minor: extended.Dev_minor, inode: extended.Ino, mountID: extended.Mnt_id}, nil
}

// readStorageMountInfo takes one bounded snapshot of the evaluator's mount namespace.
func readStorageMountInfo() ([]byte, error) {
	handle, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	payload, err := io.ReadAll(io.LimitReader(handle, maximumStorageMountInfoBytes+1))
	if err != nil || len(payload) > maximumStorageMountInfoBytes {
		return nil, errors.New("mountinfo exceeds the inspection bound")
	}
	return payload, nil
}

// parseStorageMountInfo retains only exact mount IDs and path-free VFS/device facts.
func parseStorageMountInfo(payload []byte) ([]storageMountEntry, error) {
	if len(payload) == 0 || len(payload) > maximumStorageMountInfoBytes || !utf8.Valid(payload) {
		return nil, errors.New("mountinfo is empty, oversized, or invalid UTF-8")
	}
	entries := make([]storageMountEntry, 0, 32)
	scanner := bufio.NewScanner(strings.NewReader(string(payload)))
	scanner.Buffer(make([]byte, 4096), maximumStorageMountInfoBytes)
	for scanner.Scan() {
		if len(entries) == maximumStorageMountEntries {
			return nil, errors.New("mountinfo contains too many entries")
		}
		fields := strings.Fields(scanner.Text())
		separator := -1
		for index, field := range fields {
			if field == "-" {
				separator = index
				break
			}
		}
		if len(fields) < 10 || separator < 6 || separator+3 >= len(fields) {
			return nil, errors.New("mountinfo entry has an invalid field shape")
		}
		major, minor, err := parseStorageDeviceNumber(fields[2])
		if err != nil {
			return nil, err
		}
		mountID, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || mountID == 0 {
			return nil, errors.New("mountinfo mount ID is malformed")
		}
		entries = append(entries, storageMountEntry{
			mountID: mountID, filesystem: fields[separator+1], options: sortedStorageMountOptions(fields[5]),
			superOptionsSHA256: storageSuperOptionsDigest(fields[separator+3]), major: major, minor: minor,
		})
	}
	if err := scanner.Err(); err != nil || len(entries) == 0 {
		return nil, errors.New("cannot parse a complete mountinfo snapshot")
	}
	return entries, nil
}

// parseStorageDeviceNumber decodes one kernel major:minor pair without truncation.
func parseStorageDeviceNumber(value string) (uint32, uint32, error) {
	majorText, minorText, found := strings.Cut(value, ":")
	if !found || majorText == "" || minorText == "" || strings.Contains(minorText, ":") {
		return 0, 0, errors.New("mountinfo device identity is malformed")
	}
	major, err := strconv.ParseUint(majorText, 10, 32)
	if err != nil {
		return 0, 0, errors.New("mountinfo device major is malformed")
	}
	minor, err := strconv.ParseUint(minorText, 10, 32)
	if err != nil {
		return 0, 0, errors.New("mountinfo device minor is malformed")
	}
	return uint32(major), uint32(minor), nil
}

// sortedStorageMountOptions canonicalizes only the path-free VFS option column.
func sortedStorageMountOptions(value string) []string {
	seen := make(map[string]struct{})
	for _, option := range strings.Split(value, ",") {
		if option != "" {
			seen[option] = struct{}{}
		}
	}
	options := make([]string, 0, len(seen))
	for option := range seen {
		options = append(options, option)
	}
	sort.Strings(options)
	return options
}

// storageSuperOptionsDigest mirrors daemon provenance while retaining only a
// path-free digest of canonical superblock option values.
func storageSuperOptionsDigest(value string) string {
	options := strings.Split(value, ",")
	sort.Strings(options)
	digest := sha256.Sum256([]byte(strings.Join(options, "\x00")))
	return "sha256:" + hex.EncodeToString(digest[:])
}

// selectStorageMountEntry finds exactly one statx-correlated mount record.
func selectStorageMountEntry(entries []storageMountEntry, mountID uint64) (storageMountEntry, bool) {
	var selected storageMountEntry
	found := false
	for _, entry := range entries {
		if entry.mountID != mountID {
			continue
		}
		if found {
			return storageMountEntry{}, false
		}
		selected, found = entry, true
	}
	return selected, found
}

// readStorageDeviceModel returns bounded sysfs model evidence or an explicit
// non-block-device identity for anonymous major-zero filesystems.
func readStorageDeviceModel(major, minor uint32) (string, string, error) {
	blockRoot := fmt.Sprintf("/sys/dev/block/%d:%d", major, minor)
	if _, err := os.Stat(blockRoot); err != nil {
		if errors.Is(err, os.ErrNotExist) && major == 0 {
			return v1.ManagedStorageModelNotApplicable, v1.ManagedStorageModelSourceNotApplicable, nil
		}
		return "", "", errors.New("block device identity is unavailable")
	}
	candidates := []struct {
		path   string
		source string
	}{
		{blockRoot + "/device/model", v1.ManagedStorageModelSourceSysfs},
		{blockRoot + "/../device/model", v1.ManagedStorageModelSourceSysfs},
		{blockRoot + "/../../device/model", v1.ManagedStorageModelSourceSysfs},
		{blockRoot + "/dm/name", v1.ManagedStorageModelSourceDeviceMapper},
		{blockRoot + "/device/modalias", v1.ManagedStorageModelSourceModalias},
		{blockRoot + "/../device/modalias", v1.ManagedStorageModelSourceModalias},
		{blockRoot + "/../../device/modalias", v1.ManagedStorageModelSourceModalias},
	}
	for _, candidate := range candidates {
		model, err := readStorageSysfsText(candidate.path)
		if err == nil {
			return model, candidate.source, nil
		}
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", "", err
		}
	}
	return "", "", errors.New("block device exposes no bounded model identity")
}

// readStorageSysfsText reads one small, single-line model attribute.
func readStorageSysfsText(path string) (string, error) {
	handle, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer handle.Close()
	payload, err := io.ReadAll(io.LimitReader(handle, maximumStorageModelBytes+1))
	if err != nil || len(payload) > maximumStorageModelBytes {
		return "", errors.New("device model exceeds the inspection bound")
	}
	model := strings.TrimSpace(string(payload))
	if model == "" || strings.ContainsAny(model, "\r\n") {
		return "", errors.New("device model is empty or multi-line")
	}
	return model, nil
}
