package main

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
	imagepkg "mydocker/internal/image"
)

const maximumManagedMountInfoBytes = 4 << 20
const maximumManagedDeviceModelBytes = 4096
const maximumManagedMountEntries = 65536

// managedStorageHostReader isolates the three read-only host observations needed for deterministic provenance tests.
type managedStorageHostReader struct {
	readMountInfo    func() ([]byte, error)
	inspectDirectory func(string) (managedDirectoryObservation, error)
	deviceModel      func(uint32, uint32) (string, string, error)
}

// managedDirectoryObservation binds an opened directory inode to the exact
// mount ID exported by statx without retaining its host pathname.
type managedDirectoryObservation struct {
	major   uint32
	minor   uint32
	inode   uint64
	mountID uint64
}

// managedMountEntry is the path-bearing private parse result that is never projected through the public API.
type managedMountEntry struct {
	mountID            uint64
	mountPoint         string
	filesystem         string
	options            []string
	superOptionsSHA256 string
	major              uint32
	minor              uint32
}

// productionManagedStorageHostReader returns bounded Linux readers without any mutation capability.
func productionManagedStorageHostReader() managedStorageHostReader {
	return managedStorageHostReader{
		readMountInfo:    readManagedMountInfo,
		inspectDirectory: inspectManagedStorageDirectory,
		deviceModel:      readManagedDeviceModel,
	}
}

// collectManagedStorageIdentity snapshots every configured M4 storage root
// only when its directory and mount facts remain stable across bounded reads.
func collectManagedStorageIdentity(config daemonConfig, reader managedStorageHostReader) v1.ManagedStorageIdentity {
	unavailable := v1.ManagedStorageIdentity{
		Source:            v1.ManagedStorageIdentitySource,
		Unavailable:       true,
		UnavailableReason: v1.ManagedStorageUnavailableNotConfigured,
	}
	if config.imageRoot == "" {
		return unavailable
	}
	unavailable.UnavailableReason = v1.ManagedStorageUnavailableInspection
	if reader.readMountInfo == nil || reader.inspectDirectory == nil || reader.deviceModel == nil {
		return unavailable
	}
	imageRoot, err := inspectManagedStorageLocation(config.imageRoot, reader)
	if err != nil {
		return unavailable
	}
	layoutIDs := make([]string, 0, len(config.ociLayouts))
	for id := range config.ociLayouts {
		layoutIDs = append(layoutIDs, string(id))
	}
	sort.Strings(layoutIDs)
	layouts := make([]v1.OCIManagedStorageIdentity, 0, len(layoutIDs))
	for _, id := range layoutIDs {
		location, locationErr := inspectManagedStorageLocation(config.ociLayouts[imagepkg.LayoutID(id)], reader)
		if locationErr != nil {
			return unavailable
		}
		layouts = append(layouts, v1.OCIManagedStorageIdentity{LayoutID: id, Storage: location})
	}
	identity := v1.ManagedStorageIdentity{
		Source:     v1.ManagedStorageIdentitySource,
		ImageRoot:  &imageRoot,
		OCILayouts: layouts,
	}
	if err := identity.Validate(); err != nil {
		return unavailable
	}
	return identity
}

// inspectManagedStorageLocation brackets two mountinfo snapshots and device
// evidence with stable no-symlink directory observations, accepting only one
// exact mount ID whose path-free filesystem facts remain unchanged.
func inspectManagedStorageLocation(path string, reader managedStorageHostReader) (v1.ManagedStorageLocationIdentity, error) {
	before, err := reader.inspectDirectory(path)
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, err
	}
	beforeEntry, err := readManagedMountEntry(reader, before.mountID)
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, err
	}
	if before.major != beforeEntry.major || before.minor != beforeEntry.minor {
		return v1.ManagedStorageLocationIdentity{}, errors.New("managed storage stat device does not match mountinfo")
	}
	model, source, err := reader.deviceModel(beforeEntry.major, beforeEntry.minor)
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, err
	}
	afterEntry, err := readManagedMountEntry(reader, before.mountID)
	if err != nil {
		return v1.ManagedStorageLocationIdentity{}, err
	}
	after, err := reader.inspectDirectory(path)
	if err != nil || after != before {
		return v1.ManagedStorageLocationIdentity{}, errors.New("managed storage directory identity changed during inspection")
	}
	if !sameManagedMountFacts(beforeEntry, afterEntry) {
		return v1.ManagedStorageLocationIdentity{}, errors.New("managed storage mount facts changed during inspection")
	}
	identity := v1.ManagedStorageLocationIdentity{
		Filesystem:         beforeEntry.filesystem,
		MountOptions:       append([]string(nil), beforeEntry.options...),
		SuperOptionsSHA256: beforeEntry.superOptionsSHA256,
		Device: v1.ManagedStorageDeviceIdentity{
			Major: beforeEntry.major, Minor: beforeEntry.minor, Model: model, ModelSource: source,
		},
	}
	if err := identity.Validate("managed_storage.location"); err != nil {
		return v1.ManagedStorageLocationIdentity{}, err
	}
	return identity, nil
}

// readManagedMountEntry reads one bounded mountinfo snapshot and selects one
// unique entry by the statx mount ID without returning its private mountpoint.
func readManagedMountEntry(reader managedStorageHostReader, mountID uint64) (managedMountEntry, error) {
	if reader.readMountInfo == nil {
		return managedMountEntry{}, errors.New("managed storage mount reader is unavailable")
	}
	payload, err := reader.readMountInfo()
	if err != nil {
		return managedMountEntry{}, errors.New("cannot read managed storage mount identity")
	}
	entries, err := parseManagedMountInfo(payload)
	if err != nil {
		return managedMountEntry{}, errors.New("cannot parse managed storage mount identity")
	}
	entry, found := selectManagedMountEntry(entries, mountID)
	if !found {
		return managedMountEntry{}, errors.New("managed storage root has no unique mountinfo identity")
	}
	return entry, nil
}

// sameManagedMountFacts compares only the path-free fields published by storage
// provenance and deliberately excludes private mountpoint strings.
func sameManagedMountFacts(left, right managedMountEntry) bool {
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

// inspectManagedStorageDirectory opens every absolute path component with
// O_NOFOLLOW and obtains a mount ID from the retained final descriptor.
func inspectManagedStorageDirectory(path string) (managedDirectoryObservation, error) {
	if path == "" || strings.ContainsRune(path, '\x00') || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return managedDirectoryObservation{}, errors.New("managed storage root must be a clean absolute non-root path")
	}
	currentFD, err := unix.Open(string(filepath.Separator), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return managedDirectoryObservation{}, errors.New("cannot open managed storage path root")
	}
	defer func() { _ = unix.Close(currentFD) }()
	for _, component := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		if component == "" || component == "." || component == ".." {
			return managedDirectoryObservation{}, errors.New("managed storage root has an invalid component")
		}
		nextFD, openErr := unix.Openat(currentFD, component, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			return managedDirectoryObservation{}, errors.New("managed storage root contains a symlink or unavailable directory")
		}
		if closeErr := unix.Close(currentFD); closeErr != nil {
			_ = unix.Close(nextFD)
			return managedDirectoryObservation{}, errors.New("cannot close managed storage path component")
		}
		currentFD = nextFD
	}
	var ordinary unix.Stat_t
	if err := unix.Fstat(currentFD, &ordinary); err != nil || ordinary.Mode&unix.S_IFMT != unix.S_IFDIR {
		return managedDirectoryObservation{}, errors.New("managed storage root is not an opened directory")
	}
	var extended unix.Statx_t
	if err := unix.Statx(currentFD, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &extended); err != nil {
		return managedDirectoryObservation{}, errors.New("managed storage mount identity is unavailable")
	}
	if extended.Mask&unix.STATX_MNT_ID == 0 || extended.Mode&unix.S_IFMT != unix.S_IFDIR ||
		extended.Dev_major != uint32(unix.Major(uint64(ordinary.Dev))) || extended.Dev_minor != uint32(unix.Minor(uint64(ordinary.Dev))) || extended.Ino != ordinary.Ino {
		return managedDirectoryObservation{}, errors.New("managed storage descriptor observations disagree")
	}
	return managedDirectoryObservation{
		major: extended.Dev_major, minor: extended.Dev_minor, inode: extended.Ino, mountID: extended.Mnt_id,
	}, nil
}

// readManagedMountInfo returns one bounded snapshot of the daemon's current mount namespace.
func readManagedMountInfo() ([]byte, error) {
	handle, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	payload, err := io.ReadAll(io.LimitReader(handle, maximumManagedMountInfoBytes+1))
	if err != nil {
		return nil, err
	}
	if len(payload) > maximumManagedMountInfoBytes {
		return nil, errors.New("mountinfo exceeds managed storage inspection bound")
	}
	return payload, nil
}

// parseManagedMountInfo accepts the documented Linux mountinfo shape and retains only path-free mount facts plus a private match key.
func parseManagedMountInfo(payload []byte) ([]managedMountEntry, error) {
	if len(payload) == 0 || len(payload) > maximumManagedMountInfoBytes || !utf8.Valid(payload) {
		return nil, errors.New("mountinfo is empty, oversized, or invalid UTF-8")
	}
	entries := make([]managedMountEntry, 0, 32)
	scanner := bufio.NewScanner(strings.NewReader(string(payload)))
	scanner.Buffer(make([]byte, 4096), maximumManagedMountInfoBytes)
	for scanner.Scan() {
		if len(entries) == maximumManagedMountEntries {
			return nil, errors.New("mountinfo entry count exceeds inspection bound")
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
		major, minor, err := parseManagedDeviceNumber(fields[2])
		if err != nil {
			return nil, err
		}
		mountPoint, err := decodeManagedMountInfoPath(fields[4])
		if err != nil || mountPoint == "" || mountPoint[0] != '/' {
			return nil, errors.New("mountinfo entry has an invalid mount point")
		}
		options := sortedManagedMountOptions(fields[5])
		mountID, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || mountID == 0 {
			return nil, errors.New("mountinfo mount ID is malformed")
		}
		entry := managedMountEntry{
			mountID:            mountID,
			mountPoint:         mountPoint,
			filesystem:         fields[separator+1],
			options:            options,
			superOptionsSHA256: managedSuperOptionsDigest(fields[separator+3]),
			major:              major,
			minor:              minor,
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("mountinfo contains no entries")
	}
	return entries, nil
}

// parseManagedDeviceNumber decodes one kernel major:minor pair without truncation.
func parseManagedDeviceNumber(value string) (uint32, uint32, error) {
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

// sortedManagedMountOptions canonicalizes the VFS option column without copying path-bearing superblock options.
func sortedManagedMountOptions(value string) []string {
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

// managedSuperOptionsDigest binds the complete canonical superblock option
// field without exposing path-bearing values such as OverlayFS lowerdirs.
func managedSuperOptionsDigest(value string) string {
	options := strings.Split(value, ",")
	sort.Strings(options)
	digest := sha256.Sum256([]byte(strings.Join(options, "\x00")))
	return "sha256:" + hex.EncodeToString(digest[:])
}

// selectManagedMountEntry selects exactly one statx-correlated mount ID and
// rejects duplicate kernel identities rather than falling back to path prefixes.
func selectManagedMountEntry(entries []managedMountEntry, mountID uint64) (managedMountEntry, bool) {
	var selected managedMountEntry
	found := false
	for _, entry := range entries {
		if entry.mountID == mountID {
			if found {
				return managedMountEntry{}, false
			}
			selected = entry
			found = true
		}
	}
	return selected, found
}

// decodeManagedMountInfoPath restores the kernel's four documented octal escapes without accepting ambiguous backslashes.
func decodeManagedMountInfoPath(value string) (string, error) {
	var decoded strings.Builder
	decoded.Grow(len(value))
	for index := 0; index < len(value); index++ {
		if value[index] != '\\' {
			decoded.WriteByte(value[index])
			continue
		}
		if index+3 >= len(value) {
			return "", errors.New("mountinfo path contains a truncated escape")
		}
		escape := value[index+1 : index+4]
		switch escape {
		case "040":
			decoded.WriteByte(' ')
		case "011":
			decoded.WriteByte('\t')
		case "012":
			decoded.WriteByte('\n')
		case "134":
			decoded.WriteByte('\\')
		default:
			return "", errors.New("mountinfo path contains an unsupported escape")
		}
		index += 3
	}
	return decoded.String(), nil
}

// readManagedDeviceModel returns a bounded sysfs model/name or an explicit non-block-device fact.
func readManagedDeviceModel(major, minor uint32) (string, string, error) {
	blockRoot := fmt.Sprintf("/sys/dev/block/%d:%d", major, minor)
	if _, err := os.Stat(blockRoot); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if major == 0 {
				return v1.ManagedStorageModelNotApplicable, v1.ManagedStorageModelSourceNotApplicable, nil
			}
			return "", "", errors.New("nonzero mount device has no sysfs block identity")
		}
		return "", "", err
	}
	candidates := []struct {
		path   string
		source string
	}{
		{path: blockRoot + "/device/model", source: v1.ManagedStorageModelSourceSysfs},
		{path: blockRoot + "/../device/model", source: v1.ManagedStorageModelSourceSysfs},
		{path: blockRoot + "/../../device/model", source: v1.ManagedStorageModelSourceSysfs},
		{path: blockRoot + "/dm/name", source: v1.ManagedStorageModelSourceDeviceMapper},
		{path: blockRoot + "/device/modalias", source: v1.ManagedStorageModelSourceModalias},
		{path: blockRoot + "/../device/modalias", source: v1.ManagedStorageModelSourceModalias},
		{path: blockRoot + "/../../device/modalias", source: v1.ManagedStorageModelSourceModalias},
	}
	for _, candidate := range candidates {
		model, err := readManagedSysfsText(candidate.path)
		if err == nil {
			return model, candidate.source, nil
		}
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", "", err
		}
	}
	return "", "", errors.New("sysfs block device exposes no bounded model identity")
}

// readManagedSysfsText reads one small sysfs attribute and rejects empty or unstable multi-line content.
func readManagedSysfsText(path string) (string, error) {
	handle, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer handle.Close()
	payload, err := io.ReadAll(io.LimitReader(handle, maximumManagedDeviceModelBytes+1))
	if err != nil {
		return "", err
	}
	if len(payload) > maximumManagedDeviceModelBytes {
		return "", errors.New("sysfs device model exceeds inspection bound")
	}
	model := strings.TrimSpace(string(payload))
	if model == "" || strings.ContainsAny(model, "\r\n") {
		return "", errors.New("sysfs device model is empty or multi-line")
	}
	return model, nil
}
