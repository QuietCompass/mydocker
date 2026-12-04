package isolation

import (
	"errors"
	"fmt"
	"path"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"mydocker/internal/rootfsview"
)

const maximumViewMountInfoBytes = 8 << 20

// inspectPrivateDevptsMounts requires unique, private /dev and /dev/pts mounts
// in a complete dump and rejects any extra mount beneath the new devpts instance.
func inspectPrivateDevptsMounts(payload []byte, dev, pts RootfsViewObjectIdentity, plan rootfsview.Plan) (RootfsViewMountIdentity, error) {
	return inspectPrivateDevptsInventory(payload, dev, pts, plan, nil)
}

// inspectPrivateDevptsInventory checks the entire device view. Only an external
// PID1 observing its held DNS file supplies a root predicate; that view must
// include exactly one private, read-only resolver mount with the matching row.
func inspectPrivateDevptsInventory(payload []byte, dev, pts RootfsViewObjectIdentity, plan rootfsview.Plan, dnsRoot func(RootfsViewMountIdentity) bool) (RootfsViewMountIdentity, error) {
	if len(payload) == 0 || len(payload) > maximumViewMountInfoBytes || payload[len(payload)-1] != '\n' {
		return RootfsViewMountIdentity{}, errors.New("rootfs view mountinfo is empty, oversized or incomplete")
	}
	var foundDev, foundPTS, foundDNS bool
	var result RootfsViewMountIdentity
	seenIDs := make(map[uint64]bool)
	for _, line := range strings.Split(string(payload[:len(payload)-1]), "\n") {
		mount, optional, err := parseRootfsViewMountInfoWithRoot(line, dnsRoot)
		if err != nil {
			return RootfsViewMountIdentity{}, rootfsInventoryParseError("private devpts", line, dnsRoot != nil, err)
		}
		if seenIDs[mount.MountID] {
			return RootfsViewMountIdentity{}, errors.New("rootfs view mountinfo repeats a mount identity")
		}
		seenIDs[mount.MountID] = true
		switch mount.Target {
		case "/etc/resolv.conf":
			if dnsRoot != nil {
				if err := verifyManagedDNSRow(mount, optional, dnsRoot, foundDNS); err != nil {
					return RootfsViewMountIdentity{}, err
				}
				foundDNS = true
			}
		case "/dev":
			if foundDev || len(optional) != 0 || mount.MountID != dev.MountID || mount.DeviceMajor != dev.DeviceMajor ||
				mount.DeviceMinor != dev.DeviceMinor || mount.Filesystem != "tmpfs" || mount.Source != "tmpfs" || mount.Root != "/" ||
				!reflect.DeepEqual(mount.MountOptions, []string{"noexec", "nosuid", "relatime", "rw"}) {
				return RootfsViewMountIdentity{}, errors.New("rootfs view /dev mount differs from its private descriptor")
			}
			foundDev = true
		case plan.MountTarget:
			if foundPTS || len(optional) != 0 || mount.MountID != pts.MountID || mount.ParentMountID != dev.MountID ||
				mount.DeviceMajor != pts.DeviceMajor || mount.DeviceMinor != pts.DeviceMinor {
				return RootfsViewMountIdentity{}, errors.New("rootfs view devpts mount identity is duplicated, propagated or mismatched")
			}
			mount.SuperOptions, err = canonicalDevptsSuperOptions(mount.SuperOptions)
			if err != nil {
				return RootfsViewMountIdentity{}, err
			}
			foundPTS, result = true, mount
		default:
			if strings.HasPrefix(mount.Target, "/dev/") {
				return RootfsViewMountIdentity{}, errors.New("rootfs view has an unexpected device submount")
			}
		}
	}
	if dnsRoot != nil && !foundDNS {
		return RootfsViewMountIdentity{}, errors.New("private devpts observation omits its original DNS mount")
	}
	if !foundDev || !foundPTS {
		return RootfsViewMountIdentity{}, errors.New("rootfs view mountinfo omits /dev or devpts")
	}
	return result, nil
}

// rootfsInventoryParseError adds bounded mount fields to the private PID1
// diagnostic. Ordinary callers keep their original error without path details.
func rootfsInventoryParseError(view, line string, scoped bool, err error) error {
	if scoped {
		fields := strings.Fields(line)
		if len(fields) >= 5 {
			return fmt.Errorf("%s mount ID %.20q root %.160q target %.160q: %w", view, fields[0], fields[3], fields[4], err)
		}
	}
	return err
}

// verifyManagedDNSRow checks the unique private read-only resolver row against
// the original-descriptor predicate shared by the devpts and Workspace owners.
func verifyManagedDNSRow(mount RootfsViewMountIdentity, optional []string, dnsRoot func(RootfsViewMountIdentity) bool, found bool) error {
	if found || len(optional) != 0 || !dnsRoot(mount) || slices.Contains(mount.MountOptions, "rw") {
		return fmt.Errorf("resolver mount %d root %.160q target %.160q differs from its private original", mount.MountID, mount.Root, mount.Target)
	}
	for _, flag := range []string{"ro", "nosuid", "nodev", "noexec"} {
		if !slices.Contains(mount.MountOptions, flag) {
			return fmt.Errorf("resolver mount %d lacks %s", mount.MountID, flag)
		}
	}
	return nil
}

// parseRootfsViewMountInfoWithRoot keeps target paths strict while permitting
// an inventory-specific predicate to recognize a kernel-generated root label.
// Such labels are retained verbatim and never become lookup or effect paths.
func parseRootfsViewMountInfoWithRoot(line string, specialRoot func(RootfsViewMountIdentity) bool) (RootfsViewMountIdentity, []string, error) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return RootfsViewMountIdentity{}, nil, errors.New("rootfs view mountinfo line is incomplete")
	}
	separator := -1
	for index := 6; index < len(fields); index++ {
		if fields[index] == "-" {
			separator = index
			break
		}
	}
	if separator < 6 || len(fields) != separator+4 {
		return RootfsViewMountIdentity{}, nil, errors.New("rootfs view mountinfo separator is malformed")
	}
	mountID, err := viewMountNumber(fields[0], 64, false)
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	parentID, err := viewMountNumber(fields[1], 64, false)
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	device := strings.Split(fields[2], ":")
	if len(device) != 2 {
		return RootfsViewMountIdentity{}, nil, errors.New("rootfs view mountinfo device is malformed")
	}
	major, err := viewMountNumber(device[0], 32, true)
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	minor, err := viewMountNumber(device[1], 32, true)
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	root, err := decodeViewMountField(fields[3])
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	target, err := decodeViewMountField(fields[4])
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	if !path.IsAbs(target) || path.Clean(target) != target {
		return RootfsViewMountIdentity{}, nil, errors.New("rootfs view mountinfo target is not a clean absolute path")
	}
	source, err := decodeViewMountField(fields[separator+2])
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	options, err := viewMountOptions(fields[5])
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	super, err := viewMountOptions(fields[separator+3])
	if err != nil {
		return RootfsViewMountIdentity{}, nil, err
	}
	mount := RootfsViewMountIdentity{MountID: mountID, ParentMountID: parentID, DeviceMajor: uint32(major), DeviceMinor: uint32(minor),
		Root: root, Target: target, Filesystem: fields[separator+1], Source: source, MountOptions: options, SuperOptions: super}
	if (!path.IsAbs(root) || path.Clean(root) != root) && (specialRoot == nil || !specialRoot(mount)) {
		return RootfsViewMountIdentity{}, nil, errors.New("rootfs view mountinfo root is not a clean absolute path or authorized kernel label")
	}
	return mount, fields[6:separator], nil
}

// viewMountNumber rejects signed, overflowed and non-canonical mount identities.
func viewMountNumber(text string, bits int, allowZero bool) (uint64, error) {
	value, err := strconv.ParseUint(text, 10, bits)
	if err != nil || strconv.FormatUint(value, 10) != text || (!allowZero && value == 0) {
		return 0, fmt.Errorf("rootfs view mountinfo has invalid numeric identity %q", text)
	}
	return value, nil
}

// decodeViewMountField accepts only the four escapes emitted by kernel
// mountinfo and never interprets a decoded path as mutation authority.
func decodeViewMountField(text string) (string, error) {
	var output strings.Builder
	for index := 0; index < len(text); index++ {
		if text[index] != '\\' {
			if text[index] == 0 {
				return "", errors.New("rootfs view mountinfo contains a NUL")
			}
			output.WriteByte(text[index])
			continue
		}
		if index+4 > len(text) {
			return "", errors.New("rootfs view mountinfo has a truncated escape")
		}
		switch text[index : index+4] {
		case "\\040":
			output.WriteByte(' ')
		case "\\011":
			output.WriteByte('\t')
		case "\\012":
			output.WriteByte('\n')
		case "\\134":
			output.WriteByte('\\')
		default:
			return "", errors.New("rootfs view mountinfo has an unknown escape")
		}
		index += 3
	}
	return output.String(), nil
}

// viewMountOptions preserves all option names and values while rejecting
// duplicates, including repeated keys with different values.
func viewMountOptions(text string) ([]string, error) {
	options := strings.Split(text, ",")
	seen := make(map[string]bool)
	for _, option := range options {
		key := strings.SplitN(option, "=", 2)[0]
		if key == "" || seen[key] {
			return nil, errors.New("rootfs view mountinfo has an empty or duplicate option")
		}
		seen[key] = true
	}
	sort.Strings(options)
	return options, nil
}

// canonicalDevptsSuperOptions normalizes only kernel octal permission spelling;
// unknown fields and non-canonical counts remain errors rather than being dropped.
func canonicalDevptsSuperOptions(options []string) ([]string, error) {
	canonical := make([]string, 0, len(options))
	for _, option := range options {
		if option == "rw" {
			canonical = append(canonical, option)
			continue
		}
		pair := strings.SplitN(option, "=", 2)
		if len(pair) != 2 || pair[1] == "" {
			return nil, errors.New("devpts superblock option is malformed")
		}
		base := 10
		switch pair[0] {
		case "mode", "ptmxmode":
			base = 8
		case "max":
		default:
			return nil, errors.New("devpts superblock contains an unexpected option")
		}
		for _, digit := range pair[1] {
			if digit < '0' || digit >= rune('0'+base) {
				return nil, errors.New("devpts superblock option is not an unsigned number")
			}
		}
		value, err := strconv.ParseUint(pair[1], base, 32)
		if err != nil || (base == 10 && strconv.FormatUint(value, 10) != pair[1]) {
			return nil, errors.New("devpts superblock option is not a valid canonical number")
		}
		canonical = append(canonical, pair[0]+"="+strconv.FormatUint(value, base))
	}
	sort.Strings(canonical)
	return canonical, nil
}
