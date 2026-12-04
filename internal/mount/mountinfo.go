//go:build linux

package mount

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"mydocker/internal/snapshot"
	"strconv"
	"strings"
)

const (
	maximumMountInfoBytes = 16 << 20
	maximumMountInfoLine  = 1 << 20
)

// mountInfoEntry contains only the kernel-observed fields required to prove an OverlayFS target.
type mountInfoEntry struct {
	// controlFields retains the full kernel record only for constructor-time
	// operator mounts; it never enters existing OverlayFS receipt digests.
	controlFields  string
	Identity       MountIdentity
	MountPoint     string
	MountOptions   map[string]string
	FilesystemType string
	Source         string
	SuperOptions   map[string]string
}

// overlayObservation is the canonical live evidence hashed into a successful Record.
type overlayObservation struct {
	MountIdentity  MountIdentity                      `json:"mount_identity"`
	Target         string                             `json:"target"`
	FilesystemType string                             `json:"filesystem_type"`
	Source         string                             `json:"source"`
	MountOptions   map[string]string                  `json:"mount_options"`
	SuperOptions   map[string]string                  `json:"super_options"`
	RootAccess     *rootAccessObservation             `json:"root_access,omitempty"`
	Quota          *snapshot.QuotaPublicationOriginal `json:"quota,omitempty"`
}

// parseMountInfo strictly parses a bounded Linux mountinfo snapshot and decodes kernel octal escapes.
func parseMountInfo(data []byte) ([]mountInfoEntry, error) {
	if len(data) > maximumMountInfoBytes {
		return nil, errors.New("mountinfo snapshot exceeds the bounded size")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maximumMountInfoLine)
	entries := make([]mountInfoEntry, 0)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()
		if line == "" {
			continue
		}
		entry, err := parseMountInfoLine(line)
		if err != nil {
			return nil, fmt.Errorf("mountinfo line %d: %w", lineNumber, err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan mountinfo: %w", err)
	}
	return entries, nil
}

// parseMountInfoLine decodes one documented procfs mountinfo record while ignoring optional fields.
func parseMountInfoLine(line string) (mountInfoEntry, error) {
	fields := strings.Fields(line)
	separator := -1
	for index, field := range fields {
		if field == "-" {
			separator = index
			break
		}
	}
	if separator < 6 || len(fields)-separator < 4 {
		return mountInfoEntry{}, errors.New("record has an invalid field layout")
	}
	mountID, err := parsePositiveMountNumber("mount ID", fields[0], 64)
	if err != nil {
		return mountInfoEntry{}, err
	}
	deviceMajor, deviceMinor, err := parseMountDevice(fields[2])
	if err != nil {
		return mountInfoEntry{}, err
	}
	mountPoint, err := unescapeMountInfoField(fields[4])
	if err != nil {
		return mountInfoEntry{}, fmt.Errorf("decode mount point: %w", err)
	}
	filesystemType, err := unescapeMountInfoField(fields[separator+1])
	if err != nil {
		return mountInfoEntry{}, fmt.Errorf("decode filesystem type: %w", err)
	}
	source, err := unescapeMountInfoField(fields[separator+2])
	if err != nil {
		return mountInfoEntry{}, fmt.Errorf("decode mount source: %w", err)
	}
	mountOptions, err := parseMountOptions(fields[5])
	if err != nil {
		return mountInfoEntry{}, fmt.Errorf("decode mount options: %w", err)
	}
	superOptions, err := parseMountOptions(fields[separator+3])
	if err != nil {
		return mountInfoEntry{}, fmt.Errorf("decode super options: %w", err)
	}
	return mountInfoEntry{
		controlFields: strings.Join(fields, " "),
		Identity: MountIdentity{
			MountID:     mountID,
			DeviceMajor: deviceMajor,
			DeviceMinor: deviceMinor,
		},
		MountPoint:     mountPoint,
		MountOptions:   mountOptions,
		FilesystemType: filesystemType,
		Source:         source,
		SuperOptions:   superOptions,
	}, nil
}

// parsePositiveMountNumber parses one unsigned decimal mountinfo identity component with a bit bound.
func parsePositiveMountNumber(field, encoded string, bitSize int) (uint64, error) {
	if encoded == "" {
		return 0, fmt.Errorf("%s is empty", field)
	}
	for _, character := range encoded {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("%s %q is not unsigned decimal", field, encoded)
		}
	}
	value, err := strconv.ParseUint(encoded, 10, bitSize)
	if err != nil || value == 0 {
		return 0, fmt.Errorf("%s %q is not a positive %d-bit value", field, encoded, bitSize)
	}
	return value, nil
}

// parseMountDevice decodes the required major:minor mountinfo field without accepting ambiguity.
func parseMountDevice(encoded string) (uint32, uint32, error) {
	majorText, minorText, found := strings.Cut(encoded, ":")
	if !found || strings.Contains(minorText, ":") {
		return 0, 0, fmt.Errorf("mount device %q is not major:minor", encoded)
	}
	major, err := parseMountDeviceNumber("major", majorText)
	if err != nil {
		return 0, 0, err
	}
	minor, err := parseMountDeviceNumber("minor", minorText)
	if err != nil {
		return 0, 0, err
	}
	return major, minor, nil
}

// parseMountDeviceNumber parses a decimal Linux device component, allowing zero but rejecting overflow.
func parseMountDeviceNumber(field, encoded string) (uint32, error) {
	if encoded == "" {
		return 0, fmt.Errorf("mount device %s is empty", field)
	}
	for _, character := range encoded {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("mount device %s %q is not unsigned decimal", field, encoded)
		}
	}
	value, err := strconv.ParseUint(encoded, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("mount device %s %q exceeds 32 bits", field, encoded)
	}
	return uint32(value), nil
}

// parseMountOptions converts a comma-separated kernel option field into a duplicate-free map.
func parseMountOptions(encoded string) (map[string]string, error) {
	options := make(map[string]string)
	for _, raw := range strings.Split(encoded, ",") {
		if raw == "" {
			return nil, errors.New("option list contains an empty entry")
		}
		decoded, err := unescapeMountInfoField(raw)
		if err != nil {
			return nil, err
		}
		key, value, hasValue := strings.Cut(decoded, "=")
		if key == "" {
			return nil, errors.New("option has an empty key")
		}
		if _, duplicate := options[key]; duplicate {
			return nil, fmt.Errorf("option %q is repeated", key)
		}
		if !hasValue {
			value = ""
		}
		options[key] = value
	}
	return options, nil
}

// unescapeMountInfoField decodes the octal escapes emitted by procfs without accepting truncated ambiguity.
func unescapeMountInfoField(value string) (string, error) {
	var decoded strings.Builder
	decoded.Grow(len(value))
	for index := 0; index < len(value); {
		if value[index] != '\\' {
			decoded.WriteByte(value[index])
			index++
			continue
		}
		if index+3 >= len(value) {
			return "", errors.New("truncated mountinfo escape")
		}
		octal := value[index+1 : index+4]
		for _, digit := range octal {
			if digit < '0' || digit > '7' {
				return "", fmt.Errorf("invalid mountinfo escape %q", value[index:index+4])
			}
		}
		parsed, err := strconv.ParseUint(octal, 8, 8)
		if err != nil || parsed == 0 {
			return "", fmt.Errorf("invalid mountinfo escape %q", value[index:index+4])
		}
		decoded.WriteByte(byte(parsed))
		index += 4
	}
	return decoded.String(), nil
}

// entriesAt returns every stacked mount observed at exactly target.
func entriesAt(entries []mountInfoEntry, target string) []mountInfoEntry {
	matches := make([]mountInfoEntry, 0, 1)
	for _, entry := range entries {
		if entry.MountPoint == target {
			matches = append(matches, entry)
		}
	}
	return matches
}

// verifyOverlayObservation requires a single matching overlay source, flags, and structured directory options.
func verifyOverlayObservation(entries []mountInfoEntry, target string, spec OverlaySpec) (overlayObservation, error) {
	matches := entriesAt(entries, target)
	if len(matches) == 0 {
		return overlayObservation{}, errors.New("mount is absent")
	}
	if len(matches) != 1 {
		return overlayObservation{}, fmt.Errorf("target has %d stacked mounts", len(matches))
	}
	entry := matches[0]
	if entry.FilesystemType != "overlay" {
		return overlayObservation{}, fmt.Errorf("filesystem type is %q, want overlay", entry.FilesystemType)
	}
	if entry.Source != "overlay" {
		return overlayObservation{}, fmt.Errorf("mount source is %q, want overlay", entry.Source)
	}
	for _, option := range []string{"nosuid", "nodev"} {
		if _, present := entry.MountOptions[option]; !present {
			return overlayObservation{}, fmt.Errorf("mount option %q is absent", option)
		}
	}
	expectedSuper := map[string]string{
		"lowerdir": strings.Join(spec.LowerDirs, ":"),
		"upperdir": spec.UpperDir,
		"workdir":  spec.WorkDir,
	}
	for key, expected := range expectedSuper {
		if observed, present := entry.SuperOptions[key]; !present || observed != expected {
			return overlayObservation{}, fmt.Errorf("super option %q is %q, want %q", key, observed, expected)
		}
	}
	return overlayObservation{
		MountIdentity:  entry.Identity,
		Target:         target,
		FilesystemType: entry.FilesystemType,
		Source:         entry.Source,
		MountOptions:   cloneOptions(entry.MountOptions),
		SuperOptions:   cloneOptions(entry.SuperOptions),
	}, nil
}

// cloneOptions prevents parsed mountinfo maps from aliasing returned evidence.
func cloneOptions(options map[string]string) map[string]string {
	clone := make(map[string]string, len(options))
	for key, value := range options {
		clone[key] = value
	}
	return clone
}
