package cgroupv2

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// IODevice is a kernel block-device number, not durable device identity. The
// caller must resolve and verify the backing device in the current boot before
// using it; neither this value nor io.stat authorizes device adoption.
type IODevice struct {
	Major uint32
	Minor uint32
}

// Validate rejects numbers outside Linux's 12-bit major/20-bit minor encoding
// and anonymous devices, which cannot be targets of block I/O enforcement.
func (d IODevice) Validate() error {
	if d.Major == 0 || d.Major > 4095 || d.Minor > 1048575 {
		return fmt.Errorf("invalid block device %d:%d", d.Major, d.Minor)
	}
	return nil
}

// String formats a validated device number for one kernel control command.
func (d IODevice) String() string { return fmt.Sprintf("%d:%d", d.Major, d.Minor) }

// IOLimits contains all four io.max axes. Unlimited is explicit, with Value=0;
// finite limits must be positive. These are enforcement limits, never requests.
type IOLimits struct {
	ReadBytesPerSecond  ScalarLimit
	WriteBytesPerSecond ScalarLimit
	ReadIOPS            ScalarLimit
	WriteIOPS           ScalarLimit
}

// Validate checks a requested complete four-axis policy before a caller spends
// time resolving storage identities; at least one axis must impose a real bound.
func (l IOLimits) Validate() error { return l.validate(true) }

// validate checks every axis and, for requested policies, requires a real bound.
func (l IOLimits) validate(requireBound bool) error {
	finite := false
	for _, axis := range []ScalarLimit{l.ReadBytesPerSecond, l.WriteBytesPerSecond, l.ReadIOPS, l.WriteIOPS} {
		if (axis.Unlimited && axis.Value != 0) || (!axis.Unlimited && axis.Value == 0) {
			return fmt.Errorf("I/O axis must be positive or explicitly unlimited")
		}
		finite = finite || !axis.Unlimited
	}
	if requireBound && !finite {
		return fmt.Errorf("I/O device policy must bind at least one axis")
	}
	for _, axis := range []ScalarLimit{l.ReadBytesPerSecond, l.WriteBytesPerSecond} {
		if !axis.Unlimited && axis.Value == math.MaxUint64 {
			return fmt.Errorf("finite I/O byte limit must not use the kernel unlimited sentinel")
		}
	}
	for _, axis := range []ScalarLimit{l.ReadIOPS, l.WriteIOPS} {
		if !axis.Unlimited && axis.Value >= math.MaxUint32 {
			return fmt.Errorf("finite IOPS must be less than the kernel 32-bit unlimited sentinel")
		}
	}
	return nil
}

// IODeviceLimit binds a complete four-axis policy to one currently verified
// kernel device number. It deliberately contains no user-supplied host path.
type IODeviceLimit struct {
	Device IODevice
	Limits IOLimits
}

// canonicalIOPlan validates a bounded, duplicate-free policy and copies it into
// kernel-device order without aliasing or reordering the caller's slice.
func canonicalIOPlan(plan []IODeviceLimit) ([]IODeviceLimit, error) {
	if len(plan) == 0 || len(plan) > 64 {
		return nil, fmt.Errorf("I/O policy requires 1 through 64 devices")
	}
	result := append([]IODeviceLimit(nil), plan...)
	seen := make(map[IODevice]bool)
	for _, row := range result {
		if err := row.Device.Validate(); err != nil {
			return nil, err
		}
		if err := row.Limits.validate(true); err != nil {
			return nil, err
		}
		if seen[row.Device] {
			return nil, fmt.Errorf("duplicate I/O policy device %s", row.Device)
		}
		seen[row.Device] = true
	}
	sortIORows(result)
	return result, nil
}

// sortIORows normalizes unordered kernel rows so full-device comparison does
// not mistake row order for a changed enforcement policy.
func sortIORows(rows []IODeviceLimit) {
	sort.Slice(rows, func(i, j int) bool {
		return ioDeviceLess(rows[i].Device, rows[j].Device)
	})
}

// ioDeviceLess orders device numbers by major then minor without string sorting.
func ioDeviceLess(a, b IODevice) bool {
	return a.Major < b.Major || (a.Major == b.Major && a.Minor < b.Minor)
}

// formatIOMax writes every axis for exactly one device, as required by the
// kernel's nested-keyed interface; duplicate or omitted axes are never emitted.
func formatIOMax(row IODeviceLimit) string {
	l := row.Limits
	return row.Device.String() + " rbps=" + formatScalarLimit(l.ReadBytesPerSecond) +
		" wbps=" + formatScalarLimit(l.WriteBytesPerSecond) + " riops=" + formatScalarLimit(l.ReadIOPS) +
		" wiops=" + formatScalarLimit(l.WriteIOPS) + "\n"
}

// parseIOUnsigned rejects ambiguous numeric spellings in kernel evidence.
func parseIOUnsigned(raw string, bits int) (uint64, error) {
	value, err := strconv.ParseUint(raw, 10, bits)
	if err != nil || strconv.FormatUint(value, 10) != raw {
		return 0, fmt.Errorf("invalid I/O integer %q: %w", raw, ErrUnknownState)
	}
	return value, nil
}

// parseIODevice accepts only canonical kernel major:minor keys.
func parseIODevice(raw string) (IODevice, error) {
	parts := strings.Split(raw, ":")
	if len(parts) != 2 {
		return IODevice{}, fmt.Errorf("invalid I/O device %q: %w", raw, ErrUnknownState)
	}
	major, err := parseIOUnsigned(parts[0], 32)
	if err != nil {
		return IODevice{}, err
	}
	minor, err := parseIOUnsigned(parts[1], 32)
	if err != nil {
		return IODevice{}, err
	}
	d := IODevice{Major: uint32(major), Minor: uint32(minor)}
	if err := d.Validate(); err != nil {
		return IODevice{}, fmt.Errorf("%v: %w", err, ErrUnknownState)
	}
	return d, nil
}

// parseIOMax parses the complete io.max inventory. Unknown/missing/duplicate
// axes and duplicate devices fail closed, including unrelated extra rows.
func parseIOMax(raw []byte) ([]IODeviceLimit, error) {
	if len(raw) > 1<<20 {
		return nil, fmt.Errorf("oversized io.max: %w", ErrUnknownState)
	}
	rows := make([]IODeviceLimit, 0)
	if strings.TrimSpace(string(raw)) == "" {
		return rows, nil
	}
	seen := make(map[IODevice]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 {
			return nil, fmt.Errorf("io.max requires device and four axes: %w", ErrUnknownState)
		}
		device, err := parseIODevice(fields[0])
		if err != nil {
			return nil, err
		}
		if seen[device] {
			return nil, fmt.Errorf("duplicate io.max device %s: %w", device, ErrUnknownState)
		}
		seen[device] = true
		values := make(map[string]ScalarLimit)
		for _, field := range fields[1:] {
			key, value, ok := strings.Cut(field, "=")
			if !ok || (key != "rbps" && key != "wbps" && key != "riops" && key != "wiops") {
				return nil, fmt.Errorf("invalid io.max axis %q: %w", field, ErrUnknownState)
			}
			if _, exists := values[key]; exists {
				return nil, fmt.Errorf("duplicate io.max axis %s: %w", key, ErrUnknownState)
			}
			axis := ScalarLimit{Unlimited: value == "max"}
			if !axis.Unlimited {
				axis.Value, err = parseIOUnsigned(value, 64)
				if err != nil || axis.Value == 0 {
					return nil, fmt.Errorf("invalid io.max bound %q: %w", value, ErrUnknownState)
				}
			}
			values[key] = axis
		}
		row := IODeviceLimit{Device: device, Limits: IOLimits{
			ReadBytesPerSecond: values["rbps"], WriteBytesPerSecond: values["wbps"],
			ReadIOPS: values["riops"], WriteIOPS: values["wiops"],
		}}
		if err := row.Limits.validate(false); err != nil {
			return nil, fmt.Errorf("invalid io.max limits: %v: %w", err, ErrUnknownState)
		}
		rows = append(rows, row)
	}
	sortIORows(rows)
	return rows, nil
}

// equalIOPlan requires every row and axis to match; checking only requested
// devices would hide foreign enforcement on an otherwise matching cgroup.
func equalIOPlan(actual, expected []IODeviceLimit) bool {
	if len(actual) != len(expected) {
		return false
	}
	for i := range actual {
		if actual[i] != expected[i] {
			return false
		}
	}
	return true
}
