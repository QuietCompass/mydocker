package cgroupv2

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"mydocker/internal/domain"
)

// IOStat contains same-cgroup cumulative device counters. These observations
// are not lifecycle truth, durable device identity, or benchmark samples.
type IOStat struct {
	Device       IODevice
	ReadBytes    uint64
	WriteBytes   uint64
	ReadIOs      uint64
	WriteIOs     uint64
	DiscardBytes *uint64
	DiscardIOs   *uint64
}

// ReadIOStats reads every row without filtering unrelated devices; missing
// evidence is an error and an empty file is an explicitly empty observation.
func (m *Manager) ReadIOStats(ctx context.Context, sandboxID domain.SandboxID, attemptID domain.AttemptID) ([]IOStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := m.AttemptPath(sandboxID, attemptID)
	if err != nil {
		return nil, err
	}
	if err := m.verifyDirectory(path); err != nil {
		return nil, err
	}
	raw, err := m.fs.ReadFile(filepath.Join(path, "io.stat"))
	if err != nil {
		return nil, err
	}
	rows, err := parseIOStats(raw)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}

// parseIOStats validates the base counters and Linux 6.8's bare-device idle
// rows, retaining absent discard counters as nil. Partial counters and unknown
// debug/policy extensions fail closed instead of losing observed data.
func parseIOStats(raw []byte) ([]IOStat, error) {
	if len(raw) > 1<<20 {
		return nil, fmt.Errorf("oversized io.stat: %w", ErrUnknownState)
	}
	rows := make([]IOStat, 0)
	if strings.TrimSpace(string(raw)) == "" {
		return rows, nil
	}
	devices := make(map[IODevice]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 1 && len(fields) < 5 {
			return nil, fmt.Errorf("incomplete io.stat: %w", ErrUnknownState)
		}
		device, err := parseIODevice(fields[0])
		if err != nil {
			return nil, err
		}
		if devices[device] {
			return nil, fmt.Errorf("duplicate io.stat device: %w", ErrUnknownState)
		}
		devices[device] = true
		// blkcg_print_one_stat emits only the device when all four base
		// counters are zero; omitted discard values do not establish zeros.
		if len(fields) == 1 {
			rows = append(rows, IOStat{Device: device})
			continue
		}
		values := make(map[string]uint64)
		for _, field := range fields[1:] {
			key, value, ok := strings.Cut(field, "=")
			if !ok || (key != "rbytes" && key != "wbytes" && key != "rios" && key != "wios" && key != "dbytes" && key != "dios") {
				return nil, fmt.Errorf("unknown io.stat field %q: %w", field, ErrUnknownState)
			}
			if _, seen := values[key]; seen {
				return nil, fmt.Errorf("duplicate io.stat field: %w", ErrUnknownState)
			}
			parsed, err := parseIOUnsigned(value, 64)
			if err != nil {
				return nil, err
			}
			values[key] = parsed
		}
		for _, key := range []string{"rbytes", "wbytes", "rios", "wios"} {
			if _, ok := values[key]; !ok {
				return nil, fmt.Errorf("missing io.stat %s: %w", key, ErrUnknownState)
			}
		}
		row := IOStat{Device: device, ReadBytes: values["rbytes"], WriteBytes: values["wbytes"], ReadIOs: values["rios"], WriteIOs: values["wios"]}
		if v, ok := values["dbytes"]; ok {
			row.DiscardBytes = &v
		}
		if v, ok := values["dios"]; ok {
			row.DiscardIOs = &v
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return ioDeviceLess(rows[i].Device, rows[j].Device) })
	return rows, nil
}
