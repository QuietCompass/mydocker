package shim

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
)

// ExternalOOMTerminalVersion adds original wait and local OOM observations to
// an untimed external child exit. Older terminal checksums keep their vocabulary.
const ExternalOOMTerminalVersion uint32 = 4
const externalOOMOutputGap = "external Executor protocol EOF with original SIGKILL and local Attempt OOM kill; application output unsealed"

// ExternalOOMGroup identifies the clone-time Attempt directory verified by
// PID1 at both ends of the observation, including the original kernel boot.
type ExternalOOMGroup struct {
	BootID        string `json:"boot_id"`
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
}

// ExternalOOMSample preserves bounded cgroup2 reads. Members are in PID1's
// own namespace; no numeric PID or received sample grants process authority.
type ExternalOOMSample struct {
	Group     ExternalOOMGroup `json:"group"`
	MemoryMax string           `json:"memory_max_raw"`
	Members   string           `json:"members_raw"`
	Events    string           `json:"memory_events_local_raw"`
}

// ExternalOOMEvidence keeps a consumed E wait separate from the original
// group's counters. A reopened record may describe this result but cannot reap.
type ExternalOOMEvidence struct {
	Identity        isolation.CommandAnchorIdentity `json:"identity"`
	Wait            isolation.CommandAnchorExit     `json:"consumed_wait"`
	Before          ExternalOOMSample               `json:"at_application_ready"`
	After           ExternalOOMSample               `json:"after_reap"`
	ChildrenReaped  bool                            `json:"children_reaped"`
	OriginalsClosed bool                            `json:"originals_closed"`
	ControlEOF      bool                            `json:"control_eof"`
	DiagnosticEOF   bool                            `json:"diagnostic_eof"`
	OutputGap       bool                            `json:"output_gap"`
}

// localCounters requires complete local observations, including the group-kill
// key whose absence in an older kernel cannot exclude a separate group event.
func (s ExternalOOMSample) localCounters() (cgroupv2.OOMSnapshot, error) {
	if len(s.Events) > 4096 || !strings.HasSuffix(s.Events, "\n") {
		return cgroupv2.OOMSnapshot{}, errors.New("incomplete local memory events")
	}
	groupKill := false
	for _, line := range strings.Split(strings.TrimSuffix(s.Events, "\n"), "\n") {
		key, raw, ok := strings.Cut(line, " ")
		value, err := strconv.ParseUint(raw, 10, 64)
		if !ok || key == "" || err != nil || strconv.FormatUint(value, 10) != raw {
			return cgroupv2.OOMSnapshot{}, errors.New("noncanonical local memory event")
		}
		if key == "oom_group_kill" {
			groupKill = true
		}
	}
	if !groupKill {
		return cgroupv2.OOMSnapshot{}, errors.New("group kill counter missing")
	}
	return cgroupv2.ParseLocalOOM([]byte(s.Events))
}

// validate joins the v4 raw observations and the public child's original
// identity digest. Only the consuming wait supplies the signal; the engine
// separately attributes Attempt OOM through its durable create receipt.
func (p ExternalOOMEvidence) validate(exit ChildExitEvidence) error {
	birth, wait := p.Identity, p.Wait
	raw, err := json.Marshal(birth)
	if err != nil || birth.SchemaVersion != 1 || birth.ParentPID != 1 || birth.PID <= 1 || birth.Start == 0 || birth.ParentStart == 0 || birth.PIDNamespace == 0 || birth.ExecutableDev == 0 || birth.ExecutableIno == 0 || bytesDigest(raw) != exit.Identity.EvidenceSHA256 ||
		wait.PID != birth.PID || wait.UID == 0 || wait.Code != 2 || wait.Status != 9 || exit.Signal != "SIGKILL" || exit.ExitCode != nil || exit.WaitError != "" || exit.OOM != domain.EvidenceUnknown {
		return errors.New("external OOM evidence lacks the original E SIGKILL wait")
	}
	g := p.Before.Group
	if g != p.After.Group || g.Device == 0 || g.Inode == 0 || g.MountID == 0 || g.UniqueMountID == 0 || !wallTimeBootIDPattern.MatchString(g.BootID) || g.BootID == "00000000-0000-0000-0000-000000000000" || g.BootID != birth.BootID {
		return errors.New("external OOM cgroup or boot differs")
	}
	pid := strconv.Itoa(birth.PID)
	if (p.Before.Members != "1\n"+pid+"\n" && p.Before.Members != pid+"\n1\n") || p.After.Members != "1\n" || !p.ChildrenReaped || !p.OriginalsClosed || !p.ControlEOF || !p.DiagnosticEOF || !p.OutputGap {
		return errors.New("external OOM cohort or closure differs")
	}
	limit, err := strconv.ParseUint(strings.TrimSuffix(p.Before.MemoryMax, "\n"), 10, 64)
	if err != nil || limit == 0 || strconv.FormatUint(limit, 10)+"\n" != p.Before.MemoryMax || p.Before.MemoryMax != p.After.MemoryMax {
		return errors.New("external OOM memory limit differs or is unlimited")
	}
	before, err := p.Before.localCounters()
	if err != nil {
		return err
	}
	after, err := p.After.localCounters()
	if err != nil {
		return err
	}
	delta, err := after.Delta(before)
	if err != nil || delta.OOM == 0 || delta.OOMKill != 1 || delta.OOMGroupKill != 0 {
		return errors.New("external OOM requires a single positive local kill and no group kill")
	}
	return nil
}
