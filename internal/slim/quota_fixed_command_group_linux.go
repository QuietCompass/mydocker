//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"mydocker/internal/shim"
	"os"
	"strconv"
	"strings"
)

// quotaFixedMember is a bound original within the new PID namespace. Numeric
// host PIDs are read-only observations and never become signal/wait authority.
type quotaFixedMember struct {
	Start  uint64
	Parent int
}

// quotaFixedExpectedMembers fixes the permitted PID1/E/A/C graph for one live
// fixed session. It cannot claim anything about arbitrary commands or exports.
func quotaFixedExpectedMembers(child *quotaFixedCommandProcess, facts *shim.ExecutorSessionEvidence) (map[int]quotaFixedMember, error) {
	if child == nil || child.anchor == nil || facts == nil || facts.Executor.Identity == nil || facts.Unknown {
		return nil, errors.New("fixed cgroup lacks original session")
	}
	expected := map[int]quotaFixedMember{1: {Start: child.anchor.Identity().Start}}
	e := facts.Executor.Identity
	if e.PID <= 1 || e.Start == 0 {
		return nil, errors.New("fixed E original namespace identity absent")
	}
	expected[e.PID] = quotaFixedMember{Start: e.Start, Parent: 1}
	for _, command := range facts.Commands {
		for _, p := range []shim.ExecutorProcessEvidence{command.Guard, command.Child} {
			if p.PID <= 1 || p.StartTicks == 0 || p.Unknown || !p.Bound || !p.FinalVerified || !p.Detached {
				return nil, errors.New("fixed command original not fully admitted")
			}
			if _, exists := expected[p.PID]; exists {
				return nil, errors.New("fixed member PID repeated")
			}
			expected[p.PID] = quotaFixedMember{Start: p.StartTicks, Parent: p.ParentPID}
		}
	}
	return expected, nil
}

// quotaFixedPIDMapping reads an exact two-level NSpid mapping without guessing
// container PIDs from a cgroup count or a namespace basename.
func quotaFixedPIDMapping(raw []byte, host int) (int, error) {
	found := 0
	local := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "NSpid:") {
			continue
		}
		found++
		parts := strings.Fields(strings.TrimPrefix(line, "NSpid:"))
		if len(parts) != 2 || parts[0] != strconv.Itoa(host) {
			return 0, errors.New("fixed PID namespace mapping differs")
		}
		value, err := strconv.Atoi(parts[1])
		if err != nil || value <= 0 || strconv.Itoa(value) != parts[1] {
			return 0, errors.New("fixed namespace PID malformed")
		}
		local = value
	}
	if found != 1 {
		return 0, errors.New("fixed PID namespace mapping missing or repeated")
	}
	return local, nil
}

// quotaFixedProcessStat binds start ticks and the actual original parent while
// refusing a terminal process during source or command admission.
func quotaFixedProcessStat(raw []byte, pid int, start uint64) (int, error) {
	text := strings.TrimSpace(string(raw))
	end := strings.LastIndex(text, ") ")
	if end < 0 || !strings.HasPrefix(text, strconv.Itoa(pid)+" (") {
		return 0, errors.New("fixed process stat prefix differs")
	}
	fields := strings.Fields(text[end+2:])
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" || fields[0] == "x" {
		return 0, errors.New("fixed process is terminal or stat incomplete")
	}
	actual, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || actual != start {
		return 0, errors.New("fixed process start identity changed")
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil || parent < 0 {
		return 0, errors.New("fixed parent malformed")
	}
	return parent, nil
}

// verifyLiveGroup observes the original cgroup and exact two-level PID graph
// twice while the real fixed controller owns all admission. Empty membership
// never substitutes for this birth/wait provenance, and child cgroups are refused.
func (owner *quotaFixedCommandOwner) verifyLiveGroup(ctx context.Context) (resultErr error) {
	if err := owner.child.verifyLive(ctx); err != nil {
		return err
	}
	facts := owner.child.ready.Session
	if owner.child.last.Session != nil {
		facts = owner.child.last.Session
	}
	expected, err := quotaFixedExpectedMembers(owner.child, facts)
	if err != nil {
		return err
	}
	fd, err := unix.Openat(int(owner.group.Fd()), "cgroup.procs", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "fixed-original-cgroup-procs")
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	err = errors.Join(err, owner.pin.ops.close(file))
	if err != nil || len(raw) > 4096 || verifyQuotaPinMembership(raw, owner.child.anchor.Identity().PID) != nil {
		return errors.Join(errors.New("fixed cgroup inventory incomplete"), err)
	}
	members := strings.Fields(string(raw))
	if len(members) != len(expected) {
		return errors.New("fixed cgroup contains unknown process or missing owner")
	}
	hosts := map[int]int{}
	parents := map[int]int{}
	stats := map[int][]byte{}
	for _, entry := range members {
		host, err := strconv.Atoi(entry)
		if err != nil || host <= 0 {
			return errors.New("fixed cgroup host PID malformed")
		}
		status, err := readQuotaPinBounded(fmt.Sprintf("/proc/%d/status", host), 65536)
		if err != nil {
			return err
		}
		local, err := quotaFixedPIDMapping(status, host)
		if err != nil {
			return err
		}
		wanted, exists := expected[local]
		if !exists || hosts[local] != 0 {
			return errors.New("fixed cgroup namespace members differ")
		}
		hosts[local] = host
		raw, err := readQuotaPinBounded(fmt.Sprintf("/proc/%d/stat", host), 8192)
		if err != nil {
			return err
		}
		parent, err := quotaFixedProcessStat(raw, host, wanted.Start)
		if err != nil {
			return err
		}
		parents[local] = parent
		stats[host] = raw
		ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/mnt", host))
		if err != nil {
			return err
		}
		actual, err := owner.pin.ops.namespace(ns)
		err = errors.Join(err, owner.pin.ops.close(ns))
		if err != nil || actual != owner.pin.intent.Namespace {
			return errors.Join(errors.New("fixed member mount namespace changed"), err)
		}
	}
	if hosts[1] != owner.child.anchor.Identity().PID {
		return errors.New("fixed PID1 original mapping changed")
	}
	for local, wanted := range expected {
		if local != 1 && parents[local] != hosts[wanted.Parent] {
			return errors.New("fixed parent edge changed")
		}
	}
	if err := owner.verifyGroupMembers(ctx, string(raw)); err != nil {
		return err
	}
	for host, before := range stats {
		after, err := readQuotaPinBounded(fmt.Sprintf("/proc/%d/stat", host), 8192)
		if err != nil {
			return err
		}
		local := 0
		for l, h := range hosts {
			if h == host {
				local = l
				break
			}
		}
		a, err := quotaFixedProcessStat(after, host, expected[local].Start)
		b, e := quotaFixedProcessStat(before, host, expected[local].Start)
		if err != nil || e != nil || a != b {
			return errors.Join(errors.New("fixed process changed during cgroup observation"), err, e)
		}
	}
	return owner.child.verifyLive(ctx)
}
