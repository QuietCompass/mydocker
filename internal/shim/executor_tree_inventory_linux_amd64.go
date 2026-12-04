//go:build linux && amd64

package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// ExecutorTreeMemberIdentity identifies a process captured in the frozen
// command domain. It is not a persistent PID handle or a post-crash authority.
type ExecutorTreeMemberIdentity struct {
	Version uint32 `json:"version"`
	PID     int    `json:"pid"`
	Start   uint64 `json:"start_ticks"`
}

// ExecutorTreeMemberEvidence keeps original capture and actual terminal facts
// separate from signal intent, parent reports and the final descriptor close.
type ExecutorTreeMemberEvidence struct {
	Identity               ExecutorTreeMemberIdentity  `json:"identity"`
	StatRaw                string                      `json:"stat_raw"`
	StatusRaw              string                      `json:"status_raw"`
	CgroupRaw              string                      `json:"cgroup_raw"`
	LabelRaw               string                      `json:"label_raw"`
	PIDFDInfo              string                      `json:"pidfd_info_raw"`
	NamespaceInodes        map[string]uint64           `json:"namespace_inodes,omitempty"`
	ParentAtCapture        int                         `json:"parent_at_capture"`
	TerminalStat           string                      `json:"terminal_stat_raw,omitempty"`
	ParentWaitFrame        json.RawMessage             `json:"parent_wait_frame,omitempty"`
	ParentReapFrame        json.RawMessage             `json:"parent_reap_frame,omitempty"`
	Exit                   isolation.CommandAnchorExit `json:"exit"`
	TermAttempted          bool                        `json:"term_attempted"`
	KillAttempted          bool                        `json:"kill_attempted"`
	ReapedByOriginalParent bool                        `json:"reaped_by_original_parent"`
	ExecutorAdopted        bool                        `json:"executor_adopted"`
	RootAdopted            bool                        `json:"root_adopted"`
	RootWaitAttempted      bool                        `json:"root_wait_attempted"`
	RootReaped             bool                        `json:"root_reaped"`
	KernelReaped           bool                        `json:"kernel_reaped"`
	CloseAttempted         bool                        `json:"close_attempted"`
	Closed                 bool                        `json:"closed"`
	Unknown                bool                        `json:"unknown"`
	Error                  string                      `json:"error,omitempty"`
}

type executorTreeProcessStat struct {
	PID, Parent, Group, Session int
	Start                       uint64
	State                       byte
}

// parseExecutorTreeStat preserves PID1's legitimate zero parent/group fields
// but requires canonical positive identity and a complete start-time field.
func parseExecutorTreeStat(raw []byte) (executorTreeProcessStat, error) {
	var result executorTreeProcessStat
	if len(raw) == 0 || len(raw) > 8192 || raw[len(raw)-1] != '\n' {
		return result, errors.New("command tree stat incomplete")
	}
	text := string(raw)
	open, end := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if open < 2 || end <= open || text[open-1] != ' ' || end+2 >= len(text) || text[end+1] != ' ' {
		return result, errors.New("command tree stat framing invalid")
	}
	pid, err := strconv.Atoi(text[:open-1])
	if err != nil || pid < 1 || strconv.Itoa(pid) != text[:open-1] {
		return result, errors.New("command tree stat PID invalid")
	}
	fields := strings.Fields(text[end+2:])
	if len(fields) < 20 || len(fields[0]) != 1 || !strings.Contains("RSDZTtXxKWPIN", fields[0]) {
		return result, errors.New("command tree stat state invalid")
	}
	values := []int{}
	for _, field := range fields[1:4] {
		value, err := strconv.Atoi(field)
		if err != nil || value < 0 || strconv.Itoa(value) != field {
			return result, errors.New("command tree stat ancestry invalid")
		}
		values = append(values, value)
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 || strconv.FormatUint(start, 10) != fields[19] {
		return result, errors.New("command tree stat start invalid")
	}
	return executorTreeProcessStat{PID: pid, Parent: values[0], Group: values[1], Session: values[2], Start: start, State: fields[0][0]}, nil
}

// validateExecutorTreeGraph includes zombies omitted by cgroup.procs and proves
// that every candidate descends from C or was adopted by the retained guard.
// The actual next subreaper must be observed separately: E while live, and
// PID1 only after original E terminal as well as original A death.
func validateExecutorTreeGraph(rows map[int]executorTreeProcessStat, live []int, main, guard int, mainStart, guardStart uint64, guardLost bool, adopter int) ([]int, error) {
	if guardLost && (adopter < 1 || adopter == guard || adopter == main) || !guardLost && adopter != 0 {
		return nil, errors.New("command tree adopter does not match observed owner state")
	}
	a, ok := rows[guard]
	if !ok || guard <= 1 || a.Start != guardStart || a.Group != guard || a.Session != guard || (a.State == 'Z') != guardLost {
		return nil, errors.New("command tree guard original differs")
	}
	c, ok := rows[main]
	if !ok || main <= 1 || main == guard || c.Start != mainStart {
		return nil, errors.New("command tree initial C original absent")
	}
	members := map[int]bool{}
	active := map[int]bool{}
	for _, pid := range live {
		if active[pid] || pid == guard || pid <= 1 {
			return nil, errors.New("command cgroup includes owner or duplicate")
		}
		active[pid] = true
	}
	for pid, row := range rows {
		if pid == guard {
			continue
		}
		if row.Group != guard && row.Session != guard {
			if active[pid] {
				return nil, errors.New("command cgroup contains foreign process")
			}
			continue
		}
		if row.Group != guard || row.Session != guard || row.PID != pid || row.State == 'X' || row.State == 'x' || len(members) >= 64 {
			return nil, errors.New("command tree group/session/state differs or exceeds bound")
		}
		if row.State != 'Z' && !active[pid] {
			return nil, errors.New("live command escaped original cgroup")
		}
		members[pid] = true
	}
	if !members[main] {
		return nil, errors.New("initial C absent from command tree")
	}
	for pid := range active {
		if !members[pid] {
			return nil, errors.New("frozen cgroup member absent from private proc")
		}
	}
	for pid := range members {
		seen := map[int]bool{}
		at := pid
		for {
			if seen[at] {
				return nil, errors.New("command tree ancestry cycle")
			}
			seen[at] = true
			parent := rows[at].Parent
			if parent == guard && !guardLost {
				break
			}
			if parent == adopter && guardLost {
				break
			}
			if !members[parent] {
				return nil, errors.New("command tree parent outside original domain")
			}
			at = parent
		}
	}
	result := make([]int, 0, len(members))
	for pid := range members {
		result = append(result, pid)
	}
	sort.Ints(result)
	return result, nil
}

// executorTreeProcOps keeps proc inventory, pidfd binding and signals behind
// one deterministic seam; real callers retain the original private proc mount.
type executorTreeProcOps interface {
	verify() error
	list() ([]int, error)
	read(int, string) ([]byte, error)
	pidfd(int) (int, error)
	bound(int) (int, string, error)
	signal(int, unix.Signal) error
	close(int) error
	namespace(int, string) (uint64, error)
	adopter(bool) (int, error)
}

type executorTreeMember struct {
	fd       int
	evidence ExecutorTreeMemberEvidence
	closeErr error
}

type executorTreeInventory struct {
	ops       executorTreeProcOps
	command   *ExecutorSessionCommand
	group     *executorTreeGroup
	members   map[string]*executorTreeMember
	unknown   bool
	error     error
	guardLost bool
}

// executorTreeIdentityKey keeps PID reuse distinct across freezer rounds.
func executorTreeIdentityKey(identity ExecutorTreeMemberIdentity) string {
	return strconv.Itoa(identity.PID) + ":" + strconv.FormatUint(identity.Start, 10)
}

// capture binds every frozen candidate before signals or parent waits, then
// repeats membership and proc graph checks. It never authorizes by a PID alone.
func (inventory *executorTreeInventory) capture() (result error) {
	defer func() {
		if result != nil {
			inventory.unknown = true
			inventory.error = errors.Join(inventory.error, result)
		}
	}()
	if inventory.unknown {
		return errors.New("command tree inventory unknown")
	}
	anchor := inventory.command.session.anchor
	if inventory.command.key.External != (anchor.externalExecutor != nil) {
		return errors.New("command tree policy differs from original birth")
	}
	if err := inventory.ops.verify(); err != nil {
		return err
	}
	live, _, err := inventory.group.members()
	if err != nil {
		return err
	}
	readRows := func() (map[int]executorTreeProcessStat, map[int][]byte, error) {
		pids, err := inventory.ops.list()
		if err != nil {
			return nil, nil, err
		}
		rows := map[int]executorTreeProcessStat{}
		raws := map[int][]byte{}
		for _, pid := range pids {
			raw, err := inventory.ops.read(pid, "stat")
			if err == unix.ENOENT {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			stat, err := parseExecutorTreeStat(raw)
			if err != nil || stat.PID != pid {
				return nil, nil, errors.Join(errors.New("private proc identity differs"), err)
			}
			rows[pid] = stat
			raws[pid] = raw
		}
		return rows, raws, nil
	}
	rows, raws, err := readRows()
	if err != nil {
		return err
	}
	command := inventory.command
	guardLost := rows[command.guard.pid].State == 'Z'
	adopter, err := inventory.ops.adopter(guardLost)
	if err != nil {
		return err
	}
	inventory.guardLost = guardLost
	candidates, err := validateExecutorTreeGraph(rows, live, command.child.pid, command.guard.pid, command.child.start, command.guard.start, guardLost, adopter)
	if err != nil {
		return err
	}
	if inventory.members == nil {
		inventory.members = map[string]*executorTreeMember{}
	}
	// Prior originals may have been reaped by their real parent during a TERM
	// grace interval. The held pidfd observation is recorded without inventing a wait.
	for _, member := range inventory.members {
		if member.evidence.Closed {
			continue
		}
		pid, raw, err := inventory.ops.bound(member.fd)
		if err != nil {
			return err
		}
		member.evidence.PIDFDInfo = raw
		if pid == -1 {
			member.evidence.KernelReaped = true
		} else if pid != member.evidence.Identity.PID {
			return errors.New("retained command pidfd rebound")
		}
	}
	for _, pid := range candidates {
		identity := ExecutorTreeMemberIdentity{Version: 1, PID: pid, Start: rows[pid].Start}
		key := executorTreeIdentityKey(identity)
		if member := inventory.members[key]; member != nil {
			if member.evidence.KernelReaped {
				return errors.New("reaped command original appeared live")
			}
			continue
		}
		if len(inventory.members) >= 64 {
			return errors.New("command original lifetime inventory exceeds bound")
		}
		fd, err := inventory.ops.pidfd(pid)
		if err != nil {
			return err
		}
		member := &executorTreeMember{fd: fd, evidence: ExecutorTreeMemberEvidence{Identity: identity, StatRaw: string(raws[pid]), ParentAtCapture: rows[pid].Parent}}
		inventory.members[key] = member
		bound, raw, err := inventory.ops.bound(fd)
		member.evidence.PIDFDInfo = raw
		if err != nil || bound != pid {
			return errors.Join(errors.New("new command pidfd does not bind candidate"), err)
		}
		status, err := inventory.ops.read(pid, "status")
		member.evidence.StatusRaw = string(status)
		if err != nil {
			return err
		}
		if err := validateExecutorTreeUID(status, command.session.anchor.payload.ResourceBinding.Config.EffectiveSecurity.UID); err != nil {
			return err
		}
		cg, err := inventory.ops.read(pid, "cgroup")
		member.evidence.CgroupRaw = string(cg)
		if err != nil || string(cg) != "0::"+inventory.group.evidence.Path+"\n" {
			return errors.Join(errors.New("command candidate cgroup differs"), err)
		}
		if rows[pid].State != 'Z' {
			label, err := inventory.ops.read(pid, "attr/current")
			member.evidence.LabelRaw = string(label)
			if err != nil {
				return err
			}
			if err := anchor.verifyProcessLabel(label, "command"); err != nil {
				return err
			}
			member.evidence.NamespaceInodes = map[string]uint64{}
			for _, ns := range command.session.anchor.payload.Namespaces {
				actual, err := inventory.ops.namespace(pid, string(ns.Type))
				if err != nil || actual != ns.Inode {
					return errors.Join(errors.New("command descendant namespace differs"), err)
				}
				member.evidence.NamespaceInodes[string(ns.Type)] = actual
			}
		}
		after, err := inventory.ops.read(pid, "stat")
		if err != nil {
			return err
		}
		stat, err := parseExecutorTreeStat(after)
		if err != nil || stat != rows[pid] {
			return errors.Join(errors.New("command candidate changed during pidfd capture"), err)
		}
		bound, raw, err = inventory.ops.bound(fd)
		member.evidence.PIDFDInfo = raw
		if err != nil || bound != pid {
			return errors.Join(errors.New("command candidate reaped during capture"), err)
		}
	}
	again, _, err := inventory.group.members()
	if err != nil {
		return err
	}
	sort.Ints(live)
	sort.Ints(again)
	if fmt.Sprint(live) != fmt.Sprint(again) {
		return errors.New("frozen command membership changed")
	}
	after, _, err := readRows()
	if err != nil {
		return err
	}
	final, err := validateExecutorTreeGraph(after, again, command.child.pid, command.guard.pid, command.child.start, command.guard.start, guardLost, adopter)
	if err != nil || fmt.Sprint(final) != fmt.Sprint(candidates) {
		return errors.Join(errors.New("command graph changed during capture"), err)
	}
	for _, pid := range candidates {
		if after[pid] != rows[pid] {
			return errors.New("frozen command identity changed")
		}
	}
	return inventory.ops.verify()
}

// validateExecutorTreeUID requires all four actual credential values to equal
// the admitted command UID; an absent or repeated status field is not zero.
func validateExecutorTreeUID(raw []byte, uid uint32) error {
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		count++
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) != 4 {
			return errors.New("command UID observation incomplete")
		}
		for _, field := range fields {
			if field != strconv.FormatUint(uint64(uid), 10) {
				return errors.New("command UID observation differs")
			}
		}
	}
	if count != 1 {
		return errors.New("command UID field absent or repeated")
	}
	return nil
}

// signal signals only a retained, currently bound original. A and E never
// appear in this inventory; no numeric PID or process-group kill is available.
func (inventory *executorTreeInventory) signal(signal unix.Signal) (result error) {
	defer func() {
		if result != nil {
			inventory.unknown = true
			inventory.error = errors.Join(inventory.error, result)
		}
	}()
	if inventory.unknown || !inventory.group.frozen || signal != unix.SIGTERM && signal != unix.SIGKILL {
		return errors.New("command tree signal requires frozen original inventory")
	}
	if err := inventory.ops.verify(); err != nil {
		return err
	}
	if _, _, err := inventory.group.members(); err != nil {
		return err
	}
	keys := make([]string, 0, len(inventory.members))
	for key := range inventory.members {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		member := inventory.members[key]
		if member.evidence.KernelReaped {
			continue
		}
		pid, raw, err := inventory.ops.bound(member.fd)
		member.evidence.PIDFDInfo = raw
		if err != nil {
			return err
		}
		if pid == -1 {
			member.evidence.KernelReaped = true
			continue
		}
		if pid != member.evidence.Identity.PID {
			return errors.New("command signal pidfd differs")
		}
		rawStat, err := inventory.ops.read(member.evidence.Identity.PID, "stat")
		if err != nil {
			return err
		}
		stat, err := parseExecutorTreeStat(rawStat)
		if err != nil || stat.PID != member.evidence.Identity.PID || stat.Start != member.evidence.Identity.Start || stat.Group != inventory.command.guard.pid || stat.Session != inventory.command.guard.pid {
			return errors.Join(errors.New("signal target original stat changed"), err)
		}
		if stat.State == 'Z' {
			continue
		}
		if signal == unix.SIGTERM {
			member.evidence.TermAttempted = true
		} else {
			member.evidence.KillAttempted = true
		}
		if err := inventory.ops.signal(member.fd, signal); err != nil {
			return err
		}
	}
	return nil
}

// closeMember requires the original pidfd to prove reaped before its single
// close. A Close error consumes the slot and remains unknown permanently.
func (inventory *executorTreeInventory) closeMember(member *executorTreeMember) (result error) {
	defer func() {
		if result != nil {
			inventory.unknown = true
			inventory.error = errors.Join(inventory.error, result)
			member.evidence.Unknown = true
			member.evidence.Error = result.Error()
		}
	}()
	if member.evidence.CloseAttempted {
		return member.closeErr
	}
	pid, raw, err := inventory.ops.bound(member.fd)
	member.evidence.PIDFDInfo = raw
	if err != nil || pid != -1 {
		return errors.Join(errors.New("command member not kernel-reaped"), err)
	}
	member.evidence.KernelReaped = true
	member.evidence.CloseAttempted = true
	fd := member.fd
	member.fd = -1
	member.closeErr = inventory.ops.close(fd)
	member.evidence.Closed = member.closeErr == nil
	member.evidence.Unknown = member.closeErr != nil
	if member.closeErr != nil {
		member.evidence.Error = member.closeErr.Error()
		inventory.unknown = true
		inventory.error = errors.Join(inventory.error, member.closeErr)
	}
	return member.closeErr
}

// systemExecutorTreeProc retains the original private proc root separately
// from every task's pidfd. No namespace switching or PID reopen recovery exists.
type systemExecutorTreeProc struct {
	session  *ExecutorSession
	command  *ExecutorSessionCommand
	root     *os.File
	original unix.Stat_t
}

// openExecutorTreeProc requires this actual root PID1's proc view before any
// command inventory. The caller owns even a partially validated returned root.
func openExecutorTreeProc(session *ExecutorSession) (ops *systemExecutorTreeProc, result error) {
	ops = &systemExecutorTreeProc{session: session}
	if session == nil || unix.Getpid() != 1 || unix.Geteuid() != 0 {
		return ops, errors.New("command proc inventory requires original root PID1")
	}
	var err error
	ops.root, ops.original, err = openAnchorOriginal("/proc", unix.PROC_SUPER_MAGIC, true)
	if err != nil {
		return ops, err
	}
	return ops, ops.verify()
}

// verify binds the calling namespace/root and visible proc root before each
// scan, and checks that /proc/self actually represents this namespace PID1.
func (ops *systemExecutorTreeProc) verify() error {
	if ops.root == nil || ops.session == nil || ops.session.anchor == nil {
		return errors.New("command private proc original absent")
	}
	if err := ops.session.anchor.verifyOriginals(); err != nil {
		return err
	}
	var held, current unix.Stat_t
	var fs unix.Statfs_t
	err := errors.Join(unix.Fstat(int(ops.root.Fd()), &held), unix.Stat("/proc", &current), unix.Fstatfs(int(ops.root.Fd()), &fs))
	if err != nil || !sameAnchorInode(held, ops.original) || !sameAnchorInode(current, held) || fs.Type != unix.PROC_SUPER_MAGIC {
		return errors.Join(errors.New("command private proc changed"), err)
	}
	raw, err := anchorKernelFile("/proc/self/stat", unix.PROC_SUPER_MAGIC, 8192)
	if err != nil {
		return err
	}
	stat, err := parseExecutorTreeStat(raw)
	if err != nil || stat.PID != 1 {
		return errors.Join(errors.New("command proc view is not original PID namespace"), err)
	}
	return nil
}

// list reads only a fresh open-file description of the retained proc root and
// bounds all entries before selecting canonical numeric process directories.
func (ops *systemExecutorTreeProc) list() ([]int, error) {
	fd, err := unix.Openat(int(ops.root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "command-private-proc-list")
	entries, err := file.ReadDir(1025)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	err = errors.Join(err, file.Close())
	if err != nil || len(entries) > 1024 {
		return nil, errors.Join(errors.New("command proc inventory exceeds bound"), err)
	}
	pids := []int{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if pid <= 0 || strconv.Itoa(pid) != entry.Name() || !entry.IsDir() || len(pids) >= 256 {
			return nil, errors.New("command proc PID inventory invalid")
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	return pids, nil
}

// read opens each task directory beneath retained proc and bounds the fixed
// leaf set, joining all Close errors before returning any observation.
func (ops *systemExecutorTreeProc) read(pid int, name string) (raw []byte, result error) {
	if pid < 1 {
		return nil, errors.New("invalid command proc PID")
	}
	switch name {
	case "stat", "status", "cgroup", "attr/current":
	default:
		return nil, errors.New("unknown command proc leaf")
	}
	directory, err := unix.Openat(int(ops.root.Fd()), strconv.Itoa(pid), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	taskDirectory := directory
	defer func() { result = errors.Join(result, unix.Close(taskDirectory)) }()
	// attr/current is the only two-component leaf; open the intermediate directory
	// separately so no unexpected symlink can redirect this proc-only observation.
	if name == "attr/current" {
		attr, err := unix.Openat(directory, "attr", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, unix.Close(attr)) }()
		directory = attr
		name = "current"
	}
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "command-proc-original")
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, errors.Join(errors.New("command proc leaf filesystem differs"), err, file.Close())
	}
	raw, err = io.ReadAll(io.LimitReader(file, 65537))
	err = errors.Join(err, file.Close())
	if len(raw) > 65536 {
		err = errors.Join(err, errors.New("command proc leaf exceeds bound"))
	}
	return raw, err
}

// pidfd obtains a new root-owned kernel original while the domain is frozen;
// callers compare fdinfo and start identity before using it for any signal/wait.
func (*systemExecutorTreeProc) pidfd(pid int) (int, error) { return unix.PidfdOpen(pid, 0) }

// bound retains the actual fdinfo while applying the existing strict pidfd test.
func (*systemExecutorTreeProc) bound(fd int) (int, string, error) {
	pid, err := readFixedPIDFD(fd)
	if err != nil {
		return 0, "", err
	}
	raw, err := anchorKernelFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd), unix.PROC_SUPER_MAGIC, 8192)
	return pid, string(raw), err
}

// signal never falls back to a numeric PID if the original handle fails.
func (*systemExecutorTreeProc) signal(fd int, signal unix.Signal) error {
	return unix.PidfdSendSignal(fd, signal, nil, 0)
}

// close consumes one descriptor owned by the tree inventory.
func (*systemExecutorTreeProc) close(fd int) error { return unix.Close(fd) }

// namespace uses a real nsfs original; terminal processes have no such readback
// and are instead bound by retained pidfd, stat, UID, group and cgroup evidence.
func (*systemExecutorTreeProc) namespace(pid int, name string) (uint64, error) {
	return anchorDiagnosticNamespace(fmt.Sprintf("/proc/%d/ns/%s", pid, name))
}

// adopter verifies the real nested subreaper originals; tests inject only this
// kernel-facing observation, while production always uses the held session.
func (ops *systemExecutorTreeProc) adopter(guardLost bool) (int, error) {
	if ops.command == nil || ops.command.tree == nil {
		return 0, errors.New("tree ancestry owner absent")
	}
	return ops.command.tree.adoptionParent(guardLost)
}
