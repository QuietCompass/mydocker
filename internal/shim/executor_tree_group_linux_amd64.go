//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// executorTreeGroupIdentity binds a cgroup directory to its retained original,
// including the mount through which this root PID1 owns the control files.
type executorTreeGroupIdentity struct {
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	MountID uint64 `json:"mount_id"`
	Mode    uint32 `json:"mode"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
}

// ExecutorTreeGroupEvidence separates actual placement, freezer observations,
// normal removal and descriptor closure. An empty cgroup is not a release proof.
type ExecutorTreeGroupEvidence struct {
	Path                    string                           `json:"path"`
	ParentReadbacks         map[string]string                `json:"parent_readbacks"`
	ParentReadErrors        map[string]string                `json:"parent_read_errors"`
	ParentReadbacksVerified bool                             `json:"parent_readbacks_verified"`
	Original                executorTreeGroupIdentity        `json:"original"`
	Created                 bool                             `json:"created"`
	PlacementAttempted      bool                             `json:"placement_attempted"`
	Placed                  bool                             `json:"placed"`
	PlacementMembers        string                           `json:"placement_members_raw"`
	FreezerObservations     []ExecutorTreeFreezerObservation `json:"freezer_observations"`
	Removed                 bool                             `json:"removed"`
	CloseAttempted          bool                             `json:"close_attempted"`
	Closed                  bool                             `json:"closed"`
	Unknown                 bool                             `json:"unknown"`
	Error                   string                           `json:"error,omitempty"`
}

// ExecutorTreeFreezerObservation retains only actual readbacks after one write;
// it does not imply captured PIDs, descendant waits, output EOF or released files.
type ExecutorTreeFreezerObservation struct {
	Requested  bool   `json:"requested"`
	FreezeRaw  string `json:"freeze_raw"`
	EventsRaw  string `json:"events_raw"`
	MembersRaw string `json:"members_raw"`
	Observed   bool   `json:"observed"`
}

// executorTreeGroupOps supplies the real root-owned cgroup operations and a
// deterministic fault seam. Neither implementation obtains mutation authority
// from a supplied pathname; every operation is beneath original descriptors.
type executorTreeGroupOps interface {
	owner() error
	identity(int) (executorTreeGroupIdentity, error)
	mkdir(int, string) error
	open(int, string) (int, error)
	read(int, string) ([]byte, error)
	write(int, string, string) error
	remove(int, string) error
	close(int) error
	pause(context.Context) error
}

type executorTreeGroup struct {
	ops            executorTreeGroupOps
	parent         int
	parentIdentity executorTreeGroupIdentity
	fd             int
	name           string
	evidence       ExecutorTreeGroupEvidence
	frozen         bool
	closeErr       error
}

// createExecutorTreeGroup creates one fresh command domain below the original
// Attempt parent; E and A remain in the parent and are never added here.
func createExecutorTreeGroup(ops executorTreeGroupOps, parent int, parentPath, name string) (group *executorTreeGroup, result error) {
	group = &executorTreeGroup{ops: ops, parent: parent, fd: -1, name: name, evidence: ExecutorTreeGroupEvidence{Path: parentPath + "/" + name}}
	defer func() { group.fail(result) }()
	if parent < 3 || !strings.HasPrefix(parentPath, "/") || !strings.HasPrefix(name, "command-") || !validDigest(strings.TrimPrefix(name, "command-")) {
		return group, errors.New("command cgroup owner/name invalid")
	}
	if err := ops.owner(); err != nil {
		return group, err
	}
	var err error
	group.parentIdentity, err = ops.identity(parent)
	if err != nil {
		return group, err
	}
	if group.parentIdentity.UID != 0 || group.parentIdentity.GID != 0 || group.parentIdentity.Mode&unix.S_IFMT != unix.S_IFDIR || group.parentIdentity.Mode&0022 != 0 {
		return group, errors.New("command cgroup parent is writable by workload")
	}
	// Empty subtree_control is a zero-byte seq_file, not a newline. Keep all
	// original readbacks even on refusal; these diagnostics do not grant mkdir.
	group.evidence.ParentReadbacks = map[string]string{}
	group.evidence.ParentReadErrors = map[string]string{}
	var readErrors error
	for _, file := range []string{"cgroup.type", "cgroup.subtree_control", "cgroup.freeze", "cgroup.procs"} {
		raw, readErr := ops.read(parent, file)
		group.evidence.ParentReadbacks[file] = string(raw)
		if readErr != nil {
			group.evidence.ParentReadErrors[file] = readErr.Error()
			readErrors = errors.Join(readErrors, fmt.Errorf("read command parent %s: %w", file, readErr))
		}
	}
	if readErrors != nil {
		return group, readErrors
	}
	for _, item := range []struct{ file, want string }{{"cgroup.type", "domain\n"}, {"cgroup.subtree_control", ""}, {"cgroup.freeze", "0\n"}} {
		if group.evidence.ParentReadbacks[item.file] != item.want {
			return group, fmt.Errorf("command parent %s incompatible", item.file)
		}
	}
	parentAfter, err := ops.identity(parent)
	if err != nil || parentAfter != group.parentIdentity {
		return group, errors.Join(errors.New("command parent original changed during readback"), err)
	}
	group.evidence.ParentReadbacksVerified = true
	if err := ops.mkdir(parent, name); err != nil {
		return group, err
	}
	group.evidence.Created = true
	group.fd, err = ops.open(parent, name)
	if err != nil {
		return group, err
	}
	group.evidence.Original, err = ops.identity(group.fd)
	if err != nil {
		return group, err
	}
	if group.evidence.Original.Mode != unix.S_IFDIR|0700 || group.evidence.Original.UID != 0 || group.evidence.Original.GID != 0 || group.evidence.Original.MountID != group.parentIdentity.MountID {
		return group, errors.New("command cgroup original differs")
	}
	if err := group.verify(); err != nil {
		return group, err
	}
	for _, item := range []struct{ file, want string }{{"cgroup.type", "domain\n"}, {"cgroup.procs", ""}, {"cgroup.freeze", "0\n"}} {
		file, want := item.file, item.want
		raw, err := ops.read(group.fd, file)
		if err != nil || string(raw) != want {
			return group, errors.Join(fmt.Errorf("fresh command %s differs", file), err)
		}
	}
	if err := group.noSubgroups(); err != nil {
		return group, err
	}
	return group, nil
}

// fail permanently taints an original after any ambiguous external operation.
func (group *executorTreeGroup) fail(err error) {
	if err != nil {
		group.evidence.Unknown = true
		if group.evidence.Error == "" {
			group.evidence.Error = err.Error()
		} else {
			group.evidence.Error = errors.Join(errors.New(group.evidence.Error), err).Error()
		}
	}
}

// verify brackets the held directory with its original parent and current
// directory entry; even temporary descriptor Close errors prohibit mutations.
func (group *executorTreeGroup) verify() (result error) {
	defer func() { group.fail(result) }()
	if group.evidence.Unknown || group.fd < 3 || group.evidence.Removed || group.evidence.CloseAttempted {
		return errors.New("command cgroup original unavailable")
	}
	if err := group.ops.owner(); err != nil {
		return err
	}
	parent, err := group.ops.identity(group.parent)
	if err != nil || parent != group.parentIdentity {
		return errors.Join(errors.New("command cgroup parent original changed"), err)
	}
	held, err := group.ops.identity(group.fd)
	if err != nil || held != group.evidence.Original {
		return errors.Join(errors.New("command cgroup held original changed"), err)
	}
	fd, err := group.ops.open(group.parent, group.name)
	if err != nil {
		return err
	}
	current, readErr := group.ops.identity(fd)
	closeErr := group.ops.close(fd)
	if current != group.evidence.Original {
		readErr = errors.Join(readErr, errors.New("command cgroup directory replaced"))
	}
	return errors.Join(readErr, closeErr)
}

// noSubgroups rejects hidden live or dying child domains before collection or
// removal. The command domain itself is the only workload membership boundary.
func (group *executorTreeGroup) noSubgroups() error {
	raw, err := group.ops.read(group.fd, "cgroup.stat")
	if err != nil {
		return err
	}
	values, err := executorTreeCounters(raw)
	if err != nil || len(values) != 2 || values["nr_descendants"] != 0 || values["nr_dying_descendants"] != 0 {
		return errors.Join(errors.New("command cgroup has subdomains or unknown inventory"), err)
	}
	if _, ok := values["nr_descendants"]; !ok {
		return errors.New("command cgroup descendants field absent")
	}
	if _, ok := values["nr_dying_descendants"]; !ok {
		return errors.New("command cgroup dying descendants field absent")
	}
	return nil
}

// placeStopped moves exactly the root-traced original C while its parent A is
// outside this domain. The caller verifies the original pidfd/exec-stop on both
// sides and must not detach until this kernel membership readback succeeds.
func (group *executorTreeGroup) placeStopped(pid, guard, executor int, checkBefore, checkAfter func() error) (result error) {
	defer func() { group.fail(result) }()
	if group.evidence.PlacementAttempted || pid <= 1 || pid == guard || pid == executor {
		return errors.New("command cgroup placement identity invalid")
	}
	if err := group.verify(); err != nil {
		return err
	}
	if err := checkBefore(); err != nil {
		return err
	}
	group.evidence.PlacementAttempted = true
	if err := group.ops.write(group.fd, "cgroup.procs", strconv.Itoa(pid)+"\n"); err != nil {
		return err
	}
	raw, err := group.ops.read(group.fd, "cgroup.procs")
	group.evidence.PlacementMembers = string(raw)
	if err != nil || string(raw) != strconv.Itoa(pid)+"\n" {
		return errors.Join(errors.New("stopped C cgroup membership differs"), err)
	}
	if err := checkAfter(); err != nil {
		return err
	}
	if err := group.verify(); err != nil {
		return err
	}
	group.evidence.Placed = true
	return nil
}

// setFrozen writes the private freezer once and retains each actual kernel
// observation until its acknowledgement or the caller's bounded deadline.
func (group *executorTreeGroup) setFrozen(ctx context.Context, frozen bool) (result error) {
	defer func() { group.fail(result) }()
	if ctx == nil || ctx.Err() != nil || !group.evidence.Placed {
		return errors.New("command freezer lacks a live bound domain")
	}
	if err := group.verify(); err != nil {
		return err
	}
	if err := group.noSubgroups(); err != nil {
		return err
	}
	wanted := "0\n"
	if frozen {
		wanted = "1\n"
	}
	group.evidence.FreezerObservations = append(group.evidence.FreezerObservations, ExecutorTreeFreezerObservation{Requested: frozen})
	record := &group.evidence.FreezerObservations[len(group.evidence.FreezerObservations)-1]
	if err := group.ops.write(group.fd, "cgroup.freeze", wanted); err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		freeze, err := group.ops.read(group.fd, "cgroup.freeze")
		record.FreezeRaw = string(freeze)
		if err != nil || string(freeze) != wanted {
			return errors.Join(errors.New("command freezer desired value differs"), err)
		}
		raw, err := group.ops.read(group.fd, "cgroup.events")
		record.EventsRaw = string(raw)
		if err != nil {
			return err
		}
		values, err := executorTreeCounters(raw)
		if err != nil || len(values) != 2 || values["frozen"] > 1 || values["populated"] > 1 {
			return errors.Join(errors.New("command freezer event fields invalid"), err)
		}
		if _, ok := values["frozen"]; !ok {
			return errors.New("command frozen event absent")
		}
		if _, ok := values["populated"]; !ok {
			return errors.New("command populated event absent")
		}
		expected := uint64(0)
		if frozen {
			expected = 1
		}
		if values["frozen"] == expected {
			members, err := group.ops.read(group.fd, "cgroup.procs")
			record.MembersRaw = string(members)
			if err != nil {
				return err
			}
			if _, err := executorTreePIDs(members); err != nil {
				return err
			}
			if err := group.verify(); err != nil {
				return err
			}
			if err := group.noSubgroups(); err != nil {
				return err
			}
			group.frozen = frozen
			record.Observed = true
			return nil
		}
		if err := group.ops.pause(ctx); err != nil {
			return err
		}
	}
}

// members returns a complete bounded process list only under the acknowledged
// freezer. Zombies require the separate retained private-proc inventory.
func (group *executorTreeGroup) members() ([]int, []byte, error) {
	if !group.frozen {
		return nil, nil, errors.New("command membership is not frozen")
	}
	if err := group.verify(); err != nil {
		return nil, nil, err
	}
	freeze, err := group.ops.read(group.fd, "cgroup.freeze")
	if err != nil || string(freeze) != "1\n" {
		err = errors.Join(errors.New("command freezer requested state changed"), err)
		group.fail(err)
		return nil, freeze, err
	}
	events, err := group.ops.read(group.fd, "cgroup.events")
	if err != nil {
		group.fail(err)
		return nil, events, err
	}
	fields, err := executorTreeCounters(events)
	if err != nil || len(fields) != 2 || fields["frozen"] != 1 || fields["populated"] > 1 {
		err = errors.Join(errors.New("command freezer no longer observed"), err)
		group.fail(err)
		return nil, events, err
	}
	if _, ok := fields["populated"]; !ok {
		err = errors.New("command populated field absent")
		group.fail(err)
		return nil, events, err
	}
	raw, err := group.ops.read(group.fd, "cgroup.procs")
	if err != nil {
		group.fail(err)
		return nil, raw, err
	}
	values, err := executorTreePIDs(raw)
	group.fail(err)
	return values, raw, err
}

// removeEmpty is only called by the tree owner after every retained process
// original, sole-parent wait and stream original has completed. Its empty check
// is additional kernel evidence, never the caller's release authority.
func (group *executorTreeGroup) removeEmpty() (result error) {
	defer func() { group.fail(result) }()
	members, _, err := group.members()
	if err != nil || len(members) != 0 {
		return errors.Join(errors.New("command cgroup not empty for removal"), err)
	}
	if err := group.noSubgroups(); err != nil {
		return err
	}
	raw, err := group.ops.read(group.fd, "cgroup.events")
	if err != nil {
		return err
	}
	values, err := executorTreeCounters(raw)
	if err != nil || len(values) != 2 || values["populated"] != 0 || values["frozen"] != 1 {
		return errors.Join(errors.New("command cgroup final event differs"), err)
	}
	if _, ok := values["populated"]; !ok {
		return errors.New("command final populated field absent")
	}
	if err := group.ops.remove(group.parent, group.name); err != nil {
		return err
	}
	group.evidence.Removed = true
	return nil
}

// close consumes the group's original descriptor even after failure. It never
// retries Close or equates descriptor closure with cgroup/process retirement.
func (group *executorTreeGroup) close() error {
	if group.evidence.CloseAttempted {
		return group.closeErr
	}
	group.evidence.CloseAttempted = true
	if group.fd < 0 {
		group.evidence.Closed = true
		return nil
	}
	fd := group.fd
	group.fd = -1
	group.closeErr = group.ops.close(fd)
	group.evidence.Closed = group.closeErr == nil
	group.fail(group.closeErr)
	return group.closeErr
}

// executorTreeCounters rejects duplicate, partial or noncanonical kernel
// counters rather than silently converting an absent field to its zero value.
func executorTreeCounters(raw []byte) (map[string]uint64, error) {
	if len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("command kernel counters incomplete")
	}
	result := map[string]uint64{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Split(line, " ")
		if len(fields) != 2 || fields[0] == "" {
			return nil, errors.New("command kernel counter framing invalid")
		}
		if _, ok := result[fields[0]]; ok {
			return nil, errors.New("command kernel counter duplicate")
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || strconv.FormatUint(value, 10) != fields[1] {
			return nil, errors.New("command kernel counter noncanonical")
		}
		result[fields[0]] = value
	}
	return result, nil
}

// executorTreePIDs parses the bounded complete cgroup list in the actual PID1
// namespace. Duplicates, PID1 and malformed lines are never silently discarded.
func executorTreePIDs(raw []byte) ([]int, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("command PID inventory incomplete")
	}
	seen := map[int]bool{}
	result := []int{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		pid, err := strconv.Atoi(line)
		if err != nil || pid <= 1 || strconv.Itoa(pid) != line || seen[pid] || len(result) >= 64 {
			return nil, errors.New("command PID inventory invalid or exceeds bound")
		}
		seen[pid] = true
		result = append(result, pid)
	}
	return result, nil
}

// systemExecutorTreeGroup operates only in the existing original root PID1
// session. It adds no public cgroup API or independently selected pathname.
type systemExecutorTreeGroup struct{ session *ExecutorSession }

// owner repeats original namespace/root/cgroup identity before any mutation.
func (ops systemExecutorTreeGroup) owner() error {
	if ops.session == nil || ops.session.anchor == nil || unix.Getpid() != 1 || unix.Geteuid() != 0 {
		return errors.New("command cgroup requires original root PID1")
	}
	return ops.session.anchor.verifyOriginals()
}

// identity reads cgroup2 filesystem and mandatory mount/object fields through
// the same held descriptor, rejecting missing statx data and foreign filesystems.
func (systemExecutorTreeGroup) identity(fd int) (executorTreeGroupIdentity, error) {
	var stat unix.Stat_t
	var fs unix.Statfs_t
	var sx unix.Statx_t
	err := errors.Join(unix.Fstat(fd, &stat), unix.Fstatfs(fd, &fs), unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID|unix.STATX_INO|unix.STATX_MODE|unix.STATX_UID|unix.STATX_GID, &sx))
	if err != nil {
		return executorTreeGroupIdentity{}, err
	}
	required := uint32(unix.STATX_MNT_ID | unix.STATX_INO | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID)
	if fs.Type != unix.CGROUP2_SUPER_MAGIC || sx.Mask&required != required || sx.Mnt_id == 0 || sx.Ino != stat.Ino || unix.Mkdev(sx.Dev_major, sx.Dev_minor) != stat.Dev || uint32(sx.Mode) != stat.Mode || sx.Uid != stat.Uid || sx.Gid != stat.Gid {
		return executorTreeGroupIdentity{}, errors.New("command cgroup descriptor identity invalid")
	}
	return executorTreeGroupIdentity{Device: uint64(stat.Dev), Inode: stat.Ino, MountID: sx.Mnt_id, Mode: stat.Mode, UID: stat.Uid, GID: stat.Gid}, nil
}

// mkdir creates a root-only exclusive command domain; EEXIST is never adopted.
func (systemExecutorTreeGroup) mkdir(parent int, name string) error {
	return unix.Mkdirat(parent, name, 0700)
}

// open retains a no-follow cgroup directory under the original parent.
func (systemExecutorTreeGroup) open(parent int, name string) (int, error) {
	return unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// control opens only the fixed cgroup control set and validates the real file
// type/owner/filesystem before any read or write. The caller owns returned fd.
func (systemExecutorTreeGroup) control(fd int, name string, flags int) (int, error) {
	switch name {
	case "cgroup.type", "cgroup.subtree_control", "cgroup.freeze", "cgroup.events", "cgroup.procs", "cgroup.stat":
	case "memory.max", "memory.events.local":
		if flags != unix.O_RDONLY {
			return -1, errors.New("memory observation must be read-only")
		}
	default:
		return -1, errors.New("unknown command cgroup control")
	}
	original, err := unix.Openat(fd, name, flags|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var stat unix.Stat_t
	var fs unix.Statfs_t
	err = errors.Join(unix.Fstat(original, &stat), unix.Fstatfs(original, &fs))
	if err == nil && (stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Gid != 0 || stat.Mode&0022 != 0 || fs.Type != unix.CGROUP2_SUPER_MAGIC) {
		err = errors.New("command cgroup control original invalid")
	}
	if err != nil {
		return -1, errors.Join(err, unix.Close(original))
	}
	return original, nil
}

// read bounds a control read and joins its single Close before returning bytes.
func (ops systemExecutorTreeGroup) read(fd int, name string) ([]byte, error) {
	control, err := ops.control(fd, name, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(control), "executor-command-"+name)
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	err = errors.Join(err, file.Close())
	if len(raw) > 4096 {
		err = errors.Join(err, errors.New("command cgroup read exceeds bound"))
	}
	return raw, err
}

// write performs one exact control write and closes once, preserving partial
// writes or Close ambiguity as errors instead of retrying a state transition.
func (ops systemExecutorTreeGroup) write(fd int, name, value string) error {
	control, err := ops.control(fd, name, unix.O_WRONLY)
	if err != nil {
		return err
	}
	n, err := unix.Write(control, []byte(value))
	if n != len(value) {
		err = errors.Join(err, io.ErrShortWrite)
	}
	return errors.Join(err, unix.Close(control))
}

// remove uses normal rmdir on the original parent's exact owned child name.
func (systemExecutorTreeGroup) remove(parent int, name string) error {
	return unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
}

// close consumes a descriptor number once; callers retain its first result.
func (systemExecutorTreeGroup) close(fd int) error { return unix.Close(fd) }

// pause bounds asynchronous freezer polling by the original caller deadline.
func (systemExecutorTreeGroup) pause(ctx context.Context) error {
	timer := time.NewTimer(10 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
