//go:build linux && amd64

package security

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// BindRuntimePIDFD retains a duplicate of the actor's clone-time original. The
// actual child must still be directly owned by this actor, be PID1 in a new PID
// namespace, and hold this owner's AAFS originals in the fixed birth slots 7/8.
// This never opens a pidfd by number and never consumes the actor's sole wait.
func (owner *ExecutorAppArmorNamespaceOwner) BindRuntimePIDFD(pid int, borrowedOriginalPIDFD int) (result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if result != nil {
			owner.unknown = errors.Join(owner.unknown, result)
		}
	}()
	if err := owner.usable(); err != nil {
		return err
	}
	if !owner.born || owner.runtimePIDFD != nil || pid <= 1 || borrowedOriginalPIDFD < 3 {
		return errors.New("AppArmor runtime binding requires one real pending birth")
	}
	fd, err := unix.FcntlInt(uintptr(borrowedOriginalPIDFD), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return err
	}
	owner.runtimePIDFD = os.NewFile(uintptr(fd), "executor-AA-runtime-pidfd")
	owner.runtimePID = pid
	if err = owner.runtimePIDFDBound(false); err != nil {
		return err
	}
	first, err := executorAAProcRead(fmt.Sprintf("/proc/%d/stat", pid), 8192)
	if err != nil {
		return err
	}
	start, err := executorAAChildStat(first, pid, os.Getpid())
	if err != nil {
		return err
	}
	owner.runtimeStart = start
	status, err := executorAAProcRead(fmt.Sprintf("/proc/%d/status", pid), 65536)
	if err != nil {
		return err
	}
	if err = executorAANewbornStatus(status, pid); err != nil {
		return err
	}
	ns, err := executorAAOpenKernelPath(fmt.Sprintf("/proc/%d/ns/pid", pid), unix.NSFS_MAGIC, unix.S_IFREG)
	if err != nil {
		return err
	}
	owner.runtimeNamespace = ns
	obj, err := executorAAKernelObject(ns, unix.NSFS_MAGIC, unix.S_IFREG)
	if err != nil {
		return err
	}
	owner.runtimeNamespaceObject = obj
	if err = executorAAControl(ns, func(fd int) error {
		kind, e := unix.IoctlRetInt(fd, unix.NS_GET_NSTYPE)
		if e != nil {
			return e
		}
		if kind != unix.CLONE_NEWPID {
			return errors.New("AppArmor newborn namespace is not PID type")
		}
		return nil
	}); err != nil {
		return err
	}
	self, err := executorAAOpenKernelPath("/proc/self/ns/pid", unix.NSFS_MAGIC, unix.S_IFREG)
	if err != nil {
		return err
	}
	selfObject, readErr := executorAAKernelObject(self, unix.NSFS_MAGIC, unix.S_IFREG)
	closeErr := self.Close()
	if readErr != nil || closeErr != nil || selfObject == obj {
		return errors.Join(errors.New("AppArmor runtime is not a distinct PID namespace"), readErr, closeErr)
	}
	for index, want := range []ExecutorAppArmorObject{owner.parentObject, owner.childObject} {
		original, err := executorAAOpenKernelPath(fmt.Sprintf("/proc/%d/fd/%d", pid, 7+index), executorAppArmorFSMagic, unix.S_IFDIR)
		if err != nil {
			return err
		}
		got, readErr := executorAAObject(original, unix.S_IFDIR)
		closeErr := original.Close()
		if readErr != nil || closeErr != nil || got != want {
			return errors.Join(errors.New("AppArmor runtime inherited a foreign namespace original"), readErr, closeErr)
		}
	}
	second, err := executorAAProcRead(fmt.Sprintf("/proc/%d/stat", pid), 8192)
	if err != nil {
		return err
	}
	after, err := executorAAChildStat(second, pid, os.Getpid())
	if err != nil || after != start {
		return errors.Join(errors.New("AppArmor runtime changed during original binding"), err)
	}
	if err = owner.runtimePIDFDBound(false); err != nil {
		return err
	}
	return owner.verifyObjects()
}

// Close removes only this unchanged child policy namespace after the actor has
// completed its real session shutdown and sole consuming wait. Its own retained
// clone pidfd must independently report reaped and ESRCH. PID1 exit alone is not
// quota/reference closure, and any previously tainted owner refuses all removal.
func (owner *ExecutorAppArmorNamespaceOwner) Close() (result error) {
	if owner == nil {
		return nil
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	return owner.closeNamespace(true)
}

// runtimePIDFDBound observes the same anon-inode descriptor before any effect.
// A fully reaped target has Pid=-1; a numeric /proc disappearance is not enough.
func (owner *ExecutorAppArmorNamespaceOwner) runtimePIDFDBound(reaped bool) error {
	if owner.runtimePIDFD == nil {
		return errors.New("AppArmor runtime pidfd original missing")
	}
	fd := -1
	if err := executorAAControl(owner.runtimePIDFD, func(raw int) error { fd = raw; return nil }); err != nil {
		return err
	}
	raw, err := executorAAProcRead(fmt.Sprintf("/proc/self/fdinfo/%d", fd), 4096)
	if err != nil {
		return err
	}
	value, err := executorAAPIDFDInfo(raw)
	if err != nil {
		return err
	}
	if reaped && value != -1 || !reaped && value != owner.runtimePID {
		return errors.New("AppArmor original pidfd binding differs")
	}
	err = executorAAControl(owner.runtimePIDFD, func(fd int) error { return unix.PidfdSendSignal(fd, 0, nil, 0) })
	if reaped {
		if !errors.Is(err, unix.ESRCH) {
			return errors.Join(errors.New("AppArmor original runtime is not terminated"), err)
		}
		return nil
	}
	return err
}

// executorAAChildStat parses the actor-to-PID1 original edge and a live start
// timestamp; zero fields and a zombie cannot bind a new runtime owner.
func executorAAChildStat(raw []byte, pid, parent int) (uint64, error) {
	text := string(raw)
	open, end := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if pid <= 1 || parent <= 0 || len(raw) == 0 || raw[len(raw)-1] != '\n' || open < 2 || end <= open || text[open-1] != ' ' || end+2 >= len(text) || text[end+1] != ' ' || text[:open-1] != strconv.Itoa(pid) {
		return 0, errors.New("AppArmor runtime stat framing differs")
	}
	fields := strings.Fields(text[end+1:])
	if len(fields) < 20 || len(fields[0]) != 1 || !strings.Contains("RSDTtPI", fields[0]) || fields[1] != strconv.Itoa(parent) {
		return 0, errors.New("AppArmor runtime is not the actor's live child")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 || strconv.FormatUint(start, 10) != fields[19] {
		return 0, errors.New("AppArmor runtime start identity differs")
	}
	return start, nil
}

// executorAANewbornStatus requires actual namespace PID1 and original root
// credentials before the trusted child consumes any final workload binding.
func executorAANewbornStatus(raw []byte, pid int) error {
	fields, err := executorAAProcFields(raw)
	if err != nil {
		return err
	}
	if fields["Pid"] != strconv.Itoa(pid) || fields["Tgid"] != strconv.Itoa(pid) || strings.Join(strings.Fields(fields["Uid"]), " ") != "0 0 0 0" || strings.Join(strings.Fields(fields["Gid"]), " ") != "0 0 0 0" {
		return errors.New("AppArmor newborn PID/root credentials differ")
	}
	mapping := strings.Fields(fields["NSpid"])
	if len(mapping) < 2 || mapping[0] != strconv.Itoa(pid) || mapping[len(mapping)-1] != "1" {
		return errors.New("AppArmor newborn is not namespace PID1")
	}
	return nil
}

// executorAAPIDFDInfo requires the actual unique kernel Pid field, accepting -1
// only as a retained original's fully reaped observation.
func executorAAPIDFDInfo(raw []byte) (int, error) {
	fields, err := executorAAProcFields(raw)
	if err != nil {
		return 0, err
	}
	value, err := strconv.Atoi(fields["Pid"])
	if err != nil || value != -1 && value <= 1 || strconv.Itoa(value) != fields["Pid"] {
		return 0, errors.New("AppArmor pidfd info lacks canonical original PID")
	}
	return value, nil
}

// executorAAProcFields rejects duplicate or unterminated kernel records.
func executorAAProcFields(raw []byte) (map[string]string, error) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("incomplete AppArmor process evidence")
	}
	result := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			return nil, errors.New("malformed AppArmor process evidence")
		}
		if _, exists := result[key]; exists {
			return nil, errors.New("duplicate AppArmor process evidence")
		}
		result[key] = strings.TrimSpace(value)
	}
	return result, nil
}

// executorAAOpenKernelPath follows only explicit procfs FD/ns links and checks
// the resulting filesystem/type. Its caller brackets process identity by pidfd.
func executorAAOpenKernelPath(path string, magic int64, kind uint32) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "executor-AA-kernel-original")
	if _, err = executorAAKernelObject(file, magic, kind); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// executorAAKernelObject checks actual nsfs/procfs descriptors without reopening
// numeric identities after the owning process has terminated.
func executorAAKernelObject(file *os.File, magic int64, kind uint32) (ExecutorAppArmorObject, error) {
	var st unix.Stat_t
	var fs unix.Statfs_t
	err := executorAAControl(file, func(fd int) error { return errors.Join(unix.Fstat(fd, &st), unix.Fstatfs(fd, &fs)) })
	if err != nil {
		return ExecutorAppArmorObject{}, err
	}
	if fs.Type != magic || st.Mode&unix.S_IFMT != kind {
		return ExecutorAppArmorObject{}, errors.New("AppArmor kernel original filesystem/type differs")
	}
	return ExecutorAppArmorObject{Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid}, nil
}

// executorAAProcRead consumes bounded real procfs data and propagates every
// read/Close ambiguity; an ordinary file with identical text is never authority.
func executorAAProcRead(path string, limit int64) (raw []byte, result error) {
	file, err := executorAAOpenKernelPath(path, unix.PROC_SUPER_MAGIC, unix.S_IFREG)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, file.Close())
		if result != nil {
			raw = nil
		}
	}()
	raw, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("AppArmor process evidence empty or oversized")
	}
	return raw, nil
}
