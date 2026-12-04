//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

// CommandAnchorDescriptor is one actual procfs descriptor inode at final exec.
// The descriptor number belongs only to this stopped, unreaped original child.
type CommandAnchorDescriptor struct {
	Number int    `json:"number"`
	Link   string `json:"link"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

// CommandAnchorExecSnapshot retains bounded raw kernel facts independently of
// admission. A failed observation remains partial and carries its error; these
// values grant no authority to reopen a PID or to release a command.
type CommandAnchorExecSnapshot struct {
	Source      string                              `json:"source"`
	PID         int                                 `json:"pid_in_attempt_namespace"`
	StartTicks  uint64                              `json:"start_ticks"`
	Status      string                              `json:"status_raw"`
	Label       string                              `json:"label_raw"`
	Namespaces  map[string]uint64                   `json:"namespace_inodes"`
	Cgroup      string                              `json:"cgroup_raw"`
	Descriptors []CommandAnchorDescriptor           `json:"descriptors"`
	Filter      security.ExecutorFilterDiagnostic   `json:"filter"`
	FilterStack []security.ExecutorFilterDiagnostic `json:"filter_stack,omitempty"`
	Error       string                              `json:"error,omitempty"`
}

// readCommandAnchorExecSnapshot is called only by the original locked tracer
// at the second exec stop. Independent admission checks still follow it.
func readCommandAnchorExecSnapshot(pid int, start uint64) (CommandAnchorExecSnapshot, error) {
	return readCommandAnchorSnapshot(pid, start, false)
}

// readCommandAnchorSnapshot preserves old diagnostics while the actual external
// v8 tracer records its extra fixed storage guard as a separate full stack.
func readCommandAnchorSnapshot(pid int, start uint64, storage bool) (result CommandAnchorExecSnapshot, err error) {
	result.Source = "original direct child at PTRACE_EVENT_EXEC, procfs status/attr/current/fd and ptrace filter readback"
	result.PID, result.StartTicks = pid, start
	defer func() {
		if err != nil {
			result.Error = err.Error()
		}
	}()
	if pid <= 1 || start == 0 {
		return result, errors.New("missing original stopped child identity")
	}
	raw, readErr := anchorKernelFile(fmt.Sprintf("/proc/%d/status", pid), unix.PROC_SUPER_MAGIC, 65536)
	result.Status = string(raw)
	err = errors.Join(err, readErr)
	raw, readErr = anchorKernelFile(fmt.Sprintf("/proc/%d/attr/current", pid), unix.PROC_SUPER_MAGIC, 4096)
	result.Label = string(raw)
	err = errors.Join(err, readErr)
	result.Namespaces, result.Cgroup, readErr = readCommandAnchorResourceSnapshot(pid, anchorDiagnosticNamespace, func(path string) ([]byte, error) { return anchorKernelFile(path, unix.PROC_SUPER_MAGIC, 4096) })
	err = errors.Join(err, readErr)
	base := fmt.Sprintf("/proc/%d/fd", pid)
	entries, readErr := os.ReadDir(base)
	err = errors.Join(err, readErr)
	if len(entries) > 64 {
		return result, errors.Join(err, errors.New("final descriptor diagnostic exceeds bound"))
	}
	for _, entry := range entries {
		number, parseErr := strconv.Atoi(entry.Name())
		if parseErr != nil || number < 0 {
			return result, errors.Join(err, errors.New("invalid procfs descriptor name"))
		}
		path := base + "/" + entry.Name()
		link, linkErr := os.Readlink(path)
		var stat unix.Stat_t
		statErr := unix.Stat(path, &stat)
		if linkErr != nil || statErr != nil {
			err = errors.Join(err, linkErr, statErr)
			continue
		}
		result.Descriptors = append(result.Descriptors, CommandAnchorDescriptor{Number: number, Link: link, Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, UID: stat.Uid, GID: stat.Gid})
	}
	if storage {
		result.FilterStack, readErr = security.ReadExecutorStorageFilters(pid, "executor")
		err = errors.Join(err, readErr)
	} else {
		result.Filter = security.ReadExecutorFilterDiagnostic(pid)
		if result.Filter.Error != "" {
			err = errors.Join(err, errors.New(result.Filter.Error))
		}
	}
	return result, err
}

// anchorDiagnosticNamespace observes and closes a real nsfs regular-file
// descriptor. Neither a proc symlink string nor a planned inode substitutes for
// fstatfs/fstat; partial failure retains the close result without retry.
func anchorDiagnosticNamespace(path string) (uint64, error) {
	file, stat, err := openAnchorOriginal(path, unix.NSFS_MAGIC, false)
	if err != nil {
		return 0, err
	}
	closeErr := file.Close()
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, errors.Join(errors.New("diagnostic namespace is not a regular nsfs inode"), closeErr)
	}
	return stat.Ino, closeErr
}

// readCommandAnchorResourceSnapshot captures five independent original child
// namespace observations and bounded cgroup text, continuing to preserve other
// facts after one read fails. Injection tests do not open a host namespace.
func readCommandAnchorResourceSnapshot(pid int, namespace func(string) (uint64, error), cgroup func(string) ([]byte, error)) (map[string]uint64, string, error) {
	result := map[string]uint64{}
	if pid <= 1 {
		return result, "", errors.New("diagnostic requires original non-PID1 child")
	}
	var err error
	for _, kind := range []string{"pid", "mnt", "uts", "ipc", "net"} {
		inode, readErr := namespace(fmt.Sprintf("/proc/%d/ns/%s", pid, kind))
		if inode != 0 {
			result[kind] = inode
		} else if readErr == nil {
			readErr = errors.New("zero namespace inode")
		}
		if readErr != nil {
			err = errors.Join(err, fmt.Errorf("observe child %s namespace: %w", kind, readErr))
		}
	}
	raw, readErr := cgroup(fmt.Sprintf("/proc/%d/cgroup", pid))
	return result, string(raw), errors.Join(err, readErr)
}
