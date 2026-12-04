//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// fixtureNamespaceObject is an observed held nsfs inode, never reopen authority.
type fixtureNamespaceObject struct {
	Device     uint64 `json:"device"`
	Inode      uint64 `json:"inode"`
	Mode       uint32 `json:"mode"`
	Filesystem int64  `json:"filesystem"`
}

// fixturePrivateMountNamespaceRecord retains actual private-namespace effects,
// including partial failure. The calling thread stays locked until this one-shot
// fixture process exits, even after Close; there is deliberately no restore API.
type fixturePrivateMountNamespaceRecord struct {
	ThreadID                int                    `json:"thread_id"`
	ThreadLocked            bool                   `json:"thread_locked_until_process_exit"`
	Original                fixtureNamespaceObject `json:"original_mount_namespace"`
	Private                 fixtureNamespaceObject `json:"private_mount_namespace"`
	OriginalLink            string                 `json:"original_namespace_link"`
	PrivateLink             string                 `json:"private_namespace_link"`
	PIDNamespace            string                 `json:"pid_namespace_link"`
	UserNamespace           string                 `json:"user_namespace_link"`
	OriginalMountInfo       string                 `json:"original_mountinfo_raw"`
	PrivateMountInfo        string                 `json:"private_mountinfo_raw"`
	LatestMountInfo         string                 `json:"latest_mountinfo_raw"`
	FinalMountInfo          string                 `json:"final_mountinfo_raw"`
	BaselineRestored        bool                   `json:"mountinfo_baseline_restored"`
	UnshareAttempted        bool                   `json:"unshare_attempted"`
	Unshared                bool                   `json:"unshared"`
	PrivateAttempted        bool                   `json:"private_propagation_attempted"`
	PrivateVerified         bool                   `json:"private_propagation_verified"`
	CurrentLinkAfterFailure string                 `json:"current_namespace_link_after_failure,omitempty"`
	OriginalFDClosed        bool                   `json:"original_fd_closed"`
	PrivateFDClosed         bool                   `json:"private_fd_closed"`
	Closed                  bool                   `json:"closed"`
	Error                   string                 `json:"error,omitempty"`
}

// fixturePrivateNamespaceOps isolates namespace mutation and thread affinity
// from ordinary tests. Production provides no Unlock operation by construction.
type fixturePrivateNamespaceOps interface {
	LockThread()
	ThreadID() int
	Readlink(string) (string, error)
	OpenNamespace(string) (int, fixtureNamespaceObject, error)
	NamespaceFD(int) (fixtureNamespaceObject, error)
	MountInfo() ([]byte, error)
	Unshare(int) error
	MakePrivate() error
	Close(int) error
}

// fixturePrivateMountNamespace owns both original namespace descriptors and
// irreversible thread binding for one terminating acceptance command only.
type fixturePrivateMountNamespace struct {
	ops            fixturePrivateNamespaceOps
	originalFD     int
	privateFD      int
	record         fixturePrivateMountNamespaceRecord
	closeAttempted bool
	closeErr       error
}

// enterFixturePrivateMountNamespace must follow successful initial-VM preflight
// in a command that unconditionally exits. It locks the actual mutation thread,
// proves its original namespace against both preflight and VM PID1, then creates
// a new mount/FS context before changing propagation. Every returned owner must
// be closed before result publication; no path unlocks or returns this thread.
func enterFixturePrivateMountNamespace(initial map[string]string) (*fixturePrivateMountNamespace, error) {
	return enterFixturePrivateMountNamespaceWith(initial, linuxFixturePrivateNamespaceOps{})
}

// enterFixturePrivateMountNamespaceWith preserves partial syscall effects for
// deterministic injected tests without performing any host namespace operation.
func enterFixturePrivateMountNamespaceWith(initial map[string]string, ops fixturePrivateNamespaceOps) (owner *fixturePrivateMountNamespace, err error) {
	if ops == nil {
		return nil, errors.New("missing private namespace operations")
	}
	owner = &fixturePrivateMountNamespace{ops: ops, originalFD: -1, privateFD: -1}
	ops.LockThread()
	owner.record.ThreadLocked = true
	owner.record.ThreadID = ops.ThreadID()
	defer func() {
		if err != nil {
			owner.record.Error = err.Error()
			link, readErr := ops.Readlink("/proc/thread-self/ns/mnt")
			owner.record.CurrentLinkAfterFailure = link
			if readErr != nil {
				err = errors.Join(err, readErr)
				owner.record.Error = err.Error()
			}
		}
	}()
	if owner.record.ThreadID <= 0 {
		return owner, errors.New("invalid locked fixture thread")
	}
	for _, kind := range []string{"mnt", "pid", "user"} {
		current, readErr := ops.Readlink("/proc/thread-self/ns/" + kind)
		if readErr != nil {
			return owner, readErr
		}
		vm, readErr := ops.Readlink("/proc/1/ns/" + kind)
		if readErr != nil {
			return owner, readErr
		}
		if current == "" || current != initial[kind+"_namespace"] || current != vm {
			return owner, errors.New("actual locked thread is not the preflight original VM namespace")
		}
		switch kind {
		case "mnt":
			owner.record.OriginalLink = current
		case "pid":
			owner.record.PIDNamespace = current
		case "user":
			owner.record.UserNamespace = current
		}
	}
	owner.originalFD, owner.record.Original, err = ops.OpenNamespace("/proc/thread-self/ns/mnt")
	if err != nil {
		return owner, err
	}
	if err = validateFixtureNamespaceObject(owner.record.Original, owner.record.OriginalLink); err != nil {
		return owner, err
	}
	raw, err := ops.MountInfo()
	owner.record.OriginalMountInfo = string(raw)
	if err != nil {
		return owner, err
	}
	if err = validateFixtureMountInfo(raw, false); err != nil {
		return owner, err
	}
	if err = owner.verifyThreadOriginal(); err != nil {
		return owner, err
	}
	owner.record.UnshareAttempted = true
	if err = ops.Unshare(unix.CLONE_FS | unix.CLONE_NEWNS); err != nil {
		return owner, err
	}
	owner.record.Unshared = true
	owner.record.PrivateLink, err = ops.Readlink("/proc/thread-self/ns/mnt")
	if err != nil {
		return owner, err
	}
	owner.privateFD, owner.record.Private, err = ops.OpenNamespace("/proc/thread-self/ns/mnt")
	if err != nil {
		return owner, err
	}
	if err = validateFixtureNamespaceObject(owner.record.Private, owner.record.PrivateLink); err != nil {
		return owner, err
	}
	if owner.record.PrivateLink == owner.record.OriginalLink || (owner.record.Private.Device == owner.record.Original.Device && owner.record.Private.Inode == owner.record.Original.Inode) {
		return owner, errors.New("unshare did not create an independent mount namespace")
	}
	owner.record.PrivateAttempted = true
	if err = ops.MakePrivate(); err != nil {
		return owner, err
	}
	raw, err = ops.MountInfo()
	owner.record.PrivateMountInfo = string(raw)
	if err != nil {
		return owner, err
	}
	if err = validateFixtureMountInfo(raw, true); err != nil {
		return owner, err
	}
	owner.record.PrivateVerified = true
	return owner, owner.Verify()
}

// validateFixtureNamespaceObject binds a diagnostic link to a real held regular
// nsfs inode and refuses ordinary-file, zero-inode and mismatched observations.
func validateFixtureNamespaceObject(object fixtureNamespaceObject, link string) error {
	if object.Filesystem != unix.NSFS_MAGIC || object.Mode&unix.S_IFMT != unix.S_IFREG || object.Inode == 0 || link != "mnt:["+strconv.FormatUint(object.Inode, 10)+"]" {
		return errors.New("held mount namespace is not the original regular nsfs inode")
	}
	return nil
}

// validateFixtureMountInfo verifies a bounded, nonempty kernel grammar and, for
// the private context, rejects every shared/slave propagation tag in the tree.
func validateFixtureMountInfo(raw []byte, private bool) error {
	if len(raw) == 0 || len(raw) > 1<<20 || raw[len(raw)-1] != '\n' || strings.ContainsRune(string(raw), '\x00') {
		return errors.New("invalid bounded fixture mountinfo")
	}
	seen := map[uint64]bool{}
	root := false
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Fields(line)
		separator := -1
		for index, field := range fields {
			if field == "-" {
				if separator >= 0 {
					return errors.New("duplicate mountinfo separator")
				}
				separator = index
			}
		}
		if separator < 6 || len(fields) != separator+4 || !strings.HasPrefix(fields[3], "/") || !strings.HasPrefix(fields[4], "/") {
			return errors.New("malformed fixture mountinfo line")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 || seen[id] {
			return errors.New("invalid duplicate mount ID")
		}
		seen[id] = true
		parent, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || parent == 0 {
			return errors.New("invalid parent mount ID")
		}
		device := strings.Split(fields[2], ":")
		if len(device) != 2 {
			return errors.New("invalid mount device")
		}
		for _, number := range device {
			if _, err := strconv.ParseUint(number, 10, 32); err != nil {
				return errors.New("invalid mount device number")
			}
		}
		if fields[4] == "/" {
			root = true
		}
		if private {
			for _, option := range fields[6:separator] {
				if strings.HasPrefix(option, "shared:") || strings.HasPrefix(option, "master:") || strings.HasPrefix(option, "propagate_from:") {
					return errors.New("fixture mount tree still has shared/slave propagation")
				}
			}
		}
	}
	if !root {
		return errors.New("fixture mountinfo lacks root")
	}
	return nil
}

// verifyThreadOriginal rechecks the held original and actual thread immediately
// before unshare, preventing a safe-looking process leader from granting access.
func (owner *fixturePrivateMountNamespace) verifyThreadOriginal() error {
	if owner.ops.ThreadID() != owner.record.ThreadID {
		return errors.New("fixture changed locked mutation thread")
	}
	actual, err := owner.ops.NamespaceFD(owner.originalFD)
	if err != nil || !reflect.DeepEqual(actual, owner.record.Original) {
		return errors.Join(errors.New("held original mount namespace changed"), err)
	}
	link, err := owner.ops.Readlink("/proc/thread-self/ns/mnt")
	if err != nil || link != owner.record.OriginalLink {
		return errors.Join(errors.New("actual pre-unshare namespace changed"), err)
	}
	return nil
}

// Verify requires the same locked thread, both retained originals, and a fresh
// complete all-private mountinfo view before each mount/populate/cleanup action.
func (owner *fixturePrivateMountNamespace) Verify() error {
	if owner == nil || owner.closeAttempted || !owner.record.PrivateVerified || owner.ops.ThreadID() != owner.record.ThreadID {
		return errors.New("private fixture namespace is not owned on this locked thread")
	}
	for _, item := range []struct {
		fd     int
		wanted fixtureNamespaceObject
	}{{owner.originalFD, owner.record.Original}, {owner.privateFD, owner.record.Private}} {
		actual, err := owner.ops.NamespaceFD(item.fd)
		if err != nil || !reflect.DeepEqual(actual, item.wanted) {
			return errors.Join(errors.New("retained fixture namespace identity changed"), err)
		}
	}
	for _, item := range []struct{ path, wanted string }{{"/proc/thread-self/ns/mnt", owner.record.PrivateLink}, {"/proc/1/ns/mnt", owner.record.OriginalLink}, {"/proc/thread-self/ns/pid", owner.record.PIDNamespace}, {"/proc/thread-self/ns/user", owner.record.UserNamespace}} {
		actual, err := owner.ops.Readlink(item.path)
		if err != nil || actual != item.wanted {
			return errors.Join(errors.New("fixture namespace view changed"), err)
		}
	}
	raw, err := owner.ops.MountInfo()
	owner.record.LatestMountInfo = string(raw)
	if err != nil {
		return err
	}
	return validateFixtureMountInfo(raw, true)
}

// Facts returns value-only diagnostic observations, never a reusable capability.
func (owner *fixturePrivateMountNamespace) Facts() fixturePrivateMountNamespaceRecord {
	if owner == nil {
		return fixturePrivateMountNamespaceRecord{}
	}
	return owner.record
}

// Close records complete private mount-tree restoration before consuming held
// namespace descriptors once in reverse order. Verification errors do not skip
// FD consumption. It never restores or unlocks the one-shot command's thread.
func (owner *fixturePrivateMountNamespace) Close() error {
	if owner == nil {
		return nil
	}
	if owner.closeAttempted {
		return owner.closeErr
	}
	if owner.ops.ThreadID() != owner.record.ThreadID {
		return errors.New("cannot close namespace owner from another thread")
	}
	if owner.record.PrivateVerified {
		verifyErr := owner.Verify()
		raw, readErr := owner.ops.MountInfo()
		owner.record.FinalMountInfo = string(raw)
		owner.record.BaselineRestored = verifyErr == nil && readErr == nil && owner.record.FinalMountInfo == owner.record.PrivateMountInfo
		owner.closeErr = errors.Join(owner.closeErr, verifyErr, readErr)
		if !owner.record.BaselineRestored {
			owner.closeErr = errors.Join(owner.closeErr, errors.New("private fixture mount tree did not return to its complete original baseline"))
		}
	}
	owner.closeAttempted = true
	if owner.privateFD >= 0 {
		fd := owner.privateFD
		owner.privateFD = -1
		err := owner.ops.Close(fd)
		owner.record.PrivateFDClosed = err == nil
		owner.closeErr = errors.Join(owner.closeErr, err)
	}
	if owner.originalFD >= 0 {
		fd := owner.originalFD
		owner.originalFD = -1
		err := owner.ops.Close(fd)
		owner.record.OriginalFDClosed = err == nil
		owner.closeErr = errors.Join(owner.closeErr, err)
	}
	owner.record.Closed = owner.closeErr == nil
	if owner.closeErr != nil {
		if owner.record.Error != "" {
			owner.record.Error += "\n"
		}
		owner.record.Error += owner.closeErr.Error()
	}
	return owner.closeErr
}

// linuxFixturePrivateNamespaceOps is used only by explicitly gated terminating
// fixture commands; ordinary tests replace every syscall and thread operation.
type linuxFixturePrivateNamespaceOps struct{}

// LockThread intentionally has no paired unlock in this terminating fixture.
func (linuxFixturePrivateNamespaceOps) LockThread() { runtime.LockOSThread() }

// ThreadID observes the actual caller rather than the process leader.
func (linuxFixturePrivateNamespaceOps) ThreadID() int { return unix.Gettid() }

// Readlink reads only fixed kernel namespace paths supplied by the private owner.
func (linuxFixturePrivateNamespaceOps) Readlink(path string) (string, error) {
	return os.Readlink(path)
}

// OpenNamespace transfers its new descriptor even when metadata observation fails.
func (ops linuxFixturePrivateNamespaceOps) OpenNamespace(path string) (int, fixtureNamespaceObject, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fixtureNamespaceObject{}, err
	}
	value, err := ops.NamespaceFD(fd)
	return fd, value, err
}

// NamespaceFD reads the held original's filesystem, type, device and inode.
func (linuxFixturePrivateNamespaceOps) NamespaceFD(fd int) (fixtureNamespaceObject, error) {
	var fs unix.Statfs_t
	var stat unix.Stat_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return fixtureNamespaceObject{}, err
	}
	if err := unix.Fstat(fd, &stat); err != nil {
		return fixtureNamespaceObject{}, err
	}
	return fixtureNamespaceObject{Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, Filesystem: fs.Type}, nil
}

// MountInfo retains bounded metadata for the current locked thread's view.
func (linuxFixturePrivateNamespaceOps) MountInfo() ([]byte, error) {
	return kernelFile("/proc/thread-self/mountinfo", unix.PROC_SUPER_MAGIC, 1<<20)
}

// Unshare creates private FS and mount namespace state before propagation edits.
func (linuxFixturePrivateNamespaceOps) Unshare(flags int) error {
	if flags != unix.CLONE_FS|unix.CLONE_NEWNS {
		return fmt.Errorf("invalid fixture unshare flags %d", flags)
	}
	return unix.Unshare(flags)
}

// MakePrivate affects only the already proven new namespace; never the VM root view.
func (linuxFixturePrivateNamespaceOps) MakePrivate() error {
	return unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
}

// Close consumes one original descriptor; errors are not retried.
func (linuxFixturePrivateNamespaceOps) Close(fd int) error { return unix.Close(fd) }
