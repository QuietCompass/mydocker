//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
)

// ExecutorArtifactObject includes both kernel mount IDs and the descriptor's
// real file identity. Values are receipt evidence, never reopened authority.
type ExecutorArtifactObject struct {
	Object        isolation.RootfsViewObjectIdentity `json:"object"`
	UniqueMountID uint64                             `json:"unique_mount_id"`
}

// ExecutorArtifactReceipt records the exact source and readonly projection.
// Prepared/Final inventories are independently sampled across actual pivot;
// no pre-pivot pathname is reused as an authority after that transition.
type ExecutorArtifactReceipt struct {
	Version           uint32                           `json:"version"`
	SHA256            string                           `json:"sha256"`
	NamespaceInode    uint64                           `json:"namespace_inode"`
	Root              ExecutorArtifactObject           `json:"root"`
	Ancestors         []ExecutorArtifactObject         `json:"ancestors"`
	Source            ExecutorArtifactObject           `json:"source"`
	Bare              ExecutorArtifactObject           `json:"bare"`
	Projection        ExecutorArtifactObject           `json:"projection"`
	PreparedPath      string                           `json:"prepared_path"`
	BeforeMountInfo   string                           `json:"before_mountinfo"`
	PreparedMountInfo string                           `json:"prepared_mountinfo"`
	FinalMountInfo    string                           `json:"final_mountinfo"`
	FinalBaseline     string                           `json:"final_baseline"`
	BindAttempted     bool                             `json:"bind_attempted"`
	ReadonlyAttempted bool                             `json:"readonly_attempted"`
	Prepared          bool                             `json:"prepared"`
	FinalSealed       bool                             `json:"final_sealed"`
	BirthBound        bool                             `json:"birth_bound"`
	UnmountAttempted  bool                             `json:"unmount_attempted"`
	Unmounted         bool                             `json:"unmounted"`
	BaselineRestored  bool                             `json:"baseline_restored"`
	OwnedFDs          int                              `json:"owned_fds"`
	ClosedFDs         int                              `json:"closed_fds"`
	Closed            bool                             `json:"closed"`
	Error             string                           `json:"error,omitempty"`
	ApplicationSpool  *ExecutorApplicationSpoolReceipt `json:"application_spool,omitempty"`
}

// ExecutorArtifactOwner is PID1's live owner for one fixed readonly shim bind.
// Rootfs preparation creates it before final view/I/O observation. Its cleanup
// never accepts a caller-supplied boolean, PID, path or serialized receipt.
type ExecutorArtifactOwner struct {
	mu                                        sync.Mutex
	ops                                       executorArtifactOps
	root, source, namespace, bare, projection *os.File
	parents                                   []*os.File
	files                                     executorOwnedFiles
	receipt                                   ExecutorArtifactReceipt
	sourceInfo                                unix.Stat_t
	session                                   *ExecutorSession
	failure                                   error
	closeAttempted                            bool
	closeErr                                  error
	spool                                     *executorApplicationSpoolOwner
	workspace                                 *ownership.WorkspaceAttachmentBinding
	workspaceTree                             *ExecutorWorkspaceProjection
}

// executorArtifactOps supplies only fixed kernel effects; the private seam
// supports deterministic fault tests without exposing configurable mounts.
type executorArtifactOps struct {
	duplicate      func(*os.File) (*os.File, error)
	namespace      func() (*os.File, uint64, error)
	child          func(*os.File, string, bool) (*os.File, error)
	object         func(*os.File) (ExecutorArtifactObject, error)
	stat           func(*os.File) (unix.Stat_t, error)
	readlink       func(*os.File) (string, error)
	inventory      func() (string, error)
	attach         func(*os.File, *os.File, bool) (ExecutorArtifactObject, error)
	readonly       func(*os.File) error
	unmount        func(*os.File) error
	close          func(*os.File) error
	restrictSpool  func(*os.File) error
	unmountSpool   func(*os.File) error
	emptyDirectory func(*os.File) error
	verifyConfig   func(*os.File, string) (unix.Stat_t, error)
	currentRoot    func(*os.File) error
	verifySource   func(*os.File, string) (unix.Stat_t, error)
}

// PrepareExecutorArtifact binds the inherited original static shim into an
// administrator-prepared empty file beneath the actual retained rootfs. It
// creates no path in the image and never mutates the host's /run mount. Partial
// effects return a tainted owner and the real receipt for failure diagnostics.
func PrepareExecutorArtifact(rootfs, staticShim *os.File, sha256 string, executableTree, spoolTree ExecutorProjectionTree) (*ExecutorArtifactOwner, error) {
	if os.Getpid() != 1 || os.Geteuid() != 0 {
		return nil, errors.New("Executor artifact requires actual root Attempt PID1")
	}
	return prepareExecutorArtifact(rootfs, staticShim, sha256, systemExecutorArtifactOps(executableTree, spoolTree))
}

// prepareExecutorArtifact shares the actual effect order with ordinary faults;
// every acquired FD is retained before any subsequent check can fail.
func prepareExecutorArtifact(rootfs, staticShim *os.File, sha256 string, ops executorArtifactOps) (owner *ExecutorArtifactOwner, result error) {
	if rootfs == nil || staticShim == nil || !validDigest(sha256) {
		return nil, errors.New("Executor artifact originals missing")
	}
	owner = &ExecutorArtifactOwner{ops: ops, receipt: ExecutorArtifactReceipt{Version: 1, SHA256: sha256}}
	defer func() {
		if result != nil {
			owner.taint(result)
		}
	}()
	retain := func(file *os.File) *os.File {
		if file != nil {
			owner.files.add(file)
			owner.receipt.OwnedFDs++
		}
		return file
	}
	var err error
	owner.root, err = ops.duplicate(rootfs)
	retain(owner.root)
	if err != nil {
		return owner, fmt.Errorf("duplicate root: %w", err)
	}
	owner.source, err = ops.duplicate(staticShim)
	retain(owner.source)
	if err != nil {
		return owner, fmt.Errorf("duplicate static shim: %w", err)
	}
	owner.namespace, owner.receipt.NamespaceInode, err = ops.namespace()
	retain(owner.namespace)
	if err != nil {
		return owner, fmt.Errorf("retain mount namespace: %w", err)
	}
	owner.sourceInfo, err = ops.verifySource(owner.source, sha256)
	if err != nil {
		return owner, fmt.Errorf("verify static shim: %w", err)
	}
	owner.receipt.Source, err = ops.object(owner.source)
	if err != nil {
		return owner, fmt.Errorf("observe static shim: %w", err)
	}
	owner.receipt.Root, err = ops.object(owner.root)
	if err != nil {
		return owner, fmt.Errorf("observe image root: %w", err)
	}
	if owner.receipt.Root.Object.Mode&unix.S_IFMT != unix.S_IFDIR || owner.receipt.Root.Object.UID != 0 || owner.receipt.Root.Object.Mode&022 != 0 {
		return owner, errors.New("Executor artifact rootfs original is mutable")
	}
	parent := owner.root
	for _, name := range []string{"run", "mydocker-executor", "bin"} {
		file, err := ops.child(parent, name, true)
		retain(file)
		if err != nil {
			return owner, fmt.Errorf("open image ancestor: %w", err)
		}
		owner.parents = append(owner.parents, file)
		identity, err := ops.object(file)
		if err != nil {
			return owner, fmt.Errorf("observe image ancestor: %w", err)
		}
		owner.receipt.Ancestors = append(owner.receipt.Ancestors, identity)
		info, err := ops.stat(file)
		if err != nil {
			return owner, fmt.Errorf("stat image ancestor: %w", err)
		}
		if info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Uid != 0 || info.Mode&022 != 0 {
			return owner, errors.New("Executor artifact ancestor is mutable")
		}
		parent = file
	}
	owner.bare, err = ops.child(parent, "executor", false)
	retain(owner.bare)
	if err != nil {
		return owner, fmt.Errorf("open fixed target: %w", err)
	}
	info, err := ops.stat(owner.bare)
	if err != nil {
		return owner, fmt.Errorf("stat fixed target: %w", err)
	}
	if info.Mode != unix.S_IFREG|0500 || info.Uid != 0 || info.Gid != 0 || info.Size != 0 {
		return owner, errors.New("Executor artifact requires a precreated empty root0500 target")
	}
	owner.receipt.Bare, err = ops.object(owner.bare)
	if err != nil {
		return owner, fmt.Errorf("observe fixed target: %w", err)
	}
	owner.receipt.PreparedPath, err = ops.readlink(owner.bare)
	if err != nil {
		return owner, fmt.Errorf("read fixed target path: %w", err)
	}
	if !strings.HasPrefix(owner.receipt.PreparedPath, "/") || strings.ContainsAny(owner.receipt.PreparedPath, " \t\n\\") || !strings.HasSuffix(owner.receipt.PreparedPath, commandAnchorExecutable) {
		return owner, errors.New("Executor artifact target is not the original fixed image path")
	}
	owner.receipt.BeforeMountInfo, err = ops.inventory()
	if err != nil {
		return owner, fmt.Errorf("read original mount inventory: %w", err)
	}
	if _, err := executorArtifactProjection(owner.receipt.BeforeMountInfo, owner.receipt.PreparedPath, ExecutorArtifactObject{}, owner.receipt.Bare.Object.MountID, false); err != nil {
		return owner, fmt.Errorf("verify original mount inventory: %w", err)
	}
	owner.receipt.BindAttempted = true
	attached, err := ops.attach(owner.source, owner.bare, false)
	if err != nil {
		return owner, fmt.Errorf("attach static shim projection: %w", err)
	}
	owner.projection, err = ops.child(parent, "executor", false)
	retain(owner.projection)
	if err != nil {
		return owner, fmt.Errorf("open attached projection: %w", err)
	}
	owner.receipt.Projection, err = ops.object(owner.projection)
	if err != nil {
		return owner, fmt.Errorf("observe attached projection: %w", err)
	}
	if owner.receipt.Projection != attached || !sameExecutorArtifactFile(owner.receipt.Projection, owner.receipt.Source) || owner.receipt.Projection.UniqueMountID == owner.receipt.Source.UniqueMountID || owner.receipt.Projection.Object.MountID == owner.receipt.Bare.Object.MountID {
		return owner, errors.New("Executor artifact bind is not the original source on a new mount")
	}
	owner.receipt.ReadonlyAttempted = true
	if err := ops.readonly(owner.projection); err != nil {
		return owner, fmt.Errorf("restrict attached projection: %w", err)
	}
	owner.receipt.PreparedMountInfo, err = ops.inventory()
	if err != nil {
		return owner, fmt.Errorf("read attached mount inventory: %w", err)
	}
	remaining, err := executorArtifactProjection(owner.receipt.PreparedMountInfo, owner.receipt.PreparedPath, owner.receipt.Projection, owner.receipt.Bare.Object.MountID, true)
	if err != nil {
		return owner, fmt.Errorf("verify attached mount inventory: %w", err)
	}
	if remaining != owner.receipt.BeforeMountInfo {
		return owner, errors.New("Executor artifact preparation changed another mount")
	}
	if err := owner.verifyObjects(); err != nil {
		return owner, fmt.Errorf("verify retained projection originals: %w", err)
	}
	owner.receipt.Prepared = true
	return owner, nil
}

// sameExecutorArtifactFile compares the inode across the bind mount while
// deliberately leaving the independently checked mount identities separate.
func sameExecutorArtifactFile(a, b ExecutorArtifactObject) bool {
	a.Object.MountID, b.Object.MountID = 0, 0
	a.UniqueMountID, b.UniqueMountID = 0, 0
	return a == b
}

// executorArtifactProjection removes exactly the newly owned bind row and
// preserves every other byte, including legitimate preexisting stacked rows.
// It checks propagation globally but grants ownership only to the held target.
func executorArtifactProjection(raw, target string, object ExecutorArtifactObject, parent uint64, required bool) (string, error) {
	return executorOwnedProjection(raw, target, object, parent, required, false)
}

// executorOwnedProjection checks one exact mount row for the original fixed
// executable or independent spool while retaining every unrelated mount byte.
func executorOwnedProjection(raw, target string, object ExecutorArtifactObject, parent uint64, required, spool bool) (string, error) {
	if len(raw) == 0 || len(raw) > 1<<20 || raw[len(raw)-1] != '\n' || strings.ContainsRune(raw, 0) {
		return "", errors.New("Executor artifact mount inventory incomplete")
	}
	seen := map[uint64]bool{}
	count := 0
	var remaining strings.Builder
	for _, line := range strings.Split(raw[:len(raw)-1], "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || strings.Join(fields, " ") != line {
			return "", errors.New("Executor artifact mount row malformed")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 || seen[id] {
			return "", errors.New("Executor artifact mount identity repeats")
		}
		seen[id] = true
		separator := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				separator = i
				break
			}
		}
		if separator != 6 || len(fields) != separator+4 {
			return "", errors.New("Executor artifact requires a private mount tree")
		}
		if strings.HasPrefix(fields[4], target+"/") {
			return "", errors.New("Executor artifact has an unexpected nested mount")
		}
		if fields[4] != target {
			remaining.WriteString(line)
			remaining.WriteByte('\n')
			continue
		}
		count++
		if !required || id != object.Object.MountID || fields[1] != strconv.FormatUint(parent, 10) || fields[2] != fmt.Sprintf("%d:%d", object.Object.DeviceMajor, object.Object.DeviceMinor) {
			return "", errors.New("Executor artifact projection mount differs")
		}
		options := "," + fields[5] + ","
		wanted := []string{"ro", "nosuid", "nodev"}
		forbidden := []string{"noexec", "rw"}
		if spool {
			wanted = []string{"rw", "nosuid", "nodev", "noexec"}
			forbidden = []string{"ro"}
		}
		for _, want := range wanted {
			if !strings.Contains(options, ","+want+",") {
				return "", errors.New("Executor artifact missing readonly mount constraint")
			}
		}
		for _, bad := range forbidden {
			if strings.Contains(options, ","+bad+",") {
				return "", errors.New("Executor projection mount constraints differ")
			}
		}
	}
	if required && count != 1 || !required && count != 0 {
		return "", errors.New("Executor artifact projection count differs")
	}
	return remaining.String(), nil
}

// verifyObjects compares all retained originals, the actual same namespace
// and the current path under the held rootfs without reopening authority.
func (owner *ExecutorArtifactOwner) verifyObjects() (result error) {
	ns, inode, err := owner.ops.namespace()
	if ns != nil {
		defer func() { result = errors.Join(result, owner.ops.close(ns)) }()
	}
	if err != nil || inode != owner.receipt.NamespaceInode {
		return errors.Join(errors.New("Executor artifact namespace changed"), err)
	}
	for _, item := range []struct {
		file *os.File
		want ExecutorArtifactObject
	}{{owner.root, owner.receipt.Root}, {owner.source, owner.receipt.Source}, {owner.bare, owner.receipt.Bare}, {owner.projection, owner.receipt.Projection}} {
		actual, err := owner.ops.object(item.file)
		if err != nil || actual != item.want {
			return errors.Join(errors.New("Executor artifact original descriptor changed"), err)
		}
	}
	parent := owner.root
	for i, name := range []string{"run", "mydocker-executor", "bin"} {
		current, err := owner.ops.child(parent, name, true)
		if err != nil {
			return err
		}
		actual, readErr := owner.ops.object(current)
		closeErr := owner.ops.close(current)
		if readErr != nil || closeErr != nil || actual != owner.receipt.Ancestors[i] {
			return errors.Join(errors.New("Executor artifact original ancestor changed"), readErr, closeErr)
		}
		held, err := owner.ops.object(owner.parents[i])
		if err != nil || held != actual {
			return errors.Join(errors.New("Executor artifact held ancestor changed"), err)
		}
		parent = owner.parents[i]
	}
	current, err := owner.ops.child(parent, "executor", false)
	if current != nil {
		defer func() { result = errors.Join(result, owner.ops.close(current)) }()
	}
	if err != nil {
		return err
	}
	actual, err := owner.ops.object(current)
	if err != nil || actual != owner.receipt.Projection {
		return errors.Join(errors.New("Executor artifact projection path replaced"), err)
	}
	info, err := owner.ops.stat(owner.source)
	if err != nil || !sameExecutorStaticObject(info, owner.sourceInfo) {
		return errors.Join(errors.New("Executor artifact static source changed"), err)
	}
	if owner.workspaceTree != nil {
		if err := owner.verifyWorkspaceTree(*owner.workspaceTree); err != nil {
			return err
		}
	}
	return owner.verifyApplicationSpoolObjects()
}

// SealFinalView is called once after actual pivot and before final rootfs/I/O
// observation. It joins the retained root to /proc/thread-self/root and records
// the resulting real inventory, rather than translating old path strings.
func (owner *ExecutorArtifactOwner) SealFinalView() (result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() { owner.taint(result) }()
	if owner.failure != nil || !owner.receipt.Prepared || owner.receipt.FinalSealed || owner.receipt.BirthBound {
		return errors.Join(errors.New("Executor artifact final seal is unavailable"), owner.failure)
	}
	if err := owner.ops.currentRoot(owner.root); err != nil {
		return err
	}
	if err := owner.verifyObjects(); err != nil {
		return err
	}
	raw, err := owner.ops.inventory()
	if err != nil {
		return err
	}
	baseline, err := owner.projectionBaseline(raw, true)
	if err != nil {
		return err
	}
	owner.receipt.FinalMountInfo, owner.receipt.FinalBaseline = raw, baseline
	owner.receipt.FinalSealed = true
	return nil
}

// Verify refuses drift or an unknown previous effect. It is a readonly action
// gate and never repairs a replaced path or silently adopts a new projection.
func (owner *ExecutorArtifactOwner) Verify() (result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() { owner.taint(result) }()
	return owner.verify()
}

// verify is the locked original-object check shared by binding and retirement.
func (owner *ExecutorArtifactOwner) verify() error {
	if owner.failure != nil || owner.closeAttempted || !owner.receipt.FinalSealed {
		return errors.Join(errors.New("Executor artifact is not a sealed live owner"), owner.failure)
	}
	if err := owner.ops.currentRoot(owner.root); err != nil {
		return err
	}
	if err := owner.verifyObjects(); err != nil {
		return err
	}
	raw, err := owner.ops.inventory()
	if err != nil || raw != owner.receipt.FinalMountInfo {
		return errors.Join(errors.New("Executor artifact final inventory drifted"), err)
	}
	return nil
}

// bindSession is available only to the actual root runner after final view
// seal. The retained session, rather than a serialized closed flag, owns release.
func (owner *ExecutorArtifactOwner) bindSession(session *ExecutorSession) (result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() { owner.taint(result) }()
	if session == nil || owner.receipt.BirthBound || owner.workspace != nil && owner.workspaceTree == nil {
		return errors.New("Executor artifact birth was already bound or missing")
	}
	if err := owner.verify(); err != nil {
		return err
	}
	owner.session = session
	owner.receipt.BirthBound = true
	return nil
}

// CloseBeforeBirth removes only a projection that has never been bound to a
// possible E birth. Any partial preparation or late Close failure stays sticky.
func (owner *ExecutorArtifactOwner) CloseBeforeBirth() error {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.receipt.BirthBound {
		return errors.New("Executor artifact has a possible original birth")
	}
	return owner.close()
}

// Close requires the same actual session's complete E/A/C owner closure. This
// does not retire quota or assert that the wider reference domain is closed.
func (owner *ExecutorArtifactOwner) Close() error {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closeAttempted {
		return owner.closeErr
	}
	if !owner.receipt.BirthBound || owner.session == nil {
		return errors.New("Executor artifact lacks original birth ownership")
	}
	owner.session.mu.Lock()
	closed := owner.session.evidence.Closed && !owner.session.evidence.Unknown && owner.session.anchor != nil
	if owner.session.anchor != nil {
		actual := owner.session.anchor.Evidence()
		closed = closed && actual.Reaped && actual.Closed
	}
	for _, command := range owner.session.commands {
		closed = closed && !command.evidence.Unknown && command.evidence.CommandClosed && command.evidence.GuardClosed && command.tree != nil && command.tree.evidence.Closed && !command.tree.evidence.Unknown
	}
	closed = closed || owner.session.externalKernelClosed()
	owner.session.mu.Unlock()
	if !closed {
		return errors.New("Executor artifact original session closure is unproven")
	}
	return owner.close()
}

// close performs one ordinary unmount after checking every original and then
// requires the original empty target and exact final baseline to reappear.
func (owner *ExecutorArtifactOwner) close() (result error) {
	if owner.closeAttempted {
		return owner.closeErr
	}
	if err := owner.verifyForClose(); err != nil {
		owner.taint(err)
		return err
	}
	owner.closeAttempted = true
	defer func() { owner.closeErr = result; owner.taint(result) }()
	if err := owner.closeApplicationSpoolProjection(); err != nil {
		return err
	}
	if err := owner.closeFile(owner.projection); err != nil {
		return err
	}
	owner.receipt.UnmountAttempted = true
	if err := owner.ops.unmount(owner.parents[len(owner.parents)-1]); err != nil {
		return err
	}
	owner.receipt.Unmounted = true
	current, err := owner.ops.child(owner.parents[len(owner.parents)-1], "executor", false)
	if err != nil {
		return err
	}
	actual, readErr := owner.ops.object(current)
	if err := errors.Join(readErr, owner.ops.close(current)); err != nil {
		return err
	}
	if actual != owner.receipt.Bare {
		return errors.New("Executor artifact original empty target was not restored")
	}
	baseline := owner.receipt.FinalBaseline
	if !owner.receipt.FinalSealed {
		baseline = owner.receipt.BeforeMountInfo
	}
	raw, err := owner.ops.inventory()
	if err != nil || raw != baseline {
		return errors.Join(errors.New("Executor artifact final baseline was not restored"), err)
	}
	owner.receipt.BaselineRestored = true
	for i := len(owner.files.files) - 1; i >= 0; i-- {
		entry := owner.files.files[i]
		if entry.once.attempted {
			continue
		}
		result = errors.Join(result, owner.closeFile(entry.file))
	}
	owner.receipt.Closed = result == nil && owner.receipt.ClosedFDs == owner.receipt.OwnedFDs
	return result
}

// taint remembers the first ambiguity even when a later verification would pass.
func (owner *ExecutorArtifactOwner) taint(err error) {
	if err != nil {
		owner.failure = errors.Join(owner.failure, err)
		owner.receipt.Error = owner.failure.Error()
	}
}

// Evidence returns diagnostic values only; it cannot reconstruct this owner.
func (owner *ExecutorArtifactOwner) Evidence() ExecutorArtifactReceipt {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	value := owner.receipt
	value.Ancestors = append([]ExecutorArtifactObject(nil), value.Ancestors...)
	if owner.spool != nil {
		copy := owner.spool.receipt
		value.ApplicationSpool = &copy
	}
	return value
}

// systemExecutorArtifactOps keeps source/target resolution on inherited FDs,
// attaches only fixed, restricted trees and never changes namespace or sysctl.
func systemExecutorArtifactOps(executableTree, spoolTree ExecutorProjectionTree) executorArtifactOps {
	return executorArtifactOps{
		duplicate: func(file *os.File) (*os.File, error) {
			var fd int
			err := executorFileControl(file, func(value uintptr) error {
				var err error
				fd, err = unix.FcntlInt(value, unix.F_DUPFD_CLOEXEC, 3)
				return err
			})
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "executor-artifact-original"), nil
		},
		namespace: func() (*os.File, uint64, error) {
			file, stat, err := openAnchorOriginal("/proc/thread-self/ns/mnt", int64(isolation.NamespaceFSMagic), false)
			return file, stat.Ino, err
		},
		child: func(parent *os.File, name string, directory bool) (*os.File, error) {
			flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
			if directory {
				flags |= unix.O_DIRECTORY
			}
			var fd int
			err := executorFileControl(parent, func(value uintptr) error {
				var err error
				fd, err = unix.Openat(int(value), name, flags, 0)
				return err
			})
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "executor-artifact-path-original"), nil
		},
		object: readExecutorArtifactObject,
		stat: func(file *os.File) (unix.Stat_t, error) {
			var stat unix.Stat_t
			err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &stat) })
			return stat, err
		},
		readlink: func(file *os.File) (string, error) {
			var result string
			err := executorFileControl(file, func(fd uintptr) error {
				var err error
				result, err = os.Readlink(fmt.Sprintf("/proc/thread-self/fd/%d", fd))
				return err
			})
			return result, err
		},
		inventory: func() (string, error) {
			raw, err := anchorKernelFile("/proc/thread-self/mountinfo", unix.PROC_SUPER_MAGIC, 1<<20)
			return string(raw), err
		},
		attach: func(source, target *os.File, spool bool) (ExecutorArtifactObject, error) {
			if spool {
				return spoolTree.attach(source, target, true)
			}
			return executableTree.attach(source, target, false)
		},
		readonly: func(target *os.File) error {
			return executorFileControl(target, func(fd uintptr) error {
				return unix.Mount("", fmt.Sprintf("/proc/thread-self/fd/%d", fd), "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, "")
			})
		},
		unmount: func(target *os.File) error {
			return executorFileControl(target, func(fd uintptr) error { return unix.Unmount(fmt.Sprintf("/proc/thread-self/fd/%d/executor", fd), 0) })
		},
		currentRoot: func(root *os.File) error {
			actual, err := os.Open("/proc/thread-self/root")
			if err != nil {
				return err
			}
			a, err1 := readExecutorArtifactObject(actual)
			b, err2 := readExecutorArtifactObject(root)
			closed := actual.Close()
			if err1 != nil || err2 != nil || closed != nil || a != b {
				return errors.Join(errors.New("Executor artifact root was not actually pivoted"), err1, err2, closed)
			}
			return nil
		},
		restrictSpool: func(target *os.File) error {
			return executorFileControl(target, func(fd uintptr) error {
				return unix.Mount("", fmt.Sprintf("/proc/thread-self/fd/%d", fd), "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
			})
		},
		unmountSpool: func(parent *os.File) error {
			return executorFileControl(parent, func(fd uintptr) error { return unix.Unmount(fmt.Sprintf("/proc/thread-self/fd/%d/spool", fd), 0) })
		},
		emptyDirectory: executorEmptyApplicationSpool,
		verifyConfig:   verifyExecutorApplicationConfig,
		verifySource:   verifyExecutorStaticShim,
		close:          func(file *os.File) error { return file.Close() },
	}
}

// readExecutorArtifactObject requires the kernel's nonreused mount identifier
// in addition to existing statx/fstat/statfs identity checks on the same FD.
func readExecutorArtifactObject(file *os.File) (result ExecutorArtifactObject, err error) {
	err = executorFileControl(file, func(fd uintptr) error {
		var err error
		result.Object, err = isolation.ReadRootfsViewObject(int(fd))
		if err != nil {
			return err
		}
		const unique uint32 = 0x4000
		var stat unix.Statx_t
		if err := unix.Statx(int(fd), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, int(unique), &stat); err != nil {
			return err
		}
		if stat.Mask&unique == 0 || stat.Mnt_id == 0 {
			return errors.New("Executor artifact unique mount identity unavailable")
		}
		result.UniqueMountID = stat.Mnt_id
		return nil
	})
	return result, err
}

// closeFile consumes only an entry already recorded by this owner and caches
// its actual first Close outcome before a descriptor number could be reused.
func (owner *ExecutorArtifactOwner) closeFile(file *os.File) error {
	for _, entry := range owner.files.files {
		if entry.file == file {
			if entry.once.attempted {
				return entry.once.err
			}
			err := entry.once.close(func() error { return owner.ops.close(file) })
			if err == nil {
				owner.receipt.ClosedFDs++
			}
			return err
		}
	}
	return errors.New("Executor artifact close lacks original ownership")
}

// verifyForClose permits pre-pivot rollback only for a fully observed unused
// projection; a final seal requires the stricter post-pivot root and full table.
func (owner *ExecutorArtifactOwner) verifyForClose() error {
	if owner.receipt.FinalSealed {
		return owner.verify()
	}
	if owner.failure != nil || !owner.receipt.Prepared || owner.receipt.BirthBound {
		return errors.Join(errors.New("Executor artifact cannot rollback partial or born state"), owner.failure)
	}
	if err := owner.verifyObjects(); err != nil {
		return err
	}
	raw, err := owner.ops.inventory()
	if err != nil || raw != owner.receipt.PreparedMountInfo {
		return errors.Join(errors.New("Executor artifact preparation view changed before rollback"), err)
	}
	return nil
}
