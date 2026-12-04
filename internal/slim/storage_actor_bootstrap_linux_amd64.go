//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/shim"
)

// storageActorNewbornRuntime is owned only by the actual trusted PID1 role.
// It retains root-only AA and static-shim originals for finalization; these are
// never inherited by E/A/C or reconstructed from a config path or receipt.
type storageActorNewbornRuntime struct {
	cgroup           *os.File
	projectionTrees  [2]shim.ExecutorProjectionTree
	finalRuntime     *storageActorFinalRuntime
	input            storageActorBirthInput
	binding          string
	reader           *os.File
	writer           *os.File
	aaParent         *os.File
	aaChild          *os.File
	staticShim       *os.File
	applicationSpool *os.File
	observation      storageActorNewbornObservation
	sequence         uint64
	closeFile        func(*os.File) error
	scratchOps       storageActorScratchOps
	proc             *storageActorProcOwner
	bareTarget       *os.File
}

// storageActorReadGate takes a temporary CLOEXEC duplicate of the inherited
// begin pipe. It bounds the read and closes the duplicate before exec. The
// original standard pipes stay nonblocking for the joined process's Go poller.
func storageActorReadGate(ctx context.Context, binding string) (resultErr error) {
	if err := errors.Join(unix.SetNonblock(0, true), unix.SetNonblock(1, true)); err != nil {
		return err
	}
	fd, err := unix.FcntlInt(0, unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return err
	}
	reader := os.NewFile(uintptr(fd), "storage-actor-begin")
	defer func() { resultErr = errors.Join(resultErr, reader.Close()) }()
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := reader.SetReadDeadline(deadline); err != nil {
		return err
	}
	frame, err := readStorageActorFrame(reader)
	if err != nil {
		return err
	}
	return storageActorReplyMatches(frame, binding, 0, "begin", nil)
}

// verifyStorageActorNamespaceFD checks the nsfs type and inode using a
// short-lived duplicate. The fixed original remains owned by the newborn across
// garbage collection and namespace reexec, including when this check fails.
func verifyStorageActorNamespaceFD(fd int, expected isolation.NamespaceEvidence, kind int) (resultErr error) {
	duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(duplicate), "storage-actor-namespace-check")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	original, err := readStorageActorFile(file)
	if err != nil {
		return err
	}
	actual, err := unix.IoctlRetInt(duplicate, unix.NS_GET_NSTYPE)
	if err != nil || actual != kind || original.Magic != int64(isolation.NamespaceFSMagic) || original.Inode != expected.Inode {
		return errors.Join(errors.New("storage actor bootstrap namespace original differs"), err)
	}
	return nil
}

// verifyStorageActorAllThreads rejects a successful setns on just one Go thread.
// The fresh namespace reexec must leave every actual thread in the exact seven
// observed namespaces before PID1 creates private mounts or acknowledges birth.
func verifyStorageActorAllThreads(expected map[string]uint64) error {
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil || len(tasks) == 0 || len(tasks) > 4096 {
		return errors.Join(errors.New("storage actor task inventory incomplete"), err)
	}
	for _, task := range tasks {
		tid, err := strconv.Atoi(task.Name())
		if err != nil || tid <= 0 || !task.IsDir() {
			return errors.New("storage actor task entry invalid")
		}
		for kind, inode := range expected {
			file, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/%s", tid, kind))
			if err != nil {
				return err
			}
			actual, readErr := readStorageActorFile(file)
			closeErr := file.Close()
			if readErr != nil || closeErr != nil || actual.Magic != int64(isolation.NamespaceFSMagic) || actual.Inode != inode {
				return errors.Join(errors.New("storage actor thread retained foreign namespace"), readErr, closeErr)
			}
		}
	}
	again, err := os.ReadDir("/proc/self/task")
	if err != nil || len(again) != len(tasks) {
		return errors.Join(errors.New("storage actor thread inventory changed"), err)
	}
	for i := range tasks {
		if tasks[i].Name() != again[i].Name() {
			return errors.New("storage actor task names changed")
		}
	}
	return nil
}

// readStorageActorRoot compares stat/statx on the actual target root after its
// private mount setup. The outside owner independently joins this to its original
// process root before authorizing a persistent namespace pin.
func readStorageActorRoot() (isolation.MountRootIdentity, error) {
	var st unix.Stat_t
	var x unix.Statx_t
	if err := unix.Stat("/", &st); err != nil {
		return isolation.MountRootIdentity{}, err
	}
	if err := unix.Statx(unix.AT_FDCWD, "/", unix.AT_SYMLINK_NOFOLLOW, unix.STATX_INO|unix.STATX_MNT_ID, &x); err != nil {
		return isolation.MountRootIdentity{}, err
	}
	if x.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != (unix.STATX_INO|unix.STATX_MNT_ID) || x.Ino != st.Ino || unix.Mkdev(x.Dev_major, x.Dev_minor) != uint64(st.Dev) || x.Mnt_id == 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return isolation.MountRootIdentity{}, errors.New("storage actor actual root observation differs")
	}
	return isolation.MountRootIdentity{Device: uint64(st.Dev), Inode: st.Ino, MountID: x.Mnt_id}, nil
}

// runStorageActorNewbornStage executes only in the real new PID1. The first
// invocation waits for original adoption, joins three retained Sandbox FDs and
// reexecutes the same static shim; the second proves every thread's namespaces,
// makes mounts private, mounts its own proc, closes consumed birth inputs and
// emits the exact newborn ACK. It does not start E or consume RuntimeConfig.
// Any return after mutation leaves this OS thread locked for process exit.
func runStorageActorNewbornStage(ctx context.Context, binding string, joined bool) (_ *storageActorNewbornRuntime, resultErr error) {
	runtime.LockOSThread()
	phase := "validate birth input"
	defer func() {
		if resultErr != nil {
			resultErr = fmt.Errorf("storage actor PID1 %s: %w", phase, resultErr)
		}
	}()
	if ctx == nil || ctx.Err() != nil || os.Getpid() != 1 || os.Geteuid() != 0 || os.Getegid() != 0 || !validDigest(binding) {
		return nil, errors.New("storage actor bootstrap requires real root PID1")
	}
	if strings.Join(os.Environ(), "\x00") != "GODEBUG=asyncpreemptoff=1\x00GOMAXPROCS=1" {
		return nil, errors.New("storage actor bootstrap environment differs")
	}
	inputFile := os.NewFile(storageActorBirthFD, "storage-actor-birth-original")
	ownedInput := true
	defer func() {
		if resultErr != nil && ownedInput {
			resultErr = errors.Join(resultErr, inputFile.Close())
		}
	}()
	raw, err := readStorageActorSealedInput(storageActorSystemInput{inputFile}, false)
	if err != nil {
		return nil, err
	}
	input, err := decodeStorageActorBirth(raw, binding)
	if err != nil {
		return nil, err
	}
	boot, err := readQuotaPinBounded("/proc/sys/kernel/random/boot_id", 128)
	if err != nil || strings.TrimSpace(string(boot)) != input.BootID {
		return nil, errors.Join(errors.New("storage actor bootstrap boot differs"), err)
	}
	phase = "verify Sandbox namespace descriptors"
	for i, kind := range []int{unix.CLONE_NEWUTS, unix.CLONE_NEWIPC, unix.CLONE_NEWNET} {
		if err := verifyStorageActorNamespaceFD(storageActorUTSFD+i, input.Namespaces[i], kind); err != nil {
			return nil, err
		}
	}
	if !joined {
		phase = "consume original begin"
		if err := storageActorReadGate(ctx, binding); err != nil {
			return nil, err
		}
		current, err := storageActorNamespaceIDs()
		if err != nil {
			return nil, err
		}
		if current["pid"] == input.ParentNamespaces["pid"] || current["mnt"] == input.ParentNamespaces["mnt"] || current["user"] != input.ParentNamespaces["user"] || current["cgroup"] != input.ParentNamespaces["cgroup"] {
			return nil, errors.New("storage actor clone namespaces differ")
		}
		phase = "join original Sandbox namespaces"
		for i, kind := range []int{unix.CLONE_NEWUTS, unix.CLONE_NEWIPC, unix.CLONE_NEWNET} {
			if err := unix.Setns(storageActorUTSFD+i, kind); err != nil {
				return nil, err
			}
		}
		// The fixed inherited executable is independently fstat/hash verified by
		// the outside factory; no mutable host pathname is used for this reexec.
		phase = "reexecute original static shim"
		err = unix.Exec(storageActorFDPath(storageActorShimFD), []string{storageActorFDPath(storageActorShimFD), "bootstrap-storage-init", "--birth-sha256", binding, "--joined"}, []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1"})
		runtime.KeepAlive(inputFile)
		return nil, err
	}
	// Go initialized os.Stdin and os.Stdout from the nonblocking inherited
	// pipes at exec. Keep their sole poll registrations for the entire role.
	reader, writer := os.Stdin, os.Stdout
	phase = "check joined control pipe deadlines"
	if err := errors.Join(reader.SetReadDeadline(time.Time{}), writer.SetWriteDeadline(time.Time{})); err != nil {
		return nil, err
	}
	phase = "verify joined Sandbox namespaces"
	current, err := storageActorNamespaceIDs()
	if err != nil {
		return nil, err
	}
	if current["pid"] == input.ParentNamespaces["pid"] || current["mnt"] == input.ParentNamespaces["mnt"] || current["user"] != input.ParentNamespaces["user"] || current["cgroup"] != input.ParentNamespaces["cgroup"] {
		return nil, errors.New("storage actor joined namespace identity differs")
	}
	for i, key := range []string{"uts", "ipc", "net"} {
		if current[key] != input.Namespaces[i].Inode {
			return nil, errors.New("storage actor joined Sandbox differs")
		}
	}
	phase = "verify joined process threads"
	if err := verifyStorageActorAllThreads(current); err != nil {
		return nil, err
	}
	phase = "make mount propagation private"
	if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
		return nil, err
	}
	phase = "prepare private proc"
	proc, err := prepareStorageActorProc(ctx, input.ParentNamespaces["mnt"], systemStorageActorProc())
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, proc.closeOriginals())
		}
	}()
	if err != nil {
		payload, marshalErr := json.Marshal(proc.evidence)
		deadlineErr := writer.SetWriteDeadline(time.Now().Add(10 * time.Second))
		var frameErr error
		if marshalErr == nil && deadlineErr == nil {
			frameErr = writeStorageActorFrame(writer, storageActorFrame{SchemaVersion: 1, Binding: binding, Action: "newborn-failed", Payload: payload, Failure: err.Error()})
		}
		return nil, errors.Join(err, marshalErr, deadlineErr, frameErr)
	}
	phase = "prepare private scratch"
	scratchOps := systemStorageActorScratch()
	scratch, err := prepareStorageActorScratch(ctx, input.ParentNamespaces["mnt"], scratchOps)
	if err != nil {
		// Partial facts are diagnostic only. The original parent retains this
		// failed frame but never accepts it as a newborn readiness ACK.
		payload, marshalErr := json.Marshal(scratch)
		deadlineErr := writer.SetWriteDeadline(time.Now().Add(10 * time.Second))
		var frameErr error
		if marshalErr == nil && deadlineErr == nil {
			frameErr = writeStorageActorFrame(writer, storageActorFrame{SchemaVersion: 1, Binding: binding, Action: "newborn-failed", Payload: payload, Failure: err.Error()})
		}
		return nil, errors.Join(err, marshalErr, deadlineErr, frameErr)
	}
	current, err = storageActorNamespaceIDs()
	if err != nil {
		return nil, err
	}
	root, err := readStorageActorRoot()
	if err != nil {
		return nil, err
	}
	mountinfo, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return nil, err
	}
	phase = "verify inherited originals and acknowledge birth"
	role := &storageActorNewbornRuntime{input: input, binding: binding, reader: reader, writer: writer, aaParent: os.NewFile(storageActorAAParentFD, "storage-actor-AA-parent"), aaChild: os.NewFile(storageActorAAChildFD, "storage-actor-AA-child"), staticShim: os.NewFile(storageActorShimFD, "storage-actor-static-shim"), sequence: 1, closeFile: func(file *os.File) error { return file.Close() }}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, role.closeProjectionTrees())
			for _, slot := range []**os.File{&role.cgroup, &role.bareTarget, &role.applicationSpool, &role.staticShim, &role.aaChild, &role.aaParent} {
				file := *slot
				*slot = nil
				if file != nil {
					resultErr = errors.Join(resultErr, role.closeFile(file))
				}
			}
		}
	}()
	if input.ApplicationSpool != nil {
		role.applicationSpool = os.NewFile(storageActorApplicationSpoolFD, "storage-actor-application-spool")
	}
	if input.SchemaVersion == 4 {
		role.cgroup = os.NewFile(storageActorCgroupFD, "storage-actor-original-attempt-cgroup")
		if err := protectStorageActorRoleFD(role.cgroup); err != nil {
			return nil, err
		}
	}
	var treeIDs [2]uint64
	if input.ProjectionMounts != nil {
		for i, fd := range []uintptr{storageActorExecutableTreeFD, storageActorSpoolTreeFD} {
			tree := shim.ExecutorProjectionTree{File: os.NewFile(fd, "storage-actor-projection-tree"), UniqueMountID: input.ProjectionMounts[i]}
			role.projectionTrees[i] = tree
			if err := protectStorageActorRoleFD(tree.File); err != nil {
				return nil, err
			}
			source := role.staticShim
			if i == 1 {
				source = role.applicationSpool
			}
			obj, err := tree.Verify(source, i == 1)
			if err != nil {
				return nil, fmt.Errorf("verify inherited projection %d: %w", i, err)
			}
			treeIDs[i] = obj.UniqueMountID
		}
	}
	for _, file := range []*os.File{role.aaParent, role.aaChild, role.staticShim, role.applicationSpool} {
		if file != nil {
			if err := protectStorageActorRoleFD(file); err != nil {
				return nil, err
			}
		}
	}
	if err := input.verifyApplicationSpoolFD(role.applicationSpool, readQuotaPinIdentity); err != nil {
		return nil, err
	}
	role.bareTarget, err = retainStorageActorBareTarget(scratch, scratchOps)
	if err != nil {
		return nil, err
	}
	for _, pair := range []struct {
		file     *os.File
		expected storageActorFileOriginal
	}{{role.aaParent, input.AAParent}, {role.aaChild, input.AAChild}, {role.staticShim, input.StaticShim}} {
		actual, err := readStorageActorFile(pair.file)
		if err != nil || actual != pair.expected {
			return nil, errors.Join(errors.New("storage actor inherited original changed before newborn ACK"), err)
		}
	}
	role.scratchOps = scratchOps
	role.proc = proc
	role.observation = storageActorNewbornObservation{SchemaVersion: 2, Proc: proc.evidence, BootID: input.BootID, PID: 1, Namespaces: current, Root: root, MountInfo: string(mountinfo), Scratch: scratch, AAParent: input.AAParent, AAChild: input.AAChild, StaticShim: input.StaticShim}
	if role.applicationSpool != nil {
		actual, err := readQuotaPinIdentity(role.applicationSpool)
		if err != nil || actual != input.ApplicationSpool.Leaf {
			return nil, errors.Join(errors.New("PID1 application spool changed before acknowledgement"), err)
		}
		role.observation.SchemaVersion = 3
		role.observation.ApplicationSpool = &actual
	}
	if input.ProjectionMounts != nil {
		role.observation.SchemaVersion = 4
		role.observation.ProjectionMounts = &treeIDs
	}
	if input.SchemaVersion == 4 {
		actual, err := readQuotaPinIdentity(role.cgroup)
		if err != nil || actual != input.Cgroup {
			return nil, errors.Join(errors.New("inherited cgroup differs from the original clone directory"), err)
		}
		role.observation.CgroupOriginal = &actual
		role.observation.SchemaVersion = 5
	}
	var closeErr error
	for fd := storageActorNetworkFD; fd >= storageActorUTSFD; fd-- {
		closeErr = errors.Join(closeErr, unix.Close(fd))
	}
	ownedInput = false
	closeErr = errors.Join(closeErr, inputFile.Close())
	if closeErr != nil {
		return nil, closeErr
	}
	payload, err := json.Marshal(role.observation)
	if err != nil {
		return nil, err
	}
	if err := writer.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, err
	}
	if err := writeStorageActorFrame(writer, storageActorFrame{SchemaVersion: 1, Binding: binding, Sequence: 0, Action: "newborn", Payload: payload}); err != nil {
		return nil, err
	}
	return role, nil
}

// closeProjectionTrees consumes the PID1 copies in reverse acquisition order.
// A successful move must drop these references before normal unmount; a failed
// Close remains an error and the descriptor number is never reused for retry.
func (role *storageActorNewbornRuntime) closeProjectionTrees() (result error) {
	for i := len(role.projectionTrees) - 1; i >= 0; i-- {
		tree := &role.projectionTrees[i]
		if tree.File != nil {
			file := tree.File
			tree.File = nil
			result = errors.Join(result, role.closeFile(file))
		}
	}
	return result
}
