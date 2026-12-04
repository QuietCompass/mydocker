//go:build linux && amd64

package shim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

// CommandAnchorBirthEvidence preserves actual effects independently of success.
// It is diagnostic only, not a durable process handle or a closed-domain proof.
type CommandAnchorBirthEvidence struct {
	FinalSnapshot       *CommandAnchorExecSnapshot       `json:"final_snapshot,omitempty"`
	PayloadSHA256       string                           `json:"payload_sha256"`
	ForkAttempted       bool                             `json:"fork_attempted"`
	Forked              bool                             `json:"forked"`
	FinalExecObserved   bool                             `json:"final_exec_observed"`
	FinalReadbackPassed bool                             `json:"final_readback_passed"`
	Adopted             bool                             `json:"adopted"`
	Ready               bool                             `json:"ready"`
	Reaped              bool                             `json:"reaped"`
	Closed              bool                             `json:"closed"`
	Failure             string                           `json:"failure,omitempty"`
	Identity            *isolation.CommandAnchorIdentity `json:"identity,omitempty"`
}

// CommandAnchorBirth owns one private trusted child and every original birth
// descriptor. Only StartCommandAnchor creates it; public runners do not use this
// component. Methods never launch user commands, reopen PIDs or claim tree drain.
// An unsuccessful Start can return this retained owner for truthful evidence.
type CommandAnchorBirth struct {
	mu                  sync.Mutex
	ctx                 context.Context
	payload             anchorBootstrapPayload
	original            AnchorAppArmorOriginal
	loaded              anchorLoadedSnapshot
	program             *os.File
	programInfo         unix.Stat_t
	cgroup              *os.File
	cgroupInfo          unix.Stat_t
	namespaces          []*os.File
	namespaceInfo       []unix.Stat_t
	command             *exec.Cmd
	pidfd               int
	startTicks          uint64
	anchor              *isolation.CommandAnchor
	files               []*os.File
	parentClose         []*os.File
	bootstrapGate       *os.File
	finalGate           *os.File
	ready               *os.File
	diagnostic          *os.File
	errorRead           *os.File
	stdio               [3]*os.File
	stdioInfo           [3]unix.Stat_t
	evidence            CommandAnchorBirthEvidence
	aborting            bool
	releaseAttempted    bool
	closeAttempted      bool
	phaseCloseErr       error
	finalCloseErr       error
	bootstrapInfo       [7]unix.Stat_t
	retirementAttempted bool
	root                *os.File
	rootInfo            unix.Stat_t
	fixedCommand        bool
	executorSession     bool
	externalExecutor    *externalExecutorBirth
	wallTime            *WallTimeSession
}

// StartCommandAnchor is an explicit internal component caller for an already
// trusted root Attempt PID1. The existing config supplies resource ownership;
// profile separately selects fixed E intent, and original must come from the
// trusted compiler. This does not implement public E authorization or recovery.
// Existing namespace/cgroup/profile originals are verified before fork; actual
// child E/caps/FD/filter facts are verified at final exec before private release.
func StartCommandAnchor(ctx context.Context, resource WorkloadBootstrapPayload, profile AnchorExecutionProfile, original AnchorAppArmorOriginal) (*CommandAnchorBirth, error) {
	return startCommandAnchor(ctx, resource, profile, original, false)
}

// startCommandAnchor shares original-resource admission with the explicit fixed
// command component. The public childless constructor always passes false;
// resource argv never selects a role or grants command authorization.
func startCommandAnchor(ctx context.Context, resource WorkloadBootstrapPayload, profile AnchorExecutionProfile, original AnchorAppArmorOriginal, fixedCommand bool) (*CommandAnchorBirth, error) {
	return startAnchorRole(ctx, resource, profile, original, fixedCommand, false)
}

// startAnchorRole preserves the old childless/fixed constructors while allowing
// only the explicit internal session caller to select its persistent E role.
// Neither role boolean is decoded from public RuntimeConfig or resource argv.
func startAnchorRole(ctx context.Context, resource WorkloadBootstrapPayload, profile AnchorExecutionProfile, original AnchorAppArmorOriginal, fixedCommand, executorSession bool) (*CommandAnchorBirth, error) {
	if fixedCommand && executorSession {
		return nil, errors.New("anchor roles conflict")
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("anchor birth requires a live context")
	}
	if err := profile.validate(resource); err != nil {
		return nil, err
	}
	// Canonical roundtrip takes ownership of every nested slice before concurrency.
	raw, err := jsonAnchorResource(resource, profile)
	if err != nil {
		return nil, err
	}
	session := &CommandAnchorBirth{ctx: ctx, pidfd: -1, original: AnchorAppArmorOriginal{SourceSHA256: original.SourceSHA256, PolicyFeatureSHA256: original.PolicyFeatureSHA256, CompiledSHA256: original.CompiledSHA256, Compiled: append([]byte(nil), original.Compiled...), KernelFeatures: append([]byte(nil), original.KernelFeatures...)}}
	session.payload = raw
	session.fixedCommand = fixedCommand
	session.executorSession = executorSession
	result := make(chan error, 1)
	go session.launch(result)
	err = <-result
	return session, err
}

// jsonAnchorResource clones complete resource/profile data while reserving
// namespace facts for actual pre-fork capture, never caller-supplied booleans.
func jsonAnchorResource(resource WorkloadBootstrapPayload, profile AnchorExecutionProfile) (anchorBootstrapPayload, error) {
	raw, err := json.Marshal(anchorBootstrapPayload{SchemaVersion: 1, ResourceBinding: resource, ExecutionProfile: profile})
	var payload anchorBootstrapPayload
	if err == nil {
		err = json.Unmarshal(raw, &payload)
	}
	return payload, err
}

// prepare opens only actual existing original resources. All failures precede
// fork, and the caller closes the partial descriptor list in reverse order.
func (session *CommandAnchorBirth) prepare() error {
	if err := security.VerifyExecutorAnchorSupervisor(); err != nil {
		return err
	}
	self, err := os.Readlink("/proc/self")
	if err != nil || self != "1" {
		return errors.Join(errors.New("anchor requires the Attempt PID1 procfs view"), err)
	}
	if _, err := anchorKernelFile("/proc/self/stat", unix.PROC_SUPER_MAGIC, 8192); err != nil {
		return err
	}
	uidmap, err := anchorKernelFile("/proc/thread-self/uid_map", unix.PROC_SUPER_MAGIC, 256)
	if err != nil || strings.Join(strings.Fields(string(uidmap)), " ") != "0 0 4294967295" {
		return errors.Join(errors.New("anchor requires the rootful original user namespace"), err)
	}
	root, err := os.Open("/proc/thread-self/root")
	if err != nil {
		return err
	}
	session.root = root
	session.files = append(session.files, root)
	if err := unix.Fstat(int(root.Fd()), &session.rootInfo); err != nil {
		return err
	}
	if err := verifyAnchorThreadView(); err != nil {
		return err
	}
	cgroup, err := readAnchorThreadCgroup()
	if err != nil || cgroup != session.payload.ResourceBinding.Cgroup {
		return errors.Join(errors.New("anchor PID1 is outside the original Attempt cgroup"), err)
	}
	if session.externalExecutor != nil {
		group := session.externalExecutor.cgroup
		stat, err := group.verify(cgroup)
		if err != nil {
			return err
		}
		session.cgroup, session.cgroupInfo = group.File, stat // Runner owns the CLOEXEC duplicate through session cleanup.
	} else {
		file, stat, err := openAnchorOriginal("/sys/fs/cgroup"+cgroup, unix.CGROUP2_SUPER_MAGIC, true)
		if err != nil {
			return err
		}
		session.cgroup, session.cgroupInfo = file, stat
		session.files = append(session.files, file)
	}
	for _, kind := range []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount, isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork} {
		file, stat, err := openAnchorOriginal("/proc/thread-self/ns/"+string(kind), int64(isolation.NamespaceFSMagic), false)
		if err != nil {
			return err
		}
		session.files = append(session.files, file)
		session.namespaces = append(session.namespaces, file)
		session.namespaceInfo = append(session.namespaceInfo, stat)
		session.payload.Namespaces = append(session.payload.Namespaces, anchorNamespace{Type: kind, Inode: stat.Ino})
	}
	for _, path := range []string{"/", "/run", "/run/mydocker-executor", "/run/mydocker-executor/bin", commandAnchorExecutable} {
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			return err
		}
		kind := uint32(unix.S_IFDIR)
		if path == commandAnchorExecutable {
			kind = unix.S_IFREG
		}
		if stat.Mode&unix.S_IFMT != kind || stat.Uid != 0 || stat.Mode&0022 != 0 {
			return errors.New("anchor executable or ancestor is not protected by root")
		}
	}
	fd, err := unix.Open(commandAnchorExecutable, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	session.program = os.NewFile(uintptr(fd), "original-trusted-anchor-shim")
	session.files = append(session.files, session.program)
	if err = unix.Fstat(fd, &session.programInfo); err != nil {
		return err
	}
	var own unix.Stat_t
	if err = unix.Stat("/proc/self/exe", &own); err != nil {
		return err
	}
	if own.Dev != session.programInfo.Dev || own.Ino != session.programInfo.Ino || own.Mode&0111 == 0 {
		return errors.New("fixed anchor executable differs from the original trusted PID1 shim")
	}
	if err := validateStaticWorkloadBootstrap(session.program); err != nil {
		return err
	}
	if session.externalExecutor == nil {
		session.loaded, err = readAnchorAppArmor(session.payload.ExecutionProfile.AppArmor, session.original)
	} else {
		err = session.externalExecutor.prepare(session)
	}
	if err != nil {
		return err
	}
	encoded, digest, err := session.encodeBirthPayload()
	if err != nil {
		return err
	}
	config, err := createSealedBootstrapFile(encoded)
	if err != nil {
		return err
	}
	session.files = append(session.files, config)
	readback, err := readSealedBootstrapBytes(config, 0)
	if err != nil {
		return err
	}
	if err := session.verifyBirthPayload(readback, digest); err != nil {
		return err
	}
	session.evidence.PayloadSHA256 = digest
	pipes := make([][2]*os.File, 5)
	for index := range pipes {
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		pipes[index] = [2]*os.File{r, w}
		session.files = append(session.files, r, w)
	}
	session.finalGate, session.ready, session.diagnostic = pipes[0][1], pipes[1][0], pipes[2][0]
	session.errorRead, session.bootstrapGate = pipes[3][0], pipes[4][1]
	session.stdio = [3]*os.File{pipes[0][0], pipes[1][1], pipes[2][1]}
	for index, file := range session.stdio {
		if err := unix.Fstat(int(file.Fd()), &session.stdioInfo[index]); err != nil {
			return err
		}
	}
	session.command = exec.Command("/proc/self/fd/3", "bootstrap-command-anchor", digest)
	if session.fixedCommand {
		session.command.Args[1] = "bootstrap-fixed-executor"
	}
	if session.executorSession {
		session.command.Args[1] = "bootstrap-executor-session"
	}
	if session.externalExecutor != nil {
		session.command.Args[1] = "bootstrap-external-executor"
	}
	session.command.Env = workloadBootstrapEnvironment()
	session.command.Stdin, session.command.Stdout, session.command.Stderr = session.stdio[0], session.stdio[1], session.stdio[2]
	session.command.ExtraFiles = []*os.File{session.program, config, pipes[3][1], pipes[4][0]}
	for index, file := range append(append([]*os.File(nil), session.stdio[:]...), session.command.ExtraFiles...) {
		if err := unix.Fstat(int(file.Fd()), &session.bootstrapInfo[index]); err != nil {
			return err
		}
	}
	session.command.SysProcAttr = &syscall.SysProcAttr{Ptrace: true, Setsid: true, PidFD: &session.pidfd, UseCgroupFD: true, CgroupFD: int(session.cgroup.Fd())}
	session.parentClose = []*os.File{config, pipes[0][0], pipes[1][1], pipes[2][1], pipes[3][1], pipes[4][0]}
	return session.verifyOriginals()
}

// openAnchorOriginal retains a real kernel object rather than accepting a path
// or inode number alone. Namespace proc symlinks are intentional and checked by nsfs.
func openAnchorOriginal(path string, magic int64, directory bool) (*os.File, unix.Stat_t, error) {
	var stat unix.Stat_t
	file, err := os.Open(path)
	if err != nil {
		return nil, stat, err
	}
	var fs unix.Statfs_t
	err = unix.Fstatfs(int(file.Fd()), &fs)
	if err == nil {
		err = unix.Fstat(int(file.Fd()), &stat)
	}
	if err == nil && (fs.Type != magic || stat.Ino == 0 || directory && stat.Mode&unix.S_IFMT != unix.S_IFDIR) {
		err = errors.New("anchor original has wrong kernel filesystem or inode type")
	}
	if err != nil {
		return nil, stat, errors.Join(err, file.Close())
	}
	return file, stat, nil
}

// verifyAnchorNamedOriginal brackets a supported named kernel or executable slot
// with its descriptor identity. External Attempt cgroups have only a held slot.
func verifyAnchorNamedOriginal(file *os.File, original unix.Stat_t, path string) error {
	var retained, current unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &retained); err != nil {
		return err
	}
	if err := unix.Stat(path, &current); err != nil {
		return err
	}
	if !sameAnchorInode(retained, original) || !sameAnchorInode(current, retained) {
		return errors.New("anchor original executable/cgroup changed")
	}
	return nil
}

// verifyOriginals checks both retained originals and their current namespace
// view, fixed executable path, cgroup membership and stable loaded AA revision.
func (session *CommandAnchorBirth) verifyOriginals() error {
	if !session.aborting {
		if err := session.ctx.Err(); err != nil {
			return err
		}
	}
	if err := verifyAnchorThreadView(); err != nil {
		return err
	}
	var root, currentRoot unix.Stat_t
	if err := unix.Fstat(int(session.root.Fd()), &root); err != nil {
		return err
	}
	if err := unix.Stat("/proc/thread-self/root", &currentRoot); err != nil {
		return err
	}
	if !sameAnchorInode(root, session.rootInfo) || !sameAnchorInode(currentRoot, root) {
		return errors.New("anchor original root changed")
	}
	for index, file := range session.namespaces {
		var retained, current unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &retained); err != nil {
			return err
		}
		if err := unix.Stat("/proc/thread-self/ns/"+string(session.payload.Namespaces[index].Type), &current); err != nil {
			return err
		}
		if !sameAnchorInode(retained, session.namespaceInfo[index]) || !sameAnchorInode(current, retained) {
			return errors.New("anchor original namespace changed")
		}
	}
	if err := verifyAnchorNamedOriginal(session.program, session.programInfo, commandAnchorExecutable); err != nil {
		return err
	}
	if session.externalExecutor != nil {
		retained, err := session.externalExecutor.cgroup.verify(session.payload.ResourceBinding.Cgroup)
		if err != nil || !sameAnchorInode(retained, session.cgroupInfo) {
			return errors.Join(errors.New("anchor held Attempt cgroup changed"), err)
		}
	} else if err := verifyAnchorNamedOriginal(session.cgroup, session.cgroupInfo, "/sys/fs/cgroup"+session.payload.ResourceBinding.Cgroup); err != nil {
		return err
	}
	current, err := readAnchorThreadCgroup()
	if err != nil || current != session.payload.ResourceBinding.Cgroup {
		return errors.Join(errors.New("anchor parent cgroup changed"), err)
	}
	if session.externalExecutor == nil {
		loaded, err := readAnchorAppArmor(session.payload.ExecutionProfile.AppArmor, session.original)
		if err != nil || !reflect.DeepEqual(loaded, session.loaded) {
			return errors.Join(errors.New("anchor original AppArmor profiles changed"), err)
		}
	} else if err := session.externalExecutor.verify(); err != nil {
		return err
	}
	if !session.aborting {
		return session.ctx.Err()
	}
	return nil
}

// sameAnchorInode compares immutable identity plus protected type/mode/owner;
// access/change timestamps do not create false drift on legitimate reads.
func sameAnchorInode(actual, expected unix.Stat_t) bool {
	return actual.Dev == expected.Dev && actual.Ino == expected.Ino && actual.Mode == expected.Mode && actual.Uid == expected.Uid && actual.Gid == expected.Gid
}

// launch holds the actual clone/ptrace thread until detach or complete failure
// reap. No other waiter starts before it transfers ownership to CommandAnchor.
func (session *CommandAnchorBirth) launch(result chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := session.prepare(); err != nil {
		err = errors.Join(err, session.closeFiles())
		session.evidence.Failure = err.Error()
		result <- err
		return
	}
	if err := session.verifyOriginals(); err != nil {
		result <- errors.Join(err, session.closeFiles())
		return
	}
	if err := session.wallTime.Check(); err != nil {
		result <- errors.Join(err, session.closeFiles())
		return
	}
	session.evidence.ForkAttempted = true
	if err := session.command.Start(); err != nil {
		var descriptorErr error
		if session.pidfd >= 0 {
			descriptorErr = unix.Close(session.pidfd)
			session.pidfd = -1
		}
		descriptorErr = errors.Join(descriptorErr, session.closeFiles())
		session.evidence.Closed = descriptorErr == nil
		result <- errors.Join(err, descriptorErr)
		return
	}
	session.evidence.Forked = true
	setupErr := errors.Join(session.closePhaseFiles(session.parentClose...), session.wallTime.Check())
	observation := workloadExecObservation{}
	var err error
	if setupErr == nil && session.pidfd >= 0 {
		observation, err = admitCommandAnchor(anchorBirthTracer{session}, session.releaseBootstrap, func() error {
			if err := session.wallTime.Check(); err != nil {
				return err
			}
			finalProgram := session.childExecutableInfo()
			fileInfo := isolation.FileInfo{Mode: finalProgram.Mode, Dev: uint64(finalProgram.Dev), Ino: finalProgram.Ino}
			anchor, adoptErr := isolation.AdoptCommandAnchor(session.ctx, session.command.Process.Pid, session.pidfd, fileInfo)
			if adoptErr != nil {
				return adoptErr
			}
			session.anchor = anchor
			session.evidence.Adopted = true
			identity := anchor.Identity()
			session.evidence.Identity = &identity
			return nil
		}, session.readReady, time.Now().Add(restrictedExecTimeout))
	} else {
		err = errors.Join(setupErr, errors.New("anchor birth lacks clone-time pidfd"))
	}
	session.evidence.FinalExecObserved = observation.executed
	if err != nil {
		if session.anchor != nil {
			// Post-adoption failures keep the sole anchor wait owner. Closing the
			// trusted hold gate authorizes no command and causes a bounded role exit.
			if session.externalExecutor != nil {
				err = errors.Join(err, session.abortExternalStartup(context.Background()))
			} else {
				err = errors.Join(err, session.Abort(context.Background()))
			}
			session.evidence.Failure = err.Error()
			result <- err
			return
		}
		session.abortBeforeAdoption(observation, err, result)
		return
	}
	session.evidence.Ready = true
	result <- nil
}

// releaseBootstrap writes the first private gate only after initial inode and
// inherited-resource verification, then closes it to require exact byte plus EOF.
func (session *CommandAnchorBirth) releaseBootstrap() error {
	if err := errors.Join(session.verifyOriginals(), session.wallTime.Check()); err != nil {
		return err
	}
	n, err := session.bootstrapGate.Write([]byte{LaunchReleaseByte})
	if n != 1 {
		err = errors.Join(err, io.ErrShortWrite)
	}
	return errors.Join(err, session.closePhaseFiles(session.bootstrapGate), session.wallTime.Check())
}

// wait consumes only the original unreaped direct child's ptrace/terminal event;
// it is never called after successful adoption or by a separate os.Cmd waiter.
func (session *CommandAnchorBirth) wait(deadline time.Time) (unix.WaitStatus, error) {
	for {
		if !session.aborting {
			if err := errors.Join(session.ctx.Err(), session.wallTime.Check()); err != nil {
				return 0, err
			}
		}
		var status unix.WaitStatus
		pid, err := unix.Wait4(session.command.Process.Pid, &status, unix.WALL|unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if pid == session.command.Process.Pid {
			return status, nil
		}
		if pid != 0 || !time.Now().Before(deadline) {
			return 0, errors.New("anchor owned wait returned foreign PID or exceeded deadline")
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}

// verifyInitial binds first exec to the retained trusted shim before allowing
// bootstrap userspace, capturing the immutable direct-child start identity.
func (session *CommandAnchorBirth) verifyInitial() error {
	ticks, err := readWorkloadStartTicks(session.command.Process.Pid)
	if err != nil {
		return err
	}
	session.startTicks = ticks
	if err := session.verifyChild(); err != nil {
		return err
	}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", session.command.Process.Pid))
	if err != nil {
		return err
	}
	if len(entries) != len(session.bootstrapInfo) {
		return errors.New("anchor bootstrap inherited unexpected descriptors")
	}
	for index, entry := range entries {
		if entry.Name() != strconv.Itoa(index) {
			return errors.New("anchor bootstrap descriptor set differs")
		}
		var actual unix.Stat_t
		if err := unix.Stat(fmt.Sprintf("/proc/%d/fd/%d", session.command.Process.Pid, index), &actual); err != nil {
			return err
		}
		if !sameAnchorInode(actual, session.bootstrapInfo[index]) {
			return errors.New("anchor bootstrap descriptor original differs")
		}
	}
	return nil
}

// verifyChild proves actual inherited namespaces, original cgroup and executable
// while the clone-time pidfd and exclusive unreaped child relationship are held.
func (session *CommandAnchorBirth) verifyChild() error {
	if err := session.verifyOriginals(); err != nil {
		return err
	}
	if session.pidfd < 0 || session.startTicks == 0 {
		return errors.New("anchor child lacks original pidfd/start identity")
	}
	if err := unix.PidfdSendSignal(session.pidfd, 0, nil, 0); err != nil {
		return err
	}
	pid := session.command.Process.Pid
	ticks, err := readWorkloadStartTicks(pid)
	if err != nil || ticks != session.startTicks {
		return errors.Join(errors.New("anchor child start identity changed"), err)
	}
	cgroup, err := readWorkloadCgroup(pid)
	if err != nil || cgroup != session.payload.ResourceBinding.Cgroup {
		return errors.Join(errors.New("anchor child cgroup differs"), err)
	}
	var executable unix.Stat_t
	if err := unix.Stat(fmt.Sprintf("/proc/%d/exe", pid), &executable); err != nil {
		return err
	}
	if !sameAnchorInode(executable, session.childExecutableInfo()) {
		return errors.New("anchor child executable differs")
	}
	for index, namespace := range session.payload.Namespaces {
		var stat unix.Stat_t
		if err := unix.Stat(fmt.Sprintf("/proc/%d/ns/%s", pid, namespace.Type), &stat); err != nil {
			return err
		}
		if !sameAnchorInode(stat, session.namespaceInfo[index]) {
			return errors.New("anchor child namespace differs")
		}
	}
	return nil
}

// setOptions keeps unverified children under EXITKILL and observes the fixed
// second exec; no fork event is expected from the childless bootstrap/hold roles.
func (session *CommandAnchorBirth) setOptions() error {
	return wallTimeBoundary(session.wallTime, func() error {
		return unix.PtraceSetOptions(session.command.Process.Pid, unix.PTRACE_O_TRACEEXEC|unix.PTRACE_O_EXITKILL)
	})
}

// continueTrace resumes only this original tracee and preserves signal-delivery stops.
func (session *CommandAnchorBirth) continueTrace(signal int) error {
	return wallTimeBoundary(session.wallTime, func() error { return unix.PtraceCont(session.command.Process.Pid, signal) })
}

// verifyFinal compares actual E identity/filter/label and exact private stdio
// pipe identities while the kernel still holds the single-threaded exec stop.
func (session *CommandAnchorBirth) verifyFinal() error {
	if session.externalExecutor != nil {
		session.externalExecutor.finalExec = true
	}
	if err := session.verifyChild(); err != nil {
		return err
	}
	pid := session.command.Process.Pid
	snapshot, snapshotErr := readCommandAnchorSnapshot(pid, session.startTicks, session.externalExecutor != nil)
	session.evidence.FinalSnapshot = &snapshot
	if snapshotErr != nil {
		return snapshotErr
	}
	if err := session.verifyExecutorSecurity(pid); err != nil {
		return err
	}
	label, err := anchorKernelFile(fmt.Sprintf("/proc/%d/attr/current", pid), unix.PROC_SUPER_MAGIC, 4096)
	if err != nil {
		return err
	}
	if err := session.verifyProcessLabel(label, "executor"); err != nil {
		return err
	}
	if err := verifyWorkloadExecDescriptors(os.DirFS(fmt.Sprintf("/proc/%d/fd", pid))); err != nil {
		return err
	}
	for index, expected := range session.stdioInfo {
		var actual unix.Stat_t
		if err := unix.Stat(fmt.Sprintf("/proc/%d/fd/%d", pid, index), &actual); err != nil {
			return err
		}
		if !sameAnchorInode(actual, expected) || actual.Mode&unix.S_IFMT != unix.S_IFIFO {
			return errors.New("anchor final stdio is not its original private pipe")
		}
	}
	if err := session.verifyChild(); err != nil {
		return err
	}
	after, err := anchorKernelFile(fmt.Sprintf("/proc/%d/attr/current", pid), unix.PROC_SUPER_MAGIC, 4096)
	if err != nil || !bytes.Equal(after, label) {
		return errors.Join(errors.New("anchor actual E label changed"), err)
	}
	session.evidence.FinalReadbackPassed = true
	return nil
}

// detach ends ptrace ownership while the trusted hold's separate stdin gate
// remains closed, permitting direct-child anchor capture without another waiter.
func (session *CommandAnchorBirth) detach() error {
	if err := errors.Join(session.ctx.Err(), session.wallTime.Check()); err != nil {
		return err
	}
	return unix.PtraceDetach(session.command.Process.Pid)
}

// readReady requires bounded empty bootstrap diagnostics and the fixed ready
// byte only after independent exec proof. Neither EOF nor output grants admission.
func (session *CommandAnchorBirth) readReady() error {
	deadline := time.Now().Add(restrictedExecTimeout)
	if value, ok := session.ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	if err := session.errorRead.SetReadDeadline(deadline); err != nil {
		return err
	}
	diagnostic, err := io.ReadAll(io.LimitReader(session.errorRead, maxWorkloadBootstrapFailureBytes+1))
	if err = errors.Join(err, session.closePhaseFiles(session.errorRead)); err != nil {
		return err
	}
	if len(diagnostic) != 0 {
		return fmt.Errorf("anchor bootstrap failure diagnostic: %q", diagnostic)
	}
	if err := session.ready.SetReadDeadline(deadline); err != nil {
		return err
	}
	var data [1]byte
	n, err := io.ReadFull(session.ready, data[:])
	if err != nil || n != 1 || data[0] != commandAnchorReadyByte {
		return errors.Join(errors.New("anchor ready protocol differs"), err)
	}
	if err := session.ready.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	return errors.Join(session.ctx.Err(), session.wallTime.Check())
}

// abortBeforeAdoption kills only the original clone-time pidfd, retains the
// tracer/wait owner on unknown cleanup, and never claims namespace/tree absence.
func (session *CommandAnchorBirth) abortBeforeAdoption(observation workloadExecObservation, cause error, result chan<- error) {
	session.aborting = true
	closeErr := closeWorkloadFiles(session.bootstrapGate, session.finalGate)
	cause = errors.Join(cause, closeErr)
	if !observation.reaped && session.pidfd >= 0 {
		if err := unix.PidfdSendSignal(session.pidfd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
			cause = errors.Join(cause, err)
		}
	}
	published := false
	for !observation.reaped {
		status, err := session.wait(time.Now().Add(descendantCleanupTimeout))
		if err != nil {
			if !published {
				session.mu.Lock()
				session.evidence.Failure = errors.Join(cause, err).Error()
				session.mu.Unlock()
				result <- errors.Join(cause, err)
				published = true
			}
			// ECHILD is ambiguous if our consuming terminal wait never happened.
			// Retain descriptors and diagnostics; do not retry a destructive reap.
			if errors.Is(err, unix.ECHILD) {
				return
			}
			time.Sleep(descendantCleanupPollInterval)
			continue
		}
		observation.reaped = status.Exited() || status.Signaled()
	}
	session.mu.Lock()
	session.evidence.Reaped = true
	if session.pidfd >= 0 {
		closeErr = errors.Join(closeErr, unix.Close(session.pidfd))
		session.pidfd = -1
	}
	closeErr = errors.Join(closeErr, session.command.Process.Release(), session.closeFiles())
	session.evidence.Closed = closeErr == nil
	cause = errors.Join(cause, closeErr)
	session.evidence.Failure = cause.Error()
	session.mu.Unlock()
	if !published {
		result <- cause
	}
}

// Evidence returns a detached diagnostic copy, including real failed-fork/exec
// effects; callers cannot turn it into admission or a reusable PID authority.
func (session *CommandAnchorBirth) Evidence() CommandAnchorBirthEvidence {
	session.mu.Lock()
	defer session.mu.Unlock()
	result := session.evidence
	if result.Identity != nil {
		value := *result.Identity
		result.Identity = &value
	}
	if result.FinalSnapshot != nil {
		value := *result.FinalSnapshot
		if value.Namespaces != nil {
			value.Namespaces = make(map[string]uint64, len(result.FinalSnapshot.Namespaces))
			for kind, inode := range result.FinalSnapshot.Namespaces {
				value.Namespaces[kind] = inode
			}
		}
		value.Descriptors = append([]CommandAnchorDescriptor(nil), value.Descriptors...)
		value.Filter.Instructions = append([]security.Instruction(nil), value.Filter.Instructions...)
		value.FilterStack = append([]security.ExecutorFilterDiagnostic(nil), value.FilterStack...)
		for i := range value.FilterStack {
			value.FilterStack[i].Instructions = append([]security.Instruction(nil), value.FilterStack[i].Instructions...)
		}
		result.FinalSnapshot = &value
	}
	return result
}

// Release requests only the fixed childless anchor role's exit through its
// one-shot private gate. It does not reap or authorize an arbitrary command.
func (session *CommandAnchorBirth) Release(ctx context.Context) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || session.anchor == nil || !session.evidence.Ready || session.releaseAttempted || session.fixedCommand || session.executorSession || session.externalExecutor != nil {
		return errors.New("anchor release requires original ready session and live context")
	}
	session.releaseAttempted = true
	n, err := session.finalGate.Write([]byte{LaunchReleaseByte})
	if n != 1 {
		err = errors.Join(err, io.ErrShortWrite)
	}
	return errors.Join(err, session.closePhaseFiles(session.finalGate))
}

// ObserveExit preserves the original zombie using CommandAnchor's WNOWAIT;
// it is also available after a post-adoption ready failure for explicit cleanup.
func (session *CommandAnchorBirth) ObserveExit(ctx context.Context) (isolation.CommandAnchorExit, bool, error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.anchor == nil {
		return isolation.CommandAnchorExit{}, false, errors.New("anchor was not adopted")
	}
	return session.anchor.ObserveExit(ctx)
}

// ReapAfter performs the sole final consuming anchor wait after explicit owner
// retirement, then closes original namespace/cgroup/program references. It does
// not claim that a nil callback proves a command tree or external reference drain.
func (session *CommandAnchorBirth) ReapAfter(ctx context.Context, check func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error) error {
	return session.reapThenClose(ctx, check, nil)
}

// reapThenClose gives the sole waiter a post-reap interval with the original
// control and diagnostic pipes still open. The callback runs once and failure
// retains its descriptors and result for diagnosis.
func (session *CommandAnchorBirth) reapThenClose(ctx context.Context, check func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error, afterReap func() error) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.anchor == nil {
		return errors.New("anchor was not adopted")
	}
	session.retirementAttempted = true
	if err := session.anchor.ReapAfter(ctx, check); err != nil {
		return err
	}
	if !session.anchor.Released() {
		return errors.New("anchor final release is unconfirmed")
	}
	session.evidence.Reaped = true
	session.pidfd = -1
	if session.closeAttempted {
		return session.finalCloseErr
	}
	session.closeAttempted = true
	if afterReap != nil {
		if err := afterReap(); err != nil {
			session.finalCloseErr = err
			session.evidence.Failure = err.Error()
			return err
		}
	}
	err := errors.Join(session.command.Process.Release(), session.closeFiles())
	session.finalCloseErr = err
	session.evidence.Closed = err == nil
	if err != nil {
		session.evidence.Failure = err.Error()
	}
	return err
}

// closePhaseFiles preserves any failure when an early gate or duplicate is
// closed. Later os.ErrClosed cannot turn an uncertain first close into success.
func (session *CommandAnchorBirth) closePhaseFiles(files ...*os.File) error {
	err := closeWorkloadFiles(files...)
	if err != nil {
		session.phaseCloseErr = errors.Join(session.phaseCloseErr, err)
	}
	return err
}

// closeFiles walks owned birth descriptors in reverse order; os.File remembers
// consumed descriptors, so repeated cleanup never closes an unrelated reused FD.
func (session *CommandAnchorBirth) closeFiles() error {
	err := session.phaseCloseErr
	for index := len(session.files) - 1; index >= 0; index-- {
		err = errors.Join(err, closeWorkloadFiles(session.files[index]))
	}
	session.evidence.Closed = err == nil
	return err
}

// anchorBirthTracer keeps raw ptrace/wait methods off the exported session so a
// retained caller cannot race or consume the anchor's eventual exclusive wait.
type anchorBirthTracer struct{ session *CommandAnchorBirth }

// Wait delegates only while the locked birth goroutine owns all child waits.
func (tracer anchorBirthTracer) Wait(deadline time.Time) (unix.WaitStatus, error) {
	return tracer.session.wait(deadline)
}

// VerifyInitial binds the first trusted executable before bootstrap release.
func (tracer anchorBirthTracer) VerifyInitial() error { return tracer.session.verifyInitial() }

// SetOptions requests the exact fixed second-exec observation and tracer exit kill.
func (tracer anchorBirthTracer) SetOptions() error { return tracer.session.setOptions() }

// Continue preserves original signal delivery on the session's tracee only.
func (tracer anchorBirthTracer) Continue(signal int) error {
	return tracer.session.continueTrace(signal)
}

// VerifyFinal independently checks kernel policy before any anchor userspace.
func (tracer anchorBirthTracer) VerifyFinal() error { return tracer.session.verifyFinal() }

// Detach transfers wait ownership only after successful final readback.
func (tracer anchorBirthTracer) Detach() error { return tracer.session.detach() }

// admitCommandAnchor sequences the real ptrace-to-anchor ownership handoff.
// A failed detach cannot reach adoption; no raw tracer wait occurs after adopt,
// and readiness errors retain the adopted owner rather than consuming its exit.
func admitCommandAnchor(tracer workloadExecTracer, release, adopt, ready func() error, deadline time.Time) (workloadExecObservation, error) {
	if adopt == nil || ready == nil {
		return workloadExecObservation{}, errors.New("anchor admission lacks ownership or readiness callback")
	}
	observation, err := traceRestrictedExec(tracer, release, deadline)
	if err != nil {
		return observation, err
	}
	if err := adopt(); err != nil {
		return observation, err
	}
	if err := ready(); err != nil {
		return observation, err
	}
	return observation, nil
}

// Abort terminates only this owned original pidfd after a fresh anchor identity
// check and closes the hold gate. It never sends a numeric PID/group signal or
// consumes a wait. Once retirement was attempted, signaling is permanently
// refused because a failed close/reap can leave descriptor ownership ambiguous.
func (session *CommandAnchorBirth) Abort(ctx context.Context) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || session.anchor == nil || session.pidfd < 0 || session.retirementAttempted {
		return errors.New("anchor abort lacks an unreleased original wait owner")
	}
	_, exited, err := session.anchor.ObserveExit(ctx)
	if err != nil {
		return err
	}
	gateErr := session.closePhaseFiles(session.finalGate)
	if !exited {
		err = unix.PidfdSendSignal(session.pidfd, unix.SIGKILL, nil, 0)
		if errors.Is(err, unix.ESRCH) {
			err = nil
		}
	}
	return errors.Join(gateErr, err, ctx.Err())
}

// readAnchorThreadCgroup observes the actual locked clone thread, not the Go
// process leader whose namespace/cgroup view can differ during a trusted borrow.
func readAnchorThreadCgroup() (string, error) {
	raw, err := anchorKernelFile("/proc/thread-self/cgroup", unix.PROC_SUPER_MAGIC, 4096)
	if err != nil {
		return "", err
	}
	return parseWorkloadCgroup(raw)
}

// verifyAnchorThreadView refuses a borrowed mount/root, user namespace, or pending
// child PID namespace. Birth occurs only on a locked thread matching trusted PID1.
func verifyAnchorThreadView() error {
	for _, suffix := range []string{"root", "ns/pid", "ns/pid_for_children", "ns/mnt", "ns/uts", "ns/ipc", "ns/net", "ns/user"} {
		var actual, leader unix.Stat_t
		if err := unix.Stat("/proc/thread-self/"+suffix, &actual); err != nil {
			return err
		}
		leaderSuffix := suffix
		if suffix == "ns/pid_for_children" {
			leaderSuffix = "ns/pid"
		}
		if err := unix.Stat("/proc/1/"+leaderSuffix, &leader); err != nil {
			return err
		}
		if !sameAnchorInode(actual, leader) {
			return errors.New("anchor fork thread differs from original PID1 view")
		}
	}
	threadGroup, err := readAnchorThreadCgroup()
	if err != nil {
		return err
	}
	leaderGroup, err := readWorkloadCgroup(1)
	if err != nil || threadGroup != leaderGroup {
		return errors.Join(errors.New("anchor fork thread cgroup differs from PID1"), err)
	}
	return nil
}
