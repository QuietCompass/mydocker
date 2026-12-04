//go:build linux && amd64

package shim

import (
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/security"
)

const restrictedExecTimeout = 30 * time.Second

// restrictedChildRunner retains the already-running trusted shim inode before
// pivot. Its single launch cannot resolve a bootstrap executable in the image.
type restrictedChildRunner struct {
	mu      sync.Mutex
	config  RuntimeConfig
	program *os.File
	inode   unix.Stat_t
	cgroup  string
	started bool
	closed  bool
}

// NewRuntimeChildRunner selects the exact configured execution contract before
// rootfs preparation. Restricted mode requires PID1, an owned Attempt cgroup,
// and a root-owned static shim; cleanup closes only its retained program FD.
func NewRuntimeChildRunner(config RuntimeConfig) (ChildRunner, func() error, error) {
	if err := config.Validate(); err != nil {
		return nil, nil, err
	}
	if config.Executor != nil {
		return nil, nil, errors.New("external Executor runner requires inherited launch originals")
	}
	if config.Mode != ModeInit {
		return nil, nil, errors.New("workload runner requires an init config")
	}
	if config.Process.Security == nil {
		return OSChildRunner{}, func() error { return nil }, nil
	}
	if os.Getpid() != 1 || os.Geteuid() != 0 {
		return nil, nil, errors.New("restricted workload runner requires root Attempt PID1")
	}
	evidence, err := RuntimeConfigEvidence(config)
	if err != nil || evidence != config.WrapperEvidence {
		return nil, nil, errors.Join(errors.New("restricted runtime configuration evidence differs"), err)
	}
	cgroup, err := readCurrentWorkloadCgroup(os.DirFS("/proc"))
	if err != nil {
		return nil, nil, err
	}
	if err := validateWorkloadCgroupScope(cgroup, config); err != nil {
		return nil, nil, err
	}
	program, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, nil, fmt.Errorf("retain trusted bootstrap executable: %w", err)
	}
	var inode unix.Stat_t
	if err := unix.Fstat(int(program.Fd()), &inode); err != nil {
		return nil, nil, errors.Join(err, program.Close())
	}
	if inode.Mode&unix.S_IFMT != unix.S_IFREG || inode.Uid != 0 || inode.Mode&0o022 != 0 || inode.Mode&0o111 == 0 {
		return nil, nil, errors.Join(errors.New("trusted bootstrap must be a root-owned non-writable executable"), program.Close())
	}
	if err := validateStaticWorkloadBootstrap(program); err != nil {
		return nil, nil, errors.Join(err, program.Close())
	}
	config.Process = config.Process.Clone()
	policy := config.EffectiveSecurity.Clone()
	config.EffectiveSecurity = &policy
	config.RootfsView = config.RootfsView.Clone()
	if config.EffectiveRootfsView != nil {
		plan := config.EffectiveRootfsView.Clone()
		config.EffectiveRootfsView = &plan
	}
	runner := &restrictedChildRunner{config: config, program: program, inode: inode, cgroup: cgroup}
	return runner, runner.close, nil
}

// validateStaticWorkloadBootstrap rejects PT_INTERP because its pathname would
// resolve inside an untrusted rootfs after pivot, before credential reduction.
func validateStaticWorkloadBootstrap(program io.ReaderAt) error {
	binary, err := elf.NewFile(program)
	if err != nil {
		return fmt.Errorf("inspect trusted bootstrap ELF: %w", err)
	}
	if binary.Class != elf.ELFCLASS64 || binary.Machine != elf.EM_X86_64 {
		return errors.New("restricted bootstrap requires a native amd64 ELF executable")
	}
	for _, segment := range binary.Progs {
		if segment.Type == elf.PT_INTERP {
			return errors.New("restricted bootstrap requires a static shim built with CGO_ENABLED=0")
		}
	}
	return nil
}

// close is idempotent and serialized with the one launch's descriptor duplicate.
func (runner *restrictedChildRunner) close() error {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.closed {
		return nil
	}
	runner.closed = true
	return runner.program.Close()
}

// Start delegates tracing to one locked thread and publishes a pidfd-backed
// Child only after the final workload exec and exact kernel security readback.
func (runner *restrictedChildRunner) Start(process domain.ProcessSpec, stdout, stderr io.Writer) (Child, error) {
	if runner.config.EffectiveWallTime != nil {
		return nil, NewPreExecChildStartError(errors.New("timed runner requires its original supervision session"))
	}
	return runner.start(process, stdout, stderr, nil)
}

// StartWithWallTime carries one immutable cancellation session through every
// launch stage; it cannot use an unrelated controller or the legacy entry point.
func (runner *restrictedChildRunner) StartWithWallTime(process domain.ProcessSpec, stdout, stderr io.Writer, supervision *WallTimeSession) (Child, error) {
	if supervision == nil || supervision.controller.ValidateFor(runner.config.InitSpec()) != nil {
		return nil, NewPreExecChildStartError(errors.New("restricted start lacks matching wall-time authority"))
	}
	if err := supervision.Check(); err != nil {
		return nil, NewPreExecChildStartError(err)
	}
	return runner.start(process, stdout, stderr, supervision)
}

// start transfers only one fork to the locked tracer thread. All pre-fork
// failures close their local files and leave final ECHILD to the wrapper.
func (runner *restrictedChildRunner) start(process domain.ProcessSpec, stdout, stderr io.Writer, supervision *WallTimeSession) (Child, error) {
	runner.mu.Lock()
	if runner.closed || runner.started || stdout == nil || stderr == nil || !reflect.DeepEqual(process, runner.config.Process) {
		runner.mu.Unlock()
		return nil, NewPreExecChildStartError(errors.New("restricted runner is closed, already used, or its process/output contract differs"))
	}
	runner.started = true
	fd, err := unix.FcntlInt(runner.program.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	runner.mu.Unlock()
	if err != nil {
		return nil, NewPreExecChildStartError(fmt.Errorf("duplicate retained bootstrap executable: %w", err))
	}
	program := os.NewFile(uintptr(fd), "trusted-workload-bootstrap")
	session, err := prepareRestrictedWorkload(runner, program, stdout, stderr)
	if err != nil {
		return nil, NewPreExecChildStartError(err)
	}
	session.wallTime = supervision
	result := make(chan restrictedStartResult, 1)
	go session.launch(result)
	completed := <-result
	return completed.child, completed.err
}

// restrictedStartResult transfers either the sole post-detach wait authority
// or an explicit failure whose quiescence fact was independently observed.
type restrictedStartResult struct {
	child Child
	err   error
}

// restrictedWorkload owns all descriptors from preparation until either a
// successful osChild handoff or complete abort; its tracer alone reaps stops.
type restrictedWorkload struct {
	runner       *restrictedChildRunner
	command      *exec.Cmd
	pidfd        int
	files        []*os.File
	parentClose  []*os.File
	stdoutRead   *os.File
	stderrRead   *os.File
	errorRead    *os.File
	releaseWrite *os.File
	stdout       *stickyErrorWriter
	stderr       *stickyErrorWriter
	stdoutCopy   *childOutputCopy
	stderrCopy   *childOutputCopy
	errorDone    <-chan bootstrapErrorOutput
	startTicks   uint64
	startedAt    time.Time
	execAt       time.Time
	wallTime     *WallTimeSession
	aborting     bool
}

// bootstrapErrorOutput is diagnostic data only. A closed, empty, malformed or
// truncated pipe can never establish a successful final workload exec.
type bootstrapErrorOutput struct {
	payload []byte
	err     error
}

// prepareRestrictedWorkload creates parent-owned pipes and sealed config
// before fork; all partial failures close the retained executable duplicate.
func prepareRestrictedWorkload(runner *restrictedChildRunner, program *os.File, stdout, stderr io.Writer) (*restrictedWorkload, error) {
	session := &restrictedWorkload{runner: runner, pidfd: -1, files: []*os.File{program}, stdout: newStickyErrorWriter(stdout), stderr: newStickyErrorWriter(stderr)}
	fail := func(err error) (*restrictedWorkload, error) {
		return nil, errors.Join(err, closeWorkloadFiles(session.files...))
	}
	configFile, digest, err := createWorkloadBootstrapFile(WorkloadBootstrapPayload{SchemaVersion: 1, Config: runner.config, Cgroup: runner.cgroup})
	if err != nil {
		return fail(err)
	}
	session.files = append(session.files, configFile)
	pipes := make([][2]*os.File, 5)
	for index := range pipes {
		reader, writer, err := os.Pipe()
		if err != nil {
			return fail(err)
		}
		pipes[index] = [2]*os.File{reader, writer}
		session.files = append(session.files, reader, writer)
	}
	// An explicit closed pipe supplies stdin EOF without opening an
	// image-controlled /dev/null pathname as the privileged parent.
	if err := pipes[4][1].Close(); err != nil {
		return fail(err)
	}
	session.stdoutRead, session.stderrRead, session.errorRead = pipes[0][0], pipes[1][0], pipes[2][0]
	session.releaseWrite = pipes[3][1]
	session.parentClose = []*os.File{program, configFile, pipes[0][1], pipes[1][1], pipes[2][1], pipes[3][0], pipes[4][0]}
	session.command = exec.Command("/proc/self/fd/3", "bootstrap-workload", digest)
	session.command.Env = workloadBootstrapEnvironment()
	session.command.Stdin = pipes[4][0]
	session.command.Stdout, session.command.Stderr = pipes[0][1], pipes[1][1]
	session.command.ExtraFiles = []*os.File{program, configFile, pipes[2][1], pipes[3][0]}
	session.command.SysProcAttr = &syscall.SysProcAttr{Ptrace: true, PidFD: &session.pidfd}
	return session, nil
}

// launch keeps ptrace on the fork thread, including failure reaping. If an
// abort exceeds its bound it reports unconfirmed quiescence, then stays alive
// to finish the sole direct-child wait without allowing a competing waiter.
func (session *restrictedWorkload) launch(result chan<- restrictedStartResult) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	session.startedAt = time.Now()
	if err := session.wallTime.Check(); err != nil {
		result <- restrictedStartResult{err: NewPreExecChildStartError(errors.Join(err, closeWorkloadFiles(session.files...)))}
		return
	}
	if err := session.command.Start(); err != nil {
		// Go 1.22 can publish the clone-time PidFD before its exec-error
		// path reaps the failed child. That caller-owned FD still needs close.
		var pidfdErr error
		if session.pidfd >= 0 {
			pidfdErr = unix.Close(session.pidfd)
			session.pidfd = -1
		}
		result <- restrictedStartResult{err: NewPreExecChildStartError(errors.Join(err, pidfdErr, closeWorkloadFiles(session.files...)))}
		return
	}
	session.stdoutCopy = copyChildOutput(session.stdoutRead, session.stdout)
	session.stderrCopy = copyChildOutput(session.stderrRead, session.stderr)
	session.errorDone = readBootstrapErrorOutput(session.errorRead)
	setupErr := errors.Join(closeWorkloadFiles(session.parentClose...), session.wallTime.Check())
	if session.pidfd < 0 {
		setupErr = errors.Join(setupErr, errors.New("kernel did not provide a clone-time workload pidfd"))
	}
	observation := workloadExecObservation{}
	err := setupErr
	if err == nil {
		observation, err = traceRestrictedExec(session, session.release, session.startedAt.Add(restrictedExecTimeout))
	}
	if err == nil {
		if outputErr := session.collectBootstrapError(time.Now().Add(descendantCleanupTimeout)); outputErr != nil {
			err = outputErr
		}
	}
	if err == nil {
		evidence, evidenceErr := ownership.EvidenceDigest(struct {
			Owner         ownership.OwnerKey `json:"owner"`
			WrapperSHA256 string             `json:"wrapper_sha256"`
			PolicySHA256  string             `json:"policy_sha256"`
			PID           int                `json:"pid"`
			StartTicks    uint64             `json:"start_ticks"`
			Cgroup        string             `json:"cgroup"`
		}{session.runner.config.Owner, session.runner.config.WrapperEvidence, session.runner.config.SecurityPolicySHA256,
			session.command.Process.Pid, session.startTicks, session.runner.cgroup})
		evidenceErr = errors.Join(evidenceErr, session.wallTime.Check())
		if evidenceErr == nil {
			result <- restrictedStartResult{child: &osChild{
				command: session.command, pidfd: session.pidfd, startedAt: session.execAt,
				stdout: session.stdout, stderr: session.stderr, stdoutCopy: session.stdoutCopy, stderrCopy: session.stderrCopy,
				reaper: systemDescendantWaiter{}, killDescendants: killNamespaceDescendants, wallTime: session.wallTime,
				identity: ChildIdentity{Handle: "pidfd-" + strconv.Itoa(session.pidfd), EvidenceSHA256: evidence},
			}}
			return
		}
		err = evidenceErr
	}
	session.abort(observation, err, result)
}

// readBootstrapErrorOutput drains only a bounded trusted-helper diagnostic and
// owns its read end until EOF, overrun or explicit abort cancellation.
func readBootstrapErrorOutput(reader *os.File) <-chan bootstrapErrorOutput {
	done := make(chan bootstrapErrorOutput, 1)
	go func() {
		payload, err := io.ReadAll(io.LimitReader(reader, 4097))
		if len(payload) > 4096 {
			err = errors.Join(err, errors.New("bootstrap diagnostic exceeds its bound"))
		}
		done <- bootstrapErrorOutput{payload: payload, err: errors.Join(err, reader.Close())}
	}()
	return done
}

// collectBootstrapError requires an empty closed diagnostic pipe after a
// separately proven final exec, preserving any helper failure as a local error.
func (session *restrictedWorkload) collectBootstrapError(deadline time.Time) error {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return errors.New("bootstrap diagnostic drain deadline exceeded")
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case output := <-session.errorDone:
		if len(output.payload) != 0 {
			return errors.Join(output.err, fmt.Errorf("trusted bootstrap reported failure: %s", output.payload))
		}
		return output.err
	case <-session.wallTime.Cancelled():
		return errors.New("Attempt wall-time cancelled bootstrap diagnostic wait")
	case <-timer.C:
		return errors.New("bootstrap diagnostic drain deadline exceeded")
	}
}

// release writes the one-shot gate only after the initial trusted inode and
// cgroup proof, then closes it so the helper can require exact byte-plus-EOF.
func (session *restrictedWorkload) release() error {
	if err := session.wallTime.Check(); err != nil {
		return err
	}
	n, err := session.releaseWrite.Write([]byte{LaunchReleaseByte})
	if err == nil && n != 1 {
		err = io.ErrShortWrite
	}
	return errors.Join(err, session.releaseWrite.Close(), session.wallTime.Check())
}

// Wait consumes only this unreaped direct child's next ptrace or terminal
// status; a monotonic deadline bounds bootstrap progress without PID reuse.
func (session *restrictedWorkload) Wait(deadline time.Time) (unix.WaitStatus, error) {
	for {
		if !session.aborting {
			if err := session.wallTime.Check(); err != nil {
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
		if pid != 0 {
			return 0, errors.New("workload wait returned a foreign process")
		}
		if !time.Now().Before(deadline) {
			return 0, errors.New("restricted workload exec deadline exceeded")
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}

// VerifyInitial proves clone-time pidfd liveness, exact retained shim inode,
// immutable start identity, and membership in the same owned cgroup as PID1.
func (session *restrictedWorkload) VerifyInitial() error {
	if err := session.wallTime.Check(); err != nil {
		return err
	}
	pid := session.command.Process.Pid
	if pid <= 1 {
		return errors.New("restricted bootstrap has an invalid namespace PID")
	}
	var inode unix.Stat_t
	if err := unix.Stat(fmt.Sprintf("/proc/%d/exe", pid), &inode); err != nil {
		return err
	}
	if inode.Dev != session.runner.inode.Dev || inode.Ino != session.runner.inode.Ino {
		return errors.New("initial bootstrap executable differs from the retained trusted inode")
	}
	ticks, err := readWorkloadStartTicks(pid)
	if err != nil {
		return err
	}
	session.startTicks = ticks
	return session.verifyIdentity()
}

// verifyIdentity relies on the still-owned pidfd and unreaped direct child;
// bare persisted PIDs are never admitted as execution or signal authority.
func (session *restrictedWorkload) verifyIdentity() error {
	if session.pidfd < 0 || session.startTicks == 0 || os.Getpid() != 1 {
		return errors.New("workload strong identity is incomplete")
	}
	if err := unix.PidfdSendSignal(session.pidfd, 0, nil, 0); err != nil {
		return fmt.Errorf("verify workload pidfd liveness: %w", err)
	}
	pid := session.command.Process.Pid
	ticks, err := readWorkloadStartTicks(pid)
	if err != nil || ticks != session.startTicks {
		return errors.Join(errors.New("workload start identity changed"), err)
	}
	for _, member := range []int{1, pid} {
		cgroup, err := readWorkloadCgroup(member)
		if err != nil || cgroup != session.runner.cgroup {
			return errors.Join(errors.New("workload or PID1 cgroup changed during launch"), err)
		}
	}
	return nil
}

// SetOptions enables the final exec event only after the initial helper exec;
// EXITKILL prevents an unverified tracee surviving loss of its tracer thread.
func (session *restrictedWorkload) SetOptions() error {
	return wallTimeBoundary(session.wallTime, func() error {
		return unix.PtraceSetOptions(session.command.Process.Pid, unix.PTRACE_O_TRACEEXEC|unix.PTRACE_O_EXITKILL)
	})
}

// Continue resumes only the session-owned stopped tracee on its tracer thread.
func (session *restrictedWorkload) Continue(signal int) error {
	return wallTimeBoundary(session.wallTime, func() error { return unix.PtraceCont(session.command.Process.Pid, signal) })
}

// VerifyFinal binds exact kernel security and stdio-only descriptor readback
// to unchanged strong child, owner cgroup and PID1 identities on both sides
// of the exec stop, before any workload runtime can create its own descriptors.
// Its timestamp marks observed final exec, excluding trusted-helper bootstrap
// from diagnostic running duration; it is not a benchmark sample boundary.
func (session *restrictedWorkload) VerifyFinal() error {
	if err := session.wallTime.Check(); err != nil {
		return err
	}
	session.execAt = time.Now()
	if err := session.verifyIdentity(); err != nil {
		return err
	}
	if err := security.VerifyProcess(session.command.Process.Pid, *session.runner.config.EffectiveSecurity); err != nil {
		return err
	}
	if err := verifyWorkloadExecDescriptors(os.DirFS(fmt.Sprintf("/proc/%d/fd", session.command.Process.Pid))); err != nil {
		return err
	}
	return errors.Join(session.verifyIdentity(), session.wallTime.Check())
}

// verifyWorkloadExecDescriptors requires only the three explicit stdio FDs
// after CLOEXEC processing and before the tracee's first userspace instruction.
// The caller must retain the exact stopped child and verified procfs view.
func verifyWorkloadExecDescriptors(descriptors fs.FS) error {
	entries, err := fs.ReadDir(descriptors, ".")
	if err != nil {
		return fmt.Errorf("read final-exec descriptor inventory: %w", err)
	}
	if len(entries) != 3 {
		return errors.New("final workload exec must retain only standard descriptors")
	}
	for index, entry := range entries {
		if entry.Name() != strconv.Itoa(index) || entry.IsDir() {
			return errors.New("final workload exec descriptor inventory differs from stdio")
		}
	}
	return nil
}

// Detach releases the verified final exec-stop without executing further
// helper code and transfers subsequent direct-child waiting to osChild.Wait.
func (session *restrictedWorkload) Detach() error {
	return wallTimeBoundary(session.wallTime, func() error { return unix.PtraceDetach(session.command.Process.Pid) })
}

// abort terminates the exact clone-time pidfd and requires direct-child reap
// followed by PID1 ECHILD before a terminal failure can claim quiescence.
func (session *restrictedWorkload) abort(observation workloadExecObservation, cause error, result chan<- restrictedStartResult) {
	session.aborting = true // Cleanup keeps sole wait authority after execution cancellation.
	deadline := time.Now().Add(descendantCleanupTimeout)
	cause = errors.Join(cause, closeWorkloadFiles(session.releaseWrite))
	if !observation.reaped && session.pidfd >= 0 {
		err := unix.PidfdSendSignal(session.pidfd, unix.SIGKILL, nil, 0)
		if err != nil && !errors.Is(err, unix.ESRCH) {
			cause = errors.Join(cause, err)
		}
	}
	if session.pidfd < 0 {
		// The direct child remains unreaped, so namespace-wide PID1 kill is
		// the only permitted fallback when clone-time pidfd was unavailable.
		cause = errors.Join(cause, killNamespaceDescendants())
	}
	for !observation.reaped {
		status, err := session.Wait(deadline)
		if err != nil {
			cause = errors.Join(cause, err, cancelChildOutput(session.stdoutCopy, session.stderrCopy), closeWorkloadFiles(session.errorRead))
			result <- restrictedStartResult{err: classifyRestrictedStartFailure(observation.executed, false, cause)}
			// Keep the original ptrace thread and sole wait authority alive.
			// Unknown wait errors never become an absence proof.
			session.finishAbortedWait()
			return
		}
		observation.reaped = status.Exited() || status.Signaled()
	}
	cause = errors.Join(cause, session.command.Process.Release())
	killErr := killNamespaceDescendants()
	reapErr := reapDescendantsUntil(systemDescendantWaiter{}, defaultDescendantReapPolicy(), deadline)
	if reapErr == nil {
		session.wallTime.FinishExecution()
	}
	cause = errors.Join(cause, killErr, reapErr, awaitChildOutput(session.stdoutCopy, session.stderrCopy, reapErr != nil, time.Until(deadline)))
	// Diagnostics may already have been consumed after detach; cancellation
	// and closure here never contribute execution or quiescence evidence.
	cause = errors.Join(cause, closeWorkloadFiles(session.errorRead))
	if session.pidfd >= 0 {
		cause = errors.Join(cause, unix.Close(session.pidfd))
	}
	result <- restrictedStartResult{err: classifyRestrictedStartFailure(observation.executed, reapErr == nil, cause)}
	if reapErr != nil {
		session.finishTimedAbortedDescendants()
	}
}

// finishAbortedWait keeps reaping asynchronously after an unconfirmed abort;
// it cannot publish a terminal or authorize a second workload execution.
func (session *restrictedWorkload) finishAbortedWait() {
	defer session.command.Process.Release()
	if session.pidfd >= 0 {
		defer unix.Close(session.pidfd)
	}
	for {
		status, err := session.Wait(time.Now().Add(descendantCleanupTimeout))
		if err == nil && (status.Exited() || status.Signaled()) {
			_ = killNamespaceDescendants()
			if reapDescendants(systemDescendantWaiter{}) == nil {
				session.wallTime.FinishExecution()
				return
			}
			session.finishTimedAbortedDescendants()
			return
		}
		if errors.Is(err, unix.ECHILD) {
			if session.wallTime != nil {
				session.finishTimedAbortedDescendants()
			}
			return
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}

// classifyRestrictedStartFailure preserves positive exec independently of
// process-tree absence; no post-fork failure is silently called pre-exec.
func classifyRestrictedStartFailure(executed, quiescent bool, err error) error {
	if executed {
		return NewExecutedChildStartError(err, quiescent)
	}
	return NewUncertainChildStartError(err, quiescent)
}

// closeWorkloadFiles closes every supplied owned descriptor while tolerating
// a descriptor already consumed by its one-shot reader or release gate.
func closeWorkloadFiles(files ...*os.File) error {
	var result error
	for _, file := range files {
		if file == nil {
			continue
		}
		if err := file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			result = errors.Join(result, err)
		}
	}
	return result
}

// readCurrentWorkloadCgroup captures the caller through procfs self before
// pivot and fresh proc mounting. A namespace-local PID such as 1 must never be
// resolved numerically in the inherited host procfs view; failures have no PID fallback.
func readCurrentWorkloadCgroup(proc fs.FS) (string, error) {
	payload, err := fs.ReadFile(proc, "self/cgroup")
	if err != nil {
		return "", fmt.Errorf("read current bootstrap cgroup: %w", err)
	}
	return parseWorkloadCgroup(payload)
}

// readWorkloadCgroup observes one process in the caller's already verified
// procfs view; it rejects mixed hierarchies and a root or ambiguous path.
func readWorkloadCgroup(pid int) (string, error) {
	if pid < 1 {
		return "", errors.New("cgroup observation requires a positive process ID")
	}
	payload, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	return parseWorkloadCgroup(payload)
}

// parseWorkloadCgroup requires one canonical unified hierarchy membership and
// never treats a missing or malformed record as inherited cgroup ownership.
func parseWorkloadCgroup(payload []byte) (string, error) {
	text := string(payload)
	if len(text) > 4096 || !strings.HasSuffix(text, "\n") || strings.Count(text, "\n") != 1 || !strings.HasPrefix(text, "0::") {
		return "", errors.New("workload must have exactly one cgroup v2 membership")
	}
	path := strings.TrimSuffix(strings.TrimPrefix(text, "0::"), "\n")
	if path == "/" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\\") {
		return "", errors.New("workload cgroup membership is not a canonical owned path")
	}
	return path, nil
}

// validateWorkloadCgroupScope binds the captured parent membership to the
// existing manager's hashed Sandbox/Attempt layout, never to caller paths.
func validateWorkloadCgroupScope(cgroup string, config RuntimeConfig) error {
	suffix := "/sandbox-" + bytesDigest([]byte(config.SandboxID)) + "/attempt-" + bytesDigest([]byte(config.AttemptID))
	if !strings.HasSuffix(cgroup, suffix) {
		return errors.New("PID1 cgroup does not belong to the configured Sandbox and Attempt")
	}
	return nil
}

// readWorkloadStartTicks parses only the immutable kernel start tick field of
// a currently owned, unreaped tracee, tolerating spaces and parentheses in comm.
func readWorkloadStartTicks(pid int) (uint64, error) {
	payload, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	end := strings.LastIndexByte(string(payload), ')')
	if end < 0 {
		return 0, errors.New("workload stat has no command delimiter")
	}
	fields := strings.Fields(string(payload[end+1:]))
	if len(fields) < 20 {
		return 0, errors.New("workload stat is missing start identity")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		return 0, errors.Join(errors.New("workload start tick identity is invalid"), err)
	}
	return ticks, nil
}
