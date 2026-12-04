//go:build linux && amd64

package shim

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"syscall"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

const executorGuardReadyByte byte = 'G'

// readExecutorGuardSealed consumes the exact inherited gate and config once;
// no raw Close repeats an os.File ownership transfer on success or failure.
func readExecutorGuardSealed(digest string) (executorGuardInput, []byte, error) {
	var input executorGuardInput
	if !validDigest(digest) || os.Geteuid() == 0 || unix.Getpid() != unix.Gettid() || !reflect.DeepEqual(os.Environ(), fixedCommandEnvironment()) {
		return input, nil, errors.New("invalid executor guard bootstrap role")
	}
	for _, fd := range []int{3, 4} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			return input, nil, err
		}
	}
	if err := WaitLaunchRelease(4); err != nil {
		return input, nil, err
	}
	file := os.NewFile(3, "executor-session-sealed-input")
	raw, err := readSealedBootstrapBytes(file, uint32(os.Geteuid()))
	if err = errors.Join(err, file.Close()); err != nil {
		return input, raw, err
	}
	input, err = decodeExecutorGuardInput(raw, digest)
	return input, raw, err
}

// RunExecutorGuardBootstrap verifies the actual E parent and clone-established
// session, enables only the already allowed subreaper operation, and performs
// a final trusted exec. It never reapplies E or changes credentials.
func RunExecutorGuardBootstrap(digest string) error { return runExecutorGuardBootstrap(digest, false) }

// RunExternalExecutorGuardBootstrap is the real opaque-parent ABI child.
// It requires a complete v3 envelope and never executes caller-selected E code.
func RunExternalExecutorGuardBootstrap(digest string) error {
	return runExecutorGuardBootstrap(digest, true)
}

// runExecutorGuardBootstrap preserves the old role while requiring the exact
// external marker before the subreaper effect or final trusted A exec.
func runExecutorGuardBootstrap(digest string, external bool) error {
	input, _, err := readExecutorGuardSealed(digest)
	if err != nil {
		return err
	}
	if (input.External != nil) != external {
		return errors.New("guard bootstrap role version differs")
	}
	pid := unix.Getpid()
	sid, err := unix.Getsid(0)
	if err != nil || unix.Getppid() != input.ParentPID || pid <= 1 || sid != pid || unix.Getpgrp() != pid {
		return errors.Join(errors.New("executor guard parent/session differs"), err)
	}
	if input.Bootstrap.ResourceBinding.Config.EffectiveSecurity.UID != uint32(os.Geteuid()) {
		return errors.New("executor guard UID differs")
	}
	// E permits this exact SET but intentionally not GET_CHILD_SUBREAPER.
	// Root's eventual controlled-orphan test must supply adoption evidence.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return err
	}
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return err
	}
	role := "trusted-executor-guard"
	if external {
		role = "trusted-external-executor-guard"
	}
	return unix.Exec(commandAnchorExecutable, []string{commandAnchorExecutable, role, digest}, fixedCommandEnvironment())
}

// RunExecutorSessionCommandBootstrap adds C once to its inherited E after the
// root-controlled gate. It changes neither credentials nor session/group and
// keeps the old fixed-C bootstrap protocol and behavior completely separate.
func RunExecutorSessionCommandBootstrap(digest string) error {
	return runExecutorSessionCommandBootstrap(digest, false)
}

// RunExternalExecutorCommandBootstrap adds C to inherited storage+E then execs
// one sealed structured application intent under the fixed stacked AA label.
func RunExternalExecutorCommandBootstrap(digest string) error {
	return runExecutorSessionCommandBootstrap(digest, true)
}

// runExecutorSessionCommandBootstrap requires the explicit old/new role before
// any irreversible filter addition; neither path reconfigures credentials.
func runExecutorSessionCommandBootstrap(digest string, external bool) error {
	input, _, err := readExecutorGuardSealed(digest)
	if err != nil {
		return err
	}
	if (input.External != nil) != external {
		return errors.New("C bootstrap role version differs")
	}
	parent := unix.Getppid()
	sid, err := unix.Getsid(0)
	if err != nil || parent <= 1 || unix.Getpgrp() != parent || sid != parent {
		return errors.Join(errors.New("session C did not inherit its original guard group"), err)
	}
	label, err := os.OpenFile("/proc/self/attr/exec", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	request := []byte("stack " + input.Bootstrap.ExecutionProfile.AppArmor.CommandProfile)
	n, writeErr := label.Write(request)
	if n != len(request) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, label.Close()); err != nil {
		return err
	}
	if external {
		if err := security.ApplyExecutorStorageCommand(*input.Bootstrap.ResourceBinding.Config.EffectiveSecurity, input.Bootstrap.ExecutionProfile.Filters); err != nil {
			return err
		}
	} else {
		if err := security.ApplyExecutorCommand(*input.Bootstrap.ResourceBinding.Config.EffectiveSecurity, input.Bootstrap.ExecutionProfile.Filters); err != nil {
			return err
		}
	}
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return err
	}
	if external {
		intent := input.Spec.Workload
		env, err := intent.Env()
		if err != nil {
			return err
		}
		if err := unix.Chdir(intent.WorkingDirectory); err != nil {
			return err
		}
		return unix.Exec(intent.Argv[0], append([]string(nil), intent.Argv...), env)
	}
	if input.Spec.Tree != nil {
		return unix.Exec(fixedCommandExecutable, []string{fixedCommandExecutable, "trusted-executor-tree-command", digest, input.Spec.Tree.Scenario}, fixedCommandEnvironment())
	}
	return unix.Exec(fixedCommandExecutable, []string{fixedCommandExecutable, "trusted-executor-session-command", digest}, fixedCommandEnvironment())
}

// RunTrustedExecutorSessionCommand is an intentionally fixed childless program:
// report ready, echo bounded single-byte input, perform the fixed quota write
// on w, and exit on q or pipe EOF. It has no control protocol, process creation,
// arbitrary file path or choice of another executable.
func RunTrustedExecutorSessionCommand(digest string) error {
	if err := validateFixedCommandRole(digest, os.Geteuid(), os.Environ()); err != nil {
		return err
	}
	if n, err := unix.Write(1, []byte("session-C-ready\n")); err != nil || n != 16 {
		return errors.Join(io.ErrShortWrite, err)
	}
	for count := 0; count < executorSessionInputLimit; count++ {
		var input [1]byte
		n, err := unix.Read(0, input[:])
		if errors.Is(err, unix.EINTR) {
			count--
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			data := []byte("session-C-eof\n")
			if n, err := unix.Write(1, data); err != nil || n != len(data) {
				return errors.Join(io.ErrShortWrite, err)
			}
			return nil
		}
		if input[0] == 'w' {
			if err := writeExecutorSessionQuota(linuxExecutorQuotaOps{}); err != nil {
				return err
			}
			data := []byte("quota-write-read-close:4096\n")
			if n, err := unix.Write(1, data); err != nil || n != len(data) {
				return errors.Join(io.ErrShortWrite, err)
			}
		}
		data := []byte{'i', 'n', ':', input[0], '\n'}
		if n, err := unix.Write(1, data); err != nil || n != len(data) {
			return errors.Join(io.ErrShortWrite, err)
		}
		if input[0] == 'q' {
			return nil
		}
	}
	return errors.New("fixed session command input budget exceeded")
}

// executorGuardCommand is A's sole child owner. Private control and output
// never share an open-file description with C's stdio or PTY slave.
type executorGuardCommand struct {
	input     executorGuardInput
	key       executorSessionKey
	owner     executorSessionOwner
	files     executorOwnedFiles
	streams   *executorCommandIO
	pid       int
	pidfd     int
	gate      *os.File
	exit      isolation.CommandAnchorExit
	treeWaits map[string]*executorTreeParentWait
}

// RunTrustedExecutorGuard handles one concrete command lifecycle while its E
// parent stays alive. C final admission comes from root, not from these frames.
func RunTrustedExecutorGuard(digest string) error { return runTrustedExecutorGuard(digest, false) }

// RunTrustedExternalExecutorGuard owns A and its actual C waits while the
// external E remains the sole original parent of A through the public adapter.
func RunTrustedExternalExecutorGuard(digest string) error {
	return runTrustedExecutorGuard(digest, true)
}

// runTrustedExecutorGuard shares the real private pipe/PTY/subreaper loop while
// keeping the old fixed envelope separate from complete v3 workload input.
func runTrustedExecutorGuard(digest string, external bool) (result error) {
	if !validDigest(digest) || os.Geteuid() == 0 || unix.Getpid() <= 1 || unix.Getpgrp() != unix.Getpid() || !reflect.DeepEqual(os.Environ(), fixedCommandEnvironment()) {
		return errors.New("invalid executor guard role")
	}
	if err := requireExecutorControlPipes(); err != nil {
		return err
	}
	// A remains the PTY session owner when the last master close generates HUP.
	// C exec resets caught handlers; A never changes its child's signal masks.
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM)
	defer signal.Stop(signals)
	input, output := os.NewFile(0, "guard-control"), os.NewFile(1, "guard-observations")
	defer func() { result = errors.Join(result, input.Close(), output.Close()) }()
	if n, err := unix.Write(1, []byte{executorGuardReadyByte}); err != nil || n != 1 {
		return errors.Join(io.ErrShortWrite, err)
	}
	begin, err := readExecutorSessionFrame(input)
	if err != nil {
		return err
	}
	if begin.GuardInput == nil || begin.Key.Command == 0 || begin.Key.Digest != digest || begin.Key.External != external || (begin.GuardInput.External != nil) != external {
		return errors.New("guard begin lacks original input")
	}
	want := newExecutorSessionFrame(begin.Key, "begin")
	want.GuardInput = begin.GuardInput
	if err := executorSessionExact(begin, want); err != nil {
		return err
	}
	raw, actualDigest, err := encodeExecutorGuardInput(*begin.GuardInput)
	if err != nil || actualDigest != digest || begin.GuardInput.key(digest) != begin.Key || begin.GuardInput.ParentPID != unix.Getppid() {
		return errors.Join(errors.New("guard begin input differs"), err)
	}
	command := &executorGuardCommand{input: *begin.GuardInput, key: begin.Key, pidfd: -1}
	defer func() {
		if result != nil {
			command.owner.unknown = true
			if command.pid > 1 && command.pidfd >= 3 && !command.owner.reapAttempted && !command.owner.closeAttempted {
				result = errors.Join(result, unix.PidfdSendSignal(command.pidfd, unix.SIGKILL, nil, 0))
			}
		}
		if command.streams != nil {
			result = errors.Join(result, command.streams.close())
		}
		result = errors.Join(result, command.files.closeAll())
		if result != nil {
			failure := newExecutorSessionFrame(begin.Key, "unknown")
			failure.ForkAttempted = command.owner.stage != ""
			failure.Error = boundedExecutorError(result)
			result = errors.Join(result, writeExecutorSessionFrame(output, failure))
		}
	}()
	offer, err := command.start(raw)
	if err != nil {
		return err
	}
	if err := writeExecutorSessionFrame(output, offer); err != nil {
		return err
	}
	for {
		frame, err := readExecutorSessionFrame(input)
		if err != nil {
			return err
		}
		if frame.Key != command.key {
			return errors.New("guard action belongs to another command")
		}
		if frame.Action == "finish" {
			if err := executorSessionExact(frame, newExecutorSessionFrame(command.key, "finish")); err != nil {
				return err
			}
			if command.owner.unknown || command.owner.stage != "closed" {
				return errors.New("guard finish before full direct-child close")
			}
			var trailing [1]byte
			n, err := input.Read(trailing[:])
			if n != 0 || err != io.EOF {
				return errors.Join(errors.New("guard finish requires EOF"), err)
			}
			return nil
		}
		reply, err := command.control(frame)
		if err != nil {
			return err
		}
		if err := writeExecutorSessionFrame(output, reply); err != nil {
			return err
		}
	}
}

// start creates C with clone-time pidfd only; A retains session/PTY ownership.
// The original parent descriptors are closed once before the offer is emitted.
func (command *executorGuardCommand) start(raw []byte) (executorSessionFrame, error) {
	offer := newExecutorSessionFrame(command.key, "offer")
	var err error
	command.streams, err = openExecutorCommandIO(command.input.Spec)
	if err != nil {
		return offer, err
	}
	offer.Stdio, err = command.streams.descriptors()
	if err != nil {
		return offer, err
	}
	if command.key.External {
		offer.Handles, err = command.streams.passiveHandles()
		if err != nil {
			return offer, err
		}
	}
	config, err := createSealedBootstrapFile(raw)
	if err != nil {
		return offer, err
	}
	command.files.add(config)
	gateRead, gateWrite, err := command.files.pipe()
	if err != nil {
		return offer, err
	}
	command.gate = gateWrite
	child := exec.Command(commandAnchorExecutable, "bootstrap-executor-session-command", command.key.Digest)
	if command.input.External != nil {
		child.Args[1] = "bootstrap-external-executor-command"
	}
	child.Env = fixedCommandEnvironment()
	child.Stdin, child.Stdout, child.Stderr = command.streams.child[0], command.streams.child[1], command.streams.child[2]
	child.ExtraFiles = []*os.File{config, gateRead}
	child.SysProcAttr = &syscall.SysProcAttr{PidFD: &command.pidfd}
	command.owner.stage = "fork-attempted"
	if err := child.Start(); err != nil {
		command.owner.unknown = true
		return offer, err
	}
	command.pid = child.Process.Pid
	if command.pid <= 1 || command.pidfd < 3 {
		command.owner.unknown = true
		return offer, errors.New("session C birth lacks original pidfd")
	}
	command.owner.stage = "born"
	if err := errors.Join(command.files.close(config), command.files.close(gateRead), command.streams.closeChild(), child.Process.Release()); err != nil {
		command.owner.unknown = true
		return offer, err
	}
	offer.PID, offer.FD, offer.ForkAttempted = command.pid, command.pidfd, true
	return offer, command.owner.advance("born", "offered")
}

// observe retains the original WNOWAIT terminal separately from bounded output
// drainage. The fixed childless program is the only admitted tree shape here.
func (command *executorGuardCommand) observe() error {
	if command.owner.unknown || (command.owner.stage != "running" && command.owner.stage != "terminal") {
		return errors.New("session C observation unavailable")
	}
	if command.owner.stage == "running" {
		actual, err := fixedCommandWait(command.pidfd, false)
		if err != nil {
			command.owner.unknown = true
			return err
		}
		if actual.PID != 0 {
			if actual.PID != command.pid || actual.UID != uint32(os.Geteuid()) {
				command.owner.unknown = true
				return errors.New("session C terminal original differs")
			}
			command.exit = actual
			if err := command.owner.advance("running", "terminal"); err != nil {
				return err
			}
		}
	}
	return command.streams.sample(command.owner.stage == "terminal")
}

// control applies a strict action to the original C. Output, wait and delivery
// facts remain separate, including natural-exit races with cancellation.
func (command *executorGuardCommand) control(frame executorSessionFrame) (executorSessionFrame, error) {
	if command.key.External && (frame.Action == "write" || frame.Action == "close-input" || frame.Action == "output-ack") {
		return command.externalStreamControl(frame)
	}
	if frame.Action == "tree-observe" || frame.Action == "tree-reap" {
		return command.controlTree(frame)
	}
	want := newExecutorSessionFrame(command.key, frame.Action)
	switch frame.Action {
	case "write":
		want.Input = frame.Input
	case "resize":
		want.Rows, want.Columns = frame.Rows, frame.Columns
	case "cancel":
		want.Signal = int(unix.SIGTERM)
	case "reap":
		want.Exit = &command.exit
	}
	if err := executorSessionExact(frame, want); err != nil {
		return executorSessionFrame{}, err
	}
	reply := newExecutorSessionFrame(command.key, "ack")
	switch frame.Action {
	case "copy-ack":
		if err := command.owner.advance("offered", "copied"); err != nil {
			return reply, err
		}
	case "bootstrap":
		if err := command.owner.advance("copied", "bootstrap"); err != nil {
			return reply, err
		}
		n, err := command.gate.Write([]byte{LaunchReleaseByte})
		if n != 1 {
			err = errors.Join(io.ErrShortWrite, err)
		}
		if err = errors.Join(err, command.files.close(command.gate)); err != nil {
			command.owner.unknown = true
			return reply, err
		}
	case "wait-handoff":
		if err := command.owner.advance("bootstrap", "running"); err != nil {
			return reply, err
		}
	case "write", "close-input", "resize":
		if command.owner.unknown || command.owner.stage != "running" {
			return reply, errors.New("session C is not running")
		}
		var err error
		if frame.Action == "write" {
			err = command.streams.write(frame.Input)
		}
		if frame.Action == "close-input" {
			err = command.streams.closeInput()
		}
		if frame.Action == "resize" {
			err = command.streams.resize(frame.Rows, frame.Columns)
			reply.Rows, reply.Columns = frame.Rows, frame.Columns
		}
		if err != nil {
			command.owner.unknown = true
			return reply, err
		}
	case "cancel", "observe":
		if err := command.observe(); err != nil {
			return reply, err
		}
		if frame.Action == "cancel" && command.owner.stage == "running" {
			if err := command.owner.cancel(func() error { return unix.PidfdSendSignal(command.pidfd, unix.SIGTERM, nil, 0) }); err != nil {
				return reply, err
			}
			reply.Action, reply.Signal = "cancel-delivered", int(unix.SIGTERM)
		} else if command.owner.stage == "terminal" {
			reply.Action, reply.Exit = "terminal", &command.exit
		} else {
			reply.Action = "running"
		}
		observed := command.streams.snapshot()
		reply.Output = &observed
	case "reap":
		if !command.streams.output.StdoutEOF || !command.streams.output.StderrEOF {
			return reply, errors.New("session C output EOF has not been observed")
		}
		if err := command.owner.reap(func() error {
			actual, err := fixedCommandWait(command.pidfd, true)
			if err != nil || actual != command.exit {
				return errors.Join(errors.New("session C consuming wait differs"), err)
			}
			return nil
		}); err != nil {
			return reply, err
		}
		if err := command.owner.close(func() error { fd := command.pidfd; command.pidfd = -1; return unix.Close(fd) }); err != nil {
			return reply, err
		}
		if err := command.streams.close(); err != nil {
			command.owner.unknown = true
			return reply, err
		}
		reply.Action, reply.Exit = "closed", &command.exit
		observed := command.streams.snapshot()
		reply.Output = &observed
	default:
		return reply, errors.New("unknown session C ownership action")
	}
	return reply, nil
}
