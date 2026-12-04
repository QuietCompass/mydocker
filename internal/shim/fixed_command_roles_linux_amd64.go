//go:build linux && amd64

package shim

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

// fixedExecutorBootstrap reuses the complete root bootstrap and changes only
// its fixed final role. No wire argv or config Process selects that role.
type fixedExecutorBootstrap struct{ linuxAnchorBootstrapSystem }

// Exec checks the existing bootstrap's exact fixed call before substituting the
// separately authorized internal E role. All old callers retain their old exec.
func (fixedExecutorBootstrap) Exec(path string, argv, env []string) error {
	if path != commandAnchorExecutable || len(argv) != 3 || argv[0] != path || argv[1] != "trusted-command-anchor" || !validDigest(argv[2]) {
		return errors.New("unexpected fixed executor bootstrap exec")
	}
	return unix.Exec(path, []string{path, "trusted-fixed-executor", argv[2]}, env)
}

// RunFixedExecutorBootstrap is an internal root-only birth role selected by the
// explicit fixed-C component; it shares root originals and E admission with the
// childless anchor and never interprets resource Process argv as a command.
func RunFixedExecutorBootstrap(digest string) error {
	return runCommandAnchorBootstrap(digest, fixedExecutorBootstrap{})
}

// RunTrustedFixedExecutor runs one fixed, childless command under already
// verified E. Root alone owns the control pipes. All ambiguous failures exit E
// without publishing a successful reap, release or closed-reference assertion.
func RunTrustedFixedExecutor(digest string) (result error) {
	if !validDigest(digest) || os.Geteuid() == 0 || unix.Getpid() <= 1 || unix.Getpgrp() != unix.Getpid() || !reflect.DeepEqual(os.Environ(), workloadBootstrapEnvironment()) {
		return errors.New("invalid fixed executor role")
	}
	if n, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || n != 1 {
		return errors.Join(errors.New("fixed E lacks NNP"), err)
	}
	for _, fd := range []int{0, 1, 2} {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFIFO {
			return errors.Join(errors.New("fixed E requires private pipes"), err)
		}
	}
	if n, err := unix.Write(1, []byte{commandAnchorReadyByte}); err != nil || n != 1 {
		return errors.Join(io.ErrShortWrite, err)
	}
	input := os.NewFile(0, "fixed-E-control")
	output := os.NewFile(1, "fixed-E-observations")
	defer func() { result = errors.Join(result, input.Close(), output.Close()) }()
	begin, err := readFixedCommandFrame(input)
	if err != nil {
		return err
	}
	if begin.Action != "begin" || begin.Payload == nil || begin.Digest != digest || begin.PID != 0 || begin.FD != 0 || len(begin.Stdio) != 0 || begin.Exit != nil || begin.Output != "" || begin.Error != "" || begin.ForkAttempted || begin.Diagnostic != nil {
		return errors.New("invalid fixed command begin")
	}
	raw, actualDigest, err := encodeAnchorBootstrap(*begin.Payload)
	if err != nil || actualDigest != digest {
		return errors.Join(errors.New("fixed E payload differs from original sealed input"), err)
	}
	if begin.Payload.ResourceBinding.Config.EffectiveSecurity.UID != uint32(os.Geteuid()) {
		return errors.New("fixed E payload UID differs")
	}
	return runFixedExecutorCommand(input, output, begin, raw)
}

// runFixedExecutorCommand is the real E-owned clone, escrow and wait path. The
// C pidfd is held by this stack until root handoff and its sole final wait.
func runFixedExecutorCommand(input, output *os.File, begin fixedCommandFrame, raw []byte) (result error) {
	owner := fixedCommandOwnership{}
	pidfd := -1
	var files []*os.File
	frame := func(action string) fixedCommandFrame {
		return fixedCommandFrame{Version: 1, Action: action, Nonce: begin.Nonce, Digest: begin.Digest}
	}
	defer func() {
		if result != nil {
			owner.unknown = true
			result = errors.Join(result, abortFixedCommandOriginal(pidfd, owner.birthEstablished && !owner.closeAttempted && !owner.reapAttempted, func(fd int) error { return unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0) }))
		}
		for i := len(files) - 1; i >= 0; i-- {
			result = errors.Join(result, closeWorkloadFiles(files[i]))
		}
		if result != nil {
			failure := frame("unknown")
			failure.ForkAttempted = owner.stage != ""
			failure.Error = result.Error()
			result = errors.Join(result, writeFixedCommandFrame(output, failure))
		}
	}()
	config, err := createSealedBootstrapFile(raw)
	if err != nil {
		return err
	}
	files = append(files, config)
	pipes := make([][2]*os.File, 4)
	for i := range pipes {
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		pipes[i] = [2]*os.File{r, w}
		files = append(files, r, w)
	}
	// C has separate stdin/stdout/stderr. None are the original E control pipes.
	stdio := []*os.File{pipes[0][0], pipes[1][1], pipes[2][1]}
	command := exec.Command(commandAnchorExecutable, "bootstrap-fixed-command", begin.Digest)
	command.Env = workloadBootstrapEnvironment()
	command.Stdin, command.Stdout, command.Stderr = stdio[0], stdio[1], stdio[2]
	command.ExtraFiles = []*os.File{config, pipes[3][0]}
	command.SysProcAttr = &syscall.SysProcAttr{PidFD: &pidfd}
	offer := frame("offer")
	for i, file := range stdio {
		var st unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &st); err != nil {
			return err
		}
		offer.Stdio = append(offer.Stdio, CommandAnchorDescriptor{Number: i, Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid})
	}
	offer.PID, err = startFixedExecutorChild(&owner, &pidfd, command.Start, func() int { return command.Process.Pid })
	if err != nil {
		return err
	}
	offer.FD = pidfd
	offer.ForkAttempted = true
	if err := errors.Join(closeWorkloadFiles(config, stdio[0], stdio[1], stdio[2], pipes[3][0], pipes[0][1]), command.Process.Release()); err != nil {
		return err
	}
	if err := writeFixedCommandFrame(output, offer); err != nil {
		return err
	}
	if err := owner.advance("born", "offered"); err != nil {
		return err
	}
	if err := releaseFixedCommandBootstrap(input, begin, &owner, func() error {
		n, writeErr := pipes[3][1].Write([]byte{LaunchReleaseByte})
		if n != 1 {
			writeErr = errors.Join(writeErr, io.ErrShortWrite)
		}
		return errors.Join(writeErr, pipes[3][1].Close())
	}); err != nil {
		return err
	}
	got, err := readFixedCommandFrame(input)
	if err != nil {
		return err
	}
	if err := fixedCommandControl(got, "wait-handoff", begin.Nonce, begin.Digest); err != nil {
		return err
	}
	if err := owner.advance("bootstrap", "waiting"); err != nil {
		return err
	}
	var terminal isolation.CommandAnchorExit
	deadline := time.Now().Add(restrictedExecTimeout)
	for {
		terminal, err = fixedCommandWait(pidfd, false)
		if err != nil {
			return err
		}
		if terminal.PID != 0 {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("fixed C terminal wait timed out")
		}
		time.Sleep(descendantCleanupPollInterval)
	}
	if terminal.PID != offer.PID || terminal.UID != uint32(os.Geteuid()) {
		return errors.New("fixed C terminal original differs")
	}
	if err := owner.advance("waiting", "terminal"); err != nil {
		return err
	}
	// Only this fixed childless role reaches sampling, after its original
	// pidfd has reported terminal with matching PID/UID. No consuming wait,
	// descriptor duplication, close, or blocking read occurs here.
	diagnostic := fixedCommandTerminalDiagnostic{
		Stdout: sampleFixedCommandPipe(pipes[1][0]),
		Stderr: sampleFixedCommandPipe(pipes[2][0]),
	}
	observed := frame("terminal")
	observed.Exit = &terminal
	observed.Diagnostic = &diagnostic
	if err := writeFixedCommandFrame(output, observed); err != nil {
		return err
	}
	got, err = readFixedCommandFrame(input)
	if err != nil {
		return err
	}
	if err := fixedCommandControl(got, "reap", begin.Nonce, begin.Digest); err != nil {
		return err
	}
	if err := owner.consumeReap(func() error {
		actual, err := fixedCommandWait(pidfd, true)
		if err != nil {
			return err
		}
		if actual != terminal {
			return errors.New("fixed C consuming wait differs")
		}
		return nil
	}); err != nil {
		return err
	}
	if err := owner.consumeClose(func() error { return unix.Close(pidfd) }); err != nil {
		return err
	}
	pidfd = -1
	var combined bytes.Buffer
	for index, file := range []*os.File{pipes[1][0], pipes[2][0]} {
		if err := file.SetReadDeadline(deadline); err != nil {
			return err
		}
		prefix := [][]byte{diagnostic.Stdout.Bytes, diagnostic.Stderr.Bytes}[index]
		data, err := drainFixedCommandOutput(file, prefix)
		if err != nil || len(data) > 1024 {
			return errors.Join(errors.New("fixed C output not bounded or drained"), err)
		}
		combined.Write(data)
		if err := file.Close(); err != nil {
			return err
		}
	}
	closed := frame("closed")
	closed.Exit = &terminal
	closed.Output = combined.String()
	if err := writeFixedCommandFrame(output, closed); err != nil {
		return err
	}
	got, err = readFixedCommandFrame(input)
	if err != nil {
		return err
	}
	if err := fixedCommandControl(got, "finish", begin.Nonce, begin.Digest); err != nil {
		return err
	}
	var trailing [1]byte
	n, err := input.Read(trailing[:])
	if n != 0 || err != io.EOF {
		return errors.Join(errors.New("fixed E finish requires EOF"), err)
	}
	return nil
}

// RunFixedCommandBootstrap reads only E-created sealed input and its private
// gate. Its E inheritance is checked before adding C; root verifies actual final
// policy. The role is locked to its initial leader by the shim's init dispatcher.
func RunFixedCommandBootstrap(digest string) error {
	if !validDigest(digest) || os.Geteuid() == 0 || unix.Getpid() != unix.Gettid() || !reflect.DeepEqual(os.Environ(), workloadBootstrapEnvironment()) {
		return errors.New("invalid fixed C bootstrap")
	}
	for _, fd := range []int{3, 4} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			return err
		}
	}
	if err := WaitLaunchRelease(4); err != nil {
		return err
	}
	file := os.NewFile(3, "fixed-C-sealed-input")
	raw, err := readSealedBootstrapBytes(file, uint32(os.Geteuid()))
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	payload, err := decodeAnchorBootstrap(raw, digest)
	if err != nil {
		return err
	}
	if unix.Getpgrp() != unix.Getppid() {
		return errors.New("fixed C did not inherit E process group")
	}
	sid, err := unix.Getsid(0)
	if err != nil || sid != unix.Getppid() {
		return errors.Join(errors.New("fixed C did not inherit E session"), err)
	}
	label, err := os.OpenFile("/proc/self/attr/exec", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	request := []byte("stack " + payload.ExecutionProfile.AppArmor.CommandProfile)
	n, writeErr := label.Write(request)
	if n != len(request) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, label.Close()); err != nil {
		return err
	}
	if err := security.ApplyExecutorCommand(*payload.ResourceBinding.Config.EffectiveSecurity, payload.ExecutionProfile.Filters); err != nil {
		return err
	}
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return err
	}
	return unix.Exec(fixedCommandExecutable, []string{fixedCommandExecutable, "trusted-fixed-command", digest}, fixedCommandEnvironment())
}

// RunTrustedFixedCommand is the entire fixed C body: no user input, subprocess,
// protocol authority or restoration. Root must verify the exec stop before it
// can execute; its raw output is evidence, never an ACK from E.
func RunTrustedFixedCommand(digest string) error {
	if err := validateFixedCommandRole(digest, os.Geteuid(), os.Environ()); err != nil {
		return err
	}
	n, err := unix.Write(1, []byte("fixed-C\n"))
	if err != nil || n != 8 {
		return errors.Join(io.ErrShortWrite, err)
	}
	return nil
}

// fixedCommandEnvironment pins the final C environment before its on-exec
// AppArmor stack transition. Go 1.22 secure execution forces GOTRACEBACK=none;
// supplying it explicitly makes both secure/nonsecure starts deterministic.
// E and privileged bootstrap callers keep their existing two-item environment.
func fixedCommandEnvironment() []string {
	return append(workloadBootstrapEnvironment(), "GOTRACEBACK=none")
}

// validateFixedCommandRole rejects any other final role input. Classification
// distinguishes digest, UID and exact ordered environment failures without
// emitting unexpected environment names/values or relaxing the fixed contract.
func validateFixedCommandRole(digest string, euid int, environment []string) error {
	if !validDigest(digest) {
		return errors.New("fixed C terminal digest is invalid")
	}
	if euid == 0 {
		return errors.New("fixed C terminal UID must be nonroot")
	}
	if !reflect.DeepEqual(environment, fixedCommandEnvironment()) {
		return fmt.Errorf("fixed C terminal environment differs: received %d entries, expected exactly three fixed entries", len(environment))
	}
	return nil
}

// fixedCommandSiginfo is the amd64 SIGCHLD union used solely with an original
// E-owned child pidfd. ABI size/offsets are covered without invoking waitid.
type fixedCommandSiginfo struct {
	Signo, Errno, Code int32
	_                  int32
	PID                int32
	UID                uint32
	Status             int32
	_                  [100]byte
}

// fixedCommandWait probes WNOWAIT or performs the one explicit final reap. Root
// tracing must have ended before E calls this; no bare PID wait is available.
func fixedCommandWait(fd int, reap bool) (isolation.CommandAnchorExit, error) {
	var info fixedCommandSiginfo
	flags := unix.WEXITED | unix.WNOHANG
	if !reap {
		flags |= unix.WNOWAIT
	}
	if err := unix.Waitid(unix.P_PIDFD, fd, (*unix.Siginfo)(unsafe.Pointer(&info)), flags, nil); err != nil {
		return isolation.CommandAnchorExit{}, err
	}
	if info.Signo == 0 && info.Errno == 0 && info.Code == 0 && info.PID == 0 && info.UID == 0 && info.Status == 0 {
		return isolation.CommandAnchorExit{}, nil
	}
	if info.Signo != int32(unix.SIGCHLD) || info.Errno != 0 || info.PID <= 1 || info.Code < 1 || info.Code > 3 {
		return isolation.CommandAnchorExit{}, errors.New("invalid fixed C waitid terminal")
	}
	return isolation.CommandAnchorExit{PID: int(info.PID), UID: info.UID, Code: info.Code, Status: info.Status}, nil
}
