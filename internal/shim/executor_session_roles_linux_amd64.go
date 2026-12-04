//go:build linux && amd64

package shim

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"syscall"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// executorSessionBootstrap changes only the explicitly requested private role
// after the shared original root/credential/E bootstrap has succeeded.
type executorSessionBootstrap struct{ linuxAnchorBootstrapSystem }

// Exec accepts the shared bootstrap's fixed invocation before substituting the
// persistent role. It cannot execute config Process argv or another program.
func (executorSessionBootstrap) Exec(path string, argv, env []string) error {
	if path != commandAnchorExecutable || !reflect.DeepEqual(argv, []string{path, "trusted-command-anchor", argvDigest(argv)}) || !validDigest(argvDigest(argv)) {
		return errors.New("unexpected persistent executor bootstrap exec")
	}
	return unix.Exec(path, []string{path, "trusted-executor-session", argv[2]}, env)
}

// argvDigest returns a digest only for the exact three-argument helper shape.
func argvDigest(argv []string) string {
	if len(argv) != 3 {
		return ""
	}
	return argv[2]
}

// RunExecutorSessionBootstrap is the private root-before-E entry selected only
// by StartExecutorSession; the complete existing root bootstrap still applies.
func RunExecutorSessionBootstrap(digest string) error {
	return runCommandAnchorBootstrap(digest, executorSessionBootstrap{})
}

// executorSessionGuard owns E's real A child, escrowed pipe ends and clone-time
// pidfd. Its original wait is independent from root's temporary tracer wait.
type executorSessionGuard struct {
	request   executorGuardRequest
	input     executorGuardInput
	owner     executorSessionOwner
	files     executorOwnedFiles
	pid       int
	pidfd     int
	gate      *os.File
	controls  [3]*os.File
	exit      isolation.CommandAnchorExit
	treeWaits map[string]*executorTreeParentWait
}

// RunTrustedExecutorSession remains alive while its two command guards run.
// It services only root-owned pipes, never HTTP or user argv, and refuses finish
// until all born child waits and original pidfd closes have completed.
func RunTrustedExecutorSession(digest string) (result error) {
	if !validDigest(digest) || os.Geteuid() == 0 || unix.Getpid() <= 1 || unix.Getpgrp() != unix.Getpid() || !reflect.DeepEqual(os.Environ(), workloadBootstrapEnvironment()) {
		return errors.New("invalid persistent executor role")
	}
	if err := requireExecutorControlPipes(); err != nil {
		return err
	}
	input, output := os.NewFile(0, "session-E-control"), os.NewFile(1, "session-E-observations")
	defer func() { result = errors.Join(result, input.Close(), output.Close()) }()
	if n, err := unix.Write(1, []byte{commandAnchorReadyByte}); err != nil || n != 1 {
		return errors.Join(io.ErrShortWrite, err)
	}
	begin, err := readExecutorSessionFrame(input)
	if err != nil {
		return err
	}
	if begin.Key.Command != 0 || begin.Key.Digest != digest || begin.Bootstrap == nil {
		return errors.New("invalid persistent executor begin")
	}
	want := newExecutorSessionFrame(begin.Key, "begin")
	want.Bootstrap = begin.Bootstrap
	if err := executorSessionExact(begin, want); err != nil {
		return err
	}
	_, actual, err := encodeAnchorBootstrap(*begin.Bootstrap)
	if err != nil || actual != digest || begin.Bootstrap.ResourceBinding.Config.EffectiveSecurity.UID != uint32(os.Geteuid()) {
		return errors.Join(errors.New("persistent E resource binding differs"), err)
	}
	guards := map[uint32]*executorSessionGuard{}
	frozen := false
	defer func() {
		for _, guard := range guards {
			if result != nil {
				result = errors.Join(result, guard.abort())
			}
			result = errors.Join(result, guard.files.closeAll())
		}
		if result != nil {
			failure := newExecutorSessionFrame(begin.Key, "unknown")
			for _, guard := range guards {
				if guard.owner.stage != "" {
					failure.ForkAttempted = true
				}
			}
			failure.Error = boundedExecutorError(result)
			result = errors.Join(result, writeExecutorSessionFrame(output, failure))
		}
	}()
	if err := writeExecutorSessionFrame(output, newExecutorSessionFrame(begin.Key, "ready")); err != nil {
		return err
	}
	for {
		request, err := readExecutorSessionFrame(input)
		if err != nil {
			return err
		}
		if request.Key != begin.Key {
			return errors.New("persistent E control belongs elsewhere")
		}
		if request.Action == "freeze" {
			if err := executorSessionExact(request, newExecutorSessionFrame(begin.Key, "freeze")); err != nil {
				return err
			}
			frozen = true
			if err := writeExecutorSessionFrame(output, newExecutorSessionFrame(begin.Key, "frozen")); err != nil {
				return err
			}
			continue
		}
		if request.Action == "finish" {
			if err := executorSessionExact(request, newExecutorSessionFrame(begin.Key, "finish")); err != nil {
				return err
			}
			if !frozen {
				return errors.New("persistent E finish requires closed admission")
			}
			for _, guard := range guards {
				if guard.owner.unknown || guard.owner.stage != "closed" {
					return errors.New("persistent E still owns an unfinished command")
				}
			}
			var trailing [1]byte
			n, err := input.Read(trailing[:])
			if n != 0 || err != io.EOF {
				return errors.Join(errors.New("persistent E finish requires EOF"), err)
			}
			return nil
		}
		if request.Request == nil {
			return errors.New("persistent E action lacks command binding")
		}
		if request.Action == "start" {
			if frozen {
				return errors.New("persistent E command admission is frozen")
			}
			want := newExecutorSessionFrame(begin.Key, "start")
			want.Request = request.Request
			if err := executorSessionExact(request, want); err != nil {
				return err
			}
			if guards[request.Request.Command] != nil {
				return errors.New("persistent E command identity cannot be reused")
			}
			guard := &executorSessionGuard{request: *request.Request, pidfd: -1}
			guards[guard.request.Command] = guard
			offer, err := guard.start(begin.Key, *begin.Bootstrap)
			if err != nil {
				return err
			}
			if err := writeExecutorSessionFrame(output, offer); err != nil {
				return err
			}
			continue
		}
		guard := guards[request.Request.Command]
		if guard == nil || !reflect.DeepEqual(*request.Request, guard.request) {
			return errors.New("persistent E command original differs")
		}
		reply, err := guard.control(begin.Key, request)
		if err != nil {
			return err
		}
		if err := writeExecutorSessionFrame(output, reply); err != nil {
			return err
		}
	}
}

// requireExecutorControlPipes checks non-root NNP and actual three private pipe
// objects before a trusted role emits readiness or accepts control bytes.
func requireExecutorControlPipes() error {
	if n, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || n != 1 {
		return errors.Join(errors.New("executor role lacks NNP"), err)
	}
	seen := map[[2]uint64]bool{}
	for _, fd := range []int{0, 1, 2} {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		key := [2]uint64{uint64(st.Dev), st.Ino}
		if st.Mode&unix.S_IFMT != unix.S_IFIFO || seen[key] {
			return errors.New("executor control pipe originals differ")
		}
		seen[key] = true
	}
	return nil
}

// start records a real A fork attempt and retains all offered originals until
// root copies them. A's session is established by clone's trusted parent path.
func (guard *executorSessionGuard) start(key executorSessionKey, bootstrap anchorBootstrapPayload) (executorSessionFrame, error) {
	offer := newExecutorSessionFrame(key, "offer")
	offer.Request = &guard.request
	guard.input = executorGuardInput{Version: executorSessionVersion, Session: key.Session, Command: guard.request.Command, Nonce: guard.request.Nonce, ParentPID: unix.Getpid(), Bootstrap: bootstrap, Spec: guard.request.Spec}
	raw, digest, err := encodeExecutorGuardInput(guard.input)
	if err != nil || digest != guard.request.Digest {
		return offer, errors.Join(errors.New("guard sealed input differs"), err)
	}
	config, err := createSealedBootstrapFile(raw)
	if err != nil {
		return offer, err
	}
	guard.files.add(config)
	var child [3]*os.File
	child[0], guard.controls[0], err = guard.files.pipe()
	if err != nil {
		return offer, err
	}
	guard.controls[1], child[1], err = guard.files.pipe()
	if err != nil {
		return offer, err
	}
	guard.controls[2], child[2], err = guard.files.pipe()
	if err != nil {
		return offer, err
	}
	gateRead, gateWrite, err := guard.files.pipe()
	if err != nil {
		return offer, err
	}
	guard.gate = gateWrite
	for i, file := range child {
		descriptor, err := executorDescriptor(file, i)
		if err != nil {
			return offer, err
		}
		offer.Stdio = append(offer.Stdio, descriptor)
	}
	command := exec.Command(commandAnchorExecutable, "bootstrap-executor-guard", digest)
	command.Env = fixedCommandEnvironment()
	command.Stdin, command.Stdout, command.Stderr = child[0], child[1], child[2]
	command.ExtraFiles = []*os.File{config, gateRead}
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, PidFD: &guard.pidfd}
	guard.owner.stage = "fork-attempted"
	if err := command.Start(); err != nil {
		guard.owner.unknown = true
		return offer, err
	}
	guard.pid = command.Process.Pid
	if guard.pid <= 1 || guard.pidfd < 3 {
		guard.owner.unknown = true
		return offer, errors.New("guard birth lacks clone-time original")
	}
	guard.owner.stage = "born"
	closeErr := errors.Join(guard.files.close(config), guard.files.close(gateRead), command.Process.Release())
	for _, file := range child {
		closeErr = errors.Join(closeErr, guard.files.close(file))
	}
	if closeErr != nil {
		guard.owner.unknown = true
		return offer, closeErr
	}
	offer.PID, offer.FD, offer.ForkAttempted = guard.pid, guard.pidfd, true
	for i, file := range guard.controls {
		descriptor, err := executorDescriptor(file, i)
		if err != nil {
			return offer, err
		}
		fd, err := executorFileDescriptor(file)
		if err != nil {
			return offer, err
		}
		offer.Handles = append(offer.Handles, executorSessionHandle{Purpose: []string{"control", "observations", "diagnostic"}[i], FD: fd, Descriptor: descriptor})
	}
	return offer, guard.owner.advance("born", "offered")
}

// control exposes only ordered operations on E's original A. Parent waits are
// unavailable until root has finished its trace ownership and sent handoff.
func (guard *executorSessionGuard) control(key executorSessionKey, got executorSessionFrame) (executorSessionFrame, error) {
	if got.Action == "tree-observe" || got.Action == "tree-reap" {
		return guard.controlAdoptedTree(key, got)
	}
	want := newExecutorSessionFrame(key, got.Action)
	want.Request = &guard.request
	if got.Action == "reap" {
		want.Exit = &guard.exit
	}
	if err := executorSessionExact(got, want); err != nil {
		return executorSessionFrame{}, err
	}
	reply := newExecutorSessionFrame(key, "ack")
	reply.Request = &guard.request
	switch got.Action {
	case "copy-ack":
		if err := guard.owner.advance("offered", "copied"); err != nil {
			return reply, err
		}
		for _, file := range guard.controls {
			if err := guard.files.close(file); err != nil {
				guard.owner.unknown = true
				return reply, err
			}
		}
	case "bootstrap":
		if err := guard.owner.advance("copied", "bootstrap"); err != nil {
			return reply, err
		}
		n, err := guard.gate.Write([]byte{LaunchReleaseByte})
		if n != 1 {
			err = errors.Join(io.ErrShortWrite, err)
		}
		if err = errors.Join(err, guard.files.close(guard.gate)); err != nil {
			guard.owner.unknown = true
			return reply, err
		}
	case "wait-handoff":
		if err := guard.owner.advance("bootstrap", "running"); err != nil {
			return reply, err
		}
	case "observe":
		if guard.owner.unknown || (guard.owner.stage != "running" && guard.owner.stage != "terminal") {
			return reply, errors.New("guard observation unavailable")
		}
		if guard.owner.stage == "running" {
			actual, err := fixedCommandWait(guard.pidfd, false)
			if err != nil {
				guard.owner.unknown = true
				return reply, err
			}
			if actual.PID != 0 {
				if actual.PID != guard.pid || actual.UID != uint32(os.Geteuid()) {
					guard.owner.unknown = true
					return reply, errors.New("guard terminal original differs")
				}
				guard.exit = actual
				if err := guard.owner.advance("running", "terminal"); err != nil {
					return reply, err
				}
			}
		}
		if guard.owner.stage == "terminal" {
			reply.Action = "terminal"
			reply.Exit = &guard.exit
		} else {
			reply.Action = "running"
		}
	case "reap":
		if err := guard.owner.reap(func() error {
			actual, err := fixedCommandWait(guard.pidfd, true)
			if err != nil || actual != guard.exit {
				return errors.Join(errors.New("guard consuming wait differs"), err)
			}
			return nil
		}); err != nil {
			return reply, err
		}
		if err := guard.owner.close(func() error { fd := guard.pidfd; guard.pidfd = -1; return unix.Close(fd) }); err != nil {
			return reply, err
		}
		reply.Action, reply.Exit = "closed", &guard.exit
	default:
		return reply, errors.New("unknown guard ownership action")
	}
	return reply, nil
}

// abort signals only a successfully born, still-owned original A descriptor.
// It does not consume a wait or claim the descendant domain has been reclaimed.
func (guard *executorSessionGuard) abort() error {
	if guard.pidfd < 3 || guard.pid <= 1 || guard.owner.reapAttempted || guard.owner.closeAttempted {
		return nil
	}
	guard.owner.unknown = true
	return unix.PidfdSendSignal(guard.pidfd, unix.SIGKILL, nil, 0)
}

// executorDescriptor reads one owned object without changing its OFD flags.
func executorDescriptor(file *os.File, number int) (CommandAnchorDescriptor, error) {
	var st unix.Stat_t
	err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &st) })
	return CommandAnchorDescriptor{Number: number, Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid}, err
}

// executorFileDescriptor obtains a borrowed numeric slot while its os.File
// remains held. Only the retained parent's getfd handshake may consume an offer.
func executorFileDescriptor(file *os.File) (int, error) {
	fd := -1
	err := executorFileControl(file, func(raw uintptr) error { fd = int(raw); return nil })
	return fd, err
}

// boundedExecutorError retains a bounded failure diagnostic, never authority.
func boundedExecutorError(err error) string {
	if err == nil {
		return ""
	}
	value := fmt.Sprint(err)
	if len(value) > 2048 {
		value = value[:2048]
	}
	return value
}
