//go:build linux && amd64

package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// executorTreeProbeFacts contains actual syscall results from the final C;
// the root caller treats these bytes as diagnostics after exact final admission.
type executorTreeProbeFacts struct {
	SendmsgErrno  int `json:"sendmsg_errno"`
	RecvmsgErrno  int `json:"recvmsg_errno"`
	SendmmsgErrno int `json:"sendmmsg_errno"`
	RecvmmsgErrno int `json:"recvmmsg_errno"`
	PipeWrite     int `json:"pipe_write"`
	PipeRead      int `json:"pipe_read"`
	TCPWrite      int `json:"tcp_write"`
	TCPRead       int `json:"tcp_read"`
	Owned         int `json:"owned"`
	Closed        int `json:"closed"`
}

// validateExecutorTreeProbe keeps actual v2 denials separate from successful
// pipe/TCP transfer and each original descriptor's successful single close.
func validateExecutorTreeProbe(facts executorTreeProbeFacts) error {
	if facts.SendmsgErrno != int(unix.EPERM) || facts.RecvmsgErrno != int(unix.EPERM) || facts.SendmmsgErrno != int(unix.EPERM) || facts.RecvmmsgErrno != int(unix.EPERM) || facts.PipeWrite != 1 || facts.PipeRead != 1 || facts.TCPWrite != 1 || facts.TCPRead != 1 || facts.Owned != 7 || facts.Closed != facts.Owned {
		return errors.New("command v2 syscall/pipe/TCP originals differ")
	}
	return nil
}

// probeExecutorTreeTransfers exercises the real four blocked msg syscalls,
// including SCM_RIGHTS on an actual connected pair, plus pipe/TCP positives.
// It is invoked only by the distinct fixed admitted C role, never ordinary tests.
func probeExecutorTreeTransfers() (facts executorTreeProbeFacts, result error) {
	fds := []int{}
	own := func(fd int) { fds = append(fds, fd); facts.Owned++ }
	defer func() {
		for _, fd := range fds {
			err := unix.Close(fd)
			if err == nil {
				facts.Closed++
			}
			result = errors.Join(result, err)
		}
	}()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return facts, err
	}
	own(pair[0])
	own(pair[1])
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return facts, err
	}
	own(pipe[0])
	own(pipe[1])
	_, err = unix.SendmsgN(pair[0], []byte{'x'}, unix.UnixRights(pipe[0]), nil, unix.MSG_DONTWAIT)
	facts.SendmsgErrno = int(executorTreeErrno(err))
	var data [1]byte
	var ancillary [64]byte
	_, _, _, _, err = unix.Recvmsg(pair[1], data[:], ancillary[:], unix.MSG_DONTWAIT)
	facts.RecvmsgErrno = int(executorTreeErrno(err))
	_, _, sendErr := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(pair[0]), 0, 1, unix.MSG_DONTWAIT, 0, 0)
	facts.SendmmsgErrno = int(sendErr)
	_, _, recvErr := unix.Syscall6(unix.SYS_RECVMMSG, uintptr(pair[1]), 0, 1, unix.MSG_DONTWAIT, 0, 0)
	facts.RecvmmsgErrno = int(recvErr)
	if facts.SendmsgErrno != int(unix.EPERM) || facts.RecvmsgErrno != int(unix.EPERM) || facts.SendmmsgErrno != int(unix.EPERM) || facts.RecvmmsgErrno != int(unix.EPERM) {
		return facts, errors.New("C accepted a reference-transfer syscall")
	}
	facts.PipeWrite, err = unix.Write(pipe[1], []byte{'p'})
	if err != nil {
		return facts, err
	}
	facts.PipeRead, err = unix.Read(pipe[0], data[:])
	if err != nil || data[0] != 'p' {
		return facts, errors.Join(errors.New("pipe positive differs"), err)
	}
	listener, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return facts, err
	}
	own(listener)
	if err := unix.Bind(listener, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return facts, err
	}
	if err := unix.Listen(listener, 1); err != nil {
		return facts, err
	}
	address, err := unix.Getsockname(listener)
	if err != nil {
		return facts, err
	}
	client, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return facts, err
	}
	own(client)
	timeout := unix.NsecToTimeval(int64(time.Second))
	if err := unix.SetsockoptTimeval(client, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &timeout); err != nil {
		return facts, err
	}
	if err := unix.Connect(client, address); err != nil {
		return facts, err
	}
	accepted, _, err := unix.Accept4(listener, unix.SOCK_CLOEXEC)
	if err != nil {
		return facts, err
	}
	own(accepted)
	if err := unix.SetsockoptTimeval(accepted, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		return facts, err
	}
	facts.TCPWrite, err = unix.Write(client, []byte{'t'})
	if err != nil {
		return facts, err
	}
	facts.TCPRead, err = unix.Read(accepted, data[:])
	if err != nil || data[0] != 't' {
		return facts, errors.Join(errors.New("TCP positive differs"), err)
	}
	return facts, nil
}

// executorTreeErrno keeps a missing/unexpected error distinct from expected
// kernel EPERM; it never substitutes the policy's planned action for a syscall.
func executorTreeErrno(err error) unix.Errno {
	if err == nil {
		return 0
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return unix.Errno(errno)
	}
	return unix.EIO
}

// startExecutorTreeWorker creates a real descendant with unchanged inherited
// SID/PGID/filter/label and only inherited ordinary output. It never requests
// ptrace, credentials, namespaces or a pidfd syscall from restricted C.
func startExecutorTreeWorker(digest, scenario string) (*exec.Cmd, error) {
	child := exec.Command(fixedCommandExecutable, "trusted-executor-tree-worker", digest, scenario)
	child.Env = fixedCommandEnvironment()
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		return child, err
	}
	return child, nil
}

// RunTrustedExecutorTreeCommand is distinct from the old childless role. It
// probes the installed v2 behavior, creates one bounded concrete tree, and waits
// for q/EOF. Its real untrusted-shaped descendants are owned by the root/A chain.
func RunTrustedExecutorTreeCommand(digest, scenario string) error {
	if err := validateFixedCommandRole(digest, os.Geteuid(), os.Environ()); err != nil {
		return err
	}
	if err := (ExecutorCommandTreeSpec{Version: 1, Profile: "executor-ec-v2", Scenario: scenario}).Validate(); err != nil {
		return err
	}
	facts, err := probeExecutorTreeTransfers()
	raw, marshalErr := json.Marshal(facts)
	if n, writeErr := unix.Write(1, append(append([]byte("tree-transfer:"), raw...), '\n')); writeErr != nil || n != len(raw)+15 {
		return errors.Join(io.ErrShortWrite, writeErr)
	}
	if err != nil || marshalErr != nil {
		return errors.Join(err, marshalErr)
	}
	if err := validateExecutorTreeProbe(facts); err != nil {
		return err
	}
	child, err := startExecutorTreeWorker(digest, scenario)
	if err != nil {
		return err
	}
	// This ordinary parent deliberately keeps no runtime control descriptor. Its
	// descendants are either waited here naturally or adopted by the real A.
	if scenario == "orphan" {
		if err := child.Wait(); err != nil {
			return err
		}
	} else {
		if err := child.Process.Release(); err != nil {
			return err
		}
	}
	if n, err := unix.Write(1, []byte("tree-C-ready\n")); err != nil || n != 13 {
		return errors.Join(io.ErrShortWrite, err)
	}
	for count := 0; count < executorSessionInputLimit; count++ {
		var one [1]byte
		n, err := unix.Read(0, one[:])
		if errors.Is(err, unix.EINTR) {
			count--
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 || one[0] == 'q' {
			return nil
		}
		if _, err := unix.Write(1, []byte{'t', ':', one[0], '\n'}); err != nil {
			return err
		}
	}
	return errors.New("fixed tree input budget exceeded")
}

// RunTrustedExecutorTreeWorker creates a bounded nested/orphan descendant and
// stays alive until actual cancellation. Stubborn leaves intentionally ignore
// TERM to verify root's frozen original-pidfd KILL path without killing A.
func RunTrustedExecutorTreeWorker(digest, scenario string) error {
	if err := validateFixedCommandRole(digest, os.Geteuid(), os.Environ()); err != nil {
		return err
	}
	switch scenario {
	case "nested", "orphan", "stubborn":
		leafMode := "leaf"
		if scenario == "stubborn" {
			leafMode = "stubborn-leaf"
		}
		child, err := startExecutorTreeWorker(digest, leafMode)
		if err != nil {
			return err
		}
		if err := child.Process.Release(); err != nil {
			return err
		}
		if scenario == "orphan" {
			return nil
		}
	case "leaf":
	case "stubborn-leaf":
		signal.Ignore(syscall.SIGTERM)
	default:
		return errors.New("invalid fixed tree worker role")
	}
	if _, err := fmt.Fprintf(os.Stdout, "tree-worker-ready:%s\n", scenario); err != nil {
		return err
	}
	for {
		time.Sleep(time.Second)
	}
}
