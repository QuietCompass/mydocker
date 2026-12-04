//go:build linux && amd64

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

// ownedTracee exists only after an owned direct-child stop or kernel fork event;
// its open pidfd and retained wait/ptrace relationship prevent PID reuse authority.
type ownedTracee struct {
	pidfd int
	start string
	role  string
	execs int
}

// traceEvidence separates kernel stop/readback facts from the probe's syscall output.
type traceEvidence struct {
	Stops     []stopEvidence `json:"stops"`
	ExitCodes map[int]int    `json:"exit_codes"`
	AllReaped bool           `json:"all_reaped"`
	Stdout    string         `json:"stdout"`
	Stderr    string         `json:"stderr"`
}

// stopEvidence records the independently observed final-exec boundary before release.
type stopEvidence struct {
	PID              int               `json:"pid"`
	StartTime        string            `json:"starttime"`
	Role             string            `json:"role"`
	Event            string            `json:"event"`
	Status           string            `json:"status"`
	Label            string            `json:"label"`
	ExecutableSHA256 string            `json:"executable_sha256"`
	FDs              map[string]string `json:"fds"`
	Loaded           loadedSnapshot    `json:"loaded"`
	ReadbackPassed   bool              `json:"readback_passed"`
	Error            string            `json:"error,omitempty"`
}

// ownStopped records identity only while the kernel holds an owned tracee stopped;
// a standalone numeric PID supplied by a probe is never accepted here.
func ownStopped(pid int, role string) (*ownedTracee, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	raw, err := kernelFile(fmt.Sprintf("/proc/%d/stat", pid), unix.PROC_SUPER_MAGIC, 8192)
	if err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	start, err := processStart(raw)
	if err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	return &ownedTracee{pidfd: fd, start: start, role: role}, nil
}

// inspectStop compares current real procfs/AAFS evidence at a ptrace event stop,
// with identity/label/status rechecked after full policy/executable/FD reads.
func inspectStop(pid, tracer int, owned *ownedTracee, plan fixturePlan, compiled []byte, stdio map[string]string, event string) (stopEvidence, error) {
	result := stopEvidence{PID: pid, StartTime: owned.start, Role: owned.role, Event: event}
	base := fmt.Sprintf("/proc/%d", pid)
	stat, err := kernelFile(base+"/stat", unix.PROC_SUPER_MAGIC, 8192)
	if err != nil {
		return result, err
	}
	start, err := processStart(stat)
	if err != nil || start != owned.start {
		return result, errors.New("tracee strong identity changed")
	}
	status, err := kernelFile(base+"/status", unix.PROC_SUPER_MAGIC, 65536)
	if err != nil {
		return result, err
	}
	if err = validateStoppedStatus(status, pid, tracer, plan.Policy); err != nil {
		return result, err
	}
	result.Status = string(status)
	label, err := kernelFile(base+"/attr/current", unix.PROC_SUPER_MAGIC, 4096)
	if err != nil {
		return result, err
	}
	if _, err = security.ReadExecutorAppArmorLabel(bytes.NewReader(label), plan.Policy, owned.role); err != nil {
		return result, err
	}
	result.Label = string(label)
	executable, err := boundedFile(base+"/exe", maxArtifact)
	if err != nil {
		return result, err
	}
	result.ExecutableSHA256 = hashBytes(executable)
	if result.ExecutableSHA256 != plan.ProbeSHA256 {
		return result, errors.New("exec image differs from original probe")
	}
	result.FDs, err = descriptorInventory(pid, stdio)
	if err != nil {
		return result, err
	}
	result.Loaded, err = snapshotLoaded(plan, compiled)
	if err != nil {
		return result, err
	}
	afterStatus, err := kernelFile(base+"/status", unix.PROC_SUPER_MAGIC, 65536)
	if err != nil {
		return result, err
	}
	afterLabel, err := kernelFile(base+"/attr/current", unix.PROC_SUPER_MAGIC, 4096)
	if err != nil {
		return result, err
	}
	afterStat, err := kernelFile(base+"/stat", unix.PROC_SUPER_MAGIC, 8192)
	if err != nil {
		return result, err
	}
	afterStart, err := processStart(afterStat)
	if err != nil || afterStart != start || !bytes.Equal(status, afterStatus) || !bytes.Equal(label, afterLabel) {
		return result, errors.New("tracee changed during stopped readback")
	}
	return result, nil
}

// traceProbe runs only after native VM preflight and policy load. All ptrace/wait
// calls stay on one OS thread, whose TID is the expected kernel TracerPid.
func traceProbe(plan fixturePlan, compiled []byte) (result traceEvidence, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tracer := unix.Gettid()
	result.ExitCodes = map[int]int{}
	owned := map[int]*ownedTracee{}
	if err = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return result, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, closeFixtureFile(&outR), closeFixtureFile(&outW)) }()
	errR, errW, err := os.Pipe()
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, closeFixtureFile(&errR), closeFixtureFile(&errW)) }()
	input, err := os.Open("/dev/null")
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, closeFixtureFile(&input)) }()
	stdio := map[string]string{}
	for name, fd := range map[string]*os.File{"0": input, "1": outW, "2": errW} {
		link, readErr := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd.Fd()))
		if readErr != nil {
			return result, readErr
		}
		stdio[name] = link
	}
	type streamResult struct {
		raw []byte
		err error
	}
	outDone := make(chan streamResult, 1)
	errDone := make(chan streamResult, 1)
	go func() { raw, e := boundedRead(outR, 1<<20); outDone <- streamResult{raw, e} }()
	go func() { raw, e := boundedRead(errR, 1<<20); errDone <- streamResult{raw, e} }()
	command := exec.Command(privateRoot+"/bin/executor", "bootstrap", strconv.FormatUint(uint64(plan.Policy.UID), 10), strconv.FormatUint(uint64(plan.Policy.GID), 10), plan.Policy.ExecutorProfile, plan.Policy.CommandProfile)
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "MYDOCKER_APPARMOR_EXPECTED_VM_UUID=" + plan.VMUUID}
	command.Stdin = input
	command.Stdout = outW
	command.Stderr = errW
	command.SysProcAttr = &unixSysProcAttr
	if err = command.Start(); err != nil {
		return result, errors.Join(err, closeFixtureFile(&outW), closeFixtureFile(&errW))
	}
	stdioCloseErr := errors.Join(closeFixtureFile(&outW), closeFixtureFile(&errW))
	rootPID := command.Process.Pid
	defer func() { err = errors.Join(err, command.Process.Release()) }()
	defer func() {
		cleanupErr := reapOwned(owned, &result)
		err = errors.Join(err, cleanupErr)
		select {
		case output := <-outDone:
			result.Stdout = string(output.raw)
			err = errors.Join(err, output.err)
		case <-time.After(time.Second):
			err = errors.Join(err, errors.New("stdout remained open after tracee cleanup"))
		}
		select {
		case output := <-errDone:
			result.Stderr = string(output.raw)
			err = errors.Join(err, output.err)
		case <-time.After(time.Second):
			err = errors.Join(err, errors.New("stderr remained open after tracee cleanup"))
		}
	}()
	rootTracee, ownErr := ownStopped(rootPID, "bootstrap")
	if ownErr != nil {
		_ = command.Process.Kill() // This still-unreaped direct child is owned by Start, not a supplied PID.
		_ = unix.PtraceCont(rootPID, int(unix.SIGKILL))
		return result, ownErr
	}
	owned[rootPID] = rootTracee
	if stdioCloseErr != nil {
		return result, stdioCloseErr
	}
	deadline := time.Now().Add(30 * time.Second)
	initial := false
	pending := map[int]unix.WaitStatus{}
	for {
		var status unix.WaitStatus
		pid, waitErr := unix.Wait4(-1, &status, unix.WALL|unix.WNOHANG, nil)
		if errors.Is(waitErr, unix.EINTR) {
			continue
		}
		if errors.Is(waitErr, unix.ECHILD) {
			result.AllReaped = true
			break
		}
		if waitErr != nil {
			return result, waitErr
		}
		if time.Now().After(deadline) {
			return result, errors.New("native probe exceeded bounded deadline")
		}
		if pid == 0 {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		tracee := owned[pid]
		if !initial {
			if pid != rootPID || !status.Stopped() || status.StopSignal() != unix.SIGTRAP || status.TrapCause() != 0 {
				return result, errors.New("missing initial trusted bootstrap exec stop")
			}
			initial = true
			if err = unix.PtraceSetOptions(pid, unix.PTRACE_O_TRACEEXEC|unix.PTRACE_O_TRACEFORK|unix.PTRACE_O_EXITKILL); err != nil {
				return result, err
			}
			image, readErr := boundedFile(fmt.Sprintf("/proc/%d/exe", pid), maxArtifact)
			if readErr != nil || hashBytes(image) != plan.ProbeSHA256 {
				return result, errors.New("initial bootstrap image differs")
			}
			if _, err = descriptorInventory(pid, stdio); err != nil {
				return result, err
			}
			if err = unix.PtraceCont(pid, 0); err != nil {
				return result, err
			}
			continue
		}
		if tracee == nil {
			if status.Stopped() && status.StopSignal() == unix.SIGSTOP && status.TrapCause() == -1 && len(pending) < 2 {
				pending[pid] = status
				continue
			}
			return result, errors.New("unannounced tracee outside owned fork events")
		}
		if status.Exited() || status.Signaled() {
			code := status.ExitStatus()
			if status.Signaled() {
				code = 128 + int(status.Signal())
			}
			result.ExitCodes[pid] = code
			closeErr := unix.Close(tracee.pidfd)
			delete(owned, pid)
			if closeErr != nil {
				return result, closeErr
			}
			if code != 0 {
				return result, fmt.Errorf("tracee %d exited %d", pid, code)
			}
			continue
		}
		if !status.Stopped() {
			return result, errors.New("unexpected non-stop wait event")
		}
		cause := status.TrapCause()
		if status.StopSignal() == unix.SIGTRAP && cause == unix.PTRACE_EVENT_FORK {
			child, readErr := unix.PtraceGetEventMsg(pid)
			if readErr != nil || child <= 1 {
				return result, errors.New("invalid owned fork event")
			}
			if len(owned) >= 3 {
				return result, errors.New("unexpected probe fork count")
			}
			// The automatic child stop may arrive before this parent event. waitpid is
			// not consumed here; the event grants ownership before either tracee resumes.
			childTracee, ownErr := ownStopped(int(child), tracee.role)
			if ownErr != nil {
				return result, ownErr
			}
			if _, exists := owned[int(child)]; exists {
				return result, errors.New("duplicate fork identity")
			}
			owned[int(child)] = childTracee
			if _, already := pending[int(child)]; already {
				delete(pending, int(child))
				if err = unix.PtraceCont(int(child), 0); err != nil {
					return result, err
				}
			}
			if err = unix.PtraceCont(pid, 0); err != nil {
				return result, err
			}
			continue
		}
		if status.StopSignal() == unix.SIGTRAP && cause == unix.PTRACE_EVENT_EXEC {
			if pid == rootPID && tracee.role == "bootstrap" {
				tracee.role = "executor"
			} else if pid != rootPID && tracee.role == "executor" {
				tracee.role = "command"
			} else {
				return result, errors.New("unexpected additional exec or role transition")
			}
			tracee.execs++
			fact, readErr := inspectStop(pid, tracer, tracee, plan, compiled, stdio, "PTRACE_EVENT_EXEC")
			fact.ReadbackPassed = readErr == nil
			if readErr != nil {
				fact.Error = readErr.Error()
			}
			result.Stops = append(result.Stops, fact)
			if readErr != nil {
				return result, readErr
			}
			if err = unix.PtraceCont(pid, 0); err != nil {
				return result, err
			}
			continue
		}
		if status.StopSignal() == unix.SIGSTOP && cause == -1 && pid != rootPID && tracee.execs == 0 {
			if err = unix.PtraceCont(pid, 0); err != nil {
				return result, err
			}
			continue
		}
		signal := int(status.StopSignal())
		if signal != int(unix.SIGCHLD) && signal != int(unix.SIGUSR1) {
			return result, fmt.Errorf("unexpected tracee signal %d", signal)
		}
		if err = unix.PtraceCont(pid, signal); err != nil {
			return result, err
		}
	}
	if len(pending) != 0 || len(result.ExitCodes) != 3 || len(result.Stops) != 2 || result.Stops[0].Role != "executor" || result.Stops[1].Role != "command" || !reflect.DeepEqual(result.Stops[0].Loaded, result.Stops[1].Loaded) {
		return result, errors.New("missing or mismatched E/C stopped-policy evidence")
	}
	return result, nil
}

// reapOwned kills only kernel-owned tracees using retained pidfds, consumes pending
// fork events, and requires ECHILD before policy removal may be considered safe.
func reapOwned(owned map[int]*ownedTracee, result *traceEvidence) (resultErr error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, pid := range sortedKeys(owned) {
			_ = unix.PidfdSendSignal(owned[pid].pidfd, unix.SIGKILL, nil, 0)
			_ = unix.PtraceCont(pid, int(unix.SIGKILL))
		}
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, unix.WALL|unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ECHILD) {
			for _, tracee := range owned {
				resultErr = errors.Join(resultErr, unix.Close(tracee.pidfd))
			}
			clear(owned)
			result.AllReaped = true
			return resultErr
		}
		if err != nil {
			return errors.Join(resultErr, err)
		}
		if time.Now().After(deadline) {
			return errors.Join(resultErr, errors.New("owned tracee cleanup did not reach ECHILD; profiles must remain loaded"))
		}
		if pid == 0 {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if status.Exited() || status.Signaled() {
			code := status.ExitStatus()
			if status.Signaled() {
				code = 128 + int(status.Signal())
			}
			result.ExitCodes[pid] = code
			if tracee := owned[pid]; tracee != nil {
				resultErr = errors.Join(resultErr, unix.Close(tracee.pidfd))
				delete(owned, pid)
			}
			continue
		}
		if status.Stopped() && status.TrapCause() == unix.PTRACE_EVENT_FORK {
			child, e := unix.PtraceGetEventMsg(pid)
			if e != nil {
				return errors.Join(resultErr, e)
			}
			if owned[int(child)] == nil {
				tracee, e := ownStopped(int(child), "cleanup")
				if e != nil {
					return errors.Join(resultErr, e)
				}
				owned[int(child)] = tracee
			}
		}
		if owned[pid] == nil {
			return errors.Join(resultErr, errors.New("cleanup saw unannounced tracee; retain profiles"))
		}
	}
}
