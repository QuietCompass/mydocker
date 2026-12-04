//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

// ExecutorProcessEvidence records root's actual observations, not an adoptable
// process identity. A copied descriptor is not signal authority until Bound.
type ExecutorProcessEvidence struct {
	Unknown                bool                         `json:"unknown"`
	PID                    int                          `json:"pid"`
	ParentPID              int                          `json:"parent_pid"`
	StartTicks             uint64                       `json:"start_ticks"`
	Copied                 bool                         `json:"copied"`
	Bound                  bool                         `json:"bound"`
	Attached               bool                         `json:"attached"`
	CopyAcknowledged       bool                         `json:"copy_acknowledged"`
	BootstrapReleased      bool                         `json:"bootstrap_released"`
	FinalExecObserved      bool                         `json:"final_exec_observed"`
	FinalVerified          bool                         `json:"final_verified"`
	Detached               bool                         `json:"detached"`
	WaitHandedToParent     bool                         `json:"wait_handed_to_parent"`
	TerminalStat           string                       `json:"terminal_stat_raw"`
	ParentReportedReap     bool                         `json:"parent_reported_reap"`
	ParentReportedClose    bool                         `json:"parent_reported_close"`
	OriginalCloseAttempted bool                         `json:"original_close_attempted"`
	OriginalClosed         bool                         `json:"original_closed"`
	RootWaitAttempted      bool                         `json:"root_wait_attempted,omitempty"`
	RootReaped             bool                         `json:"root_reaped,omitempty"`
	RootKillAttempted      bool                         `json:"root_kill_attempted,omitempty"`
	RootExit               *isolation.CommandAnchorExit `json:"root_exit,omitempty"`
	Snapshot               *FixedCommandSnapshot        `json:"snapshot,omitempty"`
}

// executorSessionOriginal is one copied original in the actual E→A→C graph.
// It never pretends to be root's direct child or offers a nonparent waitid.
type executorSessionOriginal struct {
	session       *ExecutorSession
	parent        *executorSessionOriginal
	pid           int
	pidfd         int
	start         uint64
	group         int
	command       bool
	stdio         []CommandAnchorDescriptor
	tracerTID     int
	evidence      ExecutorProcessEvidence
	tree          *executorCommandTree
	commandCgroup string
	execFile      *os.File
	execInfo      unix.Stat_t
	execDigest    [32]byte
	execFiles     executorOwnedFiles
}

// parentPID returns the actual original parent at this edge.
func (original *executorSessionOriginal) parentPID() int {
	if original.parent != nil {
		return original.parent.pid
	}
	return original.session.anchor.command.Process.Pid
}

// parentFD returns only a retained original parent descriptor for getfd.
func (original *executorSessionOriginal) parentFD() int {
	if original.parent != nil {
		return original.parent.pidfd
	}
	return original.session.anchor.pidfd
}

// verifyParent preserves the entire ancestry before copying or acting on a
// child. Root observes E itself, then A's original pidfd and identity if needed.
func (original *executorSessionOriginal) verifyParent() error {
	if err := original.session.checkLive(); err != nil {
		return err
	}
	if original.parent != nil {
		if !original.parent.evidence.Bound || original.parent.evidence.Unknown {
			return errors.New("session original parent is not bound")
		}
		return original.parent.verify(false, false, false)
	}
	return nil
}

// accept copies exactly once, binds pidfd type/PID and actual parent/start/
// session/resources, and only then marks this object as an original authority.
func (original *executorSessionOriginal) accept(offer executorSessionFrame) error {
	if original.pidfd >= 0 || offer.PID <= 1 || offer.FD < 3 || !offer.ForkAttempted || len(offer.Stdio) != 3 {
		return errors.New("invalid session original offer")
	}
	return bindExecutorSessionOffer(original, offer, &original.evidence)
}

// executorSessionOfferOps exposes the real parent-copy-binding sequence for
// faults without allowing tests to create fake native process owners.
type executorSessionOfferOps interface {
	verifyParent() error
	copyOffer(executorSessionFrame) error
	verifyPIDFD(bool) error
	captureStart() error
	verify(bool, bool, bool) error
}

// bindExecutorSessionOffer grants Bound only after the copied original's PID,
// live state, start identity and whole parent/resource graph agree. A wrong live
// pidfd remains held diagnostic data and cannot reach attach or copy ACK.
func bindExecutorSessionOffer(ops executorSessionOfferOps, offer executorSessionFrame, evidence *ExecutorProcessEvidence) (result error) {
	defer func() {
		if result != nil {
			evidence.Unknown = true
		}
	}()
	if err := ops.verifyParent(); err != nil {
		return err
	}
	if err := ops.copyOffer(offer); err != nil {
		return err
	}
	if err := ops.verifyPIDFD(false); err != nil {
		return err
	}
	if err := ops.captureStart(); err != nil {
		return err
	}
	if err := ops.verify(false, false, false); err != nil {
		return err
	}
	evidence.Bound = true
	return nil
}

// copyOffer retains the duplicated original before any fallible identity read,
// so a failed binding never silently loses ownership of the returned descriptor.
func (original *executorSessionOriginal) copyOffer(offer executorSessionFrame) error {
	fd, err := unix.PidfdGetfd(original.parentFD(), offer.FD, 0)
	if err != nil {
		return err
	}
	original.pidfd, original.pid, original.stdio = fd, offer.PID, append([]CommandAnchorDescriptor(nil), offer.Stdio...)
	original.evidence.Copied, original.evidence.PID, original.evidence.ParentPID = true, original.pid, original.parentPID()
	if original.command {
		original.group = original.parentPID()
	} else {
		original.group = original.pid
	}
	return nil
}

// captureStart records the actual original start time before full graph checks.
func (original *executorSessionOriginal) captureStart() error {
	var err error
	original.start, err = readWorkloadStartTicks(original.pid)
	if err != nil || original.start == 0 {
		return errors.Join(errors.New("session original start identity absent"), err)
	}
	original.evidence.StartTicks = original.start
	return nil
}

// verifyPIDFD checks the held descriptor, never reopens by a numeric PID.
// Terminal observations retain a bound zombie and deliberately permit POLLIN.
func (original *executorSessionOriginal) verifyPIDFD(terminal bool) error {
	pid, err := readFixedPIDFD(original.pidfd)
	if err != nil || pid != original.pid {
		return errors.Join(errors.New("session original pidfd differs"), err)
	}
	if !terminal {
		poll := []unix.PollFd{{Fd: int32(original.pidfd), Events: unix.POLLIN}}
		if _, err := unix.Poll(poll, 0); err != nil {
			return err
		}
		if poll[0].Revents != 0 {
			return errors.New("session original is no longer live")
		}
	}
	return nil
}

// validateExecutorSessionStat separately binds parent and group; unlike the old
// one-command topology, A's parent is E while A's group is A itself.
func validateExecutorSessionStat(raw []byte, pid, parent, group int, start uint64, terminal bool) error {
	text := string(raw)
	open, close := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if pid <= 1 || parent <= 1 || group <= 1 || start == 0 || open < 2 || close <= open {
		return errors.New("invalid session process stat")
	}
	fields := strings.Fields(text[close+1:])
	if len(fields) < 20 || strings.TrimSpace(text[:open]) != strconv.Itoa(pid) || fields[1] != strconv.Itoa(parent) || fields[2] != strconv.Itoa(group) || fields[3] != strconv.Itoa(group) || fields[19] != strconv.FormatUint(start, 10) {
		return errors.New("session process parent/group/start differs")
	}
	if terminal && fields[0] != "Z" || !terminal && (len(fields[0]) != 1 || !strings.Contains("RSDTtPI", fields[0])) {
		return errors.New("session process state differs")
	}
	return nil
}

// verify brackets a live or terminal child with its original parent and pidfd.
// A zombie no longer has an exe/mm/ns inventory, so only the held birth facts
// and actual terminal parent/group/start are used at that final phase.
func (original *executorSessionOriginal) verify(final, stopped, terminal bool) error {
	if err := original.verifyParent(); err != nil {
		return err
	}
	if err := original.verifyPIDFD(terminal); err != nil {
		return err
	}
	base := fmt.Sprintf("/proc/%d", original.pid)
	raw, err := anchorKernelFile(base+"/stat", unix.PROC_SUPER_MAGIC, 8192)
	if err != nil {
		return err
	}
	if err := validateExecutorSessionStat(raw, original.pid, original.parentPID(), original.group, original.start, terminal); err != nil {
		return err
	}
	if terminal {
		original.evidence.TerminalStat = string(raw)
		return original.verifyPIDFD(true)
	}
	// A remains the fixed trusted shim. An arbitrary C may exec after its
	// admitted first exec; process/parent/pidfd/namespace/cgroup checks still bind
	// every subsequent operation, so its changing image is not a new authority.
	if !(original.command && original.session.external != nil && original.evidence.FinalVerified && !stopped) {
		var exe unix.Stat_t
		if err := unix.Stat(base+"/exe", &exe); err != nil {
			return err
		}
		want := original.session.anchor.programInfo
		if final && original.command {
			want = original.session.program.info
			if original.session.external != nil {
				if original.execFile == nil {
					return errors.New("external final executable not retained")
				}
				want = original.execInfo
			}
		}
		if !sameFixedProgram(exe, want) {
			return errors.New("session executable original changed")
		}
	}
	for i, ns := range original.session.anchor.payload.Namespaces {
		var actual unix.Stat_t
		if err := unix.Stat(base+"/ns/"+string(ns.Type), &actual); err != nil {
			return err
		}
		if !sameAnchorInode(actual, original.session.anchor.namespaceInfo[i]) {
			return errors.New("session child namespace differs")
		}
	}
	cgroup, err := readWorkloadCgroup(original.pid)
	expectedCgroup := original.session.anchor.payload.ResourceBinding.Cgroup
	if original.commandCgroup != "" {
		expectedCgroup = original.commandCgroup
	}
	if err != nil || cgroup != expectedCgroup {
		return errors.Join(errors.New("session child cgroup differs"), err)
	}
	if stopped {
		raw, err := anchorKernelFile(base+"/status", unix.PROC_SUPER_MAGIC, 65536)
		if err != nil {
			return err
		}
		if err := validateFixedTracer(raw, original.tracerTID); err != nil {
			return err
		}
	}
	return original.verifyPIDFD(false)
}

// attach establishes EXITKILL before releasing any bootstrap gate and consumes
// only trace events; the real parent has not yet received wait handoff.
func (original *executorSessionOriginal) attach() error {
	if !original.evidence.Bound || original.evidence.Unknown {
		return errors.New("unbound session original cannot be traced")
	}
	if err := original.verify(false, false, false); err != nil {
		return err
	}
	original.tracerTID = unix.Gettid()
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SEIZE, uintptr(original.pid), 0, unix.PTRACE_O_TRACEEXEC|unix.PTRACE_O_EXITKILL, 0, 0)
	if errno != 0 {
		return errno
	}
	original.evidence.Attached = true
	if err := unix.PtraceInterrupt(original.pid); err != nil {
		return err
	}
	status, err := original.waitStop()
	if err != nil {
		return err
	}
	if !status.Stopped() || status.StopSignal() != unix.SIGTRAP || status.TrapCause() != unix.PTRACE_EVENT_STOP {
		return errors.New("session seize interrupt stop differs")
	}
	return original.verify(false, true, false)
}

// waitStop is bound to the locked tracer thread and refuses all waits after
// detach. Unexpected signal stops remain a compatibility failure, not success.
func (original *executorSessionOriginal) waitStop() (unix.WaitStatus, error) {
	for {
		if unix.Gettid() != original.tracerTID || original.evidence.Detached {
			return 0, errors.New("session trace wait ownership differs")
		}
		if err := original.verifyParent(); err != nil {
			return 0, err
		}
		var status unix.WaitStatus
		pid, err := unix.Wait4(original.pid, &status, unix.WALL|unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return status, err
		}
		if pid == original.pid {
			if status.Exited() || status.Signaled() {
				return status, errors.New("session child exited during tracing; parent wait remains unknown")
			}
			return status, nil
		}
		if pid != 0 {
			return status, errors.New("session tracer returned foreign PID")
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}

// verifyFinal preserves actual kernel bytes and separately enforces E for A or
// E+C for C, plus the exact role-specific descriptor inventory and parent graph.
func (original *executorSessionOriginal) verifyFinal(mode string) error {
	if original.command && original.session.external != nil {
		if err := original.captureExternalCommandExec(); err != nil {
			return err
		}
	}
	if original.tree != nil && !original.tree.group.evidence.Placed {
		if err := original.tree.placeStopped(original); err != nil {
			return err
		}
	}
	if err := original.verify(true, true, false); err != nil {
		return err
	}
	snapshot := &FixedCommandSnapshot{}
	original.evidence.Snapshot = snapshot
	base := fmt.Sprintf("/proc/%d", original.pid)
	statRaw, statErr := anchorKernelFile(base+"/stat", unix.PROC_SUPER_MAGIC, 8192)
	snapshot.Stat = string(statRaw)
	if statErr != nil {
		return statErr
	}
	raw, err := anchorKernelFile(base+"/status", unix.PROC_SUPER_MAGIC, 65536)
	snapshot.Status = string(raw)
	if err != nil {
		return err
	}
	raw, err = anchorKernelFile(base+"/attr/current", unix.PROC_SUPER_MAGIC, 4096)
	snapshot.Label = string(raw)
	if err != nil {
		return err
	}
	profile := original.session.anchor.payload.ExecutionProfile
	credentials := original.session.anchor.payload.ResourceBinding.Config.EffectiveSecurity
	role := "executor"
	if original.command {
		role = "command"
	}
	if original.session.external != nil {
		if err := original.verifyExternalFinalPolicy(raw, role, snapshot); err != nil {
			return err
		}
	} else {
		if _, err := security.ReadExecutorAppArmorLabel(bytes.NewReader(raw), profile.AppArmor, role); err != nil {
			return err
		}
		if original.command {
			if err := security.VerifyExecutorCommandProcess(original.pid, *credentials, profile.Filters); err != nil {
				return err
			}
			snapshot.Filters, err = security.ReadExecutorCommandFilters(original.pid)
			if err != nil {
				return err
			}
			actual, err := fixedProgramDigest(original.session.program.file)
			if err != nil || actual != original.session.program.digest {
				return errors.Join(errors.New("session C program content changed"), err)
			}
			snapshot.ProgramSHA256 = hex.EncodeToString(actual[:])
		} else {
			if err := security.VerifyExecutorAnchorProcess(original.pid, *credentials, profile.Filters); err != nil {
				return err
			}
			filter := security.ReadExecutorFilterDiagnostic(original.pid)
			snapshot.Filters = []security.ExecutorFilterDiagnostic{filter}
			if filter.Error != "" || !filter.NextIndexAbsent {
				return errors.New("guard filter diagnostic incomplete")
			}
		}
	}
	snapshot.Namespaces, snapshot.Cgroup, err = readCommandAnchorResourceSnapshot(original.pid, anchorDiagnosticNamespace, func(path string) ([]byte, error) { return anchorKernelFile(path, unix.PROC_SUPER_MAGIC, 4096) })
	if err != nil {
		return err
	}
	if err := verifyWorkloadExecDescriptors(os.DirFS(base + "/fd")); err != nil {
		return err
	}
	for i, want := range original.stdio {
		var actual unix.Stat_t
		if err := unix.Stat(fmt.Sprintf("%s/fd/%d", base, i), &actual); err != nil {
			return err
		}
		got := CommandAnchorDescriptor{Number: i, Device: uint64(actual.Dev), Inode: actual.Ino, Mode: actual.Mode, UID: actual.Uid, GID: actual.Gid}
		snapshot.Descriptors = append(snapshot.Descriptors, got)
		if !reflect.DeepEqual(got, want) {
			return errors.New("session stdio original differs")
		}
	}
	if err := validateExecutorSessionStdio(snapshot.Descriptors, mode, original.session.controlDescriptors(original)); err != nil {
		return err
	}
	if mode == "pty" {
		if err := original.session.terminal.verifySlave(base + "/fd/0"); err != nil {
			return err
		}
	}
	raw, err = anchorKernelFile(base+"/stat", unix.PROC_SUPER_MAGIC, 8192)
	snapshot.Stat = string(raw)
	if err != nil {
		return err
	}
	after, err := anchorKernelFile(base+"/attr/current", unix.PROC_SUPER_MAGIC, 4096)
	if err != nil || string(after) != snapshot.Label {
		return errors.Join(errors.New("session child label drift"), err)
	}
	return original.verify(true, true, false)
}

// validateExecutorSessionStdio requires three distinct pipes or one exact PTY
// slave, and rejects aliases to every E/A private control pipe in this session.
func validateExecutorSessionStdio(descriptors []CommandAnchorDescriptor, mode string, private []CommandAnchorDescriptor) error {
	if len(descriptors) != 3 || (mode != "pipe" && mode != "pty") {
		return errors.New("invalid session stdio shape")
	}
	seen := map[[2]uint64]bool{}
	for i, descriptor := range descriptors {
		key := [2]uint64{descriptor.Device, descriptor.Inode}
		if descriptor.Number != i || descriptor.Inode == 0 {
			return errors.New("session stdio number or inode differs")
		}
		for _, forbidden := range private {
			if forbidden.Device == descriptor.Device && forbidden.Inode == descriptor.Inode {
				return errors.New("command stdio aliases a private control pipe")
			}
		}
		if mode == "pipe" {
			if descriptor.Mode&unix.S_IFMT != unix.S_IFIFO || seen[key] {
				return errors.New("session pipe stdio is not distinct")
			}
		} else {
			if descriptor.Mode&unix.S_IFMT != unix.S_IFCHR || descriptor.Device != descriptors[0].Device || descriptor.Inode != descriptors[0].Inode || descriptor.Mode != descriptors[0].Mode || descriptor.UID != descriptors[0].UID || descriptor.GID != descriptors[0].GID {
				return errors.New("session PTY stdio is not the original shared slave")
			}
		}
		seen[key] = true
	}
	return nil
}
