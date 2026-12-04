//go:build linux && amd64

package shim

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

// FixedCommandSnapshot contains actual root observations at C's final exec.
// It is not a reopen handle or proof that arbitrary descendants/references drain.
type FixedCommandSnapshot struct {
	ProgramSHA256 string                              `json:"program_sha256"`
	Status        string                              `json:"status_raw"`
	Label         string                              `json:"label_raw"`
	Stat          string                              `json:"stat_raw"`
	Namespaces    map[string]uint64                   `json:"namespace_inodes"`
	Cgroup        string                              `json:"cgroup_raw"`
	Descriptors   []CommandAnchorDescriptor           `json:"descriptors"`
	Filters       []security.ExecutorFilterDiagnostic `json:"filters"`
}

// FixedCommandEvidence preserves each ownership effect separately. Unknown is
// sticky and never means absent; ClosedReferenceDomain always remains false.
type FixedCommandEvidence struct {
	TerminalFrame         json.RawMessage             `json:"terminal_frame,omitempty"`
	CForkAttempted        bool                        `json:"c_fork_attempted"`
	SchemaVersion         uint32                      `json:"schema_version"`
	Anchor                CommandAnchorBirthEvidence  `json:"anchor"`
	Nonce                 string                      `json:"nonce"`
	PID                   int                         `json:"pid"`
	StartTicks            uint64                      `json:"start_ticks"`
	OriginalCopied        bool                        `json:"original_pidfd_copied"`
	Attached              bool                        `json:"attached"`
	CopyAcknowledged      bool                        `json:"copy_acknowledged"`
	BootstrapReleased     bool                        `json:"bootstrap_released"`
	FinalExecObserved     bool                        `json:"final_exec_observed"`
	FinalVerified         bool                        `json:"final_verified"`
	Detached              bool                        `json:"detached"`
	WaitHandedToE         bool                        `json:"wait_handed_to_e"`
	TerminalObserved      bool                        `json:"terminal_observed"`
	Exit                  isolation.CommandAnchorExit `json:"exit"`
	EReportedReap         bool                        `json:"e_reported_reap"`
	EReportedClose        bool                        `json:"e_reported_close"`
	OriginalPIDFDClosed   bool                        `json:"original_pidfd_closed"`
	ProgramClosed         bool                        `json:"program_closed"`
	Output                string                      `json:"output"`
	Snapshot              *FixedCommandSnapshot       `json:"snapshot,omitempty"`
	Unknown               bool                        `json:"unknown"`
	Error                 string                      `json:"error,omitempty"`
	ClosedReferenceDomain bool                        `json:"closed_reference_domain"`
}

// FixedCommandBirth retains unknown original owners for its explicit PID1
// caller. There is no restore, retry, arbitrary command, group-kill or retirement
// API. Only RunFixedCommand creates it and only its synchronous run mutates it.
type FixedCommandBirth struct {
	anchor      *CommandAnchorBirth
	program     *os.File
	programInfo unix.Stat_t
	programSHA  [32]byte
	pidfdBound  bool
	pidfd       int
	pid         int
	start       uint64
	tracerTID   int
	nonce       string
	offer       fixedCommandFrame
	ctx         context.Context
	deadline    time.Time
	evidence    FixedCommandEvidence
}

// RunFixedCommand is the real internal PID1 caller for one trusted no-descendant
// C. It requires all original anchor resources and a root-protected same-byte
// shim whose trusted root owner promises no concurrent writes or replacement.
// Metadata/hash readback detects drift; it is not a readonly-mount guarantee.
// It never consumes the config's user argv or publishes
// a public Running state. Errors return the retained owner and truthful unknown.
func RunFixedCommand(ctx context.Context, resource WorkloadBootstrapPayload, profile AnchorExecutionProfile, original AnchorAppArmorOriginal) (session *FixedCommandBirth, result error) {
	runtime.LockOSThread()
	// A thread still owning an ambiguous tracee must not return to the Go pool.
	// The explicit one-shot PID1 caller exits its process on such a failure.
	defer func() {
		if session == nil || !session.evidence.Attached || session.evidence.Detached {
			runtime.UnlockOSThread()
		}
	}()
	session = &FixedCommandBirth{ctx: ctx, pidfd: -1, tracerTID: unix.Gettid(), deadline: time.Now().Add(25 * time.Second), evidence: FixedCommandEvidence{SchemaVersion: 1}}
	defer func() {
		if result != nil {
			session.evidence.Unknown = true
			// Closing only our original E control writer cannot authorize C.
			if session.anchor != nil {
				result = errors.Join(result, closeWorkloadFiles(session.anchor.finalGate))
			}
			result = errors.Join(result, abortFixedCommandOriginal(session.pidfd, session.pidfdBound && !session.evidence.OriginalPIDFDClosed, func(fd int) error {
				return unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			}))
			session.evidence.Error = result.Error()
			if session.program != nil && (session.anchor == nil || !session.anchor.Evidence().ForkAttempted) {
				closeErr := session.program.Close()
				session.evidence.ProgramClosed = closeErr == nil
				result = errors.Join(result, closeErr)
				session.evidence.Error = result.Error()
			}
		}
		if session.anchor != nil {
			session.evidence.Anchor = session.anchor.Evidence()
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		return session, errors.New("fixed command requires live context")
	}
	if value, ok := ctx.Deadline(); ok && value.Before(session.deadline) {
		session.deadline = value
	}
	if err := profile.validate(resource); err != nil {
		return session, err
	}
	if err := security.VerifyExecutorAnchorSupervisor(); err != nil {
		return session, err
	}
	if err := session.prepareProgram(); err != nil {
		return session, err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return session, err
	}
	session.nonce = hex.EncodeToString(nonce[:])
	session.evidence.Nonce = session.nonce
	var err error
	session.anchor, err = startCommandAnchor(ctx, resource, profile, original, true)
	if err != nil {
		return session, err
	}
	if err := session.anchor.finalGate.SetWriteDeadline(session.deadline); err != nil {
		return session, err
	}
	if err := session.anchor.ready.SetReadDeadline(session.deadline); err != nil {
		return session, err
	}
	begin := session.control("begin")
	begin.Payload = &session.anchor.payload
	if err := writeFixedCommandFrame(session.anchor.finalGate, begin); err != nil {
		return session, err
	}
	session.offer, err = session.receive("offer")
	if err != nil {
		return session, err
	}
	if err := admitFixedCommand(session, &session.evidence); err != nil {
		return session, err
	}
	terminal, err := session.receive("terminal")
	if err != nil {
		return session, err
	}
	if err := validateFixedCommandTerminal(terminal, session.pid, resource.Config.EffectiveSecurity.UID); err != nil {
		return session, err
	}
	// The real parent E has only observed WNOWAIT. Root sees the original zombie
	// and unchanged pidfd before authorizing the one consuming E wait.
	if err := session.verifyTerminal(); err != nil {
		return session, err
	}
	session.evidence.TerminalObserved = true
	session.evidence.Exit = *terminal.Exit
	if err := session.send("reap"); err != nil {
		return session, err
	}
	closed, err := session.receive("closed")
	if err != nil {
		return session, err
	}
	if closed.Exit == nil || *closed.Exit != *terminal.Exit || closed.Output != "fixed-C\n" || closed.PID != 0 || closed.FD != 0 || closed.Payload != nil || len(closed.Stdio) != 0 || closed.ForkAttempted || closed.Diagnostic != nil {
		return session, errors.New("fixed C closure frame differs")
	}
	// A reaped pidfd no longer reports a live PID; the retained descriptor was
	// never replaced with a newly opened numeric-PID handle.
	if got, err := readFixedPIDFD(session.pidfd); err != nil || got != -1 {
		return session, errors.Join(errors.New("original C pidfd does not confirm final reap"), err)
	}
	session.evidence.EReportedReap = true
	session.evidence.EReportedClose = true
	session.evidence.Output = closed.Output
	fd := session.pidfd
	session.pidfd = -1
	if err := unix.Close(fd); err != nil {
		return session, err
	}
	session.evidence.OriginalPIDFDClosed = true
	if err := session.send("finish"); err != nil {
		return session, err
	}
	if err := session.anchor.finalGate.Close(); err != nil {
		return session, err
	}
	if err := session.finishE(); err != nil {
		return session, err
	}
	if err := session.program.Close(); err != nil {
		return session, err
	}
	session.evidence.ProgramClosed = true
	return session, nil
}

// Evidence returns a detached diagnostic copy, never executable authority.
func (session *FixedCommandBirth) Evidence() FixedCommandEvidence {
	value := session.evidence
	value.TerminalFrame = append(json.RawMessage(nil), value.TerminalFrame...)
	if session.anchor != nil {
		value.Anchor = session.anchor.Evidence()
	}
	if value.Snapshot != nil {
		copy := *value.Snapshot
		copy.Namespaces = map[string]uint64{}
		for k, v := range value.Snapshot.Namespaces {
			copy.Namespaces[k] = v
		}
		copy.Descriptors = append([]CommandAnchorDescriptor(nil), value.Snapshot.Descriptors...)
		copy.Filters = append([]security.ExecutorFilterDiagnostic(nil), value.Snapshot.Filters...)
		for i := range copy.Filters {
			copy.Filters[i].Instructions = append([]security.Instruction(nil), copy.Filters[i].Instructions...)
		}
		value.Snapshot = &copy
	}
	return value
}

// prepareProgram opens the root-protected fixed C executable before any E fork
// and compares its entire bytes with this original static shim, not a pathname.
func (session *FixedCommandBirth) prepareProgram() error {
	for _, path := range []string{"/", "/opt", fixedCommandExecutable} {
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			return err
		}
		kind := uint32(unix.S_IFDIR)
		if path == fixedCommandExecutable {
			kind = unix.S_IFREG
		}
		if stat.Mode&unix.S_IFMT != kind || stat.Uid != 0 || stat.Gid != 0 || stat.Mode&0022 != 0 {
			return errors.New("fixed C executable ancestry is not protected")
		}
	}
	fd, err := unix.Open(fixedCommandExecutable, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	session.program = os.NewFile(uintptr(fd), "original-fixed-C-shim")
	if err := unix.Fstat(fd, &session.programInfo); err != nil {
		return err
	}
	if err := validateStaticWorkloadBootstrap(session.program); err != nil {
		return err
	}
	own, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	actual, err := fixedProgramDigest(session.program)
	expected, otherErr := fixedProgramDigest(own)
	if err = errors.Join(err, otherErr, own.Close()); err != nil {
		return err
	}
	if actual != expected {
		return errors.New("fixed C executable bytes differ from original shim")
	}
	session.programSHA = actual
	return session.verifyProgram()
}

// fixedProgramDigest hashes a bounded retained executable without changing its
// current offset, so subsequent verification consumes the same original object.
func fixedProgramDigest(file *os.File) ([32]byte, error) {
	var zero [32]byte
	info, err := file.Stat()
	if err != nil {
		return zero, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 64<<20 {
		return zero, errors.New("fixed shim executable size invalid")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.NewSectionReader(file, 0, info.Size())); err != nil {
		return zero, err
	}
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	return result, nil
}

// control binds every private action to the original sealed input and nonce.
func (session *FixedCommandBirth) control(action string) fixedCommandFrame {
	return fixedCommandFrame{Version: 1, Action: action, Nonce: session.nonce, Digest: session.anchor.evidence.PayloadSHA256}
}

// send refuses late actions after E death, cancellation or identity drift.
func (session *FixedCommandBirth) send(action string) error {
	if err := session.checkLive(); err != nil {
		return err
	}
	return writeFixedCommandFrame(session.anchor.finalGate, session.control(action))
}

// receive records one bounded private observation even if E has just exited.
// A failed precheck remains an action-denying error after the buffered read;
// only the exact original session can contribute diagnostic attempt facts.
func (session *FixedCommandBirth) receive(action string) (fixedCommandFrame, error) {
	return receiveFixedCommandObservation(session.anchor.ready, action, session.nonce, session.anchor.evidence.PayloadSHA256, &session.evidence, session.checkLive)
}

// checkLive keeps root/E namespace and original-resource authority throughout
// admission. E termination is never interpreted as permission to adopt C.
func (session *FixedCommandBirth) checkLive() error {
	if session.ctx.Err() != nil {
		return session.ctx.Err()
	}
	if time.Now().After(session.deadline) {
		return errors.New("fixed command deadline expired")
	}
	if unix.Gettid() != session.tracerTID {
		return errors.New("fixed command tracer thread changed")
	}
	if err := session.anchor.verifyOriginals(); err != nil {
		return err
	}
	_, exited, err := session.anchor.ObserveExit(session.ctx)
	if err != nil || exited {
		return errors.Join(errors.New("original E is not live"), err)
	}
	return session.verifyProgram()
}

// acceptOffer duplicates only from the retained E pidfd while E holds its slot
// unreaped/unclosed. Numeric PID and fd fields alone never produce a handle.
func (session *FixedCommandBirth) acceptOffer() error {
	return acceptFixedCommandOffer(session, session)
}

// duplicateOfferedDescriptor duplicates a slot only from the original E pidfd.
// The resulting object is owned but untrusted until verifyOfferedChild succeeds.
func (session *FixedCommandBirth) duplicateOfferedDescriptor(slot int) (int, error) {
	return unix.PidfdGetfd(session.anchor.pidfd, slot, 0)
}

// verifyOfferedChild performs the real copied-pidfd, initial start identity and
// complete parent/session/namespace/executable checks before abort authority.
func (session *FixedCommandBirth) verifyOfferedChild() error {
	if err := session.verifyPIDFD(); err != nil {
		return err
	}
	start, err := readWorkloadStartTicks(session.pid)
	if err != nil {
		return err
	}
	session.start = start
	session.evidence.StartTicks = start
	return session.verifyChild(false, false)
}

// verifyPIDFD binds the retained anonymous pidfd and rejects readable terminal
// events before admission. It does not use nonparent waitid as a liveness test.
func (session *FixedCommandBirth) verifyPIDFD() error {
	actual, err := readFixedPIDFD(session.pidfd)
	if err != nil || actual != session.pid {
		return errors.Join(errors.New("fixed C original pidfd differs"), err)
	}
	items := []unix.PollFd{{Fd: int32(session.pidfd), Events: unix.POLLIN}}
	if _, err := unix.Poll(items, 0); err != nil {
		return err
	}
	if items[0].Revents != 0 {
		return errors.New("fixed C exited or pidfd became invalid before admission")
	}
	return nil
}

// readFixedPIDFD reads only an already held descriptor's kernel fdinfo; -1 is
// accepted solely for a separately verified final reap, never as absence before.
func readFixedPIDFD(fd int) (int, error) {
	if fd < 0 {
		return 0, errors.New("missing original pidfd")
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil || link != "anon_inode:[pidfd]" {
		return 0, errors.Join(errors.New("descriptor is not a pidfd"), err)
	}
	raw, err := anchorKernelFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd), unix.PROC_SUPER_MAGIC, 4096)
	if err != nil {
		return 0, err
	}
	pid, found := 0, false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Pid:") {
			if found {
				return 0, errors.New("duplicate pidfd Pid")
			}
			found = true
			pid, err = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Pid:")))
			if err != nil || pid == 0 || pid < -1 {
				return 0, errors.New("invalid pidfd Pid")
			}
		}
	}
	if !found {
		return 0, errors.New("missing pidfd Pid")
	}
	return pid, nil
}

// attach atomically establishes EXITKILL with SEIZE before any bootstrap
// release, waits on the exact C only, then repeats original identity checks.
func (session *FixedCommandBirth) attach() error {
	if err := session.verifyChild(false, false); err != nil {
		return err
	}
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SEIZE, uintptr(session.pid), 0, unix.PTRACE_O_TRACEEXEC|unix.PTRACE_O_EXITKILL, 0, 0)
	if errno != 0 {
		return errno
	}
	session.evidence.Attached = true
	if err := unix.PtraceInterrupt(session.pid); err != nil {
		return err
	}
	status, err := session.waitStop()
	if err != nil {
		return err
	}
	if !status.Stopped() || status.StopSignal() != unix.SIGTRAP || status.TrapCause() != unix.PTRACE_EVENT_STOP {
		return errors.New("fixed C seize did not produce its interrupt stop")
	}
	return session.verifyChild(false, true)
}

// waitStop consumes only owned ptrace events. It is never called after detach
// and never races E's final wait; early exit is retained as unknown, not success.
func (session *FixedCommandBirth) waitStop() (unix.WaitStatus, error) {
	for {
		if session.evidence.Detached {
			return 0, errors.New("tracer wait after handoff refused")
		}
		if err := session.checkLive(); err != nil {
			return 0, err
		}
		var status unix.WaitStatus
		pid, err := unix.Wait4(session.pid, &status, unix.WALL|unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if pid == session.pid {
			if status.Exited() || status.Signaled() {
				return status, errors.New("fixed C terminated during tracing; E reap unconfirmed")
			}
			return status, nil
		}
		if pid != 0 {
			return status, errors.New("tracer wait returned foreign PID")
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}

// verifyChild brackets actual C parent/session/start, namespace/cgroup and
// executable with the original pidfd and live E; stopped checks bind tracer TID.
func (session *FixedCommandBirth) verifyChild(final, stopped bool) error {
	if err := session.checkLive(); err != nil {
		return err
	}
	if err := session.verifyPIDFD(); err != nil {
		return err
	}
	stat, err := anchorKernelFile(fmt.Sprintf("/proc/%d/stat", session.pid), unix.PROC_SUPER_MAGIC, 8192)
	if err != nil {
		return err
	}
	if err := validateFixedCommandStat(stat, session.pid, session.anchor.command.Process.Pid, session.start, false); err != nil {
		return err
	}
	var exe unix.Stat_t
	if err := unix.Stat(fmt.Sprintf("/proc/%d/exe", session.pid), &exe); err != nil {
		return err
	}
	want := session.anchor.programInfo
	if final {
		want = session.programInfo
	}
	if !sameAnchorInode(exe, want) || final && !sameFixedProgram(exe, want) {
		return errors.New("fixed C actual executable differs")
	}
	for i, ns := range session.anchor.payload.Namespaces {
		var actual unix.Stat_t
		if err := unix.Stat(fmt.Sprintf("/proc/%d/ns/%s", session.pid, ns.Type), &actual); err != nil {
			return err
		}
		if !sameAnchorInode(actual, session.anchor.namespaceInfo[i]) {
			return errors.New("fixed C namespace differs")
		}
	}
	cgroup, err := readWorkloadCgroup(session.pid)
	if err != nil || cgroup != session.anchor.payload.ResourceBinding.Cgroup {
		return errors.Join(errors.New("fixed C cgroup differs"), err)
	}
	if stopped {
		raw, err := anchorKernelFile(fmt.Sprintf("/proc/%d/status", session.pid), unix.PROC_SUPER_MAGIC, 65536)
		if err != nil {
			return err
		}
		if err := validateFixedTracer(raw, session.tracerTID); err != nil {
			return err
		}
	}
	return session.verifyPIDFD()
}

// validateFixedCommandStat checks the original real-parent and inherited
// session/group even when root temporarily owns the ptrace wait relationship.
func validateFixedCommandStat(raw []byte, pid, parent int, start uint64, zombie bool) error {
	text := string(raw)
	open, close := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if open < 2 || close <= open {
		return errors.New("invalid fixed C stat")
	}
	fields := strings.Fields(text[close+1:])
	if len(fields) < 20 {
		return errors.New("short fixed C stat")
	}
	if strings.TrimSpace(text[:open]) != strconv.Itoa(pid) || fields[1] != strconv.Itoa(parent) || fields[2] != strconv.Itoa(parent) || fields[3] != strconv.Itoa(parent) || fields[19] != strconv.FormatUint(start, 10) {
		return errors.New("fixed C parent/session/start changed")
	}
	if zombie && fields[0] != "Z" || !zombie && (len(fields[0]) != 1 || !strings.Contains("RSDTtPI", fields[0])) {
		return errors.New("fixed C unexpected terminal state")
	}
	return nil
}

// validateFixedTracer rejects a different actual tracer thread and requires a
// tracing stop rather than interpreting ordinary stop/readback as admission.
func validateFixedTracer(raw []byte, tid int) error {
	fields := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			if _, dup := fields[k]; dup {
				return errors.New("duplicate status key")
			}
			fields[k] = strings.TrimSpace(v)
		}
	}
	if fields["TracerPid"] != strconv.Itoa(tid) || !strings.HasPrefix(fields["State"], "t ") && fields["State"] != "t" {
		return errors.New("fixed C not stopped by original tracer thread")
	}
	return nil
}

// verifyFinal reads actual two-filter/stacked-label/stdio facts before detach;
// expected policy and diagnostic booleans cannot substitute for these checks.
func (session *FixedCommandBirth) verifyFinal() error {
	if err := session.verifyChild(true, true); err != nil {
		return err
	}
	actualSHA, err := fixedProgramDigest(session.program)
	if err != nil || actualSHA != session.programSHA {
		return errors.Join(errors.New("fixed C original content changed before final admission"), err)
	}
	snapshot := &FixedCommandSnapshot{ProgramSHA256: hex.EncodeToString(actualSHA[:])}
	session.evidence.Snapshot = snapshot
	base := fmt.Sprintf("/proc/%d", session.pid)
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
	if _, err := security.ReadExecutorAppArmorLabel(bytes.NewReader(raw), session.anchor.payload.ExecutionProfile.AppArmor, "command"); err != nil {
		return err
	}
	if err := security.VerifyExecutorCommandProcess(session.pid, *session.anchor.payload.ResourceBinding.Config.EffectiveSecurity, session.anchor.payload.ExecutionProfile.Filters); err != nil {
		return err
	}
	snapshot.Filters, err = security.ReadExecutorCommandFilters(session.pid)
	if err != nil {
		return err
	}
	snapshot.Namespaces, snapshot.Cgroup, err = readCommandAnchorResourceSnapshot(session.pid, anchorDiagnosticNamespace, func(path string) ([]byte, error) { return anchorKernelFile(path, unix.PROC_SUPER_MAGIC, 4096) })
	if err != nil {
		return err
	}
	if err := verifyWorkloadExecDescriptors(os.DirFS(base + "/fd")); err != nil {
		return err
	}
	for index, want := range session.offer.Stdio {
		var actual unix.Stat_t
		if err := unix.Stat(fmt.Sprintf("%s/fd/%d", base, index), &actual); err != nil {
			return err
		}
		got := CommandAnchorDescriptor{Number: index, Device: uint64(actual.Dev), Inode: actual.Ino, Mode: actual.Mode, UID: actual.Uid, GID: actual.Gid}
		snapshot.Descriptors = append(snapshot.Descriptors, got)
		if !reflect.DeepEqual(got, want) || actual.Mode&unix.S_IFMT != unix.S_IFIFO {
			return errors.New("fixed C final stdio differs")
		}
	}
	raw, err = anchorKernelFile(base+"/stat", unix.PROC_SUPER_MAGIC, 8192)
	snapshot.Stat = string(raw)
	if err != nil {
		return err
	}
	after, err := anchorKernelFile(base+"/attr/current", unix.PROC_SUPER_MAGIC, 4096)
	if err != nil || string(after) != snapshot.Label {
		return errors.Join(errors.New("fixed C label drift"), err)
	}
	return session.verifyChild(true, true)
}

// verifyTerminal independently requires E's original zombie before a final
// consuming wait; a terminal frame or pidfd readiness alone is insufficient.
func (session *FixedCommandBirth) verifyTerminal() error {
	if err := session.checkLive(); err != nil {
		return err
	}
	pid, err := readFixedPIDFD(session.pidfd)
	if err != nil || pid != session.pid {
		return errors.Join(errors.New("terminal pidfd identity differs"), err)
	}
	raw, err := anchorKernelFile(fmt.Sprintf("/proc/%d/stat", session.pid), unix.PROC_SUPER_MAGIC, 8192)
	if err != nil {
		return err
	}
	return validateFixedCommandStat(raw, session.pid, session.anchor.command.Process.Pid, session.start, true)
}

// finishE observes/reaps only the fixed E whose sole child has completed this
// component protocol. This callback is not general domain retirement evidence.
func (session *FixedCommandBirth) finishE() error {
	for {
		if session.ctx.Err() != nil {
			return session.ctx.Err()
		}
		if time.Now().After(session.deadline) {
			return errors.New("fixed E exit timed out")
		}
		exit, terminal, err := session.anchor.ObserveExit(session.ctx)
		if err != nil {
			return err
		}
		if terminal {
			if exit.Code != 1 || exit.Status != 0 {
				return errors.New("fixed E did not exit successfully")
			}
			return session.anchor.ReapAfter(session.ctx, func(_ isolation.CommandAnchorIdentity, actual isolation.CommandAnchorExit) error {
				if actual != exit || !session.evidence.EReportedReap || !session.evidence.EReportedClose || !session.evidence.OriginalPIDFDClosed {
					return errors.New("fixed component ownership not complete")
				}
				return nil
			})
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}

// sameFixedProgram supplements the protected original inode with size and
// kernel change/modification times. It detects writes but grants no lease and
// cannot replace the explicit trusted-root no-concurrent-mutation assumption.
func sameFixedProgram(actual, expected unix.Stat_t) bool {
	return sameAnchorInode(actual, expected) && actual.Size == expected.Size && actual.Mtim == expected.Mtim && actual.Ctim == expected.Ctim
}

// verifyProgram brackets both the held object and current protected pathname;
// this is called before each action and does not reopen ownership by pathname.
func (session *FixedCommandBirth) verifyProgram() error {
	var held, current unix.Stat_t
	if session.program == nil {
		return errors.New("missing original fixed C executable")
	}
	if err := unix.Fstat(int(session.program.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Lstat(fixedCommandExecutable, &current); err != nil {
		return err
	}
	if !sameFixedProgram(held, session.programInfo) || !sameFixedProgram(current, session.programInfo) {
		return errors.New("fixed C executable original or content metadata changed")
	}
	return nil
}

// abortFixedCommandOriginal signals only after the copied pidfd has completed
// original PID/parent/session/start/namespace/executable binding. A wrong live
// pidfd offered in a reused slot must never become a cleanup kill target.
func abortFixedCommandOriginal(fd int, bound bool, signal func(int) error) error {
	if !bound || fd < 0 {
		return nil
	}
	err := signal(fd)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}
