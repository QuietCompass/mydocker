//go:build linux && amd64

package shim

import (
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
)

// sampleExternalOOM reads only fixed files beneath the clone-time original,
// while bracketing the reads with PID1's membership and retained directory.
// Failure to collect optional attribution never changes normal E admission.
func (birth *CommandAnchorBirth) sampleExternalOOM() (ExternalOOMSample, error) {
	var sample ExternalOOMSample
	if birth == nil || os.Getpid() != 1 || birth.externalExecutor == nil {
		return sample, errors.New("external OOM requires original PID1")
	}
	membership := birth.payload.ResourceBinding.Cgroup
	group := birth.externalExecutor.cgroup
	verify := func() error {
		current, err := readAnchorThreadCgroup()
		if err != nil || current != membership {
			return errors.New("external OOM membership changed")
		}
		_, err = group.verify(current)
		return err
	}
	if err := verify(); err != nil {
		return sample, err
	}
	ops := systemExecutorTreeGroup{}
	fd := int(group.File.Fd())
	limit, err := ops.read(fd, "memory.max")
	if err != nil || string(limit) == "max\n" {
		return sample, errors.New("no finite original memory limit")
	}
	members, err := ops.read(fd, "cgroup.procs")
	if err != nil {
		return sample, err
	}
	local, err := ops.read(fd, "memory.events.local")
	if err != nil {
		return sample, err
	}
	boot, err := anchorKernelFile("/proc/sys/kernel/random/boot_id", unix.PROC_SUPER_MAGIC, 128)
	if err != nil || !executorTreeBootID.Match(boot) {
		return sample, errors.New("original boot unavailable")
	}
	if err := verify(); err != nil {
		return sample, err
	}
	id := group.Identity
	sample = ExternalOOMSample{Group: ExternalOOMGroup{BootID: strings.TrimSuffix(string(boot), "\n"), Device: id.Device, Inode: id.Inode, MountID: id.MountID, UniqueMountID: id.UniqueMountID}, MemoryMax: string(limit), Members: string(members), Events: string(local)}
	return sample, nil
}

// closedExternalOOM accepts only the actual child of this recovered live
// session. A separate SIGKILL wait and positive local OOM delta are necessary.
// Both samples remain diagnostic after the immutable terminal is reopened.
func (child *externalExecutorChild) closedExternalOOM(protocolErr error) *ExternalOOMEvidence {
	s, c := child.session, child.controller
	s.mu.Lock()
	defer s.mu.Unlock()
	if c == nil || c != s.external || c.session != s || !c.oomEOF || protocolErr != io.EOF || c.current != nil || !c.applicationReady || c.next != 3 || c.finishing ||
		c.oomBefore == nil || child.oomAfter == nil || child.signalAttempted.Load() || s.wallTime != nil || s.startClosure != nil || len(c.commands) != 0 || len(s.commands) != 0 || s.termination == nil || !s.externalKernelClosed() {
		return nil
	}
	end := s.termination.evidence
	birth := s.anchor.Evidence()
	if !birth.FinalExecObserved || !birth.FinalReadbackPassed || !birth.Adopted || !birth.Ready || !birth.Reaped || !birth.Closed || birth.Identity == nil || birth.Failure != "" ||
		!end.Attempted || !end.AdmissionClosedByTerminal || len(end.ControlPrefix) != 0 || end.Failure != "" || end.ProtocolFailure != io.EOF.Error() || end.ExecutorTerminal != s.evidence.Exit ||
		s.anchor.externalExecutor == nil || s.anchor.externalExecutor.config.Executor == nil || end.ExecutorTerminal.UID != s.anchor.externalExecutor.config.Executor.UID {
		return nil
	}
	p := ExternalOOMEvidence{Identity: *birth.Identity, Wait: end.ExecutorTerminal, Before: *c.oomBefore, After: *child.oomAfter,
		ChildrenReaped: end.NoChildren, OriginalsClosed: end.KernelClosed, ControlEOF: end.ControlEOF, DiagnosticEOF: end.DiagnosticEOF, OutputGap: end.OutputGap}
	exit := ChildExitEvidence{Identity: child.identity, OOM: domain.EvidenceUnknown}
	setExternalChildExit(&exit, p.Wait)
	if p.validate(exit) != nil {
		return nil
	}
	return &p
}

// recordExternalOOM projects only a complete proof onto the sole waiter's
// child result. The engine retains independent responsibility for attribution.
func (child *externalExecutorChild) recordExternalOOM(protocolErr error, exit *ChildExitEvidence) bool {
	proof := child.closedExternalOOM(protocolErr)
	if proof == nil {
		return false
	}
	setExternalChildExit(exit, proof.Wait)
	exit.ExternalOOM = proof
	child.outputGap = externalOOMOutputGap
	return true
}
