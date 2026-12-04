//go:build linux && amd64

package security

import (
	"errors"
	"golang.org/x/sys/unix"
)

// ExecutorFilterDiagnostic records actual bounded ptrace readback, never a
// planned filter. This diagnostic is not an admission result or process handle.
type ExecutorFilterDiagnostic struct {
	Source          string        `json:"source"`
	Instructions    []Instruction `json:"instructions,omitempty"`
	SHA256          string        `json:"sha256,omitempty"`
	NextIndexAbsent bool          `json:"next_index_absent"`
	Error           string        `json:"error,omitempty"`
}

// ReadExecutorFilterDiagnostic observes a caller-owned stopped original child.
// It neither changes its policy nor replaces VerifyExecutorAnchorProcess; only
// the exclusive tracer may call it before detach. Partial facts survive errors.
func ReadExecutorFilterDiagnostic(pid int) ExecutorFilterDiagnostic {
	return readExecutorFilterDiagnostic(pid, linuxSystemCalls{})
}

// readExecutorFilterDiagnostic keeps syscall injection available for pure tests
// and never substitutes expected bytes when kernel inspection fails.
func readExecutorFilterDiagnostic(pid int, system systemCalls) ExecutorFilterDiagnostic {
	result := ExecutorFilterDiagnostic{Source: "PTRACE_SECCOMP_GET_FILTER indices 0 and 1 at owned final exec stop"}
	if pid <= 1 {
		result.Error = "diagnostic requires non-PID1 original tracee"
		return result
	}
	actual, err := system.ReadFilter(pid, 0)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Instructions = append([]Instruction(nil), actual...)
	result.SHA256 = instructionDigest(actual)
	_, err = system.ReadFilter(pid, 1)
	result.NextIndexAbsent = errors.Is(err, unix.ENOENT)
	if !result.NextIndexAbsent {
		if err == nil {
			err = errors.New("additional filter present")
		}
		result.Error = err.Error()
	}
	return result
}

// VerifyExecutorAnchorSupervisor checks existing PID1 tracer credentials before
// any fork. It proves required current capabilities and no inherited NNP/seccomp;
// kernel filter-dump support is still checked against the actual gated child.
func VerifyExecutorAnchorSupervisor() error {
	return verifyExecutorAnchorSupervisor(linuxSystemCalls{})
}

// verifyExecutorAnchorSupervisor validates the actual fork thread, keeping its
// credentials separate from the process leader's potentially different status.
func verifyExecutorAnchorSupervisor(system systemCalls) error {
	pid, tid := system.IDs()
	actual, err := readProcessStatus(system, tid)
	if err != nil {
		return err
	}
	if pid != 1 || actual.pid != tid || actual.tgid != 1 || actual.uids != [4]uint32{} || actual.gids != [4]uint32{} || actual.nnp != 0 || actual.seccomp != 0 || actual.filters != 0 {
		return errors.New("anchor supervisor must be unrestricted root Attempt PID1")
	}
	if actual.capabilities.Effective&((uint64(1)<<unix.CAP_DAC_READ_SEARCH)|(uint64(1)<<unix.CAP_DAC_OVERRIDE)) == 0 {
		return errors.New("anchor supervisor cannot read the reduced-identity procfs descriptors")
	}
	for _, capability := range []uint{unix.CAP_SETUID, unix.CAP_SETGID, unix.CAP_SETPCAP, unix.CAP_SYS_PTRACE, unix.CAP_SYS_ADMIN, unix.CAP_SYS_RESOURCE, unix.CAP_MAC_ADMIN} {
		if actual.capabilities.Effective&(uint64(1)<<capability) == 0 {
			return errors.New("anchor supervisor lacks required current capability")
		}
	}
	return nil
}

// ApplyExecutorAnchor applies the fixed non-root credential/limit contract and
// exactly E from executor-ec-v2 in a trusted locked bootstrap. The Policy is a
// credential source, not authorization to replace a restricted workload's filter.
// Only an explicit internal anchor birth may call this; every error is fatal to
// that child. It neither establishes an AppArmor label nor permits command exec.
func ApplyExecutorAnchor(credentials Policy, filters ExecutorFilterPolicy) error {
	return applyExecutorAnchor(credentials, filters, linuxSystemCalls{})
}

// applyExecutorAnchor validates both independently bound sources before the
// shared credential sequence and requires an actual single installed E filter.
func applyExecutorAnchor(credentials Policy, filters ExecutorFilterPolicy, system systemCalls) error {
	if err := validateExecutorAnchorFilters(credentials, filters); err != nil {
		return err
	}
	if err := applyPolicyFinalFilter(credentials, system, nil, filters.Executor); err != nil {
		return err
	}
	pid, _ := system.IDs()
	return verifyAppliedStorageFilterCount(pid, credentials, 1, system)
}

// VerifyExecutorAnchorProcess compares actual IDs/caps/NNP/limits and the full E
// program at an owned single-threaded final exec-stop. The caller must separately
// prove its clone-time pidfd, original namespaces/cgroup/executable, AppArmor label,
// and descriptor inventory; this function never releases the stopped process.
func VerifyExecutorAnchorProcess(pid int, credentials Policy, filters ExecutorFilterPolicy) error {
	return verifyExecutorAnchorProcess(pid, credentials, filters, linuxSystemCalls{})
}

// verifyExecutorAnchorProcess preserves the original kernel readback machinery
// while refusing legacy E/C families and all caller-modified filter programs.
func verifyExecutorAnchorProcess(pid int, credentials Policy, filters ExecutorFilterPolicy, system systemCalls) error {
	if err := validateExecutorAnchorFilters(credentials, filters); err != nil {
		return err
	}
	return verifyProcessFilters(pid, credentials, []SeccompPolicy{filters.Executor}, system)
}

// validateExecutorAnchorFilters separates fixed E intent from credential reuse;
// neither a valid restricted-v1 value alone nor a v1 E policy admits this entry.
func validateExecutorAnchorFilters(credentials Policy, filters ExecutorFilterPolicy) error {
	if err := credentials.ValidateFor(credentials.spec()); err != nil {
		return err
	}
	if filters.Profile != ExecutorECV2 {
		return errors.New("trusted anchor requires explicit executor-ec-v2 execution intent")
	}
	return filters.Validate()
}
