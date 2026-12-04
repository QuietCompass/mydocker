//go:build linux && amd64

package security

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// ApplyExecutorCommand adds exactly C to an inherited E process on its locked
// leader thread. The trusted parent must already have proved the original E
// program and retain birth ownership; this local count check does not prove BPF
// provenance. It never changes credentials, limits, NNP or the inherited E.
// Any error, including a positive TSYNC return, requires controlled child exit.
func ApplyExecutorCommand(credentials Policy, filters ExecutorFilterPolicy) error {
	return applyExecutorCommand(credentials, filters, linuxSystemCalls{})
}

// applyExecutorCommand exposes the sole irreversible addition to pure tests;
// final label, filter bytes and inherited descriptors are verified by root.
func applyExecutorCommand(credentials Policy, filters ExecutorFilterPolicy, system systemCalls) error {
	if err := validateExecutorAnchorFilters(credentials, filters); err != nil {
		return err
	}
	pid, tid := system.IDs()
	if pid <= 1 || pid != tid {
		return errors.New("command addition requires its locked non-PID1 leader")
	}
	actual, err := readProcessStatus(system, pid)
	if err != nil {
		return err
	}
	if err := verifyIdentityStatus(actual, credentials); err != nil {
		return err
	}
	if actual.pid != pid || actual.tgid != pid || actual.seccomp != unix.SECCOMP_MODE_FILTER || actual.filters != 1 {
		return errors.New("command lacks exactly one inherited E filter")
	}
	for _, limit := range credentials.Rlimits {
		got, err := system.ReadLimit(0, limitResource(limit.Resource))
		if err != nil || got.Cur != limit.Soft || got.Max != limit.Hard {
			return errors.Join(errors.New("command inherited limit differs"), err)
		}
	}
	result, err := system.InstallFilter(filters.Command.Instructions, filters.Command.Flags)
	if err != nil || result != 0 {
		return fmt.Errorf("add fixed C with TSYNC (result %d): %w", result, observationError(err))
	}
	// C's on-exec LSM is not active yet. No post-exec self-proc read is required.
	return verifyAppliedStorageFilterCount(pid, credentials, 2, system)
}

// VerifyExecutorCommandProcess checks exactly inherited E then added C in
// kernel oldest-first order at an owned final exec stop. The root tracer must
// separately bind original pidfd, actual E parent, namespace/cgroup, label and
// three stdio originals. A count, wire digest or bare PID cannot grant admission.
func VerifyExecutorCommandProcess(pid int, credentials Policy, filters ExecutorFilterPolicy) error {
	return verifyExecutorCommandProcess(pid, credentials, filters, linuxSystemCalls{})
}

// verifyExecutorCommandProcess shares the established exact byte/status/limit
// reader without changing the old restricted-v1 or single-E verifier.
func verifyExecutorCommandProcess(pid int, credentials Policy, filters ExecutorFilterPolicy, system systemCalls) error {
	if err := validateExecutorAnchorFilters(credentials, filters); err != nil {
		return err
	}
	return verifyProcessFilters(pid, credentials, []SeccompPolicy{filters.Executor, filters.Command}, system)
}

// ReadExecutorCommandFilters records both actual oldest-first kernel programs
// independently of admission. Partial failures are returned, never replaced by
// planned instructions; only the exclusive stopped-child tracer may call it.
func ReadExecutorCommandFilters(pid int) ([]ExecutorFilterDiagnostic, error) {
	var result []ExecutorFilterDiagnostic
	system := linuxSystemCalls{}
	if pid <= 1 {
		return nil, errors.New("command filter diagnostic requires original non-PID1 tracee")
	}
	for index := 0; index < 2; index++ {
		row := ExecutorFilterDiagnostic{Source: fmt.Sprintf("PTRACE_SECCOMP_GET_FILTER actual index %d", index)}
		instructions, err := system.ReadFilter(pid, uintptr(index))
		if err != nil {
			row.Error = err.Error()
			return append(result, row), err
		}
		row.Instructions = append([]Instruction(nil), instructions...)
		row.SHA256 = instructionDigest(instructions)
		result = append(result, row)
	}
	_, err := system.ReadFilter(pid, 2)
	result[1].NextIndexAbsent = errors.Is(err, unix.ENOENT)
	if !result[1].NextIndexAbsent {
		return result, errors.Join(errors.New("command filter index 2 is not absent"), err)
	}
	return result, nil
}
