//go:build linux && amd64

package security

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// ApplyExecutorStorageAnchor installs the existing fixed storage guard followed
// by unchanged E. Only the real v8 external bootstrap calls this irreversible
// path; the old private E roles retain their original one-filter contract.
func ApplyExecutorStorageAnchor(credentials Policy, filters ExecutorFilterPolicy) error {
	return applyExecutorStorageAnchor(credentials, filters, linuxSystemCalls{})
}

// applyExecutorStorageAnchor shares credential/limit mutation and validates
// all immutable policies before installing guard index0 then E index1.
func applyExecutorStorageAnchor(credentials Policy, filters ExecutorFilterPolicy, system systemCalls) error {
	if err := validateExecutorAnchorFilters(credentials, filters); err != nil {
		return err
	}
	guard, err := ResolveStorageGuard(StorageGuardDenyProjectMutationV1)
	if err != nil {
		return err
	}
	if err := applyPolicyFinalFilter(credentials, system, &guard, filters.Executor); err != nil {
		return err
	}
	pid, _ := system.IDs()
	return verifyAppliedStorageFilterCount(pid, credentials, 2, system)
}

// ApplyExecutorStorageCommand adds C once to already inherited storage+E. It
// never reinstalls E/guard or changes credentials, limits or process groups.
func ApplyExecutorStorageCommand(credentials Policy, filters ExecutorFilterPolicy) error {
	return applyExecutorStorageCommand(credentials, filters, linuxSystemCalls{})
}

// applyExecutorStorageCommand requires the parent's separately proved inherited
// two-filter state and rejects every positive TSYNC result as a fatal failure.
func applyExecutorStorageCommand(credentials Policy, filters ExecutorFilterPolicy, system systemCalls) error {
	if err := validateExecutorAnchorFilters(credentials, filters); err != nil {
		return err
	}
	pid, tid := system.IDs()
	if pid <= 1 || pid != tid {
		return errors.New("storage command addition requires its locked non-PID1 leader")
	}
	if err := verifyAppliedStorageFilterCount(pid, credentials, 2, system); err != nil {
		return err
	}
	for _, limit := range credentials.Rlimits {
		got, err := system.ReadLimit(0, limitResource(limit.Resource))
		if err != nil || got.Cur != limit.Soft || got.Max != limit.Hard {
			return errors.Join(errors.New("storage command inherited limit differs"), err)
		}
	}
	result, err := system.InstallFilter(filters.Command.Instructions, filters.Command.Flags)
	if err != nil || result != 0 {
		return fmt.Errorf("add storage command C with TSYNC (result %d): %w", result, observationError(err))
	}
	return verifyAppliedStorageFilterCount(pid, credentials, 3, system)
}

// VerifyExecutorStorageProcess checks actual complete oldest-first guard/E/C
// bytes at root's owned exec stop. The caller still binds namespace, cgroup,
// label, executable and descriptor originals before releasing that tracee.
func VerifyExecutorStorageProcess(pid int, credentials Policy, filters ExecutorFilterPolicy, role string) error {
	return verifyExecutorStorageProcess(pid, credentials, filters, role, linuxSystemCalls{})
}

// verifyExecutorStorageProcess rejects unsupported roles and altered policies
// before reading the stopped child, preserving old E/C readback contracts.
func verifyExecutorStorageProcess(pid int, credentials Policy, filters ExecutorFilterPolicy, role string, system systemCalls) error {
	if err := validateExecutorAnchorFilters(credentials, filters); err != nil {
		return err
	}
	guard, err := ResolveStorageGuard(StorageGuardDenyProjectMutationV1)
	if err != nil {
		return err
	}
	stack, err := filters.InstallationStack(role, &guard)
	if err != nil {
		return err
	}
	return verifyProcessFilters(pid, credentials, stack, system)
}

// ReadExecutorStorageFilters keeps actual ordered programs and the next-index
// absence result as diagnostics. It never substitutes compiler bytes on errors.
func ReadExecutorStorageFilters(pid int, role string) ([]ExecutorFilterDiagnostic, error) {
	return readExecutorStorageFilters(pid, role, linuxSystemCalls{})
}

// readExecutorStorageFilters exposes bounded independent readback to pure
// negative tests without executing ptrace on any development-host process.
func readExecutorStorageFilters(pid int, role string, system systemCalls) ([]ExecutorFilterDiagnostic, error) {
	count := 2
	if role == "command" {
		count = 3
	} else if role != "executor" {
		return nil, errors.New("unknown storage Executor diagnostic role")
	}
	if pid <= 1 {
		return nil, errors.New("storage Executor filter readback requires original tracee")
	}
	var result []ExecutorFilterDiagnostic
	for index := 0; index < count; index++ {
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
	_, err := system.ReadFilter(pid, uintptr(count))
	result[count-1].NextIndexAbsent = errors.Is(err, unix.ENOENT)
	if !result[count-1].NextIndexAbsent {
		return result, errors.Join(errors.New("storage Executor filter stack has an extra or unknown index"), err)
	}
	return result, nil
}
