//go:build linux && amd64

package security

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// storageGuardSeccomp denies both SETFLAGS widths and the fixed 28-byte
// FSSETXATTR ABI from Linux include/uapi/linux/fs.h. ioctl takes an unsigned int
// command, so matching its low word also blocks nonzero high-word aliases.
// Unsupported and x32 ABIs die before argument inspection. Other native calls
// remain allowed so trusted bootstrap can install restricted-v1 afterwards.
func storageGuardSeccomp() (SeccompPolicy, error) {
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	program := []Instruction{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.AUDIT_ARCH_X86_64, Jt: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x40000000, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
	}
	program = appendSyscallBranch(program, unix.SYS_IOCTL, []Instruction{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 24},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0x401c5820, Jf: 1}, // FS_IOC_FSSETXATTR, including compat.
		{Code: unix.BPF_RET | unix.BPF_K, K: deny},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0x40086602, Jf: 1}, // FS_IOC_SETFLAGS, sizeof(long) == 8.
		{Code: unix.BPF_RET | unix.BPF_K, K: deny},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0x40046602, Jf: 1}, // FS_IOC32_SETFLAGS, sizeof(int) == 4.
		{Code: unix.BPF_RET | unix.BPF_K, K: deny},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	})
	program = append(program, Instruction{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	return SeccompPolicy{AuditArchitecture: unix.AUDIT_ARCH_X86_64, Flags: unix.SECCOMP_FILTER_FLAG_TSYNC,
		DefaultAction: unix.SECCOMP_RET_ALLOW, Instructions: program, SHA256: instructionDigest(program)}, nil
}

// ApplyWithStorageGuard irreversibly applies restricted-v1 identity and limits,
// then the additional guard followed by the unchanged restricted-v1 filter.
// Only the trusted, locked non-PID-1 bootstrap leader may call it before exec.
// Every error requires immediate bootstrap exit, including failure between the
// two installs; callers must neither retry nor release a partially guarded child.
func ApplyWithStorageGuard(policy Policy, guard StorageGuardPolicy) error {
	return applyPolicyWithStorageGuard(policy, guard, linuxSystemCalls{})
}

// applyPolicyWithStorageGuard shares original bootstrap actions through the
// injected syscall seam, with mandatory fixed-guard validation before mutations.
func applyPolicyWithStorageGuard(policy Policy, guard StorageGuardPolicy, system systemCalls) error {
	if err := guard.Validate(); err != nil {
		return err
	}
	return applyPolicyFilters(policy, system, &guard)
}

// verifyAppliedStorageFilterCount checks actual identity, mode and exact filter
// count after each guarded installation; it is not a substitute for exec-stop
// bytecode verification by the independent tracer.
func verifyAppliedStorageFilterCount(pid int, policy Policy, count uint64, system systemCalls) error {
	actual, err := readProcessStatus(system, pid)
	if err != nil {
		return fmt.Errorf("read back storage seccomp installation: %w", err)
	}
	if err := verifyIdentityStatus(actual, policy); err != nil {
		return err
	}
	if actual.pid != pid || actual.tgid != pid || actual.seccomp != unix.SECCOMP_MODE_FILTER || actual.filters != count {
		return fmt.Errorf("bootstrap must have exactly %d storage execution filters", count)
	}
	return nil
}

// VerifyProcessWithStorageGuard requires the same owned pidfd and final exec-stop
// as VerifyProcess, and proves both exact programs plus absence of a third one.
// Linux PTRACE_SECCOMP_GET_FILTER indexes oldest first: guard at 0, restricted-v1
// at 1. The tracer still needs CAP_SYS_ADMIN, no seccomp and kernel dump support.
func VerifyProcessWithStorageGuard(pid int, policy Policy, guard StorageGuardPolicy) error {
	return verifyProcessWithStorageGuard(pid, policy, guard, linuxSystemCalls{})
}

// verifyProcessWithStorageGuard rejects an altered guard before observing the
// tracee and preserves all original identity, limit and stable-stop checks.
func verifyProcessWithStorageGuard(pid int, policy Policy, guard StorageGuardPolicy, system systemCalls) error {
	if err := guard.Validate(); err != nil {
		return err
	}
	return verifyProcessFilters(pid, policy, []SeccompPolicy{guard.Seccomp, policy.Seccomp}, system)
}
