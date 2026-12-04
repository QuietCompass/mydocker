//go:build linux && amd64

package security

import "golang.org/x/sys/unix"

// executorSeccompFilters adds narrowly checked trusted-controller operations to a separate E program.
// The C supplement is the unchanged restricted-v1 filter, so inherited E control permissions cannot survive C installation.
func executorSeccompFilters() (SeccompPolicy, SeccompPolicy, error) {
	command, err := restrictedSeccomp()
	if err != nil {
		return SeccompPolicy{}, SeccompPolicy{}, err
	}
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	program := []Instruction{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.AUDIT_ARCH_X86_64, Jt: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x40000000, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
	}
	// pidfd_send_signal accepts a nonnegative descriptor, four explicit signals,
	// null siginfo and flags=0; this does not itself prove the FD's owner.
	pidfd := executorRequireScalar(0, 0, true, deny)
	pidfd = append(pidfd, Instruction{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},
		Instruction{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x80000000, Jf: 1}, Instruction{Code: unix.BPF_RET | unix.BPF_K, K: deny})
	pidfd = append(pidfd, executorRequireScalar(2, 0, false, deny)...)
	pidfd = append(pidfd, executorRequireScalar(3, 0, false, deny)...)
	pidfd = append(pidfd, allowedArgument(1, []uint32{uint32(unix.SIGHUP), uint32(unix.SIGINT), uint32(unix.SIGKILL), uint32(unix.SIGTERM)}, deny)...)
	program = appendSyscallBranch(program, unix.SYS_PIDFD_SEND_SIGNAL, pidfd)
	// Only TSYNC filter addition is permitted. NOTIF/TSYNC_ESRCH/logging flags,
	// filter introspection and mode changes are not advertised E capabilities.
	seccomp := executorRequireScalar(0, unix.SECCOMP_SET_MODE_FILTER, false, deny)
	seccomp = append(seccomp, executorRequireScalar(1, unix.SECCOMP_FILTER_FLAG_TSYNC, false, deny)...)
	seccomp = append(seccomp, Instruction{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 32},
		Instruction{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jf: 3},
		Instruction{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 36},
		Instruction{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jf: 1},
		Instruction{Code: unix.BPF_RET | unix.BPF_K, K: deny}, Instruction{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	program = appendSyscallBranch(program, unix.SYS_SECCOMP, seccomp)
	// SET_CHILD_SUBREAPER can only enable ownership in a trusted guard. Other
	// prctl operations retain restricted-v1's exact permission set.
	subreaper := executorRequireScalar(0, unix.PR_SET_CHILD_SUBREAPER, false, deny)
	subreaper = append(subreaper, executorRequireScalar(1, 1, false, deny)...)
	for _, index := range []uint32{2, 3, 4} {
		subreaper = append(subreaper, executorRequireScalar(index, 0, false, deny)...)
	}
	subreaper = append(subreaper, Instruction{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	// The option selector checks both halves before a terminal special branch;
	// unmatched prctl calls fall through to the original fixed filter.
	prctl := []Instruction{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 20},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jt: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: deny},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.PR_SET_CHILD_SUBREAPER, Jf: uint8(len(subreaper))},
	}
	prctl = append(prctl, subreaper...)
	prctl = append(prctl, allowedArgument(0, []uint32{unix.PR_GET_NAME, unix.PR_SET_NAME, unix.PR_GET_DUMPABLE, unix.PR_GET_NO_NEW_PRIVS, unix.PR_GET_SECCOMP}, deny)...)
	program = appendSyscallBranch(program, unix.SYS_PRCTL, prctl)
	program = append(program, command.Instructions...)
	executor := SeccompPolicy{AuditArchitecture: unix.AUDIT_ARCH_X86_64, Flags: unix.SECCOMP_FILTER_FLAG_TSYNC, DefaultAction: deny, Instructions: program, SHA256: instructionDigest(program)}
	return executor, command, nil
}

// executorRequireScalar emits a nonterminal exact unsigned argument check; upperOnly is used for bounded descriptor low words.
func executorRequireScalar(index, value uint32, upperOnly bool, deny uint32) []Instruction {
	program := []Instruction{{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 20 + index*8},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jt: 1}, {Code: unix.BPF_RET | unix.BPF_K, K: deny}}
	if !upperOnly {
		program = append(program, Instruction{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16 + index*8},
			Instruction{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: value, Jt: 1}, Instruction{Code: unix.BPF_RET | unix.BPF_K, K: deny})
	}
	return program
}
