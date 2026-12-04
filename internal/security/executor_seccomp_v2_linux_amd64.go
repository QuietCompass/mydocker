//go:build linux && amd64

package security

import "golang.org/x/sys/unix"

// executorCommandSeccompV2 prefixes the unchanged v1 command program with fixed
// reference-transfer and group-membership restrictions. It only compiles BPF;
// trusted bootstrap, LSM, anchor ownership and last-reference release remain external.
func executorCommandSeccompV2(command SeccompPolicy) (SeccompPolicy, error) {
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	program := []Instruction{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.AUDIT_ARCH_X86_64, Jt: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x40000000, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
	}
	for _, number := range []uint32{
		unix.SYS_SENDMSG, unix.SYS_RECVMSG, unix.SYS_SENDMMSG, unix.SYS_RECVMMSG,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_IO_SETUP, unix.SYS_IO_DESTROY, unix.SYS_IO_SUBMIT, unix.SYS_IO_CANCEL,
		unix.SYS_IO_GETEVENTS, unix.SYS_IO_PGETEVENTS,
		unix.SYS_SENDFILE, unix.SYS_SPLICE, unix.SYS_TEE, unix.SYS_VMSPLICE,
		unix.SYS_SETSID, unix.SYS_SETPGID,
	} {
		program = appendSyscallBranch(program, number, []Instruction{{Code: unix.BPF_RET | unix.BPF_K, K: deny}})
	}
	// A fresh external AF_UNIX endpoint cannot be created. AF_INET/AF_INET6 retain
	// v1 socket semantics; actual endpoint policy still belongs to the network/LSM boundary.
	socket := executorRequireScalar(0, 0, true, deny)
	socket = append(socket, allowedArgument(0, []uint32{unix.AF_INET, unix.AF_INET6}, deny)...)
	program = appendSyscallBranch(program, unix.SYS_SOCKET, socket)
	// Only connected stream pairs are admitted, with exactly the four explicit
	// CLOEXEC/NONBLOCK combinations. Neither a protocol nor scalar high word is inferred.
	pair := executorRequireScalar(0, unix.AF_UNIX, false, deny)
	pair = append(pair, executorRequireScalar(1, 0, true, deny)...)
	pair = append(pair, executorRequireScalar(2, 0, false, deny)...)
	pair = append(pair, allowedArgument(1, []uint32{unix.SOCK_STREAM,
		unix.SOCK_STREAM | unix.SOCK_CLOEXEC, unix.SOCK_STREAM | unix.SOCK_NONBLOCK,
		unix.SOCK_STREAM | unix.SOCK_CLOEXEC | unix.SOCK_NONBLOCK}, deny)...)
	program = appendSyscallBranch(program, unix.SYS_SOCKETPAIR, pair)
	// sendto also exposes MSG_ZEROCOPY, even though all msg/mmsg entry points are
	// denied. Reject its flag without inspecting the caller's user buffer.
	sendto := executorRequireScalar(3, 0, true, deny)
	sendto = append(sendto, Instruction{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 40},
		Instruction{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: unix.MSG_ZEROCOPY, Jf: 1},
		Instruction{Code: unix.BPF_RET | unix.BPF_K, K: deny}, Instruction{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	program = appendSyscallBranch(program, unix.SYS_SENDTO, sendto)
	// The kernel reads an integer through optval for SO_ZEROCOPY. Classic BPF
	// cannot prove that pointed-to value disables it, so the complete option is denied.
	option := executorRequireScalar(1, 0, true, deny)
	option = append(option, executorRequireScalar(2, 0, true, deny)...)
	option = append(option, Instruction{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 24},
		Instruction{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SOL_SOCKET, Jf: 3},
		Instruction{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 32},
		Instruction{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SO_ZEROCOPY, Jf: 1},
		Instruction{Code: unix.BPF_RET | unix.BPF_K, K: deny}, Instruction{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	program = appendSyscallBranch(program, unix.SYS_SETSOCKOPT, option)
	program = append(program, command.Instructions...)
	return SeccompPolicy{AuditArchitecture: unix.AUDIT_ARCH_X86_64, Flags: unix.SECCOMP_FILTER_FLAG_TSYNC,
		DefaultAction: deny, Instructions: program, SHA256: instructionDigest(program)}, nil
}
