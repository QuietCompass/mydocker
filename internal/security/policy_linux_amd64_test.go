//go:build linux && amd64

package security

import (
	"encoding/binary"
	"encoding/json"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
)

// restrictedPolicyFixture resolves the real fixed policy without applying it.
func restrictedPolicyFixture(t *testing.T) Policy {
	t.Helper()
	policy, err := Resolve(domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1001})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// TestPolicyBindsEveryEffectiveValue verifies round trips, explicit empty groups,
// stable digesting and complete fixed-field comparison instead of digest trust.
func TestPolicyBindsEveryEffectiveValue(t *testing.T) {
	policy := restrictedPolicyFixture(t)
	digest, err := policy.EvidenceDigest()
	if err != nil || len(digest) != 64 {
		t.Fatalf("EvidenceDigest = %q, %v", digest, err)
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Policy
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.ValidateFor(policy.spec()); err != nil {
		t.Fatal(err)
	}
	if copied, _ := decoded.EvidenceDigest(); copied != digest {
		t.Fatal("policy digest changed across JSON round trip")
	}
	mutations := map[string]func(*Policy){
		"schema":                       func(p *Policy) { p.SchemaVersion++ },
		"profile":                      func(p *Policy) { p.Profile = "unconfined" },
		"architecture":                 func(p *Policy) { p.Architecture = "386" },
		"os":                           func(p *Policy) { p.OS = "other" },
		"uid":                          func(p *Policy) { p.UID++ },
		"gid":                          func(p *Policy) { p.GID++ },
		"groups missing":               func(p *Policy) { p.SupplementaryGroups = nil },
		"group retained":               func(p *Policy) { p.SupplementaryGroups = []uint32{1000} },
		"inheritable":                  func(p *Policy) { p.Capabilities.Inheritable = 1 },
		"permitted":                    func(p *Policy) { p.Capabilities.Permitted = 1 },
		"effective":                    func(p *Policy) { p.Capabilities.Effective = 1 },
		"bounding":                     func(p *Policy) { p.Capabilities.Bounding = 1 },
		"ambient":                      func(p *Policy) { p.Capabilities.Ambient = 1 },
		"nnp":                          func(p *Policy) { p.NoNewPrivileges = false },
		"soft limit":                   func(p *Policy) { p.Rlimits[0].Soft++ },
		"hard limit":                   func(p *Policy) { p.Rlimits[0].Hard++ },
		"limit missing":                func(p *Policy) { p.Rlimits = p.Rlimits[:2] },
		"audit architecture":           func(p *Policy) { p.Seccomp.AuditArchitecture = unix.AUDIT_ARCH_I386 },
		"tsync disabled":               func(p *Policy) { p.Seccomp.Flags = 0 },
		"default allow":                func(p *Policy) { p.Seccomp.DefaultAction = unix.SECCOMP_RET_ALLOW },
		"instructions with old digest": func(p *Policy) { p.Seccomp.Instructions[0].K++ },
		"instructions with forged digest": func(p *Policy) {
			p.Seccomp.Instructions[0].K++
			p.Seccomp.SHA256 = instructionDigest(p.Seccomp.Instructions)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := policy.Clone()
			mutate(&changed)
			if err := changed.ValidateFor(policy.spec()); err == nil {
				t.Fatal("modified effective policy was accepted")
			}
		})
	}
	clone := policy.Clone()
	clone.Seccomp.Instructions[0].K++
	clone.Rlimits[0].Hard++
	if reflect.DeepEqual(clone.Seccomp, policy.Seccomp) || policy.Rlimits[0].Hard != 1024 || policy.SupplementaryGroups == nil {
		t.Fatal("Clone did not preserve and isolate policy values")
	}
}

// TestResolveRejectsImplicitOrReservedIdentity keeps legacy nil handling outside
// the policy package and rejects selectors that Linux identity calls cannot apply.
func TestResolveRejectsImplicitOrReservedIdentity(t *testing.T) {
	for _, spec := range []domain.ExecutionSecuritySpec{
		{}, {Profile: "restricted-v2", UID: 1000, GID: 1000},
		{Profile: "restricted-v1", UID: 0, GID: 1000},
		{Profile: "restricted-v1", UID: 1000, GID: 0},
		{Profile: "restricted-v1", UID: ^uint32(0), GID: 1000},
		{Profile: "restricted-v1", UID: 1000, GID: ^uint32(0)},
	} {
		if _, err := Resolve(spec); err == nil {
			t.Fatalf("Resolve accepted invalid identity: %#v", spec)
		}
	}
}

// TestSeccompRejectsAlternateABIAndPrivilegedOperations interprets actual BPF
// against independent syscall inputs without loading any filter into the host.
func TestSeccompRejectsAlternateABIAndPrivilegedOperations(t *testing.T) {
	policy := restrictedPolicyFixture(t)
	for _, architecture := range []uint32{0, unix.AUDIT_ARCH_I386, unix.AUDIT_ARCH_AARCH64} {
		if got := interpretSeccomp(t, policy, architecture, unix.SYS_READ, [6]uint64{}); got != unix.SECCOMP_RET_KILL_PROCESS {
			t.Fatalf("architecture %#x returned %#x", architecture, got)
		}
	}
	if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, 0x40000000|unix.SYS_READ, [6]uint64{}); got != unix.SECCOMP_RET_KILL_PROCESS {
		t.Fatalf("x32 syscall returned %#x", got)
	}
	for _, number := range []uint32{unix.SYS_PTRACE, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN,
		unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD,
		unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_SETNS, unix.SYS_UNSHARE,
		unix.SYS_REBOOT, unix.SYS_KEXEC_LOAD, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
		unix.SYS_USERFAULTFD, unix.SYS_IO_URING_SETUP, unix.SYS_SECCOMP, unix.SYS_SETUID,
		unix.SYS_SETRESUID, unix.SYS_SETGID, unix.SYS_SETGROUPS, unix.SYS_CAPSET, unix.SYS_SETRLIMIT, 9999} {
		if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, number, [6]uint64{}); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
			t.Fatalf("forbidden syscall %d returned %#x", number, got)
		}
	}
	if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, unix.SYS_CLONE3, [6]uint64{}); got != unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS) {
		t.Fatalf("clone3 returned %#x; want ENOSYS for safe libc fallback", got)
	}
	for _, number := range []uint32{unix.SYS_READ, unix.SYS_WRITE, unix.SYS_FUTEX, unix.SYS_EXECVE,
		unix.SYS_EXECVEAT, unix.SYS_OPENAT, unix.SYS_NEWFSTATAT, unix.SYS_FORK, unix.SYS_VFORK, unix.SYS_WAIT4,
		unix.SYS_GETRANDOM, unix.SYS_GETDENTS64, unix.SYS_EXIT_GROUP} {
		if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, number, [6]uint64{}); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("ordinary syscall %d returned %#x", number, got)
		}
	}
}

// TestSeccompChecksScalarArguments prevents namespace/raw-socket/filter/rlimit
// bypasses through both low and high words while permitting normal thread creation.
func TestSeccompChecksScalarArguments(t *testing.T) {
	policy := restrictedPolicyFixture(t)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	for _, flags := range []uint64{unix.CLONE_NEWNS, unix.CLONE_NEWUSER, unix.CLONE_NEWNET,
		unix.CLONE_NEWIPC, unix.CLONE_NEWUTS, unix.CLONE_NEWCGROUP, unix.CLONE_NEWPID,
		unix.CLONE_PARENT, unix.CLONE_UNTRACED, unix.CLONE_PTRACE, 1 << 32, 1 << 63} {
		if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, unix.SYS_CLONE, [6]uint64{flags}); got != deny {
			t.Fatalf("unsafe clone flags %#x returned %#x", flags, got)
		}
	}
	for _, flags := range []uint64{uint64(unix.SIGCHLD), uint64(unix.CLONE_VM | unix.CLONE_VFORK | unix.SIGCHLD),
		unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_THREAD |
			unix.CLONE_SYSVSEM | unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID | unix.CLONE_CHILD_CLEARTID} {
		if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, unix.SYS_CLONE, [6]uint64{flags}); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("ordinary clone flags %#x returned %#x", flags, got)
		}
	}
	cases := []struct {
		number uint32
		args   [6]uint64
		want   uint32
	}{
		{unix.SYS_SOCKET, [6]uint64{unix.AF_INET}, unix.SECCOMP_RET_ALLOW},
		{unix.SYS_SOCKET, [6]uint64{unix.AF_UNIX}, unix.SECCOMP_RET_ALLOW},
		{unix.SYS_SOCKET, [6]uint64{unix.AF_PACKET}, deny},
		{unix.SYS_SOCKET, [6]uint64{unix.AF_NETLINK}, deny},
		{unix.SYS_SOCKET, [6]uint64{1<<32 | unix.AF_INET}, deny},
		{unix.SYS_SOCKETPAIR, [6]uint64{unix.AF_INET}, deny},
		{unix.SYS_IOCTL, [6]uint64{3, unix.TIOCSTI}, deny},
		{unix.SYS_IOCTL, [6]uint64{3, unix.TIOCLINUX}, deny},
		{unix.SYS_IOCTL, [6]uint64{3, 1<<32 | unix.TIOCSTI}, deny},
		{unix.SYS_IOCTL, [6]uint64{3, unix.TIOCGWINSZ}, unix.SECCOMP_RET_ALLOW},
		{unix.SYS_PRCTL, [6]uint64{unix.PR_SET_SECCOMP}, deny},
		{unix.SYS_PRCTL, [6]uint64{unix.PR_CAP_AMBIENT}, deny},
		{unix.SYS_PRCTL, [6]uint64{unix.PR_GET_SECCOMP}, unix.SECCOMP_RET_ALLOW},
		{unix.SYS_PRLIMIT64, [6]uint64{0, unix.RLIMIT_NOFILE, 0, 4096}, unix.SECCOMP_RET_ALLOW},
		{unix.SYS_PRLIMIT64, [6]uint64{42, unix.RLIMIT_NOFILE, 0, 4096}, deny},
		{unix.SYS_PRLIMIT64, [6]uint64{0, unix.RLIMIT_NOFILE, 4096, 0}, deny},
		{unix.SYS_PRLIMIT64, [6]uint64{0, unix.RLIMIT_NOFILE, 1 << 32, 0}, deny},
	}
	for _, test := range cases {
		if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, test.number, test.args); got != test.want {
			t.Fatalf("syscall %d args %#v = %#x, want %#x", test.number, test.args, got, test.want)
		}
	}
}

// interpretSeccomp executes only the emitted classic-BPF subset over independent
// seccomp_data bytes; malformed offsets, control flow or opcodes fail the test.
func interpretSeccomp(t *testing.T, policy Policy, architecture, number uint32, arguments [6]uint64) uint32 {
	t.Helper()
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data, number)
	binary.LittleEndian.PutUint32(data[4:], architecture)
	for index, argument := range arguments {
		binary.LittleEndian.PutUint64(data[16+index*8:], argument)
	}
	var accumulator uint32
	for pc := 0; pc < len(policy.Seccomp.Instructions); pc++ {
		instruction := policy.Seccomp.Instructions[pc]
		switch instruction.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			if instruction.K > uint32(len(data)-4) || instruction.K%4 != 0 {
				t.Fatal("invalid BPF read offset")
			}
			accumulator = binary.LittleEndian.Uint32(data[instruction.K:])
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if accumulator == instruction.K {
				pc += int(instruction.Jt)
			} else {
				pc += int(instruction.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			if accumulator&instruction.K != 0 {
				pc += int(instruction.Jt)
			} else {
				pc += int(instruction.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return instruction.K
		default:
			t.Fatalf("unsupported BPF instruction %#v", instruction)
		}
	}
	t.Fatal("BPF program fell off its end")
	return 0
}
