//go:build linux && amd64

package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// executorFilterV2Fixture compiles the internal v2 family for pure BPF interpretation without installing any filter.
func executorFilterV2Fixture(t *testing.T) ExecutorFilterPolicy {
	t.Helper()
	policy, err := ResolveExecutorFilters(ExecutorECV2)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// TestExecutorFilterV2PreservesV1AndBindsItsOwnFamily keeps the old E/C programs and evidence untouched while rejecting profile relabeling and rehashed v2 bytecode.
func TestExecutorFilterV2PreservesV1AndBindsItsOwnFamily(t *testing.T) {
	v1, v2 := executorFilterFixture(t), executorFilterV2Fixture(t)
	if v2.SchemaVersion != 1 || v2.Profile != ExecutorECV2 || v2.CommandProfile != ExecutorCommandV2 || !reflect.DeepEqual(v2.Executor, v1.Executor) {
		t.Fatal("v2 changed the E program or selected the wrong evidence family")
	}
	if !reflect.DeepEqual(v2.Command.Instructions[len(v2.Command.Instructions)-len(v1.Command.Instructions):], v1.Command.Instructions) {
		t.Fatal("v2 fallback changed the v1 command instructions")
	}
	v1Digest, err := v1.EvidenceDigest()
	if err != nil || v1Digest != "c0d11770360d0e39b26a2b4ef20e6524badcd3121cca79ebd8fb4218b8529047" {
		t.Fatal("adding v2 changed the complete v1 evidence")
	}
	if digest, err := v2.EvidenceDigest(); err != nil || digest != "9315843d8e6140772d359dc7f81f8312846e2c22330f710dcb86c795c2e03eef" ||
		len(v2.Command.Instructions) != 557 || v2.Command.SHA256 != "7ee39fd11ed328e61b3e837f4d12d6aeea3c0dc2bb8e1e0c2976b01c45f82b66" {
		t.Fatalf("v2 changed its fixed byte or evidence golden: instructions=%d bytes=%s evidence=%q, %v", len(v2.Command.Instructions), v2.Command.SHA256, digest, err)
	}
	raw, err := json.Marshal(v2)
	if err != nil || ValidateExecutorFilterJSON(raw, v2) != nil || ValidateExecutorFilterJSON(raw, v1) == nil {
		t.Fatal("v2 JSON did not retain its own exact family")
	}
	for _, mutation := range []func(*ExecutorFilterPolicy){
		func(p *ExecutorFilterPolicy) { p.Profile = ExecutorECV1 },
		func(p *ExecutorFilterPolicy) { p.CommandProfile = ExecutorCommandV1 },
		func(p *ExecutorFilterPolicy) { p.Command = v1.Command },
		func(p *ExecutorFilterPolicy) {
			p.Command.Instructions[2].K = unix.SECCOMP_RET_ALLOW
			p.Command.SHA256 = instructionDigest(p.Command.Instructions)
		},
	} {
		changed := v2.Clone()
		mutation(&changed)
		forged, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if changed.Validate() == nil || ValidateExecutorFilterJSON(forged, changed) == nil || ValidateExecutorFilterJSON(forged, v2) == nil {
			t.Fatal("relabeled or rehashed v2 evidence authorized itself")
		}
	}
	for _, path := range [][]string{{"profile"}, {"command_profile"}, {"command", "instructions"}, {"command", "flags"}} {
		if ValidateExecutorFilterJSON(editPolicyJSON(t, raw, path, nil), v2) == nil || ValidateExecutorFilterJSON(editPolicyJSON(t, raw, path, json.RawMessage("null")), v2) == nil {
			t.Fatal("v2 JSON accepted a missing or null policy field")
		}
	}
}

// TestExecutorFilterV2RejectsReferenceTransferAndGroupChanges covers pointer-independent rejection of message, async I/O, page-transfer and group-escape entry points.
func TestExecutorFilterV2RejectsReferenceTransferAndGroupChanges(t *testing.T) {
	v1, v2 := executorFilterFixture(t), executorFilterV2Fixture(t)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	for _, number := range []uint32{unix.SYS_SENDMSG, unix.SYS_RECVMSG, unix.SYS_SENDMMSG, unix.SYS_RECVMMSG,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_IO_SETUP, unix.SYS_IO_DESTROY, unix.SYS_IO_SUBMIT, unix.SYS_IO_CANCEL, unix.SYS_IO_GETEVENTS, unix.SYS_IO_PGETEVENTS,
		unix.SYS_SENDFILE, unix.SYS_SPLICE, unix.SYS_TEE, unix.SYS_VMSPLICE, unix.SYS_SETSID, unix.SYS_SETPGID,
		unix.SYS_PIDFD_GETFD, unix.SYS_PIDFD_OPEN, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
		unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT, unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_FANOTIFY_INIT} {
		for _, args := range [][6]uint64{{}, {3, 0x1234, 1, 0x5678, 5, 6}, {^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}} {
			if got := interpretSeccomp(t, Policy{Seccomp: v2.Command}, unix.AUDIT_ARCH_X86_64, number, args); got != deny {
				t.Fatalf("reference/group syscall %d with %#v returned %#x", number, args, got)
			}
		}
	}
	for _, number := range []uint32{unix.SYS_SENDMSG, unix.SYS_RECVMSG, unix.SYS_SENDMMSG, unix.SYS_RECVMMSG, unix.SYS_SENDFILE, unix.SYS_SPLICE, unix.SYS_TEE, unix.SYS_SETSID, unix.SYS_SETPGID} {
		if interpretSeccomp(t, Policy{Seccomp: v1.Command}, unix.AUDIT_ARCH_X86_64, number, [6]uint64{}) != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("v2 restrictions silently changed v1 syscall %d", number)
		}
	}
}

// TestExecutorFilterV2SocketArgumentsRejectExternalUnixAndReconnectablePairs preserves Internet sockets and the four explicit internal stream-pair forms only.
func TestExecutorFilterV2SocketArgumentsRejectExternalUnixAndReconnectablePairs(t *testing.T) {
	policy := executorFilterV2Fixture(t)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	for _, family := range []uint64{unix.AF_INET, unix.AF_INET6} {
		if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SOCKET, [6]uint64{family, unix.SOCK_STREAM}); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("Internet socket family %d returned %#x", family, got)
		}
	}
	for _, family := range []uint64{unix.AF_UNIX, unix.AF_PACKET, 0, 1<<32 | unix.AF_INET, ^uint64(0)} {
		if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SOCKET, [6]uint64{family, unix.SOCK_STREAM}); got != deny {
			t.Fatalf("external/aliased socket family %#x returned %#x", family, got)
		}
	}
	for _, flags := range []uint64{0, unix.SOCK_CLOEXEC, unix.SOCK_NONBLOCK, unix.SOCK_CLOEXEC | unix.SOCK_NONBLOCK} {
		valid := [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM | flags, 0, 0x1234}
		if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SOCKETPAIR, valid); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("explicit stream pair %#v returned %#x", valid, got)
		}
		for index := 0; index < 3; index++ {
			changed := valid
			changed[index] |= 1 << 32
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SOCKETPAIR, changed); got != deny {
				t.Fatalf("socketpair high word %d returned %#x", index, got)
			}
		}
	}
	for _, args := range [][6]uint64{{unix.AF_INET, unix.SOCK_STREAM}, {unix.AF_UNIX, unix.SOCK_DGRAM}, {unix.AF_UNIX, unix.SOCK_SEQPACKET},
		{unix.AF_UNIX, unix.SOCK_RAW}, {unix.AF_UNIX, unix.SOCK_STREAM | 0x100}, {unix.AF_UNIX, unix.SOCK_STREAM, 1}, {unix.AF_UNIX, unix.SOCK_STREAM, ^uint64(0)}} {
		if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SOCKETPAIR, args); got != deny {
			t.Fatalf("unreviewed socketpair %#v returned %#x", args, got)
		}
	}
}

// TestExecutorFilterV2BlocksSendtoZeroCopyAndSocketOptIn catches the non-msg zerocopy path while retaining ordinary copied sends and unrelated socket options.
func TestExecutorFilterV2BlocksSendtoZeroCopyAndSocketOptIn(t *testing.T) {
	policy := executorFilterV2Fixture(t)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	for _, flags := range []uint64{0, unix.MSG_DONTWAIT, unix.MSG_NOSIGNAL, unix.MSG_DONTWAIT | unix.MSG_NOSIGNAL} {
		args := [6]uint64{3, 0x1234, 1, flags}
		if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SENDTO, args); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("ordinary sendto %#v returned %#x", args, got)
		}
		for _, extra := range []uint64{unix.MSG_ZEROCOPY, 1 << 32} {
			args[3] = flags | extra
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SENDTO, args); got != deny {
				t.Fatalf("zerocopy/aliased sendto %#v returned %#x", args, got)
			}
		}
	}
	for _, args := range [][6]uint64{{3, unix.SOL_SOCKET, unix.SO_REUSEADDR}, {3, unix.IPPROTO_TCP, unix.TCP_NODELAY}, {3, unix.IPPROTO_TCP, unix.SO_ZEROCOPY}} {
		if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SETSOCKOPT, args); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("unrelated socket option %#v returned %#x", args, got)
		}
	}
	for _, args := range [][6]uint64{{3, unix.SOL_SOCKET, unix.SO_ZEROCOPY}, {3, unix.SOL_SOCKET, unix.SO_ZEROCOPY, 0x1234, 4},
		{3, 1<<32 | unix.SOL_SOCKET, unix.SO_ZEROCOPY}, {3, unix.SOL_SOCKET, 1<<32 | unix.SO_ZEROCOPY}, {3, ^uint64(0), unix.SO_REUSEADDR}} {
		if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_SETSOCKOPT, args); got != deny {
			t.Fatalf("zerocopy/aliased socket option %#v returned %#x", args, got)
		}
	}
}

// TestExecutorFilterV2PreservesOtherSyscallsAndRejectsOtherABIs compares the complete existing range outside the documented restriction points and prevents architecture bypass before an early allow.
func TestExecutorFilterV2PreservesOtherSyscallsAndRejectsOtherABIs(t *testing.T) {
	v1, v2 := executorFilterFixture(t), executorFilterV2Fixture(t)
	changed := map[uint32]bool{unix.SYS_SOCKET: true, unix.SYS_SOCKETPAIR: true, unix.SYS_SENDTO: true, unix.SYS_SETSOCKOPT: true,
		unix.SYS_SENDMSG: true, unix.SYS_RECVMSG: true, unix.SYS_SENDMMSG: true, unix.SYS_RECVMMSG: true,
		unix.SYS_SENDFILE: true, unix.SYS_SPLICE: true, unix.SYS_TEE: true, unix.SYS_SETSID: true, unix.SYS_SETPGID: true}
	for number := uint32(0); number < 1024; number++ {
		if changed[number] {
			continue
		}
		for _, args := range [][6]uint64{{}, {1, 2, 3, 4, 5, 6}, {^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}} {
			want := interpretSeccomp(t, Policy{Seccomp: v1.Command}, unix.AUDIT_ARCH_X86_64, number, args)
			if got := interpretSeccomp(t, Policy{Seccomp: v2.Command}, unix.AUDIT_ARCH_X86_64, number, args); got != want {
				t.Fatalf("unrelated syscall %d changed %#x to %#x", number, want, got)
			}
		}
	}
	for _, number := range []uint32{unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_SENDTO, unix.SYS_SETSOCKOPT, unix.SYS_READ} {
		for _, arch := range []uint32{0, unix.AUDIT_ARCH_I386, unix.AUDIT_ARCH_AARCH64} {
			if interpretSeccomp(t, Policy{Seccomp: v2.Command}, arch, number, [6]uint64{}) != unix.SECCOMP_RET_KILL_PROCESS {
				t.Fatal("early branch bypassed architecture guard")
			}
		}
		if interpretSeccomp(t, Policy{Seccomp: v2.Command}, unix.AUDIT_ARCH_X86_64, number|0x40000000, [6]uint64{}) != unix.SECCOMP_RET_KILL_PROCESS {
			t.Fatal("early branch bypassed x32 guard")
		}
	}
}

// TestExecutorFilterV2StackKeepsGuardAndEOrder proves the new C supplement remains installable after optional guard/E without retaining E-only control syscalls.
func TestExecutorFilterV2StackKeepsGuardAndEOrder(t *testing.T) {
	policy, guard := executorFilterV2Fixture(t), storageGuardFixture(t)
	stack, err := policy.InstallationStack("command", &guard)
	if err != nil || !reflect.DeepEqual(stack, []SeccompPolicy{guard.Seccomp, policy.Executor, policy.Command}) {
		t.Fatalf("wrong v2 installation stack: %v", err)
	}
	args := [6]uint64{unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, 0x1234}
	for _, prior := range stack[:2] {
		if interpretSeccomp(t, Policy{Seccomp: prior}, unix.AUDIT_ARCH_X86_64, unix.SYS_SECCOMP, args) != unix.SECCOMP_RET_ALLOW {
			t.Fatal("guard/E prevents adding C")
		}
	}
	for _, number := range []uint32{unix.SYS_SECCOMP, unix.SYS_PIDFD_SEND_SIGNAL} {
		if interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, number, args) == unix.SECCOMP_RET_ALLOW {
			t.Fatal("C retained E-only authority")
		}
	}
}

// TestExecutorGuardPIDFDReadbackPolicy compares the old zero-signal probe and
// the parent adapter's read-only poll on the original FD under both fixed E
// profiles, including the production storage guard. No filters are installed.
func TestExecutorGuardPIDFDReadbackPolicy(t *testing.T) {
	guard := storageGuardFixture(t)
	for _, policy := range []ExecutorFilterPolicy{executorFilterFixture(t), executorFilterV2Fixture(t)} {
		t.Run(policy.Profile, func(t *testing.T) {
			stack, err := policy.InstallationStack("executor", &guard)
			if err != nil || len(stack) != 2 {
				t.Fatal("missing original E filter stack", err)
			}
			for _, filter := range stack {
				got := interpretSeccomp(t, Policy{Seccomp: filter}, unix.AUDIT_ARCH_X86_64, unix.SYS_POLL, [6]uint64{0x10000, 1, 0})
				if got != unix.SECCOMP_RET_ALLOW {
					t.Fatalf("poll on one original fd denied by %s: %#x", filter.SHA256, got)
				}
			}
			got := interpretSeccomp(t, Policy{Seccomp: policy.Executor}, unix.AUDIT_ARCH_X86_64, unix.SYS_PIDFD_SEND_SIGNAL, [6]uint64{17, 0})
			if got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
				t.Fatalf("unexpected zero-signal policy verdict %#x", got)
			}
		})
	}
}
