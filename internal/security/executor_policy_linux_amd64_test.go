//go:build linux && amd64

package security

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// executorFilterFixture compiles both fixed programs for pure tests; it never installs a host filter.
func executorFilterFixture(t *testing.T) ExecutorFilterPolicy {
	t.Helper()
	policy, err := ResolveExecutorFilters(ExecutorECV1)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// TestExecutorFilterBindsCompleteEvidence rejects changed metadata, reordered programs and rehashed instructions independently of claimed checksums.
func TestExecutorFilterBindsCompleteEvidence(t *testing.T) {
	policy := executorFilterFixture(t)
	mutations := map[string]func(*ExecutorFilterPolicy){
		"schema":           func(p *ExecutorFilterPolicy) { p.SchemaVersion++ },
		"profile":          func(p *ExecutorFilterPolicy) { p.Profile = "restricted-v1" },
		"command profile":  func(p *ExecutorFilterPolicy) { p.CommandProfile = "executor-command-v2" },
		"os":               func(p *ExecutorFilterPolicy) { p.OS = "other" },
		"architecture":     func(p *ExecutorFilterPolicy) { p.Architecture = "386" },
		"swapped programs": func(p *ExecutorFilterPolicy) { p.Executor, p.Command = p.Command, p.Executor },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := policy.Clone()
			mutate(&changed)
			if _, err := changed.EvidenceDigest(); err == nil {
				t.Fatal("modified policy produced evidence")
			}
		})
	}
	for _, role := range []string{"executor", "command"} {
		for name, mutate := range map[string]func(*SeccompPolicy){
			"audit architecture": func(p *SeccompPolicy) { p.AuditArchitecture = unix.AUDIT_ARCH_I386 },
			"flags":              func(p *SeccompPolicy) { p.Flags = 0 },
			"default action":     func(p *SeccompPolicy) { p.DefaultAction = unix.SECCOMP_RET_ALLOW },
			"digest":             func(p *SeccompPolicy) { p.SHA256 = "" },
			"missing":            func(p *SeccompPolicy) { p.Instructions = nil },
			"empty":              func(p *SeccompPolicy) { p.Instructions = []Instruction{} },
			"truncated":          func(p *SeccompPolicy) { p.Instructions = p.Instructions[:len(p.Instructions)-1] },
			"code":               func(p *SeccompPolicy) { p.Instructions[0].Code++ },
			"true branch":        func(p *SeccompPolicy) { p.Instructions[1].Jt++ },
			"false branch":       func(p *SeccompPolicy) { p.Instructions[1].Jf++ },
			"operand":            func(p *SeccompPolicy) { p.Instructions[len(p.Instructions)/2].K++ },
			"rehashed allow": func(p *SeccompPolicy) {
				p.Instructions[len(p.Instructions)-1].K = unix.SECCOMP_RET_ALLOW
				p.SHA256 = instructionDigest(p.Instructions)
			},
		} {
			t.Run(role+"/"+name, func(t *testing.T) {
				changed := policy.Clone()
				target := &changed.Executor
				if role == "command" {
					target = &changed.Command
				}
				mutate(target)
				if err := changed.Validate(); err == nil {
					t.Fatal("altered fixed program was accepted")
				}
				if _, err := changed.InstallationStack(role, nil); err == nil {
					t.Fatal("altered program produced an installation stack")
				}
			})
		}
	}
	if err := policy.Validate(); err != nil {
		t.Fatalf("mutating a clone changed retained original: %v", err)
	}
	for _, selector := range []string{"", "restricted-v1", ExecutorCommandV1, ExecutorCommandV2, "executor-ec-v3"} {
		if got, err := ResolveExecutorFilters(selector); err == nil || !reflect.DeepEqual(got, ExecutorFilterPolicy{}) {
			t.Fatalf("selector %q returned authority: %#v, %v", selector, got, err)
		}
	}
}

// TestExecutorFilterGoldenPreservesRestrictedProgram binds both instruction byte streams and canonical metadata; E additions cannot silently redefine restricted-v1.
func TestExecutorFilterGoldenPreservesRestrictedProgram(t *testing.T) {
	policy := executorFilterFixture(t)
	restricted := restrictedPolicyFixture(t)
	if !reflect.DeepEqual(policy.Command, restricted.Seccomp) {
		t.Fatal("command supplement changed restricted-v1 bytes or metadata")
	}
	if !reflect.DeepEqual(policy.Executor.Instructions[len(policy.Executor.Instructions)-len(policy.Command.Instructions):], policy.Command.Instructions) {
		t.Fatal("executor fallback changed restricted-v1 instructions")
	}
	for _, test := range []struct {
		name    string
		program SeccompPolicy
		count   int
		digest  string
	}{
		{"executor", policy.Executor, 559, "064f449e6eb7c143c6b0f47aa116fcf02294b99afe2e69807e4cfb6ae931ba44"},
		{"command", policy.Command, 450, "f3c1b8e782e0f2c52305ae1f8397f6578ceed97715333f6672ca0c58c9caeea9"},
	} {
		if len(test.program.Instructions) != test.count || instructionDigest(test.program.Instructions) != test.digest || test.program.SHA256 != test.digest {
			t.Fatalf("%s fixed program bytes changed", test.name)
		}
		for pc, instruction := range test.program.Instructions {
			switch instruction.Code {
			case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
				if pc+1+int(instruction.Jt) >= test.count || pc+1+int(instruction.Jf) >= test.count {
					t.Fatalf("%s branch at %d escapes program", test.name, pc)
				}
			case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
				if instruction.K%4 != 0 || instruction.K > 60 {
					t.Fatalf("%s reads outside seccomp_data", test.name)
				}
			case unix.BPF_RET | unix.BPF_K:
			default:
				t.Fatalf("%s unexpected instruction %#v", test.name, instruction)
			}
		}
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != "c0d11770360d0e39b26a2b4ef20e6524badcd3121cca79ebd8fb4218b8529047" {
		t.Fatal("canonical E/C policy bytes changed")
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	var restored ExecutorFilterPolicy
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	if actual, err := restored.EvidenceDigest(); err != nil || actual != digest {
		t.Fatalf("round-trip changed evidence: %q, %v", actual, err)
	}
}

// TestExecutorFilterPidfdSignalChecksAllUsedArguments limits trusted signalling to four explicit signals and an exact nonnegative descriptor, null siginfo and zero flags.
func TestExecutorFilterPidfdSignalChecksAllUsedArguments(t *testing.T) {
	policy := executorFilterFixture(t)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	for _, fd := range []uint64{0, 1, 37, 0x7fffffff} {
		for _, signal := range []uint64{uint64(unix.SIGHUP), uint64(unix.SIGINT), uint64(unix.SIGKILL), uint64(unix.SIGTERM)} {
			args := [6]uint64{fd, signal}
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Executor}, unix.AUDIT_ARCH_X86_64, unix.SYS_PIDFD_SEND_SIGNAL, args); got != unix.SECCOMP_RET_ALLOW {
				t.Fatalf("allowed pidfd signal %#v returned %#x", args, got)
			}
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_PIDFD_SEND_SIGNAL, args); got != deny {
				t.Fatalf("command retained pidfd signalling: %#x", got)
			}
		}
	}
	invalid := map[string][6]uint64{
		"negative fd": {0xffffffff, uint64(unix.SIGTERM)}, "signed fd": {^uint64(0), uint64(unix.SIGTERM)},
		"fd high word": {1<<32 | 37, uint64(unix.SIGTERM)}, "fd sign bit": {0x80000000, uint64(unix.SIGTERM)},
		"signal zero": {37, 0}, "signal stop": {37, uint64(unix.SIGSTOP)}, "signal continue": {37, uint64(unix.SIGCONT)},
		"signal high word": {37, 1<<32 | uint64(unix.SIGTERM)}, "signal negative": {37, ^uint64(0)},
		"siginfo low word": {37, uint64(unix.SIGTERM), 1}, "siginfo high word": {37, uint64(unix.SIGTERM), 1 << 32},
		"flags low word": {37, uint64(unix.SIGTERM), 0, 1}, "flags high word": {37, uint64(unix.SIGTERM), 0, 1 << 32},
	}
	for name, args := range invalid {
		t.Run(name, func(t *testing.T) {
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Executor}, unix.AUDIT_ARCH_X86_64, unix.SYS_PIDFD_SEND_SIGNAL, args); got != deny {
				t.Fatalf("invalid signal request returned %#x", got)
			}
		})
	}
}

// TestExecutorFilterAdditionAndSubreaperChecks interprets exact filter-addition and subreaper arguments, including high-word aliases and inherited C denial.
func TestExecutorFilterAdditionAndSubreaperChecks(t *testing.T) {
	policy := executorFilterFixture(t)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	cases := []struct {
		name   string
		number uint32
		args   [6]uint64
		want   uint32
	}{
		{"TSYNC filter", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, 0x1234}, unix.SECCOMP_RET_ALLOW},
		{"high pointer", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, 1 << 32}, unix.SECCOMP_RET_ALLOW},
		{"null filter", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, 0}, deny},
		{"no TSYNC", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, 0, 0x1234}, deny},
		{"extra flag", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC | unix.SECCOMP_FILTER_FLAG_LOG, 0x1234}, deny},
		{"notification", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC | unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, 0x1234}, deny},
		{"flags high word", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, 1<<32 | unix.SECCOMP_FILTER_FLAG_TSYNC, 0x1234}, deny},
		{"mode high word", unix.SYS_SECCOMP, [6]uint64{1<<32 | unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, 0x1234}, deny},
		{"strict mode", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_STRICT, unix.SECCOMP_FILTER_FLAG_TSYNC, 0x1234}, deny},
		{"action query", unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_GET_ACTION_AVAIL, unix.SECCOMP_FILTER_FLAG_TSYNC, 0x1234}, deny},
		{"enable subreaper", unix.SYS_PRCTL, [6]uint64{unix.PR_SET_CHILD_SUBREAPER, 1}, unix.SECCOMP_RET_ALLOW},
		{"disable subreaper", unix.SYS_PRCTL, [6]uint64{unix.PR_SET_CHILD_SUBREAPER, 0}, deny},
		{"subreaper two", unix.SYS_PRCTL, [6]uint64{unix.PR_SET_CHILD_SUBREAPER, 2}, deny},
		{"subreaper high word", unix.SYS_PRCTL, [6]uint64{unix.PR_SET_CHILD_SUBREAPER, 1<<32 | 1}, deny},
		{"option high word", unix.SYS_PRCTL, [6]uint64{1<<32 | unix.PR_SET_CHILD_SUBREAPER, 1}, deny},
		{"prctl filter bypass", unix.SYS_PRCTL, [6]uint64{unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, 0x1234}, deny},
	}
	for _, index := range []int{2, 3, 4} {
		for _, value := range []uint64{1, 1 << 32} {
			args := [6]uint64{unix.PR_SET_CHILD_SUBREAPER, 1}
			args[index] = value
			cases = append(cases, struct {
				name   string
				number uint32
				args   [6]uint64
				want   uint32
			}{fmt.Sprintf("unused prctl argument %d value %x", index, value), unix.SYS_PRCTL, args, deny})
		}
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Executor}, unix.AUDIT_ARCH_X86_64, test.number, test.args); got != test.want {
				t.Fatalf("E syscall %d args %#v = %#x, want %#x", test.number, test.args, got, test.want)
			}
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, test.number, test.args); got != deny {
				t.Fatalf("C retained E control permission: %#x", got)
			}
		})
	}
}

// TestExecutorFilterKeepsABIAndUnchangedSyscallBoundary compares every native syscall number through 1023 against restricted-v1 and checks explicit dangerous/compat inputs.
func TestExecutorFilterKeepsABIAndUnchangedSyscallBoundary(t *testing.T) {
	policy := executorFilterFixture(t)
	for _, program := range []SeccompPolicy{policy.Executor, policy.Command} {
		for _, architecture := range []uint32{0, unix.AUDIT_ARCH_I386, unix.AUDIT_ARCH_AARCH64} {
			if got := interpretSeccomp(t, Policy{Seccomp: program}, architecture, unix.SYS_READ, [6]uint64{}); got != unix.SECCOMP_RET_KILL_PROCESS {
				t.Fatalf("alternative ABI %#x returned %#x", architecture, got)
			}
		}
		for _, number := range []uint32{unix.SYS_READ | 0x40000000, unix.SYS_SECCOMP | 0x40000000, unix.SYS_PRCTL | 0x40000000, unix.SYS_PIDFD_SEND_SIGNAL | 0x40000000, ^uint32(0)} {
			if got := interpretSeccomp(t, Policy{Seccomp: program}, unix.AUDIT_ARCH_X86_64, number, [6]uint64{}); got != unix.SECCOMP_RET_KILL_PROCESS {
				t.Fatalf("x32/negative number %#x returned %#x", number, got)
			}
		}
	}
	for number := uint32(0); number < 1024; number++ {
		if number == unix.SYS_SECCOMP || number == unix.SYS_PIDFD_SEND_SIGNAL || number == unix.SYS_PRCTL {
			continue
		}
		for _, args := range [][6]uint64{{}, {1, 2, 3, 4, 5, 6}, {^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}} {
			want := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, number, args)
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Executor}, unix.AUDIT_ARCH_X86_64, number, args); got != want {
				t.Fatalf("unrelated syscall %d args %#v changed %#x to %#x", number, args, want, got)
			}
		}
	}
	for _, option := range []uint64{unix.PR_GET_NAME, unix.PR_SET_NAME, unix.PR_GET_DUMPABLE, unix.PR_GET_NO_NEW_PRIVS, unix.PR_GET_SECCOMP, unix.PR_SET_DUMPABLE, unix.PR_SET_NO_NEW_PRIVS, unix.PR_GET_CHILD_SUBREAPER, unix.PR_CAP_AMBIENT, ^uint64(0)} {
		for _, high := range []uint64{0, 1 << 32} {
			args := [6]uint64{option | high, 0x1234}
			want := interpretSeccomp(t, Policy{Seccomp: policy.Command}, unix.AUDIT_ARCH_X86_64, unix.SYS_PRCTL, args)
			if got := interpretSeccomp(t, Policy{Seccomp: policy.Executor}, unix.AUDIT_ARCH_X86_64, unix.SYS_PRCTL, args); got != want {
				t.Fatalf("unrelated prctl %#v changed %#x to %#x", args, want, got)
			}
		}
	}
}

// TestExecutorFilterStackOrderAndMonotonicRestriction proves optional guard -> E -> C is installable under inherited programs and C cannot regain E control permissions.
func TestExecutorFilterStackOrderAndMonotonicRestriction(t *testing.T) {
	policy, guard := executorFilterFixture(t), storageGuardFixture(t)
	installArgs := [6]uint64{unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, 0x1234}
	for _, withGuard := range []bool{false, true} {
		for _, role := range []string{"executor", "command"} {
			t.Run(fmt.Sprintf("%s/guard_%t", role, withGuard), func(t *testing.T) {
				var optional *StorageGuardPolicy
				if withGuard {
					optional = &guard
				}
				stack, err := policy.InstallationStack(role, optional)
				if err != nil {
					t.Fatal(err)
				}
				want := []SeccompPolicy{policy.Executor}
				if withGuard {
					want = append([]SeccompPolicy{guard.Seccomp}, want...)
				}
				if role == "command" {
					want = append(want, policy.Command)
				}
				if !reflect.DeepEqual(stack, want) {
					t.Fatal("wrong stack or installation order")
				}
				for index := range stack {
					for _, prior := range stack[:index] {
						if got := interpretSeccomp(t, Policy{Seccomp: prior}, unix.AUDIT_ARCH_X86_64, unix.SYS_SECCOMP, installArgs); got != unix.SECCOMP_RET_ALLOW {
							t.Fatalf("prior filter prevents installation %d: %#x", index, got)
						}
					}
				}
				if role == "command" && interpretSeccomp(t, Policy{Seccomp: stack[len(stack)-1]}, unix.AUDIT_ARCH_X86_64, unix.SYS_SECCOMP, installArgs) == unix.SECCOMP_RET_ALLOW {
					t.Fatal("command permits another filter installation")
				}
				if withGuard {
					for _, program := range stack[:1] {
						if got := interpretSeccomp(t, Policy{Seccomp: program}, unix.AUDIT_ARCH_X86_64, unix.SYS_IOCTL, [6]uint64{3, 0x401c5820}); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
							t.Fatalf("E/C composition lost project mutation guard: %#x", got)
						}
					}
				}
				for index := range stack {
					stack[index].Instructions[0].K++
				}
				if policy.Validate() != nil || guard.Validate() != nil {
					t.Fatal("stack shares mutable instructions with retained evidence")
				}
			})
		}
	}
	for _, role := range []string{"", "other", "Executor"} {
		if stack, err := policy.InstallationStack(role, nil); err == nil || stack != nil {
			t.Fatalf("invalid role returned stack: %#v, %v", stack, err)
		}
	}
	changed := guard.Clone()
	changed.Seccomp.Instructions[0].K++
	changed.Seccomp.SHA256 = instructionDigest(changed.Seccomp.Instructions)
	if stack, err := policy.InstallationStack("executor", &changed); err == nil || stack != nil {
		t.Fatal("rehashed guard produced stack")
	}
}
