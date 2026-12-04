//go:build linux && amd64

package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// storageGuardFixture resolves actual fixed BPF without invoking kernel operations.
func storageGuardFixture(t *testing.T) StorageGuardPolicy {
	t.Helper()
	guard, err := ResolveStorageGuard(StorageGuardDenyProjectMutationV1)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

// TestStorageGuardDeniesProjectMutationCommands interprets actual BPF across
// native/compat command encodings, high-word aliases, and alternate syscall ABIs.
func TestStorageGuardDeniesProjectMutationCommands(t *testing.T) {
	guard := storageGuardFixture(t)
	policy := Policy{Seccomp: guard.Seccomp}
	for _, command := range []uint32{0x401c5820, 0x40086602, 0x40046602} {
		for _, high := range []uint64{0, 1, 0x80000000, 0xffffffff} {
			t.Run(fmt.Sprintf("command_%08x_high_%08x", command, high), func(t *testing.T) {
				args := [6]uint64{0xabcdef0123456789, high<<32 | uint64(command), ^uint64(0)}
				if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, unix.SYS_IOCTL, args); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
					t.Fatalf("project mutation command returned %#x", got)
				}
				if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, unix.SYS_READ, args); got != unix.SECCOMP_RET_ALLOW {
					t.Fatalf("non-ioctl command-shaped argument returned %#x", got)
				}
			})
		}
	}
	for _, command := range []uint64{0x801c581f, 0x80086601, 0x80046601, unix.TCGETS, 0, ^uint64(0), 1<<32 | 0x801c581f} {
		args := [6]uint64{0x401c5820, command, 0x40086602}
		if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, unix.SYS_IOCTL, args); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("nonmutation ioctl %#x returned %#x", command, got)
		}
	}
	for _, architecture := range []uint32{unix.AUDIT_ARCH_I386, unix.AUDIT_ARCH_AARCH64, 0} {
		if got := interpretSeccomp(t, policy, architecture, unix.SYS_IOCTL, [6]uint64{}); got != unix.SECCOMP_RET_KILL_PROCESS {
			t.Fatalf("unsupported architecture %#x returned %#x", architecture, got)
		}
	}
	if got := interpretSeccomp(t, policy, unix.AUDIT_ARCH_X86_64, 0x40000000|unix.SYS_IOCTL, [6]uint64{}); got != unix.SECCOMP_RET_KILL_PROCESS {
		t.Fatalf("x32 syscall returned %#x", got)
	}
}

// TestStorageGuardRequiresFixedEvidence rejects every altered policy field,
// including bytecode with a recomputed hash, before any host action or observation.
func TestStorageGuardRequiresFixedEvidence(t *testing.T) {
	guard := storageGuardFixture(t)
	policy := restrictedPolicyFixture(t)
	digest, err := guard.EvidenceDigest()
	if err != nil || len(digest) != 64 {
		t.Fatalf("guard evidence = %q, %v", digest, err)
	}
	encoded, err := json.Marshal(guard)
	if err != nil {
		t.Fatal(err)
	}
	var decoded StorageGuardPolicy
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if actual, err := decoded.EvidenceDigest(); err != nil || actual != digest {
		t.Fatalf("round-trip guard evidence = %q, %v", actual, err)
	}
	for _, selector := range []string{"", "restricted-v1", "deny_project_mutation_v2"} {
		if actual, err := ResolveStorageGuard(selector); err == nil || !reflect.DeepEqual(actual, StorageGuardPolicy{}) {
			t.Fatalf("unknown guard %q produced evidence: %#v, %v", selector, actual, err)
		}
	}
	mutations := map[string]func(*StorageGuardPolicy){
		"schema":             func(g *StorageGuardPolicy) { g.SchemaVersion++ },
		"profile":            func(g *StorageGuardPolicy) { g.Profile = "" },
		"os":                 func(g *StorageGuardPolicy) { g.OS = "other" },
		"architecture":       func(g *StorageGuardPolicy) { g.Architecture = "386" },
		"audit architecture": func(g *StorageGuardPolicy) { g.Seccomp.AuditArchitecture = unix.AUDIT_ARCH_I386 },
		"flags":              func(g *StorageGuardPolicy) { g.Seccomp.Flags = 0 },
		"default action":     func(g *StorageGuardPolicy) { g.Seccomp.DefaultAction = unix.SECCOMP_RET_ERRNO },
		"digest":             func(g *StorageGuardPolicy) { g.Seccomp.SHA256 = "" },
		"missing program":    func(g *StorageGuardPolicy) { g.Seccomp.Instructions = nil },
		"rehashed program": func(g *StorageGuardPolicy) {
			g.Seccomp.Instructions[0].K++
			g.Seccomp.SHA256 = instructionDigest(g.Seccomp.Instructions)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := guard.Clone()
			mutate(&changed)
			if _, err := changed.EvidenceDigest(); err == nil {
				t.Fatal("modified guard produced valid evidence")
			}
			applySystem := newStorageGuardSystem(t, policy, guard, false)
			if err := applyPolicyWithStorageGuard(policy, changed, applySystem); err == nil || len(applySystem.calls) != 0 {
				t.Fatal("modified guard reached bootstrap syscalls")
			}
			verifySystem := newStorageGuardSystem(t, policy, guard, true)
			if err := verifyProcessWithStorageGuard(verifySystem.pid, policy, changed, verifySystem); err == nil || len(verifySystem.calls) != 0 {
				t.Fatal("modified guard reached tracee observations")
			}
		})
	}
	if err := guard.Validate(); err != nil {
		t.Fatalf("mutating a clone modified the original guard: %v", err)
	}
}

// storageGuardSystem extends the credential fixture with an independently held
// oldest-first filter stack and BPF-enforced installation; no real syscall runs.
type storageGuardSystem struct {
	*fakeSecuritySystem
	t               *testing.T
	filters         [][]Instruction
	installCalls    int
	noOpInstall     int
	positiveInstall int
	afterInstall    func(*storageGuardSystem)
}

// newStorageGuardSystem creates either a filter-free bootstrap or stopped exec
// fixture whose two retained kernel programs do not alias caller evidence.
func newStorageGuardSystem(t *testing.T, policy Policy, guard StorageGuardPolicy, applied bool) *storageGuardSystem {
	t.Helper()
	system := &storageGuardSystem{fakeSecuritySystem: newSecuritySystem(policy, applied), t: t}
	if applied {
		system.filters = [][]Instruction{append([]Instruction(nil), guard.Seccomp.Instructions...), append([]Instruction(nil), policy.Seccomp.Instructions...)}
		system.status.filters = 2
	}
	return system
}

// InstallFilter interprets previously installed BPF for SYS_SECCOMP, proving
// that installing restricted-v1 first would prevent a second installation.
func (system *storageGuardSystem) InstallFilter(instructions []Instruction, flags uint32) (uintptr, error) {
	if err := system.call("seccomp"); err != nil {
		return 0, err
	}
	system.installCalls++
	if flags != unix.SECCOMP_FILTER_FLAG_TSYNC || system.status.nnp != 1 {
		return 0, errors.New("filter install lacks TSYNC or no_new_privs")
	}
	for _, filter := range system.filters {
		if action := interpretSeccomp(system.t, Policy{Seccomp: SeccompPolicy{Instructions: filter}}, unix.AUDIT_ARCH_X86_64,
			unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, uint64(flags), 0x1234}); action != unix.SECCOMP_RET_ALLOW {
			return 0, unix.EPERM
		}
	}
	if system.positiveInstall == system.installCalls {
		return 123, nil
	}
	if system.noOpInstall != system.installCalls {
		system.filters = append(system.filters, append([]Instruction(nil), instructions...))
		system.status.seccomp = unix.SECCOMP_MODE_FILTER
		system.status.filters = uint64(len(system.filters))
	}
	if system.afterInstall != nil {
		system.afterInstall(system)
	}
	return 0, nil
}

// ReadFilter returns Linux's oldest-first indexed programs independently from
// policy objects and distinguishes a missing index from an observation failure.
func (system *storageGuardSystem) ReadFilter(_ int, index uintptr) ([]Instruction, error) {
	if err := system.call(fmt.Sprintf("filter:%d", index)); err != nil {
		return nil, err
	}
	if index >= uintptr(len(system.filters)) {
		return nil, unix.ENOENT
	}
	return append([]Instruction(nil), system.filters[index]...), nil
}

// TestStorageGuardApplyOrdersFiltersAndPreservesLegacy verifies two-filter
// installation is feasible under actual BPF while the old Apply sequence and
// old one-filter verifier continue to use the original restricted program alone.
func TestStorageGuardApplyOrdersFiltersAndPreservesLegacy(t *testing.T) {
	guard, policy := storageGuardFixture(t), restrictedPolicyFixture(t)
	system := newStorageGuardSystem(t, policy, guard, false)
	if err := applyPolicyWithStorageGuard(policy, guard, system); err != nil {
		t.Fatal(err)
	}
	if len(system.filters) != 2 || !reflect.DeepEqual(system.filters[0], guard.Seccomp.Instructions) || !reflect.DeepEqual(system.filters[1], policy.Seccomp.Instructions) {
		t.Fatal("guard/restricted installation order or bytes differ")
	}
	original := newSecuritySystem(policy, false)
	if err := applyPolicy(policy, original); err != nil {
		t.Fatal(err)
	}
	originalThroughStack := newStorageGuardSystem(t, policy, guard, false)
	if err := applyPolicy(policy, originalThroughStack); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original.calls, originalThroughStack.calls) || len(originalThroughStack.filters) != 1 || !reflect.DeepEqual(originalThroughStack.filters[0], policy.Seccomp.Instructions) {
		t.Fatal("legacy Apply actions or sole filter changed")
	}
	if _, err := originalThroughStack.InstallFilter(guard.Seccomp.Instructions, guard.Seccomp.Flags); !errors.Is(err, unix.EPERM) {
		t.Fatalf("appending guard after restricted-v1 was not denied: %v", err)
	}
	if err := verifyProcess(77, policy, newSecuritySystem(policy, true)); err != nil {
		t.Fatalf("legacy one-filter verifier failed: %v", err)
	}
	if err := verifyProcess(77, policy, newStorageGuardSystem(t, policy, guard, true)); err == nil {
		t.Fatal("legacy verifier accepted a different two-filter contract")
	}
	if err := applyPolicyWithStorageGuard(policy, guard, system); err == nil || system.installCalls != 2 {
		t.Fatal("partial or repeated guarded Apply attempted another installation")
	}
}

// TestStorageGuardApplyStopsAtEveryFailure injects each bootstrap syscall error
// and both TSYNC positive-TID/no-op windows, preserving failures without fallback.
func TestStorageGuardApplyStopsAtEveryFailure(t *testing.T) {
	guard, policy := storageGuardFixture(t), restrictedPolicyFixture(t)
	success := newStorageGuardSystem(t, policy, guard, false)
	if err := applyPolicyWithStorageGuard(policy, guard, success); err != nil {
		t.Fatal(err)
	}
	for index, call := range success.calls {
		t.Run(fmt.Sprintf("failure_%d_%s", index+1, call), func(t *testing.T) {
			system := newStorageGuardSystem(t, policy, guard, false)
			system.failAt = index + 1
			if err := applyPolicyWithStorageGuard(policy, guard, system); !errors.Is(err, errFakeSecurity) || len(system.calls) != system.failAt {
				t.Fatalf("bootstrap continued or lost error: %v, calls %d", err, len(system.calls))
			}
		})
	}
	for _, install := range []int{1, 2} {
		for _, positive := range []bool{false, true} {
			t.Run(fmt.Sprintf("install_%d_positive_%t", install, positive), func(t *testing.T) {
				system := newStorageGuardSystem(t, policy, guard, false)
				if positive {
					system.positiveInstall = install
				} else {
					system.noOpInstall = install
				}
				if err := applyPolicyWithStorageGuard(policy, guard, system); err == nil || system.installCalls != install {
					t.Fatalf("partial filter installation advanced: %v, installs %d", err, system.installCalls)
				}
			})
		}
	}
}

// TestStorageGuardApplyRejectsPostInstallDrift checks that mode, count, leader
// identity and restrictions are read again after each irreversible installation.
func TestStorageGuardApplyRejectsPostInstallDrift(t *testing.T) {
	guard, policy := storageGuardFixture(t), restrictedPolicyFixture(t)
	mutations := map[string]func(*storageGuardSystem){
		"missing mode":  func(s *storageGuardSystem) { s.status.seccomp = 0 },
		"extra count":   func(s *storageGuardSystem) { s.status.filters++ },
		"pid replaced":  func(s *storageGuardSystem) { s.status.pid++ },
		"tgid replaced": func(s *storageGuardSystem) { s.status.tgid++ },
		"uid changed":   func(s *storageGuardSystem) { s.status.uids[3]++ },
		"cap returned":  func(s *storageGuardSystem) { s.status.capabilities.Effective = 1 },
		"nnp missing":   func(s *storageGuardSystem) { s.status.nnp = 0 },
	}
	for name, mutate := range mutations {
		for _, install := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s_after_%d", name, install), func(t *testing.T) {
				system := newStorageGuardSystem(t, policy, guard, false)
				system.afterInstall = func(s *storageGuardSystem) {
					if s.installCalls == install {
						mutate(s)
					}
				}
				if err := applyPolicyWithStorageGuard(policy, guard, system); err == nil || system.installCalls != install {
					t.Fatalf("post-install drift was accepted or advanced: %v", err)
				}
			})
		}
	}
}

// TestStorageGuardVerifyRequiresBothExactKernelPrograms rejects missing, extra,
// swapped and tampered programs despite a claimed two-filter count; it also
// retains independent identity/rlimit/stable exec-stop checks and read failures.
func TestStorageGuardVerifyRequiresBothExactKernelPrograms(t *testing.T) {
	guard, policy := storageGuardFixture(t), restrictedPolicyFixture(t)
	success := newStorageGuardSystem(t, policy, guard, true)
	if err := verifyProcessWithStorageGuard(success.pid, policy, guard, success); err != nil {
		t.Fatal(err)
	}
	for index, call := range success.calls {
		t.Run(fmt.Sprintf("failure_%d_%s", index+1, call), func(t *testing.T) {
			system := newStorageGuardSystem(t, policy, guard, true)
			system.failAt = index + 1
			if err := verifyProcessWithStorageGuard(system.pid, policy, guard, system); !errors.Is(err, errFakeSecurity) || len(system.calls) != system.failAt {
				t.Fatalf("verification continued or lost read error: %v", err)
			}
		})
	}
	mutations := map[string]func(*storageGuardSystem){
		"missing guard":      func(s *storageGuardSystem) { s.filters = s.filters[1:] },
		"missing restricted": func(s *storageGuardSystem) { s.filters = s.filters[:1] },
		"missing both":       func(s *storageGuardSystem) { s.filters = nil },
		"extra filter":       func(s *storageGuardSystem) { s.filters = append(s.filters, s.filters[0]) },
		"swapped order":      func(s *storageGuardSystem) { s.filters[0], s.filters[1] = s.filters[1], s.filters[0] },
		"guard changed":      func(s *storageGuardSystem) { s.filters[0][0].K++ },
		"restricted changed": func(s *storageGuardSystem) { s.filters[1][0].K++ },
		"count zero":         func(s *storageGuardSystem) { s.status.filters = 0 },
		"count one":          func(s *storageGuardSystem) { s.status.filters = 1 },
		"count three":        func(s *storageGuardSystem) { s.status.filters = 3 },
		"wrong mode":         func(s *storageGuardSystem) { s.status.seccomp = 0 },
		"wrong pid":          func(s *storageGuardSystem) { s.status.pid++ },
		"wrong tgid":         func(s *storageGuardSystem) { s.status.tgid++ },
		"multiple threads":   func(s *storageGuardSystem) { s.status.threads = 2 },
		"running":            func(s *storageGuardSystem) { s.status.state = "R" },
		"uid changed":        func(s *storageGuardSystem) { s.status.uids[3]++ },
		"gid changed":        func(s *storageGuardSystem) { s.status.gids[3]++ },
		"groups":             func(s *storageGuardSystem) { s.status.groups = []uint32{1000} },
		"capability":         func(s *storageGuardSystem) { s.status.capabilities.Effective = 1 },
		"nnp":                func(s *storageGuardSystem) { s.status.nnp = 0 },
		"soft limit":         func(s *storageGuardSystem) { s.limits[unix.RLIMIT_NOFILE] = unix.Rlimit{Cur: 2048, Max: 1024} },
		"hard limit":         func(s *storageGuardSystem) { s.limits[unix.RLIMIT_NOFILE] = unix.Rlimit{Cur: 1024, Max: 2048} },
		"late count":         func(s *storageGuardSystem) { after := s.status; after.filters++; s.statusAfter = &after },
		"late identity":      func(s *storageGuardSystem) { after := s.status; after.uids[3]++; s.statusAfter = &after },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			system := newStorageGuardSystem(t, policy, guard, true)
			mutate(system)
			if err := verifyProcessWithStorageGuard(system.pid, policy, guard, system); err == nil {
				t.Fatal("inexact final execution evidence was accepted")
			}
		})
	}
}
