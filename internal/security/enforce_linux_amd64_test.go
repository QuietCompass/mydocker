//go:build linux && amd64

package security

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeSecuritySystem models process-local mutations and kernel observations;
// no test method invokes a real credential, rlimit, seccomp or ptrace syscall.
type fakeSecuritySystem struct {
	pid, tid      int
	status        processStatus
	limits        map[int]unix.Rlimit
	lastCap       int
	bounding      map[int]int
	filter        []Instruction
	extraFilter   bool
	calls         []string
	failAt        int
	noOp          string
	installResult uintptr
	statusAfter   *processStatus
}

var errFakeSecurity = errors.New("injected security syscall failure")

// newSecuritySystem returns a privileged bootstrap fixture or final exec-stop
// fixture using the same policy expectations but independently held kernel state.
func newSecuritySystem(policy Policy, applied bool) *fakeSecuritySystem {
	system := &fakeSecuritySystem{pid: 77, tid: 77, limits: make(map[int]unix.Rlimit),
		lastCap: 45, bounding: make(map[int]int), filter: append([]Instruction(nil), policy.Seccomp.Instructions...)}
	system.status = processStatus{pid: 77, tgid: 77, threads: 1, state: "R", groups: []uint32{123},
		capabilities: CapabilitySets{Inheritable: 3, Permitted: 3, Effective: 3, Bounding: 3, Ambient: 3}}
	for capability := 0; capability <= system.lastCap; capability++ {
		system.bounding[capability] = 1
	}
	if applied {
		system.status.uids = [4]uint32{policy.UID, policy.UID, policy.UID, policy.UID}
		system.status.gids = [4]uint32{policy.GID, policy.GID, policy.GID, policy.GID}
		system.status.groups = []uint32{}
		system.status.capabilities = CapabilitySets{}
		system.status.nnp, system.status.seccomp, system.status.filters = 1, 2, 1
		system.status.state = "t"
		for _, limit := range policy.Rlimits {
			system.limits[limitResource(limit.Resource)] = unix.Rlimit{Cur: limit.Soft, Max: limit.Hard}
		}
	}
	return system
}

// call records one attempted syscall and injects failure before its side effects.
func (system *fakeSecuritySystem) call(name string) error {
	system.calls = append(system.calls, name)
	if system.failAt != 0 && len(system.calls) == system.failAt {
		return errFakeSecurity
	}
	return nil
}

// IDs exposes configured identities so tests can reject a nonleader or PID 1.
func (system *fakeSecuritySystem) IDs() (int, int) { return system.pid, system.tid }

// Prctl implements only the policy's capability and NNP/mode requests.
func (system *fakeSecuritySystem) Prctl(option int, a, b, _, _ uintptr) (int, error) {
	name := fmt.Sprintf("prctl:%d:%d", option, a)
	if err := system.call(name); err != nil {
		return 0, err
	}
	switch option {
	case unix.PR_SET_KEEPCAPS:
		if a != 0 {
			return 0, errors.New("fixture refuses keeping capabilities")
		}
	case unix.PR_CAP_AMBIENT:
		if a != unix.PR_CAP_AMBIENT_CLEAR_ALL || b != 0 {
			return 0, errors.New("unexpected ambient request")
		}
		if system.noOp != "ambient" {
			system.status.capabilities.Ambient = 0
		}
	case unix.PR_CAPBSET_READ:
		if int(a) > system.lastCap {
			return 0, unix.EINVAL
		}
		return system.bounding[int(a)], nil
	case unix.PR_CAPBSET_DROP:
		if system.noOp != "bounding" {
			system.bounding[int(a)] = 0
		}
		system.status.capabilities.Bounding = 0
		for _, retained := range system.bounding {
			if retained != 0 {
				system.status.capabilities.Bounding = 1
			}
		}
	case unix.PR_SET_NO_NEW_PRIVS:
		if system.noOp != "nnp" {
			system.status.nnp = uint64(a)
		}
	case unix.PR_GET_SECCOMP:
		return int(system.status.seccomp), nil
	default:
		return 0, errors.New("unexpected prctl request")
	}
	return 0, nil
}

// SetGroups records an explicit empty-list assignment without touching the host.
func (system *fakeSecuritySystem) SetGroups(groups []int) error {
	if err := system.call("groups"); err != nil {
		return err
	}
	if len(groups) != 0 {
		return errors.New("fixture requires empty supplementary groups")
	}
	if system.noOp != "groups" {
		system.status.groups = []uint32{}
	}
	return nil
}

// SetGID models real/effective/saved/filesystem GID changes as one verified unit.
func (system *fakeSecuritySystem) SetGID(gid uint32) error {
	if err := system.call("gid"); err != nil {
		return err
	}
	if system.noOp != "gid" {
		system.status.gids = [4]uint32{gid, gid, gid, gid}
	}
	return nil
}

// SetUID models the final non-root identity without granting effective caps.
func (system *fakeSecuritySystem) SetUID(uid uint32) error {
	if err := system.call("uid"); err != nil {
		return err
	}
	if system.noOp != "uid" {
		system.status.uids = [4]uint32{uid, uid, uid, uid}
	}
	return nil
}

// ClearCapabilities exposes failure and no-op cases for the mutable capability sets.
func (system *fakeSecuritySystem) ClearCapabilities() error {
	if err := system.call("capset"); err != nil {
		return err
	}
	if system.noOp != "capset" {
		system.status.capabilities.Inheritable, system.status.capabilities.Permitted, system.status.capabilities.Effective = 0, 0, 0
	}
	return nil
}

// SetLimit stores both limit values for an independent subsequent readback.
func (system *fakeSecuritySystem) SetLimit(resource int, limit unix.Rlimit) error {
	if err := system.call(fmt.Sprintf("setlimit:%d", resource)); err != nil {
		return err
	}
	if system.noOp != "setlimit" {
		system.limits[resource] = limit
	}
	return nil
}

// ReadLimit returns fake kernel values without normalizing them to the policy.
func (system *fakeSecuritySystem) ReadLimit(pid, resource int) (unix.Rlimit, error) {
	if err := system.call(fmt.Sprintf("readlimit:%d:%d", pid, resource)); err != nil {
		return unix.Rlimit{}, err
	}
	return system.limits[resource], nil
}

// ReadStatus serializes fake kernel state so production parsing runs in every test.
func (system *fakeSecuritySystem) ReadStatus(int) ([]byte, error) {
	if err := system.call("status"); err != nil {
		return nil, err
	}
	status := system.status
	if system.statusAfter != nil && len(system.calls) > 1 {
		status = *system.statusAfter
	}
	return securityStatusText(status), nil
}

// InstallFilter models TSYNC's unusual positive-TID failure with a zero errno.
func (system *fakeSecuritySystem) InstallFilter(instructions []Instruction, flags uint32) (uintptr, error) {
	if err := system.call("seccomp"); err != nil {
		return 0, err
	}
	if flags != unix.SECCOMP_FILTER_FLAG_TSYNC || !reflect.DeepEqual(instructions, system.filter) {
		return 0, errors.New("unexpected filter installation")
	}
	if system.noOp != "seccomp" && system.installResult == 0 {
		system.status.seccomp, system.status.filters = 2, 1
	}
	return system.installResult, nil
}

// ReadFilter returns independent instruction slices and precise next-index absence.
func (system *fakeSecuritySystem) ReadFilter(_ int, index uintptr) ([]Instruction, error) {
	if err := system.call(fmt.Sprintf("filter:%d", index)); err != nil {
		return nil, err
	}
	if index > 0 && !system.extraFilter {
		return nil, unix.ENOENT
	}
	return append([]Instruction(nil), system.filter...), nil
}

// securityStatusText renders the relevant shape of Linux /proc/PID/status.
func securityStatusText(status processStatus) []byte {
	var groups []string
	for _, group := range status.groups {
		groups = append(groups, fmt.Sprint(group))
	}
	return []byte(fmt.Sprintf("Name:\tfixture\nState:\t%s (fixture)\nTgid:\t%d\nPid:\t%d\nThreads:\t%d\n"+
		"Uid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%s\n"+
		"CapInh:\t%016x\nCapPrm:\t%016x\nCapEff:\t%016x\nCapBnd:\t%016x\nCapAmb:\t%016x\n"+
		"NoNewPrivs:\t%d\nSeccomp:\t%d\nSeccomp_filters:\t%d\n",
		status.state, status.tgid, status.pid, status.threads,
		status.uids[0], status.uids[1], status.uids[2], status.uids[3],
		status.gids[0], status.gids[1], status.gids[2], status.gids[3], strings.Join(groups, " "),
		status.capabilities.Inheritable, status.capabilities.Permitted, status.capabilities.Effective,
		status.capabilities.Bounding, status.capabilities.Ambient, status.nnp, status.seccomp, status.filters))
}

// TestApplyReadsBackEveryRestrictionAndFutureCapability exercises the real
// sequencing with capabilities beyond the compiled header's current maximum.
func TestApplyReadsBackEveryRestrictionAndFutureCapability(t *testing.T) {
	policy := restrictedPolicyFixture(t)
	system := newSecuritySystem(policy, false)
	if err := applyPolicy(policy, system); err != nil {
		t.Fatal(err)
	}
	for capability := 0; capability <= system.lastCap; capability++ {
		if system.bounding[capability] != 0 {
			t.Fatalf("bounding capability %d survived", capability)
		}
	}
	if system.status.seccomp != 2 || system.status.filters != 1 {
		t.Fatal("fixed filter was not installed")
	}
	for index, call := range system.calls {
		t.Run(fmt.Sprintf("failure_%d_%s", index+1, call), func(t *testing.T) {
			failed := newSecuritySystem(policy, false)
			failed.failAt = index + 1
			err := applyPolicy(policy, failed)
			if !errors.Is(err, errFakeSecurity) || len(failed.calls) != failed.failAt {
				t.Fatalf("partial Apply continued or lost error: calls=%d expected=%d err=%v", len(failed.calls), failed.failAt, err)
			}
		})
	}
}

// TestApplyRejectsUnsafeCallerAndSuccessfulNoops ensures apparent syscall
// success never replaces readback and TSYNC's positive result cannot pass.
func TestApplyRejectsUnsafeCallerAndSuccessfulNoops(t *testing.T) {
	policy := restrictedPolicyFixture(t)
	for _, ids := range [][2]int{{1, 1}, {77, 78}, {0, 0}} {
		system := newSecuritySystem(policy, false)
		system.pid, system.tid = ids[0], ids[1]
		if err := applyPolicy(policy, system); err == nil || len(system.calls) != 0 {
			t.Fatalf("unsafe IDs %#v reached kernel actions", ids)
		}
	}
	for _, noOp := range []string{"setlimit", "ambient", "bounding", "groups", "gid", "uid", "capset", "nnp", "seccomp"} {
		t.Run(noOp, func(t *testing.T) {
			system := newSecuritySystem(policy, false)
			system.noOp = noOp
			if err := applyPolicy(policy, system); err == nil {
				t.Fatal("successful no-op passed Apply")
			}
		})
	}
	system := newSecuritySystem(policy, false)
	system.installResult = 123
	if err := applyPolicy(policy, system); err == nil {
		t.Fatal("TSYNC failure TID with errno zero passed Apply")
	}
	system = newSecuritySystem(policy, true)
	if err := applyPolicy(policy, system); err == nil || len(system.calls) != 1 {
		t.Fatal("inherited filter was not rejected before mutation")
	}
}

// TestVerifyProcessRequiresExactKernelEvidence checks actual post-exec scalar
// values, both rlimits, full BPF and single-filter presence without host ptrace.
func TestVerifyProcessRequiresExactKernelEvidence(t *testing.T) {
	policy := restrictedPolicyFixture(t)
	system := newSecuritySystem(policy, true)
	if err := verifyProcess(system.pid, policy, system); err != nil {
		t.Fatal(err)
	}
	for index := range system.calls {
		failed := newSecuritySystem(policy, true)
		failed.failAt = index + 1
		if err := verifyProcess(failed.pid, policy, failed); !errors.Is(err, errFakeSecurity) {
			t.Fatalf("verification read failure %d was lost: %v", index+1, err)
		}
	}
	mutations := map[string]func(*fakeSecuritySystem){
		"real uid":         func(s *fakeSecuritySystem) { s.status.uids[0]++ },
		"effective uid":    func(s *fakeSecuritySystem) { s.status.uids[1]++ },
		"saved uid":        func(s *fakeSecuritySystem) { s.status.uids[2]++ },
		"filesystem uid":   func(s *fakeSecuritySystem) { s.status.uids[3]++ },
		"real gid":         func(s *fakeSecuritySystem) { s.status.gids[0]++ },
		"effective gid":    func(s *fakeSecuritySystem) { s.status.gids[1]++ },
		"saved gid":        func(s *fakeSecuritySystem) { s.status.gids[2]++ },
		"filesystem gid":   func(s *fakeSecuritySystem) { s.status.gids[3]++ },
		"groups":           func(s *fakeSecuritySystem) { s.status.groups = []uint32{1001} },
		"inheritable":      func(s *fakeSecuritySystem) { s.status.capabilities.Inheritable = 1 },
		"permitted":        func(s *fakeSecuritySystem) { s.status.capabilities.Permitted = 1 },
		"effective":        func(s *fakeSecuritySystem) { s.status.capabilities.Effective = 1 },
		"bounding":         func(s *fakeSecuritySystem) { s.status.capabilities.Bounding = 1 },
		"ambient":          func(s *fakeSecuritySystem) { s.status.capabilities.Ambient = 1 },
		"nnp":              func(s *fakeSecuritySystem) { s.status.nnp = 0 },
		"seccomp mode":     func(s *fakeSecuritySystem) { s.status.seccomp = 0 },
		"filter count":     func(s *fakeSecuritySystem) { s.status.filters = 2 },
		"running":          func(s *fakeSecuritySystem) { s.status.state = "R" },
		"multiple threads": func(s *fakeSecuritySystem) { s.status.threads = 2 },
		"wrong pid":        func(s *fakeSecuritySystem) { s.status.pid++ },
		"wrong tgid":       func(s *fakeSecuritySystem) { s.status.tgid++ },
		"soft limit":       func(s *fakeSecuritySystem) { s.limits[unix.RLIMIT_NOFILE] = unix.Rlimit{Cur: 2048, Max: 1024} },
		"hard limit":       func(s *fakeSecuritySystem) { s.limits[unix.RLIMIT_NOFILE] = unix.Rlimit{Cur: 1024, Max: 2048} },
		"filter changed":   func(s *fakeSecuritySystem) { s.filter[0].K++ },
		"extra filter":     func(s *fakeSecuritySystem) { s.extraFilter = true },
		"status changes":   func(s *fakeSecuritySystem) { after := s.status; after.nnp = 0; s.statusAfter = &after },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			system := newSecuritySystem(policy, true)
			mutate(system)
			if err := verifyProcess(system.pid, policy, system); err == nil {
				t.Fatal("inconsistent kernel security state passed verification")
			}
		})
	}
}

// TestStatusParsingNeverDefaultsMissingOrMalformedSecurityFacts preserves
// unknown semantics for absent, duplicate, overflowing or malformed proc fields.
func TestStatusParsingNeverDefaultsMissingOrMalformedSecurityFacts(t *testing.T) {
	policy := restrictedPolicyFixture(t)
	text := string(securityStatusText(newSecuritySystem(policy, true).status))
	for _, name := range []string{"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp", "Seccomp_filters"} {
		var kept []string
		for _, line := range strings.Split(text, "\n") {
			if !strings.HasPrefix(line, name+":") {
				kept = append(kept, line)
			}
		}
		if _, err := parseProcessStatus([]byte(strings.Join(kept, "\n"))); err == nil {
			t.Fatalf("missing %s was defaulted", name)
		}
	}
	for _, changed := range []string{text + "CapEff:\t0\n",
		strings.Replace(text, "CapEff:\t0000000000000000", "CapEff:\t10000000000000000", 1),
		strings.Replace(text, "Uid:\t1000\t1000\t1000\t1000", "Uid:\t1000", 1),
		strings.Replace(text, "Groups:\t", "Groups:\t-1", 1),
		strings.Replace(text, "NoNewPrivs:\t1", "NoNewPrivs:\ttrue", 1)} {
		if _, err := parseProcessStatus([]byte(changed)); err == nil {
			t.Fatal("malformed status was accepted")
		}
	}
}
