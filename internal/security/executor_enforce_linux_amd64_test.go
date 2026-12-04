//go:build linux && amd64

package security

import (
	"golang.org/x/sys/unix"
	"reflect"
	"testing"
)

// TestExecutorFilterDiagnosticPure preserves actual independent bytes and
// partial errors, without treating a digest or successful dump as E admission.
func TestExecutorFilterDiagnosticPure(t *testing.T) {
	policy := restrictedPolicyFixture(t)
	for _, scenario := range []string{"actual restricted bytes", "missing filter", "extra filter", "next read failed", "PID1"} {
		t.Run(scenario, func(t *testing.T) {
			system := newSecuritySystem(policy, true)
			pid := 77
			switch scenario {
			case "missing filter":
				system.failAt = 1
			case "extra filter":
				system.extraFilter = true
			case "next read failed":
				system.failAt = 2
			case "PID1":
				pid = 1
			}
			actual := readExecutorFilterDiagnostic(pid, system)
			if scenario == "actual restricted bytes" {
				if actual.Error != "" || !actual.NextIndexAbsent || !reflect.DeepEqual(actual.Instructions, policy.Seccomp.Instructions) || actual.SHA256 != policy.Seccomp.SHA256 {
					t.Fatal("diagnostic replaced actual bytes")
				}
				actual.Instructions[0].K++
				if system.filter[0].K == actual.Instructions[0].K {
					t.Fatal("diagnostic exposes system slice")
				}
			} else if actual.Error == "" {
				t.Fatal("missing observation error")
			}
			if scenario == "PID1" && len(system.calls) != 0 {
				t.Fatal("invalid PID reached kernel")
			}
			if (scenario == "missing filter" || scenario == "PID1") && (actual.SHA256 != "" || len(actual.Instructions) != 0) {
				t.Fatal("invented bytes after failure")
			}
		})
	}
}

// TestExecutorAnchorSupervisorReadsForkThread rejects a safe-looking leader if
// the actual clone thread lacks capability, has restrictions or belongs elsewhere.
func TestExecutorAnchorSupervisorReadsForkThread(t *testing.T) {
	for _, scenario := range []string{"actual root thread", "foreign tgid", "leader status", "non PID1", "filtered", "NNP", "missing caps", "missing prlimit capability", "missing DAC read capability", "nonroot fsuid"} {
		t.Run(scenario, func(t *testing.T) {
			system := newSecuritySystem(restrictedPolicyFixture(t), false)
			system.pid, system.tid = 1, 77
			system.status.pid, system.status.tgid = 77, 1
			system.status.capabilities.Effective = ^uint64(0)
			switch scenario {
			case "foreign tgid":
				system.status.tgid = 2
			case "leader status":
				system.status.pid = 1
			case "non PID1":
				system.pid = 2
			case "filtered":
				system.status.seccomp, system.status.filters = 2, 1
			case "NNP":
				system.status.nnp = 1
			case "missing caps":
				system.status.capabilities.Effective = 0
			case "missing prlimit capability":
				system.status.capabilities.Effective &^= uint64(1) << unix.CAP_SYS_RESOURCE
			case "missing DAC read capability":
				system.status.capabilities.Effective &^= (uint64(1) << unix.CAP_DAC_OVERRIDE) | (uint64(1) << unix.CAP_DAC_READ_SEARCH)
			case "nonroot fsuid":
				system.status.uids[3] = 1000
			}
			if err := verifyExecutorAnchorSupervisor(system); (err == nil) != (scenario == "actual root thread") {
				t.Fatalf("supervisor: %v", err)
			}
			if !reflect.DeepEqual(system.calls, []string{"status"}) {
				t.Fatal("preflight mutated kernel state")
			}
		})
	}
}

// TestExecutorAnchorEnforcementRequiresExplicitEIntent checks actual E bytes,
// shared credential readback and rejection before mutation of conflicting intent.
func TestExecutorAnchorEnforcementRequiresExplicitEIntent(t *testing.T) {
	credentials := restrictedPolicyFixture(t)
	filters := executorFilterV2Fixture(t)
	system := newSecuritySystem(credentials, false)
	system.filter = append([]Instruction(nil), filters.Executor.Instructions...)
	if err := applyExecutorAnchor(credentials, filters, system); err != nil {
		t.Fatal(err)
	}
	if system.status.filters != 1 || !reflect.DeepEqual(system.filter, filters.Executor.Instructions) {
		t.Fatal("missing single actual E filter")
	}
	baseline := append([]string(nil), system.calls...)
	for index := range baseline {
		t.Run(baseline[index], func(t *testing.T) {
			failing := newSecuritySystem(credentials, false)
			failing.filter = append([]Instruction(nil), filters.Executor.Instructions...)
			failing.failAt = index + 1
			if err := applyExecutorAnchor(credentials, filters, failing); err == nil {
				t.Fatal("injected irreversible step failure accepted")
			}
		})
	}
	for _, legacy := range []ExecutorFilterPolicy{{}, executorFilterFixture(t)} {
		untouched := newSecuritySystem(credentials, false)
		if err := applyExecutorAnchor(credentials, legacy, untouched); err == nil || len(untouched.calls) != 0 {
			t.Fatal("missing/v1 E intent reached kernel mutation")
		}
	}
	changed := filters
	changed.Executor.Instructions = append([]Instruction(nil), filters.Executor.Instructions...)
	changed.Executor.Instructions[0].K++
	untouched := newSecuritySystem(credentials, false)
	if err := applyExecutorAnchor(credentials, changed, untouched); err == nil || len(untouched.calls) != 0 {
		t.Fatal("modified E reached kernel mutation")
	}
}

// TestExecutorAnchorReadbackRejectsRestrictedFilterAndExtraProgram ensures an
// ordinary restricted-v1 child cannot be mistaken for the explicitly required E.
func TestExecutorAnchorReadbackRejectsRestrictedFilterAndExtraProgram(t *testing.T) {
	credentials := restrictedPolicyFixture(t)
	filters := executorFilterV2Fixture(t)
	for _, scenario := range []string{"exact E", "restricted only", "extra filter", "status drift"} {
		t.Run(scenario, func(t *testing.T) {
			system := newSecuritySystem(credentials, true)
			if scenario != "restricted only" {
				system.filter = append([]Instruction(nil), filters.Executor.Instructions...)
			}
			if scenario == "extra filter" {
				system.extraFilter = true
			}
			if scenario == "status drift" {
				after := system.status
				after.nnp = 0
				system.statusAfter = &after
			}
			err := verifyExecutorAnchorProcess(77, credentials, filters, system)
			if (err == nil) != (scenario == "exact E") {
				t.Fatalf("unexpected readback result: %v", err)
			}
		})
	}
	// The original public policy still verifies its original exact program.
	if err := verifyProcess(77, credentials, newSecuritySystem(credentials, true)); err != nil {
		t.Fatal(err)
	}
}
