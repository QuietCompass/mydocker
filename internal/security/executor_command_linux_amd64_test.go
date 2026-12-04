//go:build linux && amd64

package security

import (
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// commandSecurityFixture starts from independently retained inherited E bytes;
// the existing BPF interpreter checks whether addition is actually permitted.
func commandSecurityFixture(t *testing.T) (*storageGuardSystem, Policy, ExecutorFilterPolicy) {
	t.Helper()
	credentials, filters := restrictedPolicyFixture(t), executorFilterV2Fixture(t)
	system := &storageGuardSystem{fakeSecuritySystem: newSecuritySystem(credentials, true), t: t}
	system.filters = [][]Instruction{append([]Instruction(nil), filters.Executor.Instructions...)}
	return system, credentials, filters
}

// TestExecutorCommandAddsOnlyC proves no credentials/limits/E reinstallation and
// rejects all inherited-state mismatches and positive TSYNC failure returns.
func TestExecutorCommandAddsOnlyC(t *testing.T) {
	system, credentials, filters := commandSecurityFixture(t)
	if err := applyExecutorCommand(credentials, filters, system); err != nil {
		t.Fatal(err)
	}
	if system.installCalls != 1 || len(system.filters) != 2 || !reflect.DeepEqual(system.filters[0], filters.Executor.Instructions) || !reflect.DeepEqual(system.filters[1], filters.Command.Instructions) {
		t.Fatal("command did not add exactly one C")
	}
	for _, call := range system.calls {
		if call != "status" && call != "seccomp" && !strings.HasPrefix(call, "readlimit:") {
			t.Fatalf("unexpected command mutation or introspection: %s", call)
		}
	}
	for _, scenario := range []string{"PID1", "nonleader", "UID", "caps", "NNP", "no E", "extra E", "limit", "positive TID", "no-op", "v1"} {
		t.Run(scenario, func(t *testing.T) {
			bad, p, f := commandSecurityFixture(t)
			switch scenario {
			case "PID1":
				bad.pid, bad.tid = 1, 1
			case "nonleader":
				bad.tid++
			case "UID":
				bad.status.uids[3]++
			case "caps":
				bad.status.capabilities.Ambient = 1
			case "NNP":
				bad.status.nnp = 0
			case "no E":
				bad.status.filters = 0
			case "extra E":
				bad.status.filters = 2
			case "limit":
				bad.limits[unix.RLIMIT_NOFILE] = unix.Rlimit{Cur: 1, Max: 1}
			case "positive TID":
				bad.positiveInstall = 1
			case "no-op":
				bad.noOpInstall = 1
			case "v1":
				f = executorFilterFixture(t)
			}
			if err := applyExecutorCommand(p, f, bad); err == nil {
				t.Fatal("invalid inherited/addition state accepted")
			}
			if scenario != "positive TID" && scenario != "no-op" && bad.installCalls != 0 {
				t.Fatal("invalid preflight reached C addition")
			}
		})
	}
	for i := range system.calls {
		bad, p, f := commandSecurityFixture(t)
		bad.failAt = i + 1
		if err := applyExecutorCommand(p, f, bad); err == nil {
			t.Fatalf("accepted syscall failure at %d", i)
		}
	}
}

// TestExecutorCommandRootReadback binds both full programs in oldest-first
// order, rejects duplicates/extra filters and never accepts count alone.
func TestExecutorCommandRootReadback(t *testing.T) {
	for _, scenario := range []string{"exact", "reversed", "duplicate E", "extra", "byte changed", "missing", "status drift"} {
		t.Run(scenario, func(t *testing.T) {
			system, p, f := commandSecurityFixture(t)
			system.filters = append(system.filters, append([]Instruction(nil), f.Command.Instructions...))
			system.status.filters = 2
			switch scenario {
			case "reversed":
				system.filters[0], system.filters[1] = system.filters[1], system.filters[0]
			case "duplicate E":
				system.filters[1] = system.filters[0]
			case "extra":
				system.filters = append(system.filters, system.filters[1])
			case "byte changed":
				system.filters[1][0].K++
			case "missing":
				system.filters = system.filters[:1]
			case "status drift":
				after := system.status
				after.nnp = 0
				system.statusAfter = &after
			}
			if err := verifyExecutorCommandProcess(77, p, f, system); (err == nil) != (scenario == "exact") {
				t.Fatalf("readback %s: %v", scenario, err)
			}
		})
	}
}
