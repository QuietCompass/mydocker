//go:build linux && amd64

package security

import (
	"reflect"
	"strings"
	"testing"
)

// TestExecutorStorageAnchorInstallsOriginalGuardBeforeE interprets each prior
// filter during installation and preserves all three immutable compiler bytes.
func TestExecutorStorageAnchorInstallsOriginalGuardBeforeE(t *testing.T) {
	credentials, filters := restrictedPolicyFixture(t), executorFilterV2Fixture(t)
	guard := storageGuardFixture(t)
	system := newStorageGuardSystem(t, credentials, guard, false)
	if err := applyExecutorStorageAnchor(credentials, filters, system); err != nil {
		t.Fatal(err)
	}
	if len(system.filters) != 2 || !reflect.DeepEqual(system.filters[0], guard.Seccomp.Instructions) || !reflect.DeepEqual(system.filters[1], filters.Executor.Instructions) {
		t.Fatal("guard/E installation changed")
	}
	for i := range system.calls {
		bad := newStorageGuardSystem(t, credentials, guard, false)
		bad.failAt = i + 1
		if err := applyExecutorStorageAnchor(credentials, filters, bad); err == nil {
			t.Fatal("ambiguous installation accepted", i)
		}
	}
}

// TestExecutorStorageCommandAddsOnlyC proves that inherited storage and E are
// neither replaced nor reinstalled, including positive TSYNC and count faults.
func TestExecutorStorageCommandAddsOnlyC(t *testing.T) {
	for _, scenario := range []string{"exact", "missing-guard", "extra", "UID", "positive", "noop"} {
		t.Run(scenario, func(t *testing.T) {
			credentials, filters := restrictedPolicyFixture(t), executorFilterV2Fixture(t)
			guard := storageGuardFixture(t)
			system := newStorageGuardSystem(t, credentials, guard, true)
			system.filters[1] = append([]Instruction(nil), filters.Executor.Instructions...)
			switch scenario {
			case "missing-guard":
				system.status.filters = 1
			case "extra":
				system.status.filters = 3
			case "UID":
				system.status.uids[3]++
			case "positive":
				system.positiveInstall = 1
			case "noop":
				system.noOpInstall = 1
			}
			err := applyExecutorStorageCommand(credentials, filters, system)
			if (err == nil) != (scenario == "exact") {
				t.Fatal("unexpected command addition", err)
			}
			if scenario == "exact" {
				if system.installCalls != 1 || len(system.filters) != 3 || !reflect.DeepEqual(system.filters[2], filters.Command.Instructions) {
					t.Fatal("C not added exactly once")
				}
				for _, call := range system.calls {
					if call != "status" && call != "seccomp" && !strings.HasPrefix(call, "readlimit:") {
						t.Fatal("unexpected mutation", call)
					}
				}
			} else if scenario != "positive" && scenario != "noop" && system.installCalls != 0 {
				t.Fatal("invalid inherited identity reached mutation")
			}
		})
	}
}

// TestExecutorStorageRootReadbackRequiresWholeOrderedStack rejects a correct
// count paired with altered/duplicate/reversed instructions or extra programs.
func TestExecutorStorageRootReadbackRequiresWholeOrderedStack(t *testing.T) {
	for _, role := range []string{"executor", "command"} {
		for _, scenario := range []string{"exact", "reversed", "changed", "missing", "extra"} {
			t.Run(role+"/"+scenario, func(t *testing.T) {
				credentials, filters := restrictedPolicyFixture(t), executorFilterV2Fixture(t)
				guard := storageGuardFixture(t)
				system := newStorageGuardSystem(t, credentials, guard, true)
				system.filters[1] = append([]Instruction(nil), filters.Executor.Instructions...)
				if role == "command" {
					system.filters = append(system.filters, append([]Instruction(nil), filters.Command.Instructions...))
					system.status.filters = 3
				}
				switch scenario {
				case "reversed":
					system.filters[0], system.filters[1] = system.filters[1], system.filters[0]
				case "changed":
					system.filters[1][0].K++
				case "missing":
					system.filters = system.filters[:len(system.filters)-1]
				case "extra":
					system.filters = append(system.filters, system.filters[0])
				}
				err := verifyExecutorStorageProcess(77, credentials, filters, role, system)
				if (err == nil) != (scenario == "exact") {
					t.Fatal("kernel stack mismatch", err)
				}
			})
		}
	}
}
