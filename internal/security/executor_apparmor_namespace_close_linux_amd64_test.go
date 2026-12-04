//go:build linux && amd64

package security

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

type executorAACloseProbe struct {
	calls      []string
	fail       string
	count      map[string]int
	closeCount int
}

// step records each real lifecycle boundary and injects one deterministic failure.
func (probe *executorAACloseProbe) step(name string) error {
	probe.calls = append(probe.calls, name)
	probe.count[name]++
	if name == probe.fail {
		return errors.New("injected " + name)
	}
	return nil
}

// verify models a bracketed comparison of held and current parent/child originals.
func (probe *executorAACloseProbe) verify() error { return probe.step("verify") }

// reaped models a retained clone-pidfd observation, never a caller-supplied PID.
func (probe *executorAACloseProbe) reaped() error { return probe.step("reaped") }

// namespace models the retained runtime nsfs identity check after actual reaping.
func (probe *executorAACloseProbe) namespace() error { return probe.step("namespace") }

// policy models independent revision plus full original profile/blob readback.
func (probe *executorAACloseProbe) policy() error { return probe.step("policy") }

// remove models the one permitted removal effect through an original directory.
func (probe *executorAACloseProbe) remove() error { return probe.step("remove") }

// close records consuming original-FD closes; an injected error still consumes it.
func (probe *executorAACloseProbe) close(file *os.File) error {
	probe.closeCount++
	return probe.step("close")
}

// newExecutorAACloseTestOwner uses inert File structs only behind private fake
// syscall operations; it never opens or closes a host descriptor or AA namespace.
func newExecutorAACloseTestOwner(runtime bool) (*ExecutorAppArmorNamespaceOwner, *executorAACloseProbe) {
	probe := &executorAACloseProbe{count: map[string]int{}}
	owner := &ExecutorAppArmorNamespaceOwner{parent: &os.File{}, namespaces: &os.File{}, child: &os.File{}, initialRevision: "0\n", closeOperations: probe}
	if runtime {
		owner.born = true
		owner.runtimePIDFD = &os.File{}
		owner.runtimeNamespace = &os.File{}
		owner.runtimeStart = 41
		owner.runtimePID = 9
	}
	return owner, probe
}

// TestExecutorAANamespaceCloseOrder requires all real-owner readbacks before
// removal, then consumes every FD once and preserves successful idempotency.
func TestExecutorAANamespaceCloseOrder(t *testing.T) {
	for _, runtime := range []bool{false, true} {
		owner, probe := newExecutorAACloseTestOwner(runtime)
		closeOwner := owner.CloseBeforeBirth
		if runtime {
			closeOwner = owner.Close
		}
		if err := closeOwner(); err != nil {
			t.Fatal(err)
		}
		want := []string{"verify", "policy", "verify", "remove", "close", "close", "close"}
		if runtime {
			want = []string{"verify", "reaped", "namespace", "policy", "verify", "reaped", "remove", "close", "close", "close", "close", "close"}
		}
		if !reflect.DeepEqual(probe.calls, want) {
			t.Fatalf("calls=%v want=%v", probe.calls, want)
		}
		if err := closeOwner(); err != nil || !reflect.DeepEqual(probe.calls, want) {
			t.Fatalf("second close changed outcome/effects: %v %v", err, probe.calls)
		}
		if owner.parent != nil || owner.namespaces != nil || owner.child != nil || owner.runtimePIDFD != nil || owner.runtimeNamespace != nil {
			t.Fatal("owned slot not consumed")
		}
	}
}

// TestExecutorAANamespaceReadOrRemoveFailureStaysUnknown rejects retry after
// identity/policy/pidfd failures and never issues later removal or FD effects.
func TestExecutorAANamespaceReadOrRemoveFailureStaysUnknown(t *testing.T) {
	for _, failure := range []string{"verify", "reaped", "namespace", "policy", "remove"} {
		t.Run(failure, func(t *testing.T) {
			owner, probe := newExecutorAACloseTestOwner(true)
			probe.fail = failure
			first := owner.Close()
			if first == nil || owner.unknown == nil {
				t.Fatal("failure did not taint")
			}
			calls := append([]string(nil), probe.calls...)
			probe.fail = ""
			if err := owner.Close(); err == nil || err.Error() != first.Error() || !reflect.DeepEqual(probe.calls, calls) {
				t.Fatalf("retry laundered original failure: %v %v", err, probe.calls)
			}
			if probe.closeCount != 0 || probe.count["remove"] > 1 || failure != "remove" && probe.count["remove"] != 0 {
				t.Fatalf("unexpected effects: %v", probe.calls)
			}
			if owner.parent == nil || owner.child == nil || owner.runtimePIDFD == nil {
				t.Fatal("unknown originals discarded")
			}
		})
	}
}

// TestExecutorAANamespaceLateCloseConsumesAllAndRemembersError covers the real
// remove-to-close state transition: retry cannot hide errors or close reused FDs.
func TestExecutorAANamespaceLateCloseConsumesAllAndRemembersError(t *testing.T) {
	owner, probe := newExecutorAACloseTestOwner(true)
	probe.fail = "close"
	first := owner.Close()
	if first == nil || !owner.closeAttempted || owner.unknown == nil || probe.closeCount != 5 || probe.count["remove"] != 1 {
		t.Fatalf("first close=%v calls=%v", first, probe.calls)
	}
	calls := append([]string(nil), probe.calls...)
	probe.fail = ""
	if err := owner.Close(); err == nil || err.Error() != first.Error() || !reflect.DeepEqual(probe.calls, calls) {
		t.Fatalf("late Close error forgotten: %v", err)
	}
	if owner.parent != nil || owner.child != nil || owner.runtimePIDFD != nil {
		t.Fatal("consumed original still reusable")
	}
}

// TestExecutorAANamespaceCannotGuessAbsentRuntime forbids cross-mode cleanup,
// missing clone originals, prior taint and loaded-policy prebirth removal.
func TestExecutorAANamespaceCannotGuessAbsentRuntime(t *testing.T) {
	for _, mutate := range []func(*ExecutorAppArmorNamespaceOwner){func(o *ExecutorAppArmorNamespaceOwner) { o.born = false }, func(o *ExecutorAppArmorNamespaceOwner) { o.runtimePIDFD = nil }, func(o *ExecutorAppArmorNamespaceOwner) { o.runtimeNamespace = nil }, func(o *ExecutorAppArmorNamespaceOwner) { o.runtimeStart = 0 }, func(o *ExecutorAppArmorNamespaceOwner) { o.unknown = errors.New("lost actual session") }} {
		owner, probe := newExecutorAACloseTestOwner(true)
		mutate(owner)
		if owner.Close() == nil || len(probe.calls) != 0 {
			t.Fatal("missing original authorized effects")
		}
	}
	for _, mutate := range []func(*ExecutorAppArmorNamespaceOwner){func(o *ExecutorAppArmorNamespaceOwner) { o.born = true }, func(o *ExecutorAppArmorNamespaceOwner) { o.loaded = true }, func(o *ExecutorAppArmorNamespaceOwner) { o.unknown = errors.New("possible partial birth") }} {
		owner, probe := newExecutorAACloseTestOwner(false)
		mutate(owner)
		if owner.CloseBeforeBirth() == nil || len(probe.calls) != 0 {
			t.Fatal("possible runtime removed before birth")
		}
	}
}

// TestExecutorAANamespaceRevisionIsExactlyOneLoad rejects aliases, overflow,
// unchanged snapshots and unrelated policy changes while allowing its own load.
func TestExecutorAANamespaceRevisionIsExactlyOneLoad(t *testing.T) {
	for _, pair := range [][2]string{{"0\n", "1\n"}, {"19\n", "20\n"}} {
		if err := executorAARevisionAdvance(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range [][2]string{{"0\n", "0\n"}, {"0\n", "2\n"}, {"00\n", "1\n"}, {"0", "1\n"}, {"0\n", " 1\n"}, {"-1\n", "0\n"}, {"9223372036854775807\n", "9223372036854775808\n"}} {
		if executorAARevisionAdvance(pair[0], pair[1]) == nil {
			t.Fatalf("accepted %q", pair)
		}
	}
}

// TestExecutorAAChildIdentityRejectsForgedProcEvidence exercises actual parser
// boundaries before any retained pidfd can be attributed to a newborn PID1.
func TestExecutorAAChildIdentityRejectsForgedProcEvidence(t *testing.T) {
	fields := []string{"S", "42", "0", "0"}
	for len(fields) < 19 {
		fields = append(fields, "0")
	}
	fields = append(fields, "123")
	raw := "77 (fixed) " + strings.Join(fields, " ") + "\n"
	if got, err := executorAAChildStat([]byte(raw), 77, 42); err != nil || got != 123 {
		t.Fatalf("valid child: %d %v", got, err)
	}
	for _, bad := range []string{strings.Replace(raw, "77 (", "77x(", 1), strings.Replace(raw, ") S", ")S", 1), strings.Replace(raw, ") S", ") Z", 1), strings.Replace(raw, "S 42", "S 41", 1), strings.Replace(raw, "123\n", "0123\n", 1), strings.TrimSuffix(raw, "\n")} {
		if _, err := executorAAChildStat([]byte(bad), 77, 42); err == nil {
			t.Fatalf("accepted forged stat %q", bad)
		}
	}
	status := "Pid:\t77\nTgid:\t77\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nNSpid:\t77\t1\n"
	if err := executorAANewbornStatus([]byte(status), 77); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{status + "Pid:\t77\n", strings.Replace(status, "77\t1", "77\t2", 1), strings.Replace(status, "Uid:\t0", "Uid:\t1", 1), strings.Replace(status, "Tgid:\t77", "Tgid:\t78", 1)} {
		if executorAANewbornStatus([]byte(bad), 77) == nil {
			t.Fatal("forged newborn accepted")
		}
	}
	for _, raw := range []string{"Pid:\t77\n", "Pid:\t-1\n"} {
		if _, err := executorAAPIDFDInfo([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"Pid:\t077\n", "Pid:\t0\n", "Pid:\t1\n", "Pid:\t77\nPid:\t77\n", "Pid:\t77"} {
		if _, err := executorAAPIDFDInfo([]byte(raw)); err == nil {
			t.Fatalf("pidfd accepted %q", raw)
		}
	}
}

// TestVerifyReleasedAppArmorRequiresActualRetirement rejects live owners and
// an ordinary filesystem even if all in-memory closure flags have been set.
func TestVerifyReleasedAppArmorRequiresActualRetirement(t *testing.T) {
	parent, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	owner := &ExecutorAppArmorNamespaceOwner{name: "mydocker-" + strings.Repeat("a", 64)}
	if err := owner.VerifyReleased(parent); err == nil {
		t.Fatal("accepted owner with live resources")
	}
	owner.born = true
	owner.closeAttempted = true
	if err := owner.VerifyReleased(parent); err == nil {
		t.Fatal("accepted ordinary directory for retired AppArmor")
	}
}
