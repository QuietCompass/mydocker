//go:build linux && amd64

package cgroupv2

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// ioGatedFixture supplies only deterministic controller streams and faults;
// these ordinary tests never open a real cgroup or claim native enforcement.
func ioGatedFixture(failWrite int) (*GatedIO, []IODeviceLimit, *[]string) {
	calls := []string{}
	rows := ""
	swap := "max\n"
	limits := IOLimits{ReadBytesPerSecond: ScalarLimit{Value: 1024}, WriteBytesPerSecond: ScalarLimit{Value: 2048}, ReadIOPS: ScalarLimit{Value: 4}, WriteIOPS: ScalarLimit{Value: 8}}
	plan := []IODeviceLimit{{Device: IODevice{Major: 8, Minor: 0}, Limits: limits}, {Device: IODevice{Major: 8, Minor: 16}, Limits: limits}}
	session := &GatedIO{testOps: &gatedIOTestOps{verify: func(context.Context) error { return nil }, read: func(name string) ([]byte, error) {
		switch name {
		case "io.max":
			return []byte(rows), nil
		case "memory.swap.current":
			return []byte("0\n"), nil
		case "memory.swap.max":
			return []byte(swap), nil
		}
		return nil, errors.New("unexpected control")
	}, write: func(name, value string) error {
		calls = append(calls, name+"="+value)
		if name == "io.max" {
			rows += value
		} else if name == "memory.swap.max" {
			swap = value
		} else {
			return errors.New("unexpected write")
		}
		// Model a response lost after the kernel consumed bytes, not a safe failure
		// before the syscall. A second ApplyOnce must never try to repair this.
		if len(calls) == failWrite {
			return errors.New("write/close response lost")
		}
		return nil
	}}}
	return session, plan, &calls
}

// TestIOGatedPartialIsSticky checks every possible effect boundary and proves
// only full exact readback can succeed after a lost response; no retry writes.
func TestIOGatedPartialIsSticky(t *testing.T) {
	for _, fault := range []int{1, 2, 3} {
		t.Run(string(rune('0'+fault)), func(t *testing.T) {
			session, plan, calls := ioGatedFixture(fault)
			if session.ApplyOnce(context.Background(), plan) == nil {
				t.Fatal("lost effect response accepted")
			}
			count := len(*calls)
			if session.ApplyOnce(context.Background(), plan) == nil || len(*calls) != count {
				t.Fatal("partial effect repaired or retried")
			}
			err := session.Inspect(context.Background(), plan)
			if fault < 3 && err == nil {
				t.Fatal("partial device coverage accepted")
			}
			if fault == 3 && err != nil {
				t.Fatal("complete exact readback unavailable", err)
			}
			if len(*calls) != count {
				t.Fatal("readback wrote controls")
			}
			for _, call := range *calls {
				if strings.Contains(call, "max=max") || strings.Contains(call, "rbps=max") {
					t.Fatal("cleanup weakened finite policy")
				}
			}
		})
	}
}

// TestIOGatedReadOnlyAndGateDrift rejects restored write authority and a changed
// original owner even when all controller bytes happen to match the policy.
func TestIOGatedReadOnlyAndGateDrift(t *testing.T) {
	session, plan, calls := ioGatedFixture(0)
	if err := session.ApplyOnce(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	count := len(*calls)
	session.readOnly = true
	session.consumed = false
	if session.ApplyOnce(context.Background(), plan) == nil || len(*calls) != count {
		t.Fatal("restored session wrote")
	}
	changed := errors.New("original cgroup/namespace/gate changed")
	session.testOps.verify = func(context.Context) error { return changed }
	if !errors.Is(session.Inspect(context.Background(), plan), changed) {
		t.Fatal("matching bytes hid identity/gate drift")
	}
	if len(*calls) != count {
		t.Fatal("identity error caused effect")
	}
}

// ioClosingDirectory records one consumed close result without a kernel FD.
type ioClosingDirectory struct {
	calls int
	err   error
}

// Fd is unreachable in the Close-only fixture and never names a host descriptor.
func (directory *ioClosingDirectory) Fd() uintptr { return 0 }

// Close models an uncertain consumed FD; retry must not silently clear its error.
func (directory *ioClosingDirectory) Close() error { directory.calls++; return directory.err }

// TestIOGatedCloseRetainsFailure verifies idempotence means returning the first
// uncertain result, not calling Close again or replacing failure with success.
func TestIOGatedCloseRetainsFailure(t *testing.T) {
	failure := errors.New("close uncertain")
	directory := &ioClosingDirectory{err: failure}
	session := &GatedIO{directory: directory}
	for i := 0; i < 3; i++ {
		if !errors.Is(session.Close(), failure) {
			t.Fatal("lost original close failure")
		}
	}
	if directory.calls != 1 || session.directory != nil {
		t.Fatal("original FD not consumed exactly once")
	}
}
