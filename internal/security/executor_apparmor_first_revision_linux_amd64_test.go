//go:build linux && amd64

package security

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// TestExecutorAAFirstChildRevision distinguishes the empty namespace's first
// notification read from a loaded policy, a malformed line and any other errno.
func TestExecutorAAFirstChildRevision(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		n           int
		err         error
		empty       bool
		want        string
	}{
		{"first", "", -1, unix.EAGAIN, true, executorAAFSMissingFirstEvent},
		{"loaded-needs-read", "", -1, unix.EAGAIN, false, ""},
		{"partial-error", "1", 1, unix.EAGAIN, true, ""},
		{"other-error", "", -1, unix.EINTR, true, ""},
		{"joined-error", "", -1, errors.Join(unix.EAGAIN, unix.EIO), true, ""},
		{"zero-bytes", "", 0, nil, true, ""},
		{"malformed", "01\n", 3, nil, false, ""},
		{"number", "12\n", 3, nil, false, "12\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf [32]byte
			copy(buf[:], tc.input)
			value, err := executorAAFirstRevision(buf[:], tc.n, tc.err, tc.empty)
			if string(value) != tc.want || (err == nil) != (tc.want != "") {
				t.Fatal("unexpected first-read result", string(value), err)
			}
		})
	}
	for _, after := range []string{"0\n", "2\n", executorAAFSMissingFirstEvent, "01\n", ""} {
		if executorAARevisionAdvance(executorAAFSMissingFirstEvent, after) == nil {
			t.Fatal("invalid first load revision", after)
		}
	}
	if err := executorAARevisionAdvance(executorAAFSMissingFirstEvent, "1\n"); err != nil {
		t.Fatal(err)
	}
}

// TestExecutorAANewbornOnlyAcceptsBoundUnloadedOwner rejects owners before
// clone binding and after policy load, preserving uncertainty on a failed check.
func TestExecutorAANewbornOnlyAcceptsBoundUnloadedOwner(t *testing.T) {
	for _, owner := range []*ExecutorAppArmorNamespaceOwner{{}, {born: true}, {born: true, loaded: true}} {
		if owner.VerifyNewborn() == nil || owner.unknown == nil {
			t.Fatal("incomplete or loaded newborn accepted")
		}
	}
}
