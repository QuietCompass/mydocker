package isolation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

// TestWorkspaceProcessExitRejectsLiveIdentityDrift models an init that leaves
// its cgroup or execs while retaining the same PID/starttime; an empty original
// cgroup cannot convert either live instance into a Workspace cleanup authority.
func TestWorkspaceProcessExitRejectsLiveIdentityDrift(t *testing.T) {
	for _, scenario := range []string{"live", "moved cgroup", "changed executable", "missing executable", "missing stat", "reused PID", "pidfd gone", "probe exited", "permission denied", "close failure", "other boot"} {
		t.Run(scenario, func(t *testing.T) {
			ops := newFakeOps()
			expected := ProcessEvidence{PID: 123, BootID: strings.TrimSpace(string(ops.files[bootIDPath])), StartTime: 777, CgroupPath: testProcessOwner().CgroupPath, Executable: testProcessOwner().Executable}
			wantExit, wantError := false, false
			switch scenario {
			case "moved cgroup":
				ops.setProcessEvidence(123, 777, "/elsewhere", expected.Executable)
				wantError = true
			case "changed executable":
				ops.setProcessEvidence(123, 777, expected.CgroupPath, "/usr/bin/another")
				wantError = true
			case "missing executable":
				ops.fail["readlink:/proc/123/exe"] = syscall.ENOENT
				wantError = true
			case "missing stat":
				ops.fail["read:/proc/123/stat"] = syscall.ENOENT
				wantError = true
			case "reused PID":
				ops.setProcessEvidence(123, 778, expected.CgroupPath, expected.Executable)
				wantExit = true
			case "pidfd gone":
				ops.fail["pidfd-open:123"] = syscall.ESRCH
				wantExit = true
			case "probe exited":
				ops.fail["pidfd-signal:0"] = syscall.ESRCH
				wantExit = true
			case "permission denied":
				ops.fail["pidfd-signal:0"] = syscall.EPERM
				wantError = true
			case "close failure":
				ops.fail[fmt.Sprintf("close:%d", ops.nextFD)] = errors.New("close failed")
				ops.fail["pidfd-signal:0"] = syscall.ESRCH
				wantError = true
			case "other boot":
				ops.files[bootIDPath] = []byte("11111111-2222-4333-8444-555555555555\n")
				wantError = true
			}
			exited, err := WorkspaceProcessExited(context.Background(), ops, expected)
			if exited != wantExit || (err != nil) != wantError {
				t.Fatalf("exited=%v err=%v, want %v/error=%v", exited, err, wantExit, wantError)
			}
			if len(ops.mutations) != 0 {
				t.Fatalf("exit observation mutated host: %v", ops.mutations)
			}
		})
	}
}
