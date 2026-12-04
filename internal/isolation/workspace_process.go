package isolation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
)

// WorkspaceProcessExited distinguishes actual same-boot process exit/PID reuse
// from executable or cgroup drift of the original instance. Workspace cleanup
// must not use the legacy exact-evidence Present predicate as an exit proof.
// This observer sends only pidfd signal zero and closes every borrowed handle.
func WorkspaceProcessExited(ctx context.Context, ops Ops, expected ProcessEvidence) (exited bool, resultErr error) {
	if err := validateContext(ctx); err != nil {
		return false, err
	}
	if err := requireOps(ops); err != nil {
		return false, err
	}
	if err := expected.Validate(); err != nil {
		return false, err
	}
	boot, err := ops.ReadFile(bootIDPath)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(string(boot)) != expected.BootID {
		return false, fmt.Errorf("%w: Workspace exit observation belongs to another boot", ErrUnsafeIdentity)
	}
	defer func() {
		after, err := ops.ReadFile(bootIDPath)
		if err == nil && strings.TrimSpace(string(after)) != expected.BootID {
			err = ErrUnsafeIdentity
		}
		resultErr = errors.Join(resultErr, err, ctx.Err())
		if resultErr != nil {
			exited = false
		}
	}()
	fd, err := ops.PidfdOpen(expected.PID)
	if errors.Is(err, syscall.ESRCH) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, ops.Close(fd))
		if resultErr != nil {
			exited = false
		}
	}()
	// The freshly opened pidfd is a read-only kernel reference. ESRCH proves
	// that instance is gone even if procfs fields disappeared before readback.
	probe := ops.PidfdSendSignal(fd, 0)
	if errors.Is(probe, syscall.ESRCH) {
		return true, nil
	}
	if probe != nil {
		return false, probe
	}
	pid, err := readPIDFDProcessID(ctx, ops, fd)
	if err != nil {
		return false, err
	}
	if pid != expected.PID {
		return false, ErrUnsafeIdentity
	}
	stat, err := ops.ReadFile(fmt.Sprintf("/proc/%d/stat", expected.PID))
	if err != nil {
		probe := ops.PidfdSendSignal(fd, 0)
		if errors.Is(probe, syscall.ESRCH) {
			return true, nil
		}
		return false, errors.Join(err, probe)
	}
	start, err := parseProcStatStartTime(stat)
	if err != nil {
		return false, err
	}
	if start != expected.StartTime {
		return true, nil
	}
	current, err := readProcessEvidence(ctx, ops, expected.PID)
	if err != nil {
		probe := ops.PidfdSendSignal(fd, 0)
		if errors.Is(probe, syscall.ESRCH) {
			return true, nil
		}
		return false, errors.Join(err, probe)
	}
	if current.BootID != expected.BootID {
		return false, ErrUnsafeIdentity
	}
	if current.StartTime != expected.StartTime {
		return true, nil
	}
	if current != expected {
		return false, fmt.Errorf("%w: original Workspace process is live with changed executable or cgroup", ErrUnsafeIdentity)
	}
	probe = ops.PidfdSendSignal(fd, 0)
	if errors.Is(probe, syscall.ESRCH) {
		return true, nil
	}
	return false, probe
}
