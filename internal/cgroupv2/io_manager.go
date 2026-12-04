package cgroupv2

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"mydocker/internal/domain"
)

// CreateAttemptWithIO is the explicit internal I/O primitive. Callers must own
// and serialize this Sandbox/Attempt and independently verify all backing
// devices. A new empty leaf receives CPU/memory/pids and complete io.max policy;
// an existing leaf is read-only and must match exactly. Only a leaf created by
// this call can be rolled back. This does not expose public I/O policy or make
// kernel device numbers into persistent identity. Legacy CreateAttempt is unchanged.
func (m *Manager) CreateAttemptWithIO(ctx context.Context, sandboxID domain.SandboxID, attemptID domain.AttemptID, limits domain.ResolvedResourceLimits, plan []IODeviceLimit) (AttemptCgroup, EffectiveLimits, []IODeviceLimit, error) {
	expectedIO, err := canonicalIOPlan(plan)
	if err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	if err := m.Preflight(ctx); err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	pageSize, err := m.probe.PageSize()
	if err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	writes, expected, err := planLimits(limits, pageSize)
	if err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	path, err := m.AttemptPath(sandboxID, attemptID)
	if err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	sandboxPath, err := m.SandboxPath(sandboxID)
	if err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	if err := m.verifyDirectory(sandboxPath); err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	_, presentErr := m.fs.Lstat(path)
	if presentErr == nil {
		return m.verifyIOAttempt(ctx, sandboxID, attemptID, expected, expectedIO)
	}
	if !errors.Is(presentErr, fs.ErrNotExist) {
		return AttemptCgroup{}, EffectiveLimits{}, nil, presentErr
	}
	for _, parent := range []string{m.config.Root, sandboxPath} {
		if err := m.enableIOControllers(ctx, parent); err != nil {
			return AttemptCgroup{}, EffectiveLimits{}, nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	if err := m.fs.Mkdir(path, 0o755); err != nil {
		// A racing creator is never reclassified as a leaf acquired by this call.
		return AttemptCgroup{}, EffectiveLimits{}, nil, fmt.Errorf("create I/O Attempt: %w", err)
	}
	fail := func(primary error) (AttemptCgroup, EffectiveLimits, []IODeviceLimit, error) {
		if cleanup := m.removeExact(path); cleanup != nil {
			primary = errors.Join(primary, fmt.Errorf("rollback I/O Attempt: %w", cleanup))
		}
		return AttemptCgroup{}, EffectiveLimits{}, nil, primary
	}
	if err := m.verifyDirectory(path); err != nil {
		return fail(err)
	}
	if err := m.requireEmptyMembership(path); err != nil {
		return fail(err)
	}
	initial, err := m.readIOMaxPath(path)
	if err != nil {
		return fail(err)
	}
	if len(initial) != 0 {
		return fail(fmt.Errorf("new Attempt has preexisting io.max rows: %w", ErrUnknownState))
	}
	for _, item := range []struct{ name, value string }{
		{"cpu.max", formatCPUMax(writes.CPU)}, {"memory.max", formatScalarLimit(writes.Memory)},
		{"pids.max", formatScalarLimit(writes.Pids)},
	} {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := m.fs.WriteFile(filepath.Join(path, item.name), []byte(item.value+"\n")); err != nil {
			return fail(fmt.Errorf("write %s: %w", item.name, err))
		}
	}
	for _, row := range expectedIO {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := m.fs.WriteFile(filepath.Join(path, "io.max"), []byte(formatIOMax(row))); err != nil {
			return fail(fmt.Errorf("write io.max: %w", err))
		}
	}
	group, effective, ioEffective, err := m.verifyIOAttempt(ctx, sandboxID, attemptID, expected, expectedIO)
	if err != nil {
		return fail(err)
	}
	return group, effective, ioEffective, nil
}

// enableIOControllers validates delegation and checks cancellation immediately
// before each side effect; parents stay process-free and are never deleted.
func (m *Manager) enableIOControllers(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.requireControllers(path); err != nil {
		return err
	}
	controllers, err := m.fs.ReadFile(filepath.Join(path, "cgroup.controllers"))
	if err != nil {
		return err
	}
	if !wordSet(string(controllers))["io"] {
		return fmt.Errorf("I/O controller unavailable: %w", ErrUnsupported)
	}
	if err := m.requireEmptyMembership(path); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.fs.WriteFile(filepath.Join(path, "cgroup.subtree_control"), []byte("+cpu +memory +pids +io\n")); err != nil {
		return err
	}
	return m.requireIOEnabled(path)
}

// requireIOEnabled reads the full required delegation without changing it.
func (m *Manager) requireIOEnabled(path string) error {
	raw, err := m.fs.ReadFile(filepath.Join(path, "cgroup.subtree_control"))
	if err != nil {
		return err
	}
	set := wordSet(string(raw))
	for _, controller := range []string{"cpu", "memory", "pids", "io"} {
		if !set[controller] {
			return fmt.Errorf("required %s delegation missing: %w", controller, ErrEffectiveMismatch)
		}
	}
	return nil
}

// verifyIOAttempt checks complete readback and delegation without repairing a
// mismatched existing leaf, including a running Attempt on transport replay.
func (m *Manager) verifyIOAttempt(ctx context.Context, sandboxID domain.SandboxID, attemptID domain.AttemptID, expected EffectiveLimits, expectedIO []IODeviceLimit) (AttemptCgroup, EffectiveLimits, []IODeviceLimit, error) {
	if err := ctx.Err(); err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	path, err := m.AttemptPath(sandboxID, attemptID)
	if err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	if err := m.verifyDirectory(path); err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	for _, parent := range []string{m.config.Root, filepath.Dir(path)} {
		if err := m.requireIOEnabled(parent); err != nil {
			return AttemptCgroup{}, EffectiveLimits{}, nil, err
		}
	}
	effective, err := m.readEffectiveLimitsPath(path)
	if err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	ioEffective, err := m.readIOMaxPath(path)
	if err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	if !effective.Equal(expected) || !equalIOPlan(ioEffective, expectedIO) {
		return AttemptCgroup{}, EffectiveLimits{}, nil, ErrEffectiveMismatch
	}
	if err := ctx.Err(); err != nil {
		return AttemptCgroup{}, EffectiveLimits{}, nil, err
	}
	return AttemptCgroup{SandboxID: sandboxID, AttemptID: attemptID, Path: path}, effective, ioEffective, nil
}

// ReadIOLimits returns the complete, sorted io.max inventory for an owned leaf;
// the caller remains responsible for receipt and device identity verification.
func (m *Manager) ReadIOLimits(ctx context.Context, sandboxID domain.SandboxID, attemptID domain.AttemptID) ([]IODeviceLimit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := m.AttemptPath(sandboxID, attemptID)
	if err != nil {
		return nil, err
	}
	if err := m.verifyDirectory(path); err != nil {
		return nil, err
	}
	rows, err := m.readIOMaxPath(path)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}

// readIOMaxPath never filters foreign rows or silently treats read failure as
// unlimited enforcement; malformed evidence blocks creation and recovery.
func (m *Manager) readIOMaxPath(path string) ([]IODeviceLimit, error) {
	raw, err := m.fs.ReadFile(filepath.Join(path, "io.max"))
	if err != nil {
		return nil, fmt.Errorf("read io.max: %w", err)
	}
	return parseIOMax(raw)
}
