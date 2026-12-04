//go:build linux

package slim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// workspaceQuiescenceLauncher keeps cleanup verification additive for launchers
// that can validate the original process and the backend's durable cgroup FD identity.
type workspaceQuiescenceLauncher interface {
	VerifyWorkspaceAttemptQuiescent(context.Context, providerapi.WorkspacePinPlanRequest, ResourceReference, providerapi.WorkspaceCgroupIdentity) error
}

var _ providerapi.WorkspaceQuiescenceVerifier = (*IsolationProvider)(nil)

// workspaceQuiescenceReader separates read-only kernel observations from the
// owner/receipt protocol so ordinary tests never inspect or mutate host cgroups.
type workspaceQuiescenceReader interface {
	workspaceCgroupIdentity(int) (providerapi.WorkspaceCgroupIdentity, error)
	workspaceQuiescenceBootID() (string, error)
	workspaceCgroupEmpty(int) error
}

// workspaceProcessExitReader distinguishes original-instance exit from a live
// process whose executable or cgroup changed; legacy Present cannot substitute.
type workspaceProcessExitReader interface {
	workspaceProcessExited(context.Context, isolation.ProcessEvidence) (bool, error)
}

// workspaceProcessExited consumes the strict Workspace-only isolation observer
// while leaving generic launcher Present/recovery semantics unchanged.
func (runtime systemProcessRuntime) workspaceProcessExited(ctx context.Context, expected isolation.ProcessEvidence) (bool, error) {
	return isolation.WorkspaceProcessExited(ctx, runtime.ops, expected)
}

// VerifyWorkspaceAttemptQuiescent resolves the original init receipt before
// checking same-boot exit and the exact, independently captured cgroup identity.
// It never terminates processes, removes a cgroup or infers namespace absence.
func (provider *IsolationProvider) VerifyWorkspaceAttemptQuiescent(ctx context.Context, request providerapi.WorkspacePinPlanRequest, expected providerapi.WorkspaceCgroupIdentity) error {
	if provider == nil || ctx == nil {
		return errors.New("Workspace quiescence requires provider and context")
	}
	if err := request.Validate(); err != nil {
		return err
	}
	launcher, ok := provider.launcher.(workspaceQuiescenceLauncher)
	if !ok {
		return errors.New("launcher cannot verify Workspace Attempt quiescence")
	}
	init, err := provider.resolver.Resolve(providerapi.OwnedReceiptRequest{Owner: request.Binding.Owner, Receipt: request.Init})
	if err != nil {
		return err
	}
	return launcher.VerifyWorkspaceAttemptQuiescent(ctx, request, init, expected)
}

// VerifyWorkspaceAttemptQuiescent holds the owner lock while verifying exact
// init absence, same-boot cgroup identity, empty membership and a childless
// hierarchy. Path replacement, partial reads and any Close failure reject cleanup.
func (launcher *LinuxShimLauncher) VerifyWorkspaceAttemptQuiescent(ctx context.Context, request providerapi.WorkspacePinPlanRequest, init ResourceReference, expected providerapi.WorkspaceCgroupIdentity) (resultErr error) {
	if err := launcher.validateActionReference(ctx, init); err != nil {
		return err
	}
	if err := request.Validate(); err != nil {
		return err
	}
	resolver, err := newReceiptResolver(launcher.runtimeRoot)
	if err != nil {
		return err
	}
	canonical, err := resolver.Resolve(providerapi.OwnedReceiptRequest{Owner: request.Binding.Owner, Receipt: request.Init})
	if err != nil {
		return err
	}
	if canonical != init {
		return errors.New("Workspace quiescence reference differs from its original receipt")
	}
	if expected.Device == 0 || expected.Inode == 0 || expected.MountID == 0 {
		return errors.New("Workspace quiescence needs the durable original cgroup identity")
	}
	if init.Kind != ownership.KindInitProcess || init.Owner != request.Binding.Owner || init.AttemptID != request.Binding.AttemptID || init.SandboxID != request.Binding.SandboxID || init.ReceiptEvidenceSHA256 != request.Init.EvidenceSHA256 {
		return errors.New("Workspace quiescence init differs from original lease")
	}
	if err := launcher.verifyProcessReceiptEvidence(init); err != nil {
		return err
	}
	scope, err := validateCgroupReceipt(providerapi.OwnedReceiptRequest{Owner: request.Binding.Owner, Receipt: request.Cgroup}, ownership.KindAttemptCgroup)
	if err != nil {
		return err
	}
	if scope.sandboxID != request.Binding.SandboxID || scope.attemptID != request.Binding.AttemptID {
		return errors.New("Workspace quiescence cgroup differs from original lease")
	}
	reader, ok := launcher.namespaces.(workspaceQuiescenceReader)
	if !ok {
		return errors.New("launcher lacks read-only Workspace cgroup observations")
	}
	exitReader, ok := launcher.processes.(workspaceProcessExitReader)
	if !ok {
		return errors.New("launcher lacks strict Workspace process exit observation")
	}
	lock := launcher.ownerOperationLock(request.Binding.Owner.Token)
	lock.Lock()
	defer lock.Unlock()
	boot, err := reader.workspaceQuiescenceBootID()
	if err != nil {
		return err
	}
	if boot != init.ProcessEvidence.BootID {
		return errors.New("Workspace same-boot quiescence cannot consume another boot's cgroup identity")
	}
	exited, err := exitReader.workspaceProcessExited(ctx, init.ProcessEvidence)
	if err != nil {
		return err
	}
	if !exited {
		return errors.New("Workspace init is still present")
	}
	held, err := launcher.cgroups.OpenAttempt(ctx, scope.sandboxID, scope.attemptID)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, held.Close()) }()
	identity, err := reader.workspaceCgroupIdentity(int(held.Fd()))
	if err != nil {
		return err
	}
	if identity != expected {
		return errors.New("Workspace cgroup identity changed before quiescence readback")
	}
	if err := reader.workspaceCgroupEmpty(int(held.Fd())); err != nil {
		return err
	}
	// Reopen the configured path while retaining the original descriptor. A
	// successful read of an unlinked/replaced old cgroup must not authorize cleanup.
	named, err := launcher.cgroups.OpenAttempt(ctx, scope.sandboxID, scope.attemptID)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	for _, fd := range []int{int(held.Fd()), int(named.Fd())} {
		identity, err := reader.workspaceCgroupIdentity(fd)
		if err != nil {
			return err
		}
		if identity != expected {
			return errors.New("Workspace cgroup identity changed during quiescence readback")
		}
		if err := reader.workspaceCgroupEmpty(fd); err != nil {
			return err
		}
		identity, err = reader.workspaceCgroupIdentity(fd)
		if err != nil {
			return err
		}
		if identity != expected {
			return errors.New("Workspace cgroup identity changed after quiescence readback")
		}
	}
	exited, err = exitReader.workspaceProcessExited(ctx, init.ProcessEvidence)
	if err != nil {
		return err
	}
	if !exited {
		return errors.New("Workspace init liveness changed during quiescence readback")
	}
	afterBoot, err := reader.workspaceQuiescenceBootID()
	if err != nil {
		return err
	}
	if afterBoot != boot {
		return errors.New("Workspace boot identity changed during quiescence readback")
	}
	return ctx.Err()
}

// workspaceQuiescenceBootID reads the kernel boot fact; comparison with a
// validated strong process receipt prevents same-ID evidence crossing boots.
func (runtime systemNamespaceRuntime) workspaceQuiescenceBootID() (string, error) {
	raw, err := runtime.ops.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	if len(raw) > 128 {
		return "", errors.New("oversized Workspace boot identity")
	}
	return strings.TrimSpace(string(raw)), nil
}

// workspaceCgroupEmpty reads a held cgroup descriptor's complete bounded
// membership, counters and immediate inventory without following child paths.
func (systemNamespaceRuntime) workspaceCgroupEmpty(fd int) error {
	for _, name := range []string{"cgroup.procs", "pids.current", "cgroup.events"} {
		raw, err := readWorkspaceQuiescenceFile(fd, name)
		if err != nil {
			return err
		}
		if err := validateWorkspaceQuiescenceValue(name, raw); err != nil {
			return err
		}
	}
	return readWorkspaceChildless(fd)
}

// readWorkspaceQuiescenceFile reads one fixed non-symlink pseudo-file through
// openat; an incomplete, oversized or unsuccessfully closed read is unusable.
func readWorkspaceQuiescenceFile(parent int, name string) (raw []byte, resultErr error) {
	if name != "cgroup.procs" && name != "pids.current" && name != "cgroup.events" {
		return nil, errors.New("unsupported Workspace cgroup observation")
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("Workspace cgroup observation is not a regular pseudo-file")
	}
	raw, err = io.ReadAll(io.LimitReader(file, 65537))
	if err != nil {
		return nil, err
	}
	if len(raw) > 65536 {
		return nil, errors.New("Workspace cgroup observation exceeds its complete-read bound")
	}
	return raw, nil
}

// validateWorkspaceQuiescenceValue rejects populated or malformed evidence;
// no amount of empty cgroup.procs data overrides populated descendants or pids.
func validateWorkspaceQuiescenceValue(name string, raw []byte) error {
	value := strings.TrimSpace(string(raw))
	switch name {
	case "cgroup.procs":
		if value == "" {
			return nil
		}
	case "pids.current":
		if value == "0" {
			return nil
		}
	case "cgroup.events":
		seen := make(map[string]string)
		for _, line := range strings.Split(value, "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 || (fields[0] != "populated" && fields[0] != "frozen") || (fields[1] != "0" && fields[1] != "1") {
				return errors.New("malformed Workspace cgroup.events")
			}
			if _, exists := seen[fields[0]]; exists {
				return errors.New("duplicate Workspace cgroup.events field")
			}
			seen[fields[0]] = fields[1]
		}
		if len(seen) == 2 && seen["populated"] == "0" {
			return nil
		}
	}
	return fmt.Errorf("Workspace Attempt is not verifiably quiescent: %s", name)
}

// readWorkspaceChildless enumerates a fresh directory description to EOF and
// rejects child cgroups, symlinks, special files and oversized inventories.
func readWorkspaceChildless(parent int) (resultErr error) {
	fd, err := unix.Openat(parent, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "workspace-cgroup-inventory")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	names, err := file.Readdirnames(513)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(names) > 512 {
		return errors.New("Workspace cgroup inventory exceeds complete-read bound")
	}
	for _, name := range names {
		var info unix.Stat_t
		if err := unix.Fstatat(fd, name, &info, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if info.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("Workspace cgroup contains a child or non-regular entry")
		}
	}
	// Readdirnames(n) may return a short nonempty batch without io.EOF. Require
	// the next read to reach EOF rather than mistaking a partial batch for absence.
	tail, err := file.Readdirnames(1)
	if !errors.Is(err, io.EOF) || len(tail) != 0 {
		return errors.New("Workspace cgroup inventory did not reach EOF")
	}
	return nil
}
