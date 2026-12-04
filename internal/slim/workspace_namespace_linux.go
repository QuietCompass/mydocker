//go:build linux

package slim

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// workspaceNamespaceLauncher exposes only a synchronous borrowed descriptor;
// the callback may neither retain nor close it and legacy launchers opt out.
type workspaceNamespaceLauncher interface {
	WithWorkspaceMountNamespace(context.Context, providerapi.WorkspacePinPlanRequest, ResourceReference, ResourceReference, func(context.Context, int, providerapi.WorkspaceNamespaceReadback) error) error
}

// WithWorkspaceMountNamespace resolves original receipts through the normal
// slim authority boundary before permitting one strongly verified borrowed FD.
func (provider *IsolationProvider) WithWorkspaceMountNamespace(ctx context.Context, request providerapi.WorkspacePinPlanRequest, action func(context.Context, int, providerapi.WorkspaceNamespaceReadback) error) error {
	if ctx == nil || action == nil {
		return errors.New("Workspace namespace borrowing requires context and callback")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := request.Validate(); err != nil {
		return err
	}
	launcher, ok := provider.launcher.(workspaceNamespaceLauncher)
	if !ok {
		return errors.New("launcher does not support strong Workspace namespace borrowing")
	}
	process, err := provider.resolver.Resolve(providerapi.OwnedReceiptRequest{Owner: request.Binding.Owner, Receipt: request.Init})
	if err != nil {
		return err
	}
	mount, err := provider.resolver.resolve(request.MountNamespace)
	if err != nil {
		return err
	}
	return launcher.WithWorkspaceMountNamespace(ctx, request, process, mount, action)
}

// WithWorkspaceMountNamespace retains the owner operation lock and verifies
// strong process, immutable config and namespace both before and after callback.
// It closes all temporary handles and never reports success after cleanup error.
func (launcher *LinuxShimLauncher) WithWorkspaceMountNamespace(ctx context.Context, request providerapi.WorkspacePinPlanRequest, init, mount ResourceReference, action func(context.Context, int, providerapi.WorkspaceNamespaceReadback) error) (resultErr error) {
	if action == nil {
		return errors.New("Workspace namespace callback must not be nil")
	}
	if err := request.Validate(); err != nil {
		return err
	}
	resolver, err := newReceiptResolver(launcher.runtimeRoot)
	if err != nil {
		return err
	}
	for _, item := range []struct {
		receipt   ownership.Receipt
		reference ResourceReference
	}{{request.Init, init}, {request.MountNamespace, mount}} {
		canonical, err := resolver.resolve(item.receipt)
		if err != nil {
			return err
		}
		if canonical != item.reference {
			return errors.New("Workspace namespace reference differs from its original receipt")
		}
	}
	for _, ref := range []ResourceReference{init, mount} {
		if err := launcher.validateActionReference(ctx, ref); err != nil {
			return err
		}
		if ref.Owner != request.Binding.Owner || ref.AttemptID != request.Binding.AttemptID || ref.SandboxID != request.Binding.SandboxID || ref.ProcessEvidence != init.ProcessEvidence || ref.Paths != init.Paths {
			return errors.New("Workspace namespace references differ from exact init lease")
		}
	}
	if init.Kind != ownership.KindInitProcess || mount.Kind != ownership.KindMountNamespace || init.ReceiptEvidenceSHA256 != request.Init.EvidenceSHA256 || mount.ReceiptEvidenceSHA256 != request.MountNamespace.EvidenceSHA256 {
		return errors.New("Workspace namespace references differ from original receipts")
	}
	cgroupScope, err := validateCgroupReceipt(providerapi.OwnedReceiptRequest{Owner: request.Binding.Owner, Receipt: request.Cgroup}, ownership.KindAttemptCgroup)
	if err != nil {
		return err
	}
	if cgroupScope.sandboxID != request.Binding.SandboxID || cgroupScope.attemptID != request.Binding.AttemptID {
		return errors.New("Workspace cgroup receipt differs from immutable lease")
	}
	nsReader, ok := launcher.namespaces.(workspaceNamespaceIdentityReader)
	if !ok {
		return errors.New("namespace runtime lacks Workspace descriptor identity")
	}
	lock := launcher.ownerOperationLock(request.Binding.Owner.Token)
	lock.Lock()
	defer lock.Unlock()
	process, present, err := launcher.restoreActionProcess(ctx, init)
	if err != nil {
		return err
	}
	if !present {
		return errors.New("Workspace namespace init is not verified present")
	}
	defer func() { resultErr = errors.Join(resultErr, process.Close()) }()
	config, err := launcher.loadActionRuntimeConfig(init)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(config.Workspace, &request.Binding) {
		return errors.New("Workspace namespace lease differs from immutable runtime config")
	}
	if err := request.Binding.ValidateFor(config.Owner, config.SandboxID, config.AttemptID, config.WorkspaceImageDigest, config.Process); err != nil {
		return err
	}
	cgroupReader, ok := launcher.namespaces.(workspaceCgroupIdentityReader)
	if !ok {
		return errors.New("Workspace namespace requires actual cgroup identity")
	}
	membershipReader, ok := launcher.namespaces.(workspaceCgroupMembershipReader)
	if !ok {
		return errors.New("Workspace namespace requires retained cgroup membership")
	}
	cgroup, err := launcher.cgroups.OpenAttempt(ctx, request.Binding.SandboxID, request.Binding.AttemptID)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, cgroup.Close()) }()
	cgroupIdentity, err := cgroupReader.workspaceCgroupIdentity(int(cgroup.Fd()))
	if err != nil {
		return err
	}
	if err := cgroupIdentity.Validate(); err != nil {
		return err
	}
	verifiedPID, err := process.VerifiedPID(ctx)
	if err != nil {
		return err
	}
	if err := membershipReader.workspaceCgroupContainsPID(int(cgroup.Fd()), verifiedPID); err != nil {
		return err
	}
	if err := process.Verify(ctx); err != nil {
		return err
	}
	handle, err := launcher.namespaces.Open(ctx, process, isolation.NamespaceMount)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, handle.Close()) }()
	if _, err := launcher.verifyActionNamespace(ctx, process, handle, isolation.NamespaceMount, mount.LauncherEvidenceSHA256); err != nil {
		return err
	}
	fd, evidence, err := handle.Duplicate(ctx)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, launcher.namespaces.CloseFD(fd)) }()
	digest, err := ownership.EvidenceDigest(evidence)
	if err != nil {
		return err
	}
	if digest != mount.LauncherEvidenceSHA256 {
		return errors.New("Workspace namespace duplicate differs from retained authority")
	}
	identity, err := nsReader.workspaceNamespaceIdentity(fd)
	if err != nil {
		return err
	}
	if err := identity.Validate(); err != nil {
		return err
	}
	if identity.Inode != evidence.Inode {
		return errors.New("Workspace namespace FD differs from verified inode")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	actionErr := action(ctx, fd, providerapi.WorkspaceNamespaceReadback{BootID: init.ProcessEvidence.BootID, Namespace: identity, Cgroup: cgroupIdentity})
	after, fdErr := nsReader.workspaceNamespaceIdentity(fd)
	if fdErr == nil && after != identity {
		fdErr = errors.New("Workspace namespace descriptor changed during callback")
	}
	_, namespaceErr := launcher.verifyActionNamespace(ctx, process, handle, isolation.NamespaceMount, mount.LauncherEvidenceSHA256)
	processErr := process.Verify(ctx)
	cgroupErr := launcher.verifyActionCgroup(ctx, init, process)
	afterConfig, configErr := launcher.loadActionRuntimeConfig(init)
	if configErr == nil && afterConfig.WrapperEvidence != config.WrapperEvidence {
		configErr = errors.New("Workspace runtime config changed during callback")
	}
	afterCgroup, cgroupIdentityErr := cgroupReader.workspaceCgroupIdentity(int(cgroup.Fd()))
	if cgroupIdentityErr == nil && afterCgroup != cgroupIdentity {
		cgroupIdentityErr = errors.New("Workspace held cgroup identity changed during callback")
	}
	membershipErr := membershipReader.workspaceCgroupContainsPID(int(cgroup.Fd()), verifiedPID)
	pathErr := launcher.verifyWorkspaceCgroupPath(ctx, request, cgroupReader, cgroupIdentity)
	return errors.Join(actionErr, fdErr, namespaceErr, processErr, cgroupErr, configErr, cgroupIdentityErr, membershipErr, pathErr, ctx.Err())
}

// verifyWorkspaceCgroupPath reopens only the manager-owned Attempt path and
// proves it still names the independently retained descriptor identity.
func (launcher *LinuxShimLauncher) verifyWorkspaceCgroupPath(ctx context.Context, request providerapi.WorkspacePinPlanRequest, reader workspaceCgroupIdentityReader, expected providerapi.WorkspaceCgroupIdentity) (resultErr error) {
	current, err := launcher.cgroups.OpenAttempt(ctx, request.Binding.SandboxID, request.Binding.AttemptID)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, current.Close()) }()
	actual, err := reader.workspaceCgroupIdentity(int(current.Fd()))
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("Workspace cgroup path differs from held original identity")
	}
	return nil
}
