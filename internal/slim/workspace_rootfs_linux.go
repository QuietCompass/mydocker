//go:build linux

package slim

import (
	"context"
	"errors"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
)

// ObserveWorkspaceRootfs serializes with owner removal and validates the live
// init, namespace receipts, runtime config, control peer and retained v3 ACK.
// Missing processes/ACKs are errors; no old root evidence is synthesized.
func (launcher *LinuxShimLauncher) ObserveWorkspaceRootfs(ctx context.Context, request RootfsLaunch, checkpoint ResourceReference) (result shim.RootfsPreparation, resultErr error) {
	defer func() {
		if resultErr != nil {
			result = shim.RootfsPreparation{}
		}
	}()
	command, err := launcher.validateRootfsLaunch(ctx, request)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	if request.Workspace == nil {
		return shim.RootfsPreparation{}, errors.New("Workspace readback requires immutable binding")
	}
	if err := launcher.validateActionReference(ctx, checkpoint); err != nil {
		return shim.RootfsPreparation{}, err
	}
	if checkpoint.Kind != ownership.KindRootfsMount || checkpoint.Owner != request.Owner || checkpoint.AttemptID != request.AttemptID || checkpoint.SandboxID != request.Process.SandboxID || checkpoint.ProcessEvidence != request.Process.ProcessEvidence || checkpoint.ConfigurationSHA256 != request.ConfigurationSHA256 || checkpoint.Paths != request.Paths {
		return shim.RootfsPreparation{}, errors.New("Workspace rootfs checkpoint differs from exact init scope")
	}
	lock := launcher.ownerOperationLock(request.Owner.Token)
	lock.Lock()
	defer lock.Unlock()
	process, present, err := launcher.restoreActionProcess(ctx, request.Process)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	if !present {
		return shim.RootfsPreparation{}, errors.New("Workspace rootfs owner is not verified present; historical ACK cannot be reconstructed")
	}
	defer func() { resultErr = errors.Join(resultErr, process.Close()) }()
	pid, err := launcher.verifyReferenceNamespace(ctx, process, request.PID, isolation.NamespacePID)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	mount, err := launcher.verifyReferenceNamespace(ctx, process, request.Mount, isolation.NamespaceMount)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	namespaceReader, ok := launcher.namespaces.(workspaceNamespaceIdentityReader)
	if !ok {
		return shim.RootfsPreparation{}, errors.New("namespace runtime lacks actual Workspace nsfs readback")
	}
	handle, err := launcher.namespaces.Open(ctx, process, isolation.NamespaceMount)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, handle.Close()) }()
	if _, err := launcher.verifyActionNamespace(ctx, process, handle, isolation.NamespaceMount, request.Mount.LauncherEvidenceSHA256); err != nil {
		return shim.RootfsPreparation{}, err
	}
	fd, duplicated, err := handle.Duplicate(ctx)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, launcher.namespaces.CloseFD(fd)) }()
	digest, err := ownership.EvidenceDigest(duplicated)
	if err != nil || digest != request.Mount.LauncherEvidenceSHA256 {
		return shim.RootfsPreparation{}, errors.Join(errors.New("Workspace namespace duplicate differs from receipt"), err)
	}
	namespace, err := namespaceReader.workspaceNamespaceIdentity(fd)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	if err := namespace.Validate(); err != nil {
		return shim.RootfsPreparation{}, err
	}
	if namespace.Inode != mount.Inode {
		return shim.RootfsPreparation{}, errors.New("Workspace namespace descriptor differs from verified mount namespace")
	}
	command.PIDNamespaceInode = pid.Inode
	command.MountNamespaceInode = mount.Inode
	if err := command.Validate(); err != nil {
		return shim.RootfsPreparation{}, err
	}
	config, err := launcher.loadActionRuntimeConfig(request.Process)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	command, err = shim.BindRootfsIO(command, config.IOPolicySHA256)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	if err := validateRuntimeRootfsView(request, command, config); err != nil {
		return shim.RootfsPreparation{}, err
	}
	observed, err := launcher.inspectActionWrapper(ctx, request.Process, process)
	if err != nil {
		return shim.RootfsPreparation{}, err
	}
	if observed.Rootfs == nil || observed.Rootfs.Workspace == nil {
		return shim.RootfsPreparation{}, errors.New("live Workspace owner has no retained actual root ACK")
	}
	if err := observed.Rootfs.ValidateFor(command); err != nil {
		return shim.RootfsPreparation{}, err
	}
	actual := observed.Rootfs.Workspace
	if observed.Rootfs.EvidenceSHA256 != checkpoint.LauncherEvidenceSHA256 || actual.BootID != request.Process.ProcessEvidence.BootID || actual.MountNamespaceDevice != namespace.Device || actual.MountNamespaceInode != mount.Inode {
		return shim.RootfsPreparation{}, errors.New("Workspace ACK differs from rootfs checkpoint or current namespace authority")
	}
	if err := handle.Verify(ctx); err != nil {
		return shim.RootfsPreparation{}, err
	}
	if err := process.Verify(ctx); err != nil {
		return shim.RootfsPreparation{}, err
	}
	if err := launcher.verifyActionCgroup(ctx, request.Process, process); err != nil {
		return shim.RootfsPreparation{}, err
	}
	return observed.Rootfs.Clone(), nil
}
