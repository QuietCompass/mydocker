//go:build linux && amd64

package slim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"reflect"

	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/iobinding"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// IOProvider composes the actual existing lifecycle owners. It owns no second
// storage namespace and cannot create a plan from arbitrary paths or devices.
type IOProvider struct {
	launcher  *LinuxShimLauncher
	manager   *cgroupv2.Manager
	storage   providerapi.IOStorageSources
	workspace providerapi.IOWorkspaceSources
	resolver  *receiptResolver
}

// NewIOProvider wires the final admission boundary without probing or changing
// the host. Every effect still requires a fresh guarded engine create request.
func NewIOProvider(launcher *LinuxShimLauncher, manager *cgroupv2.Manager, storage providerapi.IOStorageSources, workspace providerapi.IOWorkspaceSources) (*IOProvider, error) {
	if launcher == nil || manager == nil || storage == nil {
		return nil, errors.New("I/O provider requires launcher, cgroup and managed storage owners")
	}
	resolver, err := newReceiptResolver(launcher.runtimeRoot)
	if err != nil {
		return nil, err
	}
	return &IOProvider{launcher: launcher, manager: manager, storage: storage, workspace: workspace, resolver: resolver}, nil
}

// AdmitIO persists the complete final source intent before the sole write. An
// existing intent has only exact readback authority and must already be sealed.
func (provider *IOProvider) AdmitIO(ctx context.Context, request providerapi.IOAdmissionRequest, persist func(ownership.IOIntent) error) (ownership.Receipt, error) {
	if persist == nil {
		return ownership.Receipt{}, errors.New("I/O admission requires durable intent callback")
	}
	return provider.run(ctx, request, persist, false)
}

// VerifyIO is the Start/recovery read-only gate; it cannot fill missing rows,
// reconstruct a lost seal or authorize a current device from persisted numbers.
func (provider *IOProvider) VerifyIO(ctx context.Context, request providerapi.IOAdmissionRequest) error {
	if request.Existing == nil {
		return errors.New("I/O admission has no durable intent")
	}
	_, err := provider.run(ctx, request, nil, true)
	return err
}

// run retains storage and optional attachment locks through actual init/source
// observation, durable commit, kernel effect and authenticated shim readback.
func (provider *IOProvider) run(ctx context.Context, request providerapi.IOAdmissionRequest, persist func(ownership.IOIntent) error, readOnly bool) (result ownership.Receipt, resultErr error) {
	if err := request.Validate(); err != nil {
		return result, err
	}
	// Historical v1 records remain readable for original-cgroup cleanup only.
	// A missing cross-namespace FD join cannot become a new write or live seal.
	if request.Existing != nil && request.Existing.SchemaVersion != 2 {
		return result, errors.New("historical I/O intent lacks a live original runtime FD join")
	}
	resultErr = provider.storage.WithIOStorageSources(ctx, request.Storage, func(storage providerapi.IOStorageReadback) error {
		use := func(workspace *os.File) error {
			var err error
			result, err = provider.withOwner(ctx, request, storage, workspace, persist, readOnly)
			return err
		}
		if request.Workspace == nil {
			return use(nil)
		}
		if provider.workspace == nil {
			return errors.New("I/O Workspace source owner unavailable")
		}
		return provider.workspace.WithIOWorkspaceSource(ctx, *request.Workspace, use)
	})
	if resultErr != nil {
		result = ownership.Receipt{}
	}
	return
}

// withOwner keeps the launcher removal/release lock and original pidfd/nsfs FDs
// across the final effect. A callback or Close error leaves durable intent intact.
func (provider *IOProvider) withOwner(ctx context.Context, request providerapi.IOAdmissionRequest, storage providerapi.IOStorageReadback, workspace *os.File, persist func(ownership.IOIntent) error, readOnly bool) (result ownership.Receipt, resultErr error) {
	launcher := provider.launcher
	init, err := provider.resolver.Resolve(providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: request.Init})
	if err != nil {
		return result, err
	}
	mount, err := provider.resolver.resolve(request.MountNamespace)
	if err != nil {
		return result, err
	}
	lock := launcher.ownerOperationLock(request.Owner.Token)
	lock.Lock()
	defer lock.Unlock()
	process, present, err := launcher.restoreActionProcess(ctx, init)
	if err != nil {
		return result, err
	}
	if !present {
		return result, errors.New("I/O original init is unavailable")
	}
	defer func() { resultErr = errors.Join(resultErr, process.Close()) }()
	config, err := launcher.loadActionRuntimeConfig(init)
	if err != nil {
		return result, err
	}
	policyHash, err := request.Policy.EvidenceDigest()
	if err != nil {
		return result, err
	}
	if config.IO == nil || *config.IO != request.Policy || config.IOPolicySHA256 != policyHash {
		return result, errors.New("I/O public policy differs from original runtime")
	}
	observed, err := launcher.inspectActionWrapper(ctx, init, process)
	if err != nil {
		return result, err
	}
	if observed.Rootfs == nil || observed.Rootfs.SchemaVersion != shim.IORootfsRequestVersion || observed.Rootfs.IODNS == nil || observed.Rootfs.RootfsView == nil || observed.Rootfs.EvidenceSHA256 != request.Rootfs.Attributes[launcherEvidenceAttribute] {
		return result, errors.New("I/O original rootfs ACK absent or replaced")
	}
	rootfs := observed.Rootfs.Clone()
	requireSeal := request.Existing != nil || readOnly
	verifyGate := func(ctx context.Context) error {
		current, e := launcher.inspectActionWrapper(ctx, init, process)
		if e != nil {
			return e
		}
		if current.Rootfs == nil || current.Rootfs.EvidenceSHA256 != rootfs.EvidenceSHA256 || current.IOPolicySHA256 != policyHash {
			return errors.New("I/O rootfs/policy changed at gate")
		}
		if !readOnly && current.State != shim.StatePrepared {
			return errors.New("I/O admission requires original Prepared gate")
		}
		if current.State == shim.StateTerminal {
			return errors.New("I/O original live gate is terminal")
		}
		if requireSeal {
			if request.Existing == nil {
				return errors.New("I/O seal has no durable intent")
			}
			digest, e := request.Existing.EvidenceDigest()
			if e != nil {
				return e
			}
			want := shim.IOSeal{SchemaVersion: 1, PolicySHA256: policyHash, RootfsEvidenceSHA256: rootfs.EvidenceSHA256, BindingSHA256: digest}
			if current.IOSeal == nil || *current.IOSeal != want {
				return errors.New("I/O original live seal is absent or differs")
			}
		}
		return nil
	}
	if err := verifyGate(ctx); err != nil {
		return result, err
	}
	handle, err := launcher.namespaces.Open(ctx, process, isolation.NamespaceMount)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, handle.Close()) }()
	if _, err := launcher.verifyActionNamespace(ctx, process, handle, isolation.NamespaceMount, mount.LauncherEvidenceSHA256); err != nil {
		return result, err
	}
	fd, evidence, err := handle.Duplicate(ctx)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, launcher.namespaces.CloseFD(fd)) }()
	digest, err := ownership.EvidenceDigest(evidence)
	if err != nil || digest != mount.LauncherEvidenceSHA256 {
		return result, errors.Join(err, errors.New("I/O namespace duplicate differs from original receipt"))
	}
	nsReader, ok := launcher.namespaces.(workspaceNamespaceIdentityReader)
	if !ok {
		return result, errors.New("I/O namespace identity observer unavailable")
	}
	namespace, err := nsReader.workspaceNamespaceIdentity(fd)
	if err != nil {
		return result, err
	}
	runtimeRoot, err := iobinding.OpenPrivateRoot(init.Paths.OwnerRoot)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, runtimeRoot.Close()) }()
	runtimeLease, err := openIORuntimeLease(ctx, process, runtimeRoot, rootfs.IODNS.RuntimeDirectory, handle.Verify)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, runtimeLease.Close()) }()
	sources := []iobinding.Source{{ID: "lower", File: storage.Files[0]}, {ID: "upper", File: storage.Files[1]}, {ID: "work", File: storage.Files[2]}, {ID: "runtime", File: runtimeRoot}}
	if workspace != nil {
		sources = append(sources, iobinding.Source{ID: "workspace", File: workspace})
	}
	if err := verifyIOHostSources(storage, init.Paths.OwnerRoot, runtimeRoot, workspace); err != nil {
		return result, err
	}
	lease, err := iobinding.Capture(ctx, sources)
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, lease.Close()) }()
	if lease.Inventory().BootID != init.ProcessEvidence.BootID {
		return result, errors.New("I/O source epoch differs from original init boot")
	}
	plan, err := lease.Plan(ctx, ioKernelLimits(request.Policy))
	if err != nil {
		return result, err
	}
	var controls *cgroupv2.GatedIO
	if readOnly {
		controls, err = provider.manager.OpenBoundIO(ctx, request.SandboxID, request.AttemptID, process, verifyGate)
	} else {
		controls, err = provider.manager.OpenGatedIO(ctx, request.SandboxID, request.AttemptID, process, verifyGate)
	}
	if err != nil {
		return result, err
	}
	defer func() { resultErr = errors.Join(resultErr, controls.Close()) }()
	var workspaceMode domain.WorkspaceMode
	if request.Workspace != nil {
		workspaceMode = request.Workspace.Intent.Mode
	}
	raw, actualRoot, err := observeIOFinalGraph(ctx, fd, namespace, storage, workspace, workspaceMode, rootfs)
	if err != nil {
		return result, err
	}
	overlayRoot, err := iobinding.ReadObjectIdentity(storage.OverlayRoot)
	if err != nil {
		return result, err
	}
	intent, err := ioIntent(request, rootfs, controls.Identity(), namespace, overlayRoot, actualRoot, raw, lease.Inventory(), runtimeLease.join)
	if err != nil {
		return result, err
	}
	if request.Existing != nil && !reflect.DeepEqual(*request.Existing, intent) {
		return result, errors.New("I/O intent differs from complete current originals; no repair permitted")
	}
	if request.Existing == nil {
		if readOnly || persist == nil {
			return result, errors.New("I/O write authority missing")
		}
		if err := persist(intent.Clone()); err != nil {
			return result, err
		}
		// The commit is intentionally irreversible here: any later failure leaves
		// one possible kernel effect and only readback/cleanup authority on retry.
		if err := lease.Verify(ctx); err != nil {
			return result, err
		}
		if err := runtimeLease.Verify(ctx); err != nil {
			return result, err
		}
		if err := controls.ApplyOnce(ctx, plan); err != nil {
			return result, err
		}
	} else if err := controls.Inspect(ctx, plan); err != nil {
		return result, err
	}
	after, afterRoot, err := observeIOFinalGraph(ctx, fd, namespace, storage, workspace, workspaceMode, rootfs)
	if err != nil {
		return result, err
	}
	if string(after) != string(raw) || afterRoot != actualRoot {
		return result, errors.New("I/O final graph changed across controller effect")
	}
	if err := lease.Verify(ctx); err != nil {
		return result, err
	}
	if err := verifyIOHostSources(storage, init.Paths.OwnerRoot, runtimeRoot, workspace); err != nil {
		return result, err
	}
	if err := iobinding.VerifyPrivateRoot(init.Paths.OwnerRoot, runtimeRoot); err != nil {
		return result, err
	}
	if err := handle.Verify(ctx); err != nil {
		return result, err
	}
	if err := runtimeLease.Verify(ctx); err != nil {
		return result, err
	}
	if request.Existing == nil {
		digest, err := intent.EvidenceDigest()
		if err != nil {
			return result, err
		}
		seal := shim.IOSeal{SchemaVersion: 1, PolicySHA256: policyHash, RootfsEvidenceSHA256: rootfs.EvidenceSHA256, BindingSHA256: digest}
		if err := launcher.sealIO(ctx, init, process, seal); err != nil {
			return result, err
		}
		request.Existing = &intent
		requireSeal = true
	}
	if err := controls.Inspect(ctx, plan); err != nil {
		return result, err
	}
	if err := verifyGate(ctx); err != nil {
		return result, err
	}
	return providerapi.NewIOAdmissionReceipt(intent)
}

// sealIO sends one owner-authenticated request; transport failure is returned
// without replay. A later create request can only inspect an existing same seal.
func (launcher *LinuxShimLauncher) sealIO(ctx context.Context, init ResourceReference, process launcherProcessHandle, seal shim.IOSeal) error {
	request := shim.ControlRequest{SchemaVersion: shim.IOControlSchemaVersion, RequestID: "io-" + seal.BindingSHA256, Owner: init.Owner, Action: shim.ActionSealIO, IOSeal: &seal}
	bounded, cancel := boundedLauncherContext(ctx, launcher.readinessTimeout)
	defer cancel()
	response, peer, err := launcher.control.Exchange(bounded, init.Paths.ControlSocket, request)
	if err != nil {
		return err
	}
	if err := validateControlResponse(request, response); err != nil {
		return err
	}
	if response.Error != nil {
		return response.Error
	}
	if peer != init.ProcessEvidence.PID || response.IOSeal == nil || *response.IOSeal != seal {
		return errors.New("I/O seal response differs from original owner/effect")
	}
	return process.Verify(ctx)
}

// ioOwnershipObject copies exact observed fields without inventing stable identity.
func ioOwnershipObject(value iobinding.ObjectIdentity) ownership.IOObjectIdentity {
	return ownership.IOObjectIdentity{Device: value.Device, Inode: value.Inode, MountID: value.MountID, UniqueMountID: value.UniqueMountID, Mode: value.Mode, UID: value.UID, GID: value.GID}
}

// ioIntent records all fixed roles and actual raw graph from this guarded epoch.
func ioIntent(request providerapi.IOAdmissionRequest, rootfs shim.RootfsPreparation, cgroup cgroupv2.IOControlIdentity, namespace ownership.WorkspaceNamespaceIdentity, overlayRoot, actualRoot iobinding.ObjectIdentity, raw []byte, inventory iobinding.Inventory, runtimeJoin ownership.IORuntimeJoin) (ownership.IOIntent, error) {
	result := ioIntentEvidence(request, rootfs, cgroup, namespace, overlayRoot, actualRoot, raw, inventory)
	result.SchemaVersion = 2
	result.RuntimeJoin = &runtimeJoin
	return result, result.Validate()
}

// ioIntentEvidence copies the same guarded source, cgroup and raw mount facts
// for both mount profiles. Each caller supplies and validates its own version.
func ioIntentEvidence(request providerapi.IOAdmissionRequest, rootfs shim.RootfsPreparation, cgroup cgroupv2.IOControlIdentity, namespace ownership.WorkspaceNamespaceIdentity, overlayRoot, actualRoot iobinding.ObjectIdentity, raw []byte, inventory iobinding.Inventory) ownership.IOIntent {
	mountHash := sha256.Sum256(raw)
	result := ownership.IOIntent{Owner: request.Owner, SandboxID: request.SandboxID, AttemptID: request.AttemptID, Policy: request.Policy, BootID: inventory.BootID, RootfsPreparationSHA256: rootfs.EvidenceSHA256, Cgroup: ownership.IOObjectIdentity{Device: cgroup.Device, Inode: cgroup.Inode, MountID: cgroup.MountID, UniqueMountID: cgroup.UniqueMountID, Mode: cgroup.Mode, UID: cgroup.UID, GID: cgroup.GID}, HostMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: inventory.Namespace.Device, Inode: inventory.Namespace.Inode}, OverlayRoot: ioOwnershipObject(overlayRoot), Root: ioOwnershipObject(actualRoot), MountNamespace: namespace, MountInfo: string(raw), MountInfoSHA256: hex.EncodeToString(mountHash[:]), DNS: *rootfs.IODNS}
	result.PolicySHA256, _ = request.Policy.EvidenceDigest()
	result.InitReceiptSHA256, _ = ownership.OriginalReceiptDigest(request.Init)
	result.CgroupReceiptSHA256, _ = ownership.OriginalReceiptDigest(request.Cgroup)
	result.RootfsReceiptSHA256, _ = ownership.OriginalReceiptDigest(request.Rootfs)
	if request.Workspace != nil {
		result.WorkspaceBindingSHA256, _ = request.Workspace.Pin.Plan.Binding.EvidenceDigest()
	}
	for _, source := range inventory.Sources {
		d := source.Directory
		result.Sources = append(result.Sources, ownership.IOSourceIdentity{Role: source.ID, Object: ownership.IOObjectIdentity{Device: d.Device, Inode: d.Inode, MountID: d.MountID, UniqueMountID: source.UniqueMountID, Mode: d.Mode, UID: d.UID, GID: d.GID}, FilesystemUUID: d.FilesystemUUID, Generation: d.Generation, MountSHA256: source.MountDigest, DiskMajor: source.Disk.Device.Major, DiskMinor: source.Disk.Device.Minor, DiskSequence: source.Disk.DiskSequence, SysfsDevice: source.Disk.SysfsDevice, SysfsInode: source.Disk.SysfsInode, SysfsPath: source.Disk.SysfsPath})
	}
	return result
}
