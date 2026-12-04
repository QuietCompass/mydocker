package slim

import (
	"context"
	"errors"
	"reflect"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/rootfsview"
	"mydocker/internal/shim"
)

// validateLaunchWorkspace rejects missing or substituted bundle/lease input
// before a launcher may send any Workspace preparation command.
func validateLaunchWorkspace(request RootfsLaunch) error {
	if request.Workspace == nil {
		if request.Bundle != nil {
			return providerapi.ValidateWorkspaceBundleBinding(nil, *request.Bundle)
		}
		return nil
	}
	if request.Bundle == nil {
		return errors.New("Workspace rootfs requires realized bundle")
	}
	if err := (providerapi.OwnedReceiptRequest{Owner: request.Owner, Receipt: *request.Bundle}).ValidateFor(ownership.ProviderFilesystem, ownership.KindBundle); err != nil {
		return err
	}
	if err := providerapi.ValidateWorkspaceBundleBinding(request.Workspace, *request.Bundle); err != nil {
		return err
	}
	if request.Bundle.Adopted || request.Workspace.AttemptID != request.AttemptID || request.Workspace.SandboxID != request.Process.SandboxID || request.Bundle.Attributes["rootfs_source_id"] != string(request.SourceID) {
		return errors.New("Workspace launch differs from pending bundle/init scope")
	}
	return nil
}

// validateRuntimeWorkspace compares the immutable launch document, realized
// bundle and command before any request or retained ACK is trusted.
func validateRuntimeWorkspace(request RootfsLaunch, command shim.RootfsRequest, config shim.RuntimeConfig) error {
	if !reflect.DeepEqual(request.Workspace, config.Workspace) || !reflect.DeepEqual(request.Workspace, command.Workspace) || config.WorkspaceBindingSHA256 != command.WorkspaceBindingSHA256 {
		return errors.New("Workspace command differs from immutable runtime config")
	}
	if request.Workspace == nil {
		if config.WorkspaceImageDigest != "" {
			return errors.New("legacy rootfs has Workspace image evidence")
		}
		return nil
	}
	if (config.SchemaVersion != shim.WorkspaceRuntimeConfigVersion && config.SchemaVersion != shim.OutputQuotaRuntimeConfigVersion && config.SchemaVersion != shim.WallTimeRuntimeConfigVersion && config.SchemaVersion != shim.IORuntimeConfigVersion) || request.Bundle == nil || request.Bundle.EvidenceSHA256 != command.BundleEvidenceSHA256 || request.Bundle.Attributes["image_digest"] != config.WorkspaceImageDigest {
		return errors.New("Workspace rootfs bundle differs from configured image")
	}
	return request.Workspace.ValidateFor(config.Owner, config.SandboxID, config.AttemptID, config.WorkspaceImageDigest, config.Process)
}

// workspaceRootfsLauncher is deliberately optional so old launchers retain
// their exact protocol; a Workspace caller must obtain a real typed ACK query.
type workspaceRootfsLauncher interface {
	ObserveWorkspaceRootfs(context.Context, RootfsLaunch, ResourceReference) (shim.RootfsPreparation, error)
}

// ObserveWorkspaceRootfs resolves exact checkpoint dependencies and queries
// the live shim's retained ACK without preparing a root or updating any journal.
func (provider *IsolationProvider) ObserveWorkspaceRootfs(ctx context.Context, request providerapi.WorkspaceRootfsObservationRequest) (providerapi.WorkspaceRootfsObservation, error) {
	if ctx == nil {
		return providerapi.WorkspaceRootfsObservation{}, errors.New("Workspace observation requires context")
	}
	if err := ctx.Err(); err != nil {
		return providerapi.WorkspaceRootfsObservation{}, err
	}
	if err := request.Validate(); err != nil {
		return providerapi.WorkspaceRootfsObservation{}, err
	}
	launcher, ok := provider.launcher.(workspaceRootfsLauncher)
	if !ok {
		return providerapi.WorkspaceRootfsObservation{}, errors.New("launcher cannot produce actual Workspace rootfs observations")
	}
	input := request.Preparation.Clone()
	references := make([]ResourceReference, 0, 4)
	for _, receipt := range []ownership.Receipt{input.Process, input.PID, input.Mount, request.Receipt} {
		ref, err := provider.resolver.resolve(receipt)
		if err != nil {
			return providerapi.WorkspaceRootfsObservation{}, err
		}
		references = append(references, ref)
	}
	source, err := provider.sources.Resolve(ctx, input.SourceID)
	if err != nil {
		return providerapi.WorkspaceRootfsObservation{}, err
	}
	paths, err := provider.paths(input.Owner)
	if err != nil {
		return providerapi.WorkspaceRootfsObservation{}, err
	}
	var plan *rootfsview.Plan
	if input.RootfsView != nil {
		v, err := rootfsview.Resolve(input.RootfsView.Profile)
		if err != nil {
			return providerapi.WorkspaceRootfsObservation{}, err
		}
		plan = &v
	}
	configuration, err := shim.RootfsConfigurationDigestWithWorkspace(input.DNS, plan, input.Workspace)
	if err != nil {
		return providerapi.WorkspaceRootfsObservation{}, err
	}
	if references[3].ConfigurationSHA256 != configuration {
		return providerapi.WorkspaceRootfsObservation{}, errors.New("Workspace rootfs checkpoint configuration differs")
	}
	ack, err := launcher.ObserveWorkspaceRootfs(ctx, RootfsLaunch{Owner: input.Owner, AttemptID: input.AttemptID, Process: references[0], PID: references[1], Mount: references[2], SourceID: input.SourceID, Source: source, DNS: input.DNS, RootfsView: input.RootfsView, Bundle: input.Bundle, Workspace: input.Workspace, ConfigurationSHA256: configuration, Paths: paths}, references[3])
	if err != nil {
		return providerapi.WorkspaceRootfsObservation{}, err
	}
	if ack.Workspace == nil || ack.EvidenceSHA256 != references[3].LauncherEvidenceSHA256 {
		return providerapi.WorkspaceRootfsObservation{}, errors.New("Workspace typed ACK differs from rootfs checkpoint")
	}
	digest, err := ownership.EvidenceDigest(request.Receipt.Clone())
	if err != nil {
		return providerapi.WorkspaceRootfsObservation{}, err
	}
	result := providerapi.WorkspaceRootfsObservation{RootfsReceiptSHA256: digest, RootfsPreparationSHA256: ack.EvidenceSHA256, Actual: ack.Workspace.Clone()}
	if err := result.ValidateFor(request); err != nil {
		return providerapi.WorkspaceRootfsObservation{}, err
	}
	return result.Clone(), nil
}

// workspaceNamespaceIdentityReader supplies same-FD nsfs device/inode facts
// without extending legacy namespace adapters or substituting a numeric PID.
type workspaceNamespaceIdentityReader interface {
	workspaceNamespaceIdentity(int) (ownership.WorkspaceNamespaceIdentity, error)
}

// workspaceNamespaceIdentity verifies a retained nsfs FD through production
// isolation Ops; the caller owns and closes this descriptor after verification.
func (runtime systemNamespaceRuntime) workspaceNamespaceIdentity(fd int) (ownership.WorkspaceNamespaceIdentity, error) {
	st, err := runtime.ops.Fstat(fd)
	if err != nil {
		return ownership.WorkspaceNamespaceIdentity{}, err
	}
	fs, err := runtime.ops.FstatFS(fd)
	if err != nil {
		return ownership.WorkspaceNamespaceIdentity{}, err
	}
	if fs.Type != isolation.NamespaceFSMagic {
		return ownership.WorkspaceNamespaceIdentity{}, isolation.ErrUnsafeIdentity
	}
	result := ownership.WorkspaceNamespaceIdentity{Device: st.Dev, Inode: st.Ino}
	return result, result.Validate()
}
