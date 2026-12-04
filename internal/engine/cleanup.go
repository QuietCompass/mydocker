package engine

import (
	"context"
	"errors"
	"fmt"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// inspectReceipt routes read-only discovery through the only provider that owns the receipt kind.
func (engine *Engine) inspectReceipt(ctx context.Context, receipt ownership.Receipt) (provider.ResourceObservation, error) {
	request := provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt}
	actor, owned, routeErr := engine.executorRuntimeForReceipt(ctx, receipt)
	if routeErr != nil {
		return provider.ResourceObservation{}, routeErr
	}
	if owned && receipt.Kind != ownership.KindIOAdmission && receipt.Kind != ownership.KindAttemptCgroup {
		observation, err := actor.InspectResource(ctx, request)
		if err != nil {
			return provider.ResourceObservation{}, err
		}
		if err := observation.Validate(); err != nil {
			return provider.ResourceObservation{}, err
		}
		if observation.Presence == provider.PresencePresent && observation.EvidenceSHA256 != receipt.EvidenceSHA256 {
			return provider.ResourceObservation{}, errors.New("Executor live resource differs from original receipt")
		}
		return observation, nil
	}
	var observation provider.ResourceObservation
	var err error
	switch receipt.Kind {
	case ownership.KindIOAdmission:
		observation, err = engine.inspectIOReceipt(ctx, receipt)
	case ownership.KindSandboxCgroup:
		observation, err = engine.providers.Cgroup.InspectSandboxCgroup(ctx, request)
	case ownership.KindKeeperCgroup:
		observation, err = engine.providers.Cgroup.InspectKeeperCgroup(ctx, request)
	case ownership.KindAttemptCgroup:
		observation, err = engine.inspectAttemptCgroup(ctx, receipt)
	case ownership.KindKeeperProcess, ownership.KindInitProcess:
		observation, err = engine.providers.Isolation.InspectProcess(ctx, request)
	case ownership.KindUTSNamespace, ownership.KindIPCNamespace, ownership.KindNetworkNamespace,
		ownership.KindPIDNamespace, ownership.KindMountNamespace:
		observation, err = engine.providers.Isolation.InspectNamespace(ctx, request)
	case ownership.KindRootfsMount:
		observation, err = engine.providers.Isolation.InspectRootfs(ctx, request)
	case ownership.KindSnapshot:
		if engine.providers.Filesystem == nil {
			return provider.ResourceObservation{}, errors.New("filesystem provider is unavailable for snapshot inspection")
		}
		observation, err = engine.providers.Filesystem.InspectSnapshot(ctx, request)
	case ownership.KindOverlayMount:
		if engine.providers.Filesystem == nil {
			return provider.ResourceObservation{}, errors.New("filesystem provider is unavailable for OverlayFS inspection")
		}
		observation, err = engine.providers.Filesystem.InspectOverlayMount(ctx, request)
	case ownership.KindBundle:
		if engine.providers.Filesystem == nil {
			return provider.ResourceObservation{}, errors.New("filesystem provider is unavailable for bundle inspection")
		}
		observation, err = engine.providers.Filesystem.InspectBundle(ctx, request)
	case ownership.KindStartGate:
		observation, err = engine.providers.Isolation.InspectStartGate(ctx, request)
	case ownership.KindStreams:
		observation, err = engine.providers.Isolation.InspectStreams(ctx, request)
	case ownership.KindNetworkAllocation, ownership.KindNetworkLink, ownership.KindBridgeAttachment,
		ownership.KindNetworkConfiguration, ownership.KindFirewallRules:
		if engine.providers.Network == nil {
			return provider.ResourceObservation{}, errors.New("network provider is unavailable for bridge-resource inspection")
		}
		observation, err = engine.providers.Network.InspectNetworkResource(ctx, request)
	default:
		return provider.ResourceObservation{}, fmt.Errorf("unsupported host receipt kind %q", receipt.Kind)
	}
	if err != nil {
		return provider.ResourceObservation{}, err
	}
	if err := observation.Validate(); err != nil {
		return provider.ResourceObservation{}, err
	}
	if observation.Presence == provider.PresencePresent && observation.EvidenceSHA256 != receipt.EvidenceSHA256 {
		return provider.ResourceObservation{}, fmt.Errorf("live %s evidence does not match its durable ownership receipt", receipt.Kind)
	}
	return observation, nil
}

// cleanupReceipt routes teardown under its lifecycle operation and, for actor
// rollback, the reference observed when the acquisition was durably fenced.
func (engine *Engine) cleanupReceipt(ctx context.Context, receipt ownership.Receipt, id operation.OperationID, cancelled *provider.ExecutorActorReference) (provider.CleanupObservation, error) {
	request := provider.OwnedReceiptRequest{Owner: receipt.Owner, Receipt: receipt}
	actor, owned, routeErr := engine.executorRuntimeForReceipt(ctx, receipt)
	if routeErr != nil {
		return provider.CleanupObservation{}, routeErr
	}
	if owned && receipt.Kind != ownership.KindIOAdmission && receipt.Kind != ownership.KindAttemptCgroup {
		return engine.removeExecutorResource(ctx, actor, id, receipt, cancelled)
	}
	var observation provider.CleanupObservation
	var err error
	switch receipt.Kind {
	case ownership.KindIOAdmission:
		observation, err = engine.cleanupIOReceipt(ctx, receipt)
	case ownership.KindSandboxCgroup:
		observation, err = engine.providers.Cgroup.RemoveSandboxCgroup(ctx, request)
	case ownership.KindKeeperCgroup:
		observation, err = engine.providers.Cgroup.RemoveKeeperCgroup(ctx, request)
	case ownership.KindAttemptCgroup:
		observation, err = engine.removeAttemptCgroup(ctx, receipt, id, cancelled)
	case ownership.KindKeeperProcess, ownership.KindInitProcess:
		observation, err = engine.providers.Isolation.RemoveProcess(ctx, request)
	case ownership.KindUTSNamespace, ownership.KindIPCNamespace, ownership.KindNetworkNamespace,
		ownership.KindPIDNamespace, ownership.KindMountNamespace:
		observation, err = engine.providers.Isolation.RemoveNamespace(ctx, request)
	case ownership.KindRootfsMount:
		observation, err = engine.providers.Isolation.RemoveRootfs(ctx, request)
	case ownership.KindSnapshot:
		if engine.providers.Filesystem == nil {
			return provider.CleanupObservation{}, errors.New("filesystem provider is unavailable for snapshot cleanup")
		}
		observation, err = engine.providers.Filesystem.RemoveSnapshot(ctx, request)
	case ownership.KindOverlayMount:
		if engine.providers.Filesystem == nil {
			return provider.CleanupObservation{}, errors.New("filesystem provider is unavailable for OverlayFS cleanup")
		}
		observation, err = engine.providers.Filesystem.RemoveOverlayMount(ctx, request)
	case ownership.KindBundle:
		if engine.providers.Filesystem == nil {
			return provider.CleanupObservation{}, errors.New("filesystem provider is unavailable for bundle cleanup")
		}
		observation, err = engine.providers.Filesystem.RemoveBundle(ctx, request)
	case ownership.KindStartGate:
		observation, err = engine.providers.Isolation.RemoveStartGate(ctx, request)
	case ownership.KindStreams:
		observation, err = engine.providers.Isolation.RemoveStreams(ctx, request)
	case ownership.KindNetworkAllocation, ownership.KindNetworkLink, ownership.KindBridgeAttachment,
		ownership.KindNetworkConfiguration, ownership.KindFirewallRules:
		if engine.providers.Network == nil {
			return provider.CleanupObservation{}, errors.New("network provider is unavailable for bridge-resource cleanup")
		}
		observation, err = engine.providers.Network.RemoveNetworkResource(ctx, request)
	default:
		return provider.CleanupObservation{}, fmt.Errorf("unsupported host receipt kind %q", receipt.Kind)
	}
	if err != nil {
		return provider.CleanupObservation{}, err
	}
	if err := observation.Validate(); err != nil {
		return provider.CleanupObservation{}, err
	}
	return observation, nil
}

// releaseByKind returns a release copy when teardown already durably proved that resource kind absent.
func releaseByKind(releases []ownership.Release, kind ownership.Kind) *ownership.Release {
	for _, release := range releases {
		if release.Resource.Kind == kind {
			clone := release.Clone()
			return &clone
		}
	}
	return nil
}
