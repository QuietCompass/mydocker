package engine

import (
	"context"
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

const (
	legacySandboxReceiptCount = 6
	bridgeSandboxReceiptCount = 11
)

// bridgeNetworkPlan binds one retained public intent to read-only provider
// configuration and capability evidence obtained before the first host effect.
type bridgeNetworkPlan struct {
	resolved     provider.ResolvedNetworkIntent
	capabilities provider.NetworkCapabilities
}

// sandboxPreflightEvidence keeps the common Linux preflight and optional M4C
// resolution in the same durable stage event without exposing host topology.
type sandboxPreflightEvidence struct {
	Host     provider.Capabilities           `json:"host"`
	Network  *provider.NetworkCapabilities   `json:"network,omitempty"`
	Resolved *provider.ResolvedNetworkIntent `json:"resolved_network,omitempty"`
}

// sandboxNamespaceNetworkMode translates the public attachment intent into
// the isolation provider's narrower namespace-local loopback policy. A bridge
// Sandbox needs loopback up before its separate M4C attachment stages run.
func sandboxNamespaceNetworkMode(mode string) (provider.SandboxNetworkMode, error) {
	if mode == domain.NetworkModeBridge {
		return provider.SandboxNetworkLoopback, nil
	}
	return provider.SandboxNetworkMode(mode).Canonical()
}

// prepareBridgeNetwork performs only read-only resolution and capability
// inspection. It fails before cgroup, process, namespace, or network effects
// when bridge support is absent or its private configuration is invalid.
func (engine *Engine) prepareBridgeNetwork(ctx context.Context, sandboxID domain.SandboxID, intent domain.NetworkIntent) (*bridgeNetworkPlan, error) {
	if engine.providers.Network == nil {
		return nil, errors.New("bridge-mode Sandbox requires a network provider")
	}
	request := provider.ResolveNetworkIntentRequest{SandboxID: sandboxID, Intent: intent.Clone()}
	if err := request.Validate(); err != nil {
		return nil, fmt.Errorf("validate bridge network resolution: %w", err)
	}
	resolved, err := engine.providers.Network.ResolveIntent(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("resolve bridge network intent: %w", err)
	}
	if err := resolved.ValidateFor(request); err != nil {
		return nil, fmt.Errorf("validate resolved bridge network: %w", err)
	}
	if err := engine.verifyResolvedNetworkContinuity(ctx, resolved); err != nil {
		return nil, err
	}
	requirements := provider.M4CNetworkRequirements()
	capabilities, err := engine.providers.Network.InspectNetworkCapabilities(ctx, requirements)
	if err != nil {
		return nil, fmt.Errorf("inspect bridge network capabilities: %w", err)
	}
	if err := capabilities.Satisfies(requirements); err != nil {
		return nil, err
	}
	return &bridgeNetworkPlan{resolved: resolved, capabilities: capabilities}, nil
}

// verifyResolvedNetworkContinuity rejects daemon configuration drift against
// every durable allocation under the stable public network ID. It performs no
// reconciliation or cleanup, leaving active operations recoverable after the
// original provider configuration is restored.
func (engine *Engine) verifyResolvedNetworkContinuity(ctx context.Context, resolved provider.ResolvedNetworkIntent) error {
	return engine.store.View(ctx, func(reader state.Reader) error {
		allocations, err := reader.ListNetworkAllocations()
		if err != nil {
			return fmt.Errorf("list retained network allocations: %w", err)
		}
		for _, allocation := range allocations {
			if allocation.NetworkID == string(resolved.NetworkID) && allocation.ConfigurationSHA256 != resolved.ConfigDigest {
				return fmt.Errorf("resolved network configuration differs from retained allocation for Sandbox %q", allocation.SandboxID)
			}
		}
		return nil
	})
}

// acquireBridgeNetworkReceipt performs exactly the next M4C network effect
// using the pending namespace, immutable retained intent, resolved provider
// configuration, and every already checkpointed dependency receipt.
func (engine *Engine) acquireBridgeNetworkReceipt(
	ctx context.Context,
	owner ownership.OwnerKey,
	sandboxID domain.SandboxID,
	intent domain.NetworkIntent,
	resolved provider.ResolvedNetworkIntent,
	receipts []ownership.Receipt,
) (ownership.Receipt, operation.Stage, error) {
	if engine.providers.Network == nil {
		return ownership.Receipt{}, "", provider.MarkNoEffect(errors.New("bridge-mode Sandbox requires a network provider"))
	}
	if len(receipts) < legacySandboxReceiptCount {
		return ownership.Receipt{}, "", provider.MarkNoEffect(fmt.Errorf("bridge acquisition requires %d passive Sandbox receipts, got %d", legacySandboxReceiptCount, len(receipts)))
	}
	namespace := receipts[5].Clone()
	intent = intent.Clone()
	switch len(receipts) {
	case 6:
		request := provider.NetworkAllocationRequest{
			Owner: owner, SandboxID: sandboxID, Namespace: namespace,
			Intent: intent, Network: resolved,
		}
		if err := request.Validate(); err != nil {
			return ownership.Receipt{}, operation.StageReserveIP, provider.MarkNoEffect(err)
		}
		receipt, err := engine.providers.Network.EnsureAllocation(ctx, request)
		return receipt, operation.StageReserveIP, err
	case 7:
		request := provider.NetworkLinkRequest{
			Owner: owner, SandboxID: sandboxID, Namespace: namespace,
			Intent: intent, Network: resolved, Allocation: receipts[6].Clone(),
		}
		if err := request.Validate(); err != nil {
			return ownership.Receipt{}, operation.StageCreateLink, provider.MarkNoEffect(err)
		}
		receipt, err := engine.providers.Network.EnsureLink(ctx, request)
		return receipt, operation.StageCreateLink, err
	case 8:
		request := provider.BridgeAttachmentRequest{
			Owner: owner, SandboxID: sandboxID, Namespace: namespace,
			Intent: intent, Network: resolved, Allocation: receipts[6].Clone(), Link: receipts[7].Clone(),
		}
		if err := request.Validate(); err != nil {
			return ownership.Receipt{}, operation.StageAttachBridge, provider.MarkNoEffect(err)
		}
		receipt, err := engine.providers.Network.EnsureBridgeAttachment(ctx, request)
		return receipt, operation.StageAttachBridge, err
	case 9:
		request := provider.NetworkConfigurationRequest{
			Owner: owner, SandboxID: sandboxID, Namespace: namespace,
			Intent: intent, Network: resolved, Allocation: receipts[6].Clone(),
			Link: receipts[7].Clone(), Attachment: receipts[8].Clone(),
		}
		if err := request.Validate(); err != nil {
			return ownership.Receipt{}, operation.StageConfigureNetwork, provider.MarkNoEffect(err)
		}
		receipt, err := engine.providers.Network.EnsureNetworkConfiguration(ctx, request)
		return receipt, operation.StageConfigureNetwork, err
	case 10:
		request := provider.FirewallRequest{
			Owner: owner, SandboxID: sandboxID, Namespace: namespace,
			Intent: intent, Network: resolved, Allocation: receipts[6].Clone(),
			Link: receipts[7].Clone(), Attachment: receipts[8].Clone(), Configuration: receipts[9].Clone(),
		}
		if err := request.Validate(); err != nil {
			return ownership.Receipt{}, operation.StageConfigureFirewall, provider.MarkNoEffect(err)
		}
		receipt, err := engine.providers.Network.EnsureFirewall(ctx, request)
		return receipt, operation.StageConfigureFirewall, err
	default:
		return ownership.Receipt{}, "", provider.MarkNoEffect(fmt.Errorf("Sandbox receipt prefix length %d exceeds the M4C bridge profile", len(receipts)))
	}
}

// bridgeNetworkVerificationRequest constructs the complete readback binding
// only after all five network effects have individual durable receipts.
func bridgeNetworkVerificationRequest(
	owner ownership.OwnerKey,
	sandboxID domain.SandboxID,
	intent domain.NetworkIntent,
	resolved provider.ResolvedNetworkIntent,
	receipts []ownership.Receipt,
) (provider.NetworkVerificationRequest, error) {
	if len(receipts) != bridgeSandboxReceiptCount {
		return provider.NetworkVerificationRequest{}, fmt.Errorf("bridge verification requires %d receipts, got %d", bridgeSandboxReceiptCount, len(receipts))
	}
	request := provider.NetworkVerificationRequest{
		Owner: owner, SandboxID: sandboxID, Namespace: receipts[5].Clone(),
		Intent: intent.Clone(), Network: resolved, Allocation: receipts[6].Clone(),
		Link: receipts[7].Clone(), Attachment: receipts[8].Clone(),
		Configuration: receipts[9].Clone(), Firewall: receipts[10].Clone(),
	}
	if err := request.Validate(); err != nil {
		return provider.NetworkVerificationRequest{}, err
	}
	return request, nil
}

// sandboxCleanupOrder selects the exact dependency-reverse order for either
// the six-resource isolated profile or eleven-resource bridge profile.
func sandboxCleanupOrder(inventory []ownership.Receipt) []ownership.Kind {
	order := make([]ownership.Kind, 0, len(inventory))
	if len(inventory) == bridgeSandboxReceiptCount {
		order = append(order,
			ownership.KindFirewallRules,
			ownership.KindNetworkConfiguration,
			ownership.KindBridgeAttachment,
			ownership.KindNetworkLink,
			ownership.KindNetworkAllocation,
		)
	}
	return append(order,
		ownership.KindKeeperProcess,
		ownership.KindNetworkNamespace,
		ownership.KindIPCNamespace,
		ownership.KindUTSNamespace,
		ownership.KindKeeperCgroup,
		ownership.KindSandboxCgroup,
	)
}

// sandboxNetworkAcquisitionFailureReason preserves a deterministic allocation
// collision across rollback and operation replay without classifying unknown
// provider failures as safe conflicts.
func sandboxNetworkAcquisitionFailureReason(err error) operation.ReasonClass {
	if errors.Is(err, state.ErrNetworkAllocationConflict) {
		return operation.ReasonConflict
	}
	if errors.Is(err, state.ErrNetworkConfigurationConflict) {
		return operation.ReasonPrecondition
	}
	return operation.ReasonInternal
}
