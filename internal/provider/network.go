package provider

import (
	"context"
	"errors"
	"fmt"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// NetworkProvider exposes the M4C single-attachment bridge lifecycle as
// individually checkpointable Sandbox-owned effects. Network identifiers and
// configuration digests are opaque; host bridge names, interface names, CIDRs,
// nftables object names, and filesystem paths remain private to the provider.
type NetworkProvider interface {
	// ResolveIntent performs read-only lookup of one public network ID and binds it to the current private provider configuration digest.
	ResolveIntent(context.Context, ResolveNetworkIntentRequest) (ResolvedNetworkIntent, error)
	// InspectNetworkCapabilities performs read-only preflight for the typed M4C bridge requirements.
	InspectNetworkCapabilities(context.Context, NetworkRequirements) (NetworkCapabilities, error)
	// EnsureAllocation reserves or rediscovers one address and the request's complete host-port set.
	EnsureAllocation(context.Context, NetworkAllocationRequest) (ownership.Receipt, error)
	// EnsureLink creates or rediscovers one Sandbox-scoped link after allocation is durable.
	EnsureLink(context.Context, NetworkLinkRequest) (ownership.Receipt, error)
	// EnsureBridgeAttachment attaches or rediscovers the host peer on the resolved managed network.
	EnsureBridgeAttachment(context.Context, BridgeAttachmentRequest) (ownership.Receipt, error)
	// EnsureNetworkConfiguration applies or rediscovers the allocated address and routes inside the adopted network namespace.
	EnsureNetworkConfiguration(context.Context, NetworkConfigurationRequest) (ownership.Receipt, error)
	// EnsureFirewall applies or rediscovers the exact forwarding and port-mapping rules after link configuration.
	EnsureFirewall(context.Context, FirewallRequest) (ownership.Receipt, error)
	// VerifyNetwork reads back the complete attachment and returns only its bounded public status projection.
	VerifyNetwork(context.Context, NetworkVerificationRequest) (domain.NetworkStatus, error)
	// InspectNetworkResource verifies one receipt-bound M4C network effect without accepting host topology input.
	InspectNetworkResource(context.Context, OwnedReceiptRequest) (ResourceObservation, error)
	// RemoveNetworkResource idempotently removes the exact receipt-bound effect and proves it absent.
	RemoveNetworkResource(context.Context, OwnedReceiptRequest) (CleanupObservation, error)
}

// NetworkRequirements is the provider-neutral kernel feature set required by
// the rootful, IPv4-only M4C bridge implementation.
type NetworkRequirements struct {
	Rootful  bool `json:"rootful"`
	IPv4     bool `json:"ipv4"`
	Veth     bool `json:"veth"`
	Bridge   bool `json:"bridge"`
	NFTables bool `json:"nftables"`
}

// M4CNetworkRequirements returns the exact feature contract for bridge-mode Sandboxes.
func M4CNetworkRequirements() NetworkRequirements {
	return NetworkRequirements{Rootful: true, IPv4: true, Veth: true, Bridge: true, NFTables: true}
}

// Validate rejects partial or weakened M4C network requirements.
func (requirements NetworkRequirements) Validate() error {
	if !requirements.Rootful || !requirements.IPv4 || !requirements.Veth || !requirements.Bridge || !requirements.NFTables {
		return errors.New("network requirements must request rootful IPv4 veth, bridge, and nftables support")
	}
	return nil
}

// NetworkCapabilities records read-only provider preflight facts without
// revealing host network names, address ranges, ruleset names, or paths.
type NetworkCapabilities struct {
	Rootful  bool `json:"rootful"`
	IPv4     bool `json:"ipv4"`
	Veth     bool `json:"veth"`
	Bridge   bool `json:"bridge"`
	NFTables bool `json:"nftables"`
}

// Satisfies fails closed when any typed requirement was not observed.
func (capabilities NetworkCapabilities) Satisfies(requirements NetworkRequirements) error {
	if err := requirements.Validate(); err != nil {
		return fmt.Errorf("validate network requirements: %w", err)
	}
	checks := []struct {
		name      string
		required  bool
		available bool
	}{
		{name: "rootful", required: requirements.Rootful, available: capabilities.Rootful},
		{name: "IPv4", required: requirements.IPv4, available: capabilities.IPv4},
		{name: "veth", required: requirements.Veth, available: capabilities.Veth},
		{name: "bridge", required: requirements.Bridge, available: capabilities.Bridge},
		{name: "nftables", required: requirements.NFTables, available: capabilities.NFTables},
	}
	for _, check := range checks {
		if check.required && !check.available {
			return fmt.Errorf("network provider is missing %s capability", check.name)
		}
	}
	return nil
}

// ResolveNetworkIntentRequest contains the persisted public bridge intent used
// for read-only provider configuration resolution.
type ResolveNetworkIntentRequest struct {
	SandboxID domain.SandboxID     `json:"sandbox_id"`
	Intent    domain.NetworkIntent `json:"intent"`
}

// Validate permits only the one-attachment bridge mode handled by NetworkProvider.
func (request ResolveNetworkIntentRequest) Validate() error {
	if err := request.SandboxID.Validate(); err != nil {
		return err
	}
	if err := request.Intent.Validate(); err != nil {
		return fmt.Errorf("network intent: %w", err)
	}
	if request.Intent.Mode != domain.NetworkModeBridge {
		return errors.New("network provider resolves only bridge-mode intent")
	}
	return nil
}

// ResolvedNetworkIntent binds one public network ID to immutable provider
// configuration evidence without exposing how that network maps to the host.
type ResolvedNetworkIntent struct {
	NetworkID    OpaqueID `json:"network_id"`
	ConfigDigest string   `json:"config_digest"`
}

// ValidateFor rejects stale or cross-network resolution output.
func (resolved ResolvedNetworkIntent) ValidateFor(request ResolveNetworkIntentRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if err := resolved.NetworkID.Validate(); err != nil {
		return fmt.Errorf("resolved network ID: %w", err)
	}
	if string(resolved.NetworkID) != request.Intent.Attachments[0] {
		return errors.New("resolved network ID differs from the requested attachment")
	}
	if !validDigest(resolved.ConfigDigest) {
		return errors.New("resolved network configuration requires a lowercase SHA-256 digest")
	}
	return nil
}

// NetworkAllocationRequest binds address and host-port reservation to the
// complete pending passive Sandbox prefix and a resolved network configuration.
type NetworkAllocationRequest struct {
	Owner     ownership.OwnerKey    `json:"owner"`
	SandboxID domain.SandboxID      `json:"sandbox_id"`
	Namespace ownership.Receipt     `json:"network_namespace"`
	Intent    domain.NetworkIntent  `json:"intent"`
	Network   ResolvedNetworkIntent `json:"network"`
}

// Validate rejects allocation before the passive namespace prefix is complete or when resolved intent drifts.
func (request NetworkAllocationRequest) Validate() error {
	return validateNetworkScope(request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network)
}

// NetworkLinkRequest binds link creation to its pending allocation receipt.
type NetworkLinkRequest struct {
	Owner      ownership.OwnerKey    `json:"owner"`
	SandboxID  domain.SandboxID      `json:"sandbox_id"`
	Namespace  ownership.Receipt     `json:"network_namespace"`
	Intent     domain.NetworkIntent  `json:"intent"`
	Network    ResolvedNetworkIntent `json:"network"`
	Allocation ownership.Receipt     `json:"allocation"`
}

// Validate rejects link creation without an owner-matched pending allocation.
func (request NetworkLinkRequest) Validate() error {
	if err := validateNetworkScope(request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network); err != nil {
		return err
	}
	return validatePendingNetworkReceipt(request.Owner, request.Allocation, ownership.KindNetworkAllocation, "link allocation")
}

// BridgeAttachmentRequest binds bridge attachment to allocation and link evidence.
type BridgeAttachmentRequest struct {
	Owner      ownership.OwnerKey    `json:"owner"`
	SandboxID  domain.SandboxID      `json:"sandbox_id"`
	Namespace  ownership.Receipt     `json:"network_namespace"`
	Intent     domain.NetworkIntent  `json:"intent"`
	Network    ResolvedNetworkIntent `json:"network"`
	Allocation ownership.Receipt     `json:"allocation"`
	Link       ownership.Receipt     `json:"link"`
}

// Validate rejects bridge attachment unless the namespace, allocation, and link share the Sandbox owner.
func (request BridgeAttachmentRequest) Validate() error {
	if err := validateNetworkScope(request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network); err != nil {
		return err
	}
	if err := validatePendingNetworkReceipt(request.Owner, request.Allocation, ownership.KindNetworkAllocation, "bridge allocation"); err != nil {
		return err
	}
	return validatePendingNetworkReceipt(request.Owner, request.Link, ownership.KindNetworkLink, "bridge link")
}

// NetworkConfigurationRequest binds Sandbox-side address and route setup to
// the complete allocation, link, and bridge-attachment prefix.
type NetworkConfigurationRequest struct {
	Owner      ownership.OwnerKey    `json:"owner"`
	SandboxID  domain.SandboxID      `json:"sandbox_id"`
	Namespace  ownership.Receipt     `json:"network_namespace"`
	Intent     domain.NetworkIntent  `json:"intent"`
	Network    ResolvedNetworkIntent `json:"network"`
	Allocation ownership.Receipt     `json:"allocation"`
	Link       ownership.Receipt     `json:"link"`
	Attachment ownership.Receipt     `json:"attachment"`
}

// Validate rejects configuration unless every prior bridge effect is pending under one owner.
func (request NetworkConfigurationRequest) Validate() error {
	if err := validateBridgePrefix(request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network, request.Allocation, request.Link, request.Attachment); err != nil {
		return err
	}
	return nil
}

// FirewallRequest binds forwarding and port mappings to a configured Sandbox attachment.
type FirewallRequest struct {
	Owner         ownership.OwnerKey    `json:"owner"`
	SandboxID     domain.SandboxID      `json:"sandbox_id"`
	Namespace     ownership.Receipt     `json:"network_namespace"`
	Intent        domain.NetworkIntent  `json:"intent"`
	Network       ResolvedNetworkIntent `json:"network"`
	Allocation    ownership.Receipt     `json:"allocation"`
	Link          ownership.Receipt     `json:"link"`
	Attachment    ownership.Receipt     `json:"attachment"`
	Configuration ownership.Receipt     `json:"configuration"`
}

// Validate rejects firewall setup before the exact Sandbox network configuration is durable.
func (request FirewallRequest) Validate() error {
	if err := validateBridgePrefix(request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network, request.Allocation, request.Link, request.Attachment); err != nil {
		return err
	}
	return validatePendingNetworkReceipt(request.Owner, request.Configuration, ownership.KindNetworkConfiguration, "firewall configuration")
}

// NetworkVerificationRequest binds complete readback to all five pending
// network receipts before they may be adopted into the Sandbox inventory.
type NetworkVerificationRequest struct {
	Owner         ownership.OwnerKey    `json:"owner"`
	SandboxID     domain.SandboxID      `json:"sandbox_id"`
	Namespace     ownership.Receipt     `json:"network_namespace"`
	Intent        domain.NetworkIntent  `json:"intent"`
	Network       ResolvedNetworkIntent `json:"network"`
	Allocation    ownership.Receipt     `json:"allocation"`
	Link          ownership.Receipt     `json:"link"`
	Attachment    ownership.Receipt     `json:"attachment"`
	Configuration ownership.Receipt     `json:"configuration"`
	Firewall      ownership.Receipt     `json:"firewall"`
}

// Validate rejects verification until the exact five-effect bridge journal is complete.
func (request NetworkVerificationRequest) Validate() error {
	if err := validateBridgePrefix(request.Owner, request.SandboxID, request.Namespace, request.Intent, request.Network, request.Allocation, request.Link, request.Attachment); err != nil {
		return err
	}
	if err := validatePendingNetworkReceipt(request.Owner, request.Configuration, ownership.KindNetworkConfiguration, "verification configuration"); err != nil {
		return err
	}
	return validatePendingNetworkReceipt(request.Owner, request.Firewall, ownership.KindFirewallRules, "verification firewall")
}

// ValidateStatus proves a provider's public projection represents the exact
// requested ready attachment without leaking private configuration identity.
func (request NetworkVerificationRequest) ValidateStatus(status domain.NetworkStatus) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if err := status.Validate(); err != nil {
		return fmt.Errorf("network status: %w", err)
	}
	if status.Mode != domain.NetworkModeBridge || !status.Ready || len(status.Attachments) != 1 || !status.Attachments[0].Ready {
		return errors.New("verified bridge network must report one ready attachment")
	}
	attachment := status.Attachments[0]
	if attachment.NetworkID != string(request.Network.NetworkID) {
		return errors.New("verified attachment belongs to a different network")
	}
	if request.Intent.RequestedAddress != "" && attachment.Address != request.Intent.RequestedAddress {
		return errors.New("verified attachment address differs from the requested address")
	}
	if !equalPortMappings(attachment.ControlPortMappings, request.Intent.ControlPortMappings) {
		return errors.New("verified attachment control port mappings differ from immutable intent")
	}
	if !equalPortMappings(attachment.PreviewPortMappings, request.Intent.PreviewPortMappings) {
		return errors.New("verified attachment preview port mappings differ from immutable intent")
	}
	if !equalEgressEndpoints(attachment.EgressAllowlist, request.Intent.EgressAllowlist) {
		return errors.New("verified attachment egress allowlist differs from immutable intent")
	}
	return nil
}

// validateNetworkScope enforces the owner, Sandbox, adopted namespace, and resolved-intent invariants shared by every acquisition stage.
func validateNetworkScope(owner ownership.OwnerKey, sandboxID domain.SandboxID, namespace ownership.Receipt, intent domain.NetworkIntent, resolved ResolvedNetworkIntent) error {
	if err := owner.Validate(); err != nil {
		return fmt.Errorf("network owner: %w", err)
	}
	if err := sandboxID.Validate(); err != nil {
		return err
	}
	if owner.Target.Kind != operation.TargetSandbox || owner.Target.ID != string(sandboxID) {
		return errors.New("network owner must target the requested Sandbox")
	}
	if err := validateReceipt(owner, namespace, ownership.ProviderLinux, ownership.KindNetworkNamespace); err != nil {
		return fmt.Errorf("network namespace: %w", err)
	}
	if namespace.Adopted {
		return errors.New("network acquisition requires a pending passive namespace receipt")
	}
	resolutionRequest := ResolveNetworkIntentRequest{SandboxID: sandboxID, Intent: intent}
	if err := resolved.ValidateFor(resolutionRequest); err != nil {
		return fmt.Errorf("resolved network: %w", err)
	}
	return nil
}

// validateBridgePrefix proves the first three M4C network receipts are the exact pending acquisition prefix.
func validateBridgePrefix(owner ownership.OwnerKey, sandboxID domain.SandboxID, namespace ownership.Receipt, intent domain.NetworkIntent, resolved ResolvedNetworkIntent, allocation, link, attachment ownership.Receipt) error {
	if err := validateNetworkScope(owner, sandboxID, namespace, intent, resolved); err != nil {
		return err
	}
	checks := []struct {
		name    string
		receipt ownership.Receipt
		kind    ownership.Kind
	}{
		{name: "bridge allocation", receipt: allocation, kind: ownership.KindNetworkAllocation},
		{name: "bridge link", receipt: link, kind: ownership.KindNetworkLink},
		{name: "bridge attachment", receipt: attachment, kind: ownership.KindBridgeAttachment},
	}
	for _, check := range checks {
		if err := validatePendingNetworkReceipt(owner, check.receipt, check.kind, check.name); err != nil {
			return err
		}
	}
	return nil
}

// validatePendingNetworkReceipt rejects adopted, cross-owner, or out-of-order network dependencies.
func validatePendingNetworkReceipt(owner ownership.OwnerKey, receipt ownership.Receipt, kind ownership.Kind, field string) error {
	if err := validateReceipt(owner, receipt, ownership.ProviderNetwork, kind); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if receipt.Adopted {
		return fmt.Errorf("%s receipt must remain pending during acquisition", field)
	}
	return nil
}

// equalPortMappings compares the ordered public mapping contract without normalizing caller intent.
func equalPortMappings(left, right []domain.PortMapping) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// equalEgressEndpoints compares ordered exact destinations without weakening
// the caller's immutable default-deny policy through normalization.
func equalEgressEndpoints(left, right []domain.EgressEndpoint) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
