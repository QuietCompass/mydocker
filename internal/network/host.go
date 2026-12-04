package network

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/state"
)

// HostOps is the narrow injectable boundary for M4C host topology. Every
// mutating call receives validated owner, catalog, allocation, and dependency
// identities; implementations must not reinterpret strings as shell commands.
type HostOps interface {
	// InspectCapabilities performs read-only feature discovery.
	InspectCapabilities(context.Context, providerapi.NetworkRequirements) (providerapi.NetworkCapabilities, error)
	// EnsureLink atomically creates or rediscovers the owner-bound veth pair.
	EnsureLink(context.Context, LinkSpec) (HostEvidence, error)
	// EnsureBridgeAttachment atomically attaches or rediscovers the owned host peer.
	EnsureBridgeAttachment(context.Context, BridgeAttachmentSpec) (HostEvidence, error)
	// EnsureNetworkConfiguration atomically applies or rediscovers address and route state.
	EnsureNetworkConfiguration(context.Context, NetworkConfigurationSpec) (HostEvidence, error)
	// EnsureFirewall atomically applies or rediscovers the complete owned ruleset.
	EnsureFirewall(context.Context, FirewallSpec) (HostEvidence, error)
	// VerifyNetwork reads the complete owner-bound live attachment without mutation.
	VerifyNetwork(context.Context, VerificationSpec) (VerificationResult, error)
	// InspectResource reports one exact receipt-bound host effect as present, absent, or unknown.
	InspectResource(context.Context, ResourceSpec) (HostObservation, error)
	// InspectResourceForCleanup recognizes only exact owned state and safe
	// subsets left by an interrupted inverse, without authorizing acquisition.
	InspectResourceForCleanup(context.Context, ResourceSpec) (HostObservation, error)
	// RemoveResource removes only the exact live identity proven by ResourceSpec.
	RemoveResource(context.Context, ResourceSpec) error
}

// NetworkNamespaceAccess observes receipt-bound namespace ownership and lends
// a short-lived CLOEXEC descriptor while that owner is verified present. An
// absent owner does not prove every externally held namespace object vanished.
// The descriptor must not escape the callback.
type NetworkNamespaceAccess interface {
	InspectNamespace(context.Context, providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error)
	WithNetworkNamespace(context.Context, providerapi.OwnedReceiptRequest, func(context.Context, int, string) error) error
}

// HostNetworkConfig is private catalog topology delivered only across HostOps;
// it is never serialized into public intent, status, or ownership attributes.
type HostNetworkConfig struct {
	NetworkID           providerapi.OpaqueID
	ConfigurationSHA256 string
	Prefix              netip.Prefix
	Gateway             netip.Addr
	BridgeName          string
	FirewallTable       string
}

// Validate rejects HostOps configuration not produced from a canonical catalog entry.
func (config HostNetworkConfig) Validate() error {
	if err := config.NetworkID.Validate(); err != nil {
		return err
	}
	if !validSHA256(config.ConfigurationSHA256) {
		return errors.New("host network configuration requires a lowercase SHA-256 digest")
	}
	if !config.Prefix.IsValid() || !config.Prefix.Addr().Is4() || config.Prefix.Masked() != config.Prefix || config.Prefix.Bits() > 30 {
		return errors.New("host network configuration requires a usable canonical IPv4 prefix")
	}
	if !config.Gateway.Is4() || !config.Prefix.Contains(config.Gateway) || isNetworkOrBroadcast(config.Prefix, config.Gateway) {
		return errors.New("host network configuration gateway is outside the usable prefix")
	}
	if err := validatePrivateName("bridge name", config.BridgeName, maxBridgeNameBytes); err != nil {
		return err
	}
	return validatePrivateName("firewall table", config.FirewallTable, maxFirewallNameBytes)
}

// HostScope is the complete state-backed authority shared by every host stage;
// the namespace receipt is strong ownership input rather than a bare PID or path.
type HostScope struct {
	Owner               ownership.OwnerKey
	SandboxID           domain.SandboxID
	Namespace           ownership.Receipt
	Network             HostNetworkConfig
	Address             netip.Addr
	ControlPortMappings []domain.PortMapping
	PreviewPortMappings []domain.PortMapping
	EgressAllowlist     []domain.EgressEndpoint
	AllocationRevision  state.Revision
}

// Clone makes HostScope safe for adapters that retain a request during observation.
func (scope HostScope) Clone() HostScope {
	clone := scope
	clone.Namespace = scope.Namespace.Clone()
	clone.ControlPortMappings = append([]domain.PortMapping(nil), scope.ControlPortMappings...)
	clone.PreviewPortMappings = append([]domain.PortMapping(nil), scope.PreviewPortMappings...)
	clone.EgressAllowlist = append([]domain.EgressEndpoint(nil), scope.EgressAllowlist...)
	return clone
}

// Validate enforces the owner/Sandbox/namespace and immutable allocation boundary before HostOps is called.
func (scope HostScope) Validate() error {
	if err := scope.Owner.Validate(); err != nil {
		return fmt.Errorf("host scope owner: %w", err)
	}
	if err := scope.SandboxID.Validate(); err != nil {
		return err
	}
	if scope.Owner.Target.Kind != operation.TargetSandbox || scope.Owner.Target.ID != string(scope.SandboxID) {
		return errors.New("host scope owner does not target its Sandbox")
	}
	if err := scope.Namespace.Validate(); err != nil || scope.Namespace.Owner != scope.Owner || scope.Namespace.Provider != ownership.ProviderLinux || scope.Namespace.Kind != ownership.KindNetworkNamespace {
		return errors.New("host scope requires the owner's verified network namespace receipt")
	}
	if err := scope.Network.Validate(); err != nil {
		return fmt.Errorf("host scope network: %w", err)
	}
	if !scope.Address.Is4() || !scope.Network.Prefix.Contains(scope.Address) || isNetworkOrBroadcast(scope.Network.Prefix, scope.Address) {
		return errors.New("host scope address is outside the usable configured prefix")
	}
	if scope.AllocationRevision == 0 {
		return errors.New("host scope requires a durable allocation revision")
	}
	for index, mapping := range scope.ControlPortMappings {
		if err := mapping.Validate(fmt.Sprintf("host_scope.control_port_mappings[%d]", index)); err != nil {
			return err
		}
		if mapping.HostAddress == "" || mapping.HostAddress == "0.0.0.0" {
			return errors.New("host scope control port mappings require explicit host addresses")
		}
	}
	for index, mapping := range scope.PreviewPortMappings {
		if err := mapping.Validate(fmt.Sprintf("host_scope.preview_port_mappings[%d]", index)); err != nil {
			return err
		}
	}
	for index, endpoint := range scope.EgressAllowlist {
		if err := endpoint.Validate(fmt.Sprintf("host_scope.egress_allowlist[%d]", index)); err != nil {
			return err
		}
	}
	return nil
}

// LinkSpec binds veth creation to the durable allocation receipt.
type LinkSpec struct {
	Scope      HostScope
	LocalID    string
	Allocation ownership.Receipt
}

// Validate rejects link creation without an exact allocation dependency.
func (spec LinkSpec) Validate() error {
	if err := validateAcquisitionSpec(spec.Scope, spec.LocalID, ownership.KindNetworkLink); err != nil {
		return err
	}
	return validateDependency(spec.Scope.Owner, spec.Allocation, ownership.KindNetworkAllocation)
}

// BridgeAttachmentSpec binds bridge membership to an already verified link.
type BridgeAttachmentSpec struct {
	Scope      HostScope
	LocalID    string
	Allocation ownership.Receipt
	Link       ownership.Receipt
}

// Validate rejects bridge attachment unless both prior resources share the exact owner.
func (spec BridgeAttachmentSpec) Validate() error {
	if err := validateAcquisitionSpec(spec.Scope, spec.LocalID, ownership.KindBridgeAttachment); err != nil {
		return err
	}
	if err := validateDependency(spec.Scope.Owner, spec.Allocation, ownership.KindNetworkAllocation); err != nil {
		return err
	}
	return validateDependency(spec.Scope.Owner, spec.Link, ownership.KindNetworkLink)
}

// NetworkConfigurationSpec binds address and route setup to link and bridge evidence.
type NetworkConfigurationSpec struct {
	Scope      HostScope
	LocalID    string
	Allocation ownership.Receipt
	Link       ownership.Receipt
	Attachment ownership.Receipt
}

// Validate rejects configuration with a missing or cross-owner acquisition prefix.
func (spec NetworkConfigurationSpec) Validate() error {
	if err := validateAcquisitionSpec(spec.Scope, spec.LocalID, ownership.KindNetworkConfiguration); err != nil {
		return err
	}
	dependencies := []struct {
		receipt ownership.Receipt
		kind    ownership.Kind
	}{{spec.Allocation, ownership.KindNetworkAllocation}, {spec.Link, ownership.KindNetworkLink}, {spec.Attachment, ownership.KindBridgeAttachment}}
	for _, dependency := range dependencies {
		if err := validateDependency(spec.Scope.Owner, dependency.receipt, dependency.kind); err != nil {
			return err
		}
	}
	return nil
}

// FirewallSpec binds the complete L3/L4 ruleset to configured attachment evidence.
type FirewallSpec struct {
	Scope         HostScope
	LocalID       string
	Allocation    ownership.Receipt
	Link          ownership.Receipt
	Attachment    ownership.Receipt
	Configuration ownership.Receipt
}

// Validate rejects firewall setup unless the full dependency prefix is owner-bound.
func (spec FirewallSpec) Validate() error {
	if err := validateAcquisitionSpec(spec.Scope, spec.LocalID, ownership.KindFirewallRules); err != nil {
		return err
	}
	dependencies := []struct {
		receipt ownership.Receipt
		kind    ownership.Kind
	}{{spec.Allocation, ownership.KindNetworkAllocation}, {spec.Link, ownership.KindNetworkLink}, {spec.Attachment, ownership.KindBridgeAttachment}, {spec.Configuration, ownership.KindNetworkConfiguration}}
	for _, dependency := range dependencies {
		if err := validateDependency(spec.Scope.Owner, dependency.receipt, dependency.kind); err != nil {
			return err
		}
	}
	return nil
}

// VerificationSpec binds readback to the complete five-receipt network profile.
type VerificationSpec struct {
	Scope         HostScope
	Allocation    ownership.Receipt
	Link          ownership.Receipt
	Attachment    ownership.Receipt
	Configuration ownership.Receipt
	Firewall      ownership.Receipt
}

// Validate rejects verification unless every acquired resource is exact and owner-bound.
func (spec VerificationSpec) Validate() error {
	if err := spec.Scope.Validate(); err != nil {
		return err
	}
	dependencies := []struct {
		receipt ownership.Receipt
		kind    ownership.Kind
	}{{spec.Allocation, ownership.KindNetworkAllocation}, {spec.Link, ownership.KindNetworkLink}, {spec.Attachment, ownership.KindBridgeAttachment}, {spec.Configuration, ownership.KindNetworkConfiguration}, {spec.Firewall, ownership.KindFirewallRules}}
	for _, dependency := range dependencies {
		if err := validateDependency(spec.Scope.Owner, dependency.receipt, dependency.kind); err != nil {
			return err
		}
	}
	return nil
}

// ResourceSpec authorizes observation or deletion only from a validated receipt
// plus freshly loaded catalog and allocation state.
type ResourceSpec struct {
	Scope   HostScope
	Receipt ownership.Receipt

	// allocationReleased is observation-only authority derived by Provider
	// from an absent allocation and its validated durable cleanup journal.
	// It never authorizes mutation or substitutes for live absence readback.
	allocationReleased bool
}

// Clone isolates nested data across HostOps calls while preserving the private
// read-only authority obtained from the provider's allocation tombstone check.
func (spec ResourceSpec) Clone() ResourceSpec {
	return ResourceSpec{Scope: spec.Scope.Clone(), Receipt: spec.Receipt.Clone(), allocationReleased: spec.allocationReleased}
}

// Validate rejects allocation resources, which are managed only through state transactions.
func (spec ResourceSpec) Validate() error {
	if err := spec.Scope.Validate(); err != nil {
		return err
	}
	if err := spec.Receipt.Validate(); err != nil {
		return err
	}
	if spec.Receipt.Owner != spec.Scope.Owner || spec.Receipt.Provider != ownership.ProviderNetwork || !hostResourceKind(spec.Receipt.Kind) {
		return errors.New("host resource receipt has an incompatible owner, provider, or kind")
	}
	if spec.Receipt.LocalID != localID(spec.Scope.Owner, spec.Scope.Network.NetworkID, spec.Receipt.Kind) {
		return errors.New("host resource receipt local identity is not canonical")
	}
	return nil
}

// HostEvidence is a path-free digest of fresh kernel/backend facts returned by
// HostOps; Provider additionally binds it to owner, config, and dependencies.
type HostEvidence struct {
	SHA256 string `json:"sha256"`
}

// Validate rejects host evidence that is not one canonical SHA-256 digest.
func (evidence HostEvidence) Validate() error {
	if !validSHA256(evidence.SHA256) {
		return errors.New("host evidence must be one lowercase SHA-256 digest")
	}
	return nil
}

// HostObservation preserves the three-state host result while keeping present
// evidence typed and unknown state non-authorizing.
type HostObservation struct {
	Presence providerapi.Presence
	Evidence HostEvidence
	Reason   string
}

// Validate requires evidence only for present resources and a reason only for unknown resources.
func (observation HostObservation) Validate() error {
	if !observation.Presence.Valid() || strings.ContainsRune(observation.Reason, '\x00') {
		return errors.New("host observation has invalid presence or reason")
	}
	switch observation.Presence {
	case providerapi.PresencePresent:
		if err := observation.Evidence.Validate(); err != nil || observation.Reason != "" {
			return errors.New("present host observation requires evidence and no reason")
		}
	case providerapi.PresenceAbsent:
		if observation.Evidence.SHA256 != "" || observation.Reason != "" {
			return errors.New("absent host observation must contain no evidence or reason")
		}
	case providerapi.PresenceUnknown:
		if observation.Evidence.SHA256 != "" || strings.TrimSpace(observation.Reason) == "" {
			return errors.New("unknown host observation requires only a non-empty reason")
		}
	}
	return nil
}

// VerificationResult is the exact live attachment readback returned by HostOps.
type VerificationResult struct {
	Address             netip.Addr
	Gateway             netip.Addr
	ControlPortMappings []domain.PortMapping
	PreviewPortMappings []domain.PortMapping
	EgressAllowlist     []domain.EgressEndpoint
	Ready               bool
	Evidence            HostEvidence
}

// Clone makes verification results safe when an adapter reuses backing storage.
func (result VerificationResult) Clone() VerificationResult {
	clone := result
	clone.ControlPortMappings = append([]domain.PortMapping(nil), result.ControlPortMappings...)
	clone.PreviewPortMappings = append([]domain.PortMapping(nil), result.PreviewPortMappings...)
	clone.EgressAllowlist = append([]domain.EgressEndpoint(nil), result.EgressAllowlist...)
	return clone
}

// ValidateFor proves live readback equals the immutable allocation and current catalog.
func (result VerificationResult) ValidateFor(scope HostScope) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	if !result.Ready || result.Address != scope.Address || result.Gateway != scope.Network.Gateway ||
		!equalPortMappings(result.ControlPortMappings, scope.ControlPortMappings) ||
		!equalPortMappings(result.PreviewPortMappings, scope.PreviewPortMappings) ||
		!equalEgressEndpoints(result.EgressAllowlist, scope.EgressAllowlist) {
		return errors.New("verified host attachment differs from durable allocation")
	}
	return result.Evidence.Validate()
}

// equalEgressEndpoints compares ordered, already validated policy endpoints.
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

// validateAcquisitionSpec checks the common host scope and deterministic local ID.
func validateAcquisitionSpec(scope HostScope, resourceLocalID string, kind ownership.Kind) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	if resourceLocalID != localID(scope.Owner, scope.Network.NetworkID, kind) || strings.ContainsAny(resourceLocalID, `/\\`) {
		return errors.New("host resource local ID is not the canonical owner-bound identity")
	}
	return nil
}

// validateDependency checks one provider-network receipt without accepting it as live evidence.
func validateDependency(owner ownership.OwnerKey, receipt ownership.Receipt, kind ownership.Kind) error {
	if err := receipt.Validate(); err != nil {
		return err
	}
	if receipt.Owner != owner || receipt.Provider != ownership.ProviderNetwork || receipt.Kind != kind {
		return fmt.Errorf("dependency must be owner-matched network/%s", kind)
	}
	if receipt.Adopted {
		return fmt.Errorf("network/%s dependency must remain pending during acquisition", kind)
	}
	return nil
}

// hostResourceKind reports receipt kinds whose live effects belong to HostOps rather than state IPAM.
func hostResourceKind(kind ownership.Kind) bool {
	switch kind {
	case ownership.KindNetworkLink, ownership.KindBridgeAttachment, ownership.KindNetworkConfiguration, ownership.KindFirewallRules:
		return true
	default:
		return false
	}
}

// validSHA256 recognizes the canonical digest representation shared by state and ownership.
func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

// equalPortMappings compares ordered intent without aliasing or normalization.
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
