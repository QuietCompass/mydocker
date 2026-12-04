//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

var _ HostOps = (*LinuxHostOps)(nil)

// LinuxHostOps is the production M4C adapter. It owns only per-Sandbox veth,
// namespace-local address/route state, and exact marker-bound nftables tables;
// configured bridges and global forwarding remain operator managed.
type LinuxHostOps struct {
	namespaces NetworkNamespaceAccess
	catalog    *Catalog
	routes     linuxRouteBackend
	firewall   linuxFirewallBackend
}

// NewLinuxHostOps validates dependencies and immutable configuration without
// opening netlink sockets, probing the host, or changing kernel state.
func NewLinuxHostOps(namespaceAccess NetworkNamespaceAccess, configs ...Config) (*LinuxHostOps, error) {
	return newLinuxHostOps(namespaceAccess, netlinkRouteBackend{}, nftablesFirewallBackend{}, configs...)
}

// newLinuxHostOps supplies non-privileged backend seams while retaining the
// production constructor's no-probe and no-mutation contract.
func newLinuxHostOps(namespaceAccess NetworkNamespaceAccess, routes linuxRouteBackend, firewall linuxFirewallBackend, configs ...Config) (*LinuxHostOps, error) {
	if namespaceAccess == nil || routes == nil || firewall == nil {
		return nil, errors.New("Linux HostOps requires namespace, rtnetlink, and nftables dependencies")
	}
	catalog, err := NewCatalog(configs...)
	if err != nil {
		return nil, err
	}
	return &LinuxHostOps{namespaces: namespaceAccess, catalog: catalog, routes: routes, firewall: firewall}, nil
}

// InspectCapabilities performs only read operations and validates every
// operator-managed bridge plus global forwarding before reporting capability.
func (host *LinuxHostOps) InspectCapabilities(ctx context.Context, requirements providerapi.NetworkRequirements) (providerapi.NetworkCapabilities, error) {
	if err := requirements.Validate(); err != nil {
		return providerapi.NetworkCapabilities{}, err
	}
	if err := requireLinuxContext(ctx); err != nil {
		return providerapi.NetworkCapabilities{}, err
	}
	if os.Geteuid() != 0 {
		return providerapi.NetworkCapabilities{}, errors.New("production bridge networking requires rootful daemon execution")
	}
	forwarding, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || strings.TrimSpace(string(forwarding)) != "1" {
		return providerapi.NetworkCapabilities{}, errors.New("operator must enable global IPv4 forwarding before daemon startup")
	}
	if err := requireHostIPv6Disabled(); err != nil {
		return providerapi.NetworkCapabilities{}, err
	}
	localAddresses, err := localHostIPv4Addresses()
	if err != nil {
		return providerapi.NetworkCapabilities{}, err
	}
	for _, entry := range host.catalog.entries {
		bridge, inspectErr := host.routes.InspectBridge(ctx, entry.config)
		if inspectErr != nil {
			return providerapi.NetworkCapabilities{}, inspectErr
		}
		if err := validateManagedBridge(bridge, entry); err != nil {
			return providerapi.NetworkCapabilities{}, err
		}
		ipv6Path := filepath.Join("/proc/sys/net/ipv6/conf", entry.config.BridgeName, "disable_ipv6")
		if value, readErr := os.ReadFile(ipv6Path); readErr == nil && strings.TrimSpace(string(value)) != "1" {
			return providerapi.NetworkCapabilities{}, fmt.Errorf("operator-managed bridge %q must have IPv6 disabled", entry.config.BridgeName)
		} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return providerapi.NetworkCapabilities{}, fmt.Errorf("inspect bridge IPv6 policy: %w", readErr)
		}
		for _, address := range append(append([]string(nil), entry.config.ControlPublishAddresses...), entry.config.PreviewPublishAddresses...) {
			if _, present := localAddresses[address]; !present {
				return providerapi.NetworkCapabilities{}, fmt.Errorf("configured publish address %q is not present on the host", address)
			}
		}
	}
	if err := host.firewall.Preflight(ctx); err != nil {
		return providerapi.NetworkCapabilities{}, err
	}
	return providerapi.NetworkCapabilities{Rootful: true, IPv4: true, Veth: true, Bridge: true, NFTables: true}, nil
}

// EnsureLink creates or rediscovers one exact cross-namespace veth pair.
func (host *LinuxHostOps) EnsureLink(ctx context.Context, spec LinkSpec) (HostEvidence, error) {
	if err := spec.Validate(); err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	entry, identity, err := host.resolveScope(spec.Scope)
	if err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	var evidence HostEvidence
	err = host.withNamespace(ctx, spec.Scope, func(actionContext context.Context, namespaceFD int, namespaceSHA string) error {
		snapshot, inspectErr := host.routes.InspectLink(actionContext, identity, namespaceFD)
		if inspectErr != nil {
			return inspectErr
		}
		present, validateErr := validateLinkSnapshot(snapshot, identity)
		if validateErr != nil {
			return validateErr
		}
		if !present {
			createErr := host.routes.CreateLink(actionContext, identity, namespaceFD)
			snapshot, inspectErr = host.routes.InspectLink(actionContext, identity, namespaceFD)
			if inspectErr != nil {
				return errors.Join(createErr, inspectErr)
			}
			present, validateErr = validateLinkSnapshot(snapshot, identity)
			if createErr != nil && !present && validateErr == nil {
				return providerapi.MarkNoEffect(createErr)
			}
			if validateErr != nil {
				return errors.Join(createErr, validateErr)
			}
			if !present {
				return errors.Join(createErr, errors.New("veth create returned without exact readback"))
			}
		}
		evidence, validateErr = linkEvidenceFor(snapshot, namespaceSHA)
		return validateErr
	})
	_ = entry
	return evidence, err
}

// EnsureBridgeAttachment attaches only an exact owned link to the exact
// operator-managed bridge and verifies bridge-port isolation.
func (host *LinuxHostOps) EnsureBridgeAttachment(ctx context.Context, spec BridgeAttachmentSpec) (HostEvidence, error) {
	if err := spec.Validate(); err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	entry, identity, err := host.resolveScope(spec.Scope)
	if err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	var evidence HostEvidence
	err = host.withNamespace(ctx, spec.Scope, func(actionContext context.Context, namespaceFD int, namespaceSHA string) error {
		snapshot, inspectErr := host.routes.InspectLink(actionContext, identity, namespaceFD)
		if inspectErr != nil {
			return inspectErr
		}
		if present, validateErr := validateLinkSnapshot(snapshot, identity); validateErr != nil || !present {
			return errors.Join(validateErr, errors.New("bridge attachment requires the exact owned link"))
		}
		bridge, inspectErr := host.routes.InspectBridge(actionContext, entry.config)
		if inspectErr != nil {
			return inspectErr
		}
		if err := validateManagedBridge(bridge, entry); err != nil {
			return err
		}
		if !attachmentReady(snapshot, bridge) {
			if snapshot.HostMaster != 0 && snapshot.HostMaster != bridge.Index {
				return fmt.Errorf("%w: owned veth is attached to another bridge", ErrUnsafeObservation)
			}
			mutateErr := host.routes.AttachBridge(actionContext, identity, entry.config)
			snapshot, inspectErr = host.routes.InspectLink(actionContext, identity, namespaceFD)
			if inspectErr != nil {
				return errors.Join(mutateErr, inspectErr)
			}
			if !attachmentReady(snapshot, bridge) {
				return errors.Join(mutateErr, errors.New("bridge attachment lacks exact readback"))
			}
		}
		evidence, inspectErr = attachmentEvidenceFor(snapshot, bridge)
		_ = namespaceSHA
		return inspectErr
	})
	return evidence, err
}

// EnsureNetworkConfiguration disables IPv6 on the exact owned peer before
// installing IPv4, and requires the real switch plus exact address/route readback.
func (host *LinuxHostOps) EnsureNetworkConfiguration(ctx context.Context, spec NetworkConfigurationSpec) (HostEvidence, error) {
	if err := spec.Validate(); err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	_, identity, err := host.resolveScope(spec.Scope)
	if err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	wantedAddress := netip.PrefixFrom(spec.Scope.Address, spec.Scope.Network.Prefix.Bits())
	var evidence HostEvidence
	err = host.withNamespace(ctx, spec.Scope, func(actionContext context.Context, namespaceFD int, namespaceSHA string) error {
		snapshot, inspectErr := host.routes.InspectLink(actionContext, identity, namespaceFD)
		if inspectErr != nil {
			return inspectErr
		}
		if present, validateErr := validateLinkSnapshot(snapshot, identity); validateErr != nil || !present {
			return errors.Join(validateErr, errors.New("network configuration requires the exact owned link"))
		}
		ready, safe := configurationState(snapshot, wantedAddress, spec.Scope.Network.Gateway)
		if !safe {
			return fmt.Errorf("%w: target namespace has unexpected address, route, or IPv6 state", ErrUnsafeObservation)
		}
		if !ready {
			mutateErr := host.routes.ConfigureNetwork(actionContext, identity, namespaceFD, wantedAddress, spec.Scope.Network.Gateway)
			snapshot, inspectErr = host.routes.InspectLink(actionContext, identity, namespaceFD)
			if inspectErr != nil {
				return errors.Join(mutateErr, inspectErr)
			}
			ready, safe = configurationState(snapshot, wantedAddress, spec.Scope.Network.Gateway)
			if !ready || !safe {
				if !snapshot.PeerIPv6Disabled || len(snapshot.IPv6) != 0 {
					return errors.Join(mutateErr, fmt.Errorf("%w: peer IPv6 readback disabled=%t addresses=%d", ErrUnsafeObservation, snapshot.PeerIPv6Disabled, len(snapshot.IPv6)))
				}
				return errors.Join(mutateErr, errors.New("network configuration lacks exact readback"))
			}
		}
		evidence, inspectErr = configurationEvidenceFor(snapshot, wantedAddress, spec.Scope.Network.Gateway, namespaceSHA)
		return inspectErr
	})
	return evidence, err
}

// EnsureFirewall installs one complete owner-marked table after validating the
// requested publication and egress policies against daemon configuration.
func (host *LinuxHostOps) EnsureFirewall(ctx context.Context, spec FirewallSpec) (HostEvidence, error) {
	if err := spec.Validate(); err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	entry, identity, err := host.resolveScope(spec.Scope)
	if err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	plan, err := compileLinuxFirewallPlan(spec.Scope, entry.config, identity)
	if err != nil {
		return HostEvidence{}, providerapi.MarkNoEffect(err)
	}
	present, _, inspectErr := host.firewall.Inspect(ctx, plan)
	if inspectErr != nil {
		return HostEvidence{}, inspectErr
	}
	if !present {
		mutateErr := host.firewall.Ensure(ctx, plan)
		present, _, inspectErr = host.firewall.Inspect(ctx, plan)
		if inspectErr != nil {
			return HostEvidence{}, errors.Join(mutateErr, inspectErr)
		}
		if !present {
			if mutateErr != nil {
				return HostEvidence{}, providerapi.MarkNoEffect(mutateErr)
			}
			return HostEvidence{}, errors.New("nftables commit returned without exact readback")
		}
	}
	return firewallEvidenceFor(plan)
}

// VerifyNetwork reads all four owner-bound stages and reports Ready only for an exact topology.
func (host *LinuxHostOps) VerifyNetwork(ctx context.Context, spec VerificationSpec) (VerificationResult, error) {
	if err := spec.Validate(); err != nil {
		return VerificationResult{}, err
	}
	entry, identity, err := host.resolveScope(spec.Scope)
	if err != nil {
		return VerificationResult{}, err
	}
	plan, err := compileLinuxFirewallPlan(spec.Scope, entry.config, identity)
	if err != nil {
		return VerificationResult{}, err
	}
	var linkEvidence, attachmentEvidence, configurationEvidence HostEvidence
	err = host.withNamespace(ctx, spec.Scope, func(actionContext context.Context, namespaceFD int, namespaceSHA string) error {
		snapshot, inspectErr := host.routes.InspectLink(actionContext, identity, namespaceFD)
		if inspectErr != nil {
			return inspectErr
		}
		if present, validateErr := validateLinkSnapshot(snapshot, identity); validateErr != nil || !present {
			return errors.Join(validateErr, errors.New("verified network link is absent"))
		}
		bridge, inspectErr := host.routes.InspectBridge(actionContext, entry.config)
		if inspectErr != nil {
			return inspectErr
		}
		if err := validateManagedBridge(bridge, entry); err != nil {
			return err
		}
		if !attachmentReady(snapshot, bridge) {
			return errors.New("verified network bridge attachment is not ready")
		}
		wanted := netip.PrefixFrom(spec.Scope.Address, spec.Scope.Network.Prefix.Bits())
		if ready, safe := configurationState(snapshot, wanted, spec.Scope.Network.Gateway); !ready || !safe {
			return errors.New("verified namespace network configuration is not exact")
		}
		linkEvidence, inspectErr = linkEvidenceFor(snapshot, namespaceSHA)
		if inspectErr == nil {
			attachmentEvidence, inspectErr = attachmentEvidenceFor(snapshot, bridge)
		}
		if inspectErr == nil {
			configurationEvidence, inspectErr = configurationEvidenceFor(snapshot, wanted, spec.Scope.Network.Gateway, namespaceSHA)
		}
		return inspectErr
	})
	if err != nil {
		return VerificationResult{}, err
	}
	firewallPresent, _, err := host.firewall.Inspect(ctx, plan)
	if err != nil || !firewallPresent {
		return VerificationResult{}, errors.Join(err, errors.New("verified owner firewall is absent or unsafe"))
	}
	firewallEvidence, err := firewallEvidenceFor(plan)
	if err != nil {
		return VerificationResult{}, err
	}
	completeEvidence, err := hostEvidenceFor(struct {
		SchemaVersion uint32       `json:"schema_version"`
		Link          HostEvidence `json:"link"`
		Attachment    HostEvidence `json:"attachment"`
		Configuration HostEvidence `json:"configuration"`
		Firewall      HostEvidence `json:"firewall"`
	}{linuxEvidenceSchemaVersion, linkEvidence, attachmentEvidence, configurationEvidence, firewallEvidence})
	if err != nil {
		return VerificationResult{}, err
	}
	return VerificationResult{
		Address: spec.Scope.Address, Gateway: spec.Scope.Network.Gateway,
		ControlPortMappings: append([]domain.PortMapping(nil), spec.Scope.ControlPortMappings...),
		PreviewPortMappings: append([]domain.PortMapping(nil), spec.Scope.PreviewPortMappings...),
		EgressAllowlist:     append([]domain.EgressEndpoint(nil), spec.Scope.EgressAllowlist...),
		Ready:               true, Evidence: completeEvidence,
	}, nil
}

// InspectResource reports one stage as present, absent, or unknown without mutation.
func (host *LinuxHostOps) InspectResource(ctx context.Context, spec ResourceSpec) (HostObservation, error) {
	return host.inspectResource(ctx, spec, false)
}

// InspectResourceForCleanup reports exact stage state plus safe subsets that
// can only be completed by the same receipt-bound inverse operation.
func (host *LinuxHostOps) InspectResourceForCleanup(ctx context.Context, spec ResourceSpec) (HostObservation, error) {
	return host.inspectResource(ctx, spec, true)
}

// inspectResource shares receipt-bound readback while keeping partial inverse
// authorization inaccessible to acquisition checks. A validated allocation
// tombstone also permits independent absence proof after owner retirement.
func (host *LinuxHostOps) inspectResource(ctx context.Context, spec ResourceSpec, cleanup bool) (HostObservation, error) {
	if err := spec.Validate(); err != nil {
		return HostObservation{}, err
	}
	entry, identity, err := host.resolveScope(spec.Scope)
	if err != nil {
		return HostObservation{}, err
	}
	if spec.Receipt.Kind == ownership.KindFirewallRules {
		plan, compileErr := compileLinuxFirewallPlan(spec.Scope, entry.config, identity)
		if compileErr != nil {
			return HostObservation{}, compileErr
		}
		present, _, inspectErr := host.firewall.Inspect(ctx, plan)
		if inspectErr != nil {
			return hostUnknown(inspectErr), nil
		}
		if !present {
			return hostAbsent(), nil
		}
		evidence, inspectErr := firewallEvidenceFor(plan)
		return hostPresent(evidence, inspectErr)
	}
	if spec.allocationReleased {
		observation, handled, inspectErr := host.inspectReleasedNetworkAbsence(ctx, spec, entry, identity)
		if handled || inspectErr != nil {
			return observation, inspectErr
		}
	}
	var observation HostObservation
	err = host.withNamespace(ctx, spec.Scope, func(actionContext context.Context, namespaceFD int, namespaceSHA string) error {
		snapshot, inspectErr := host.routes.InspectLink(actionContext, identity, namespaceFD)
		if inspectErr != nil {
			return inspectErr
		}
		switch spec.Receipt.Kind {
		case ownership.KindNetworkLink:
			present, validateErr := validateLinkSnapshot(snapshot, identity)
			if validateErr != nil {
				observation = hostUnknown(validateErr)
			} else if !present {
				observation = hostAbsent()
			} else {
				evidence, evidenceErr := linkEvidenceFor(snapshot, namespaceSHA)
				observation, validateErr = hostPresent(evidence, evidenceErr)
			}
			return validateErr
		case ownership.KindBridgeAttachment:
			if !snapshot.HostPresent {
				observation = hostAbsent()
				return nil
			}
			if _, validateErr := validateLinkSnapshot(snapshot, identity); validateErr != nil {
				observation = hostUnknown(validateErr)
				return nil
			}
			bridge, bridgeErr := host.routes.InspectBridge(actionContext, entry.config)
			if bridgeErr != nil {
				return bridgeErr
			}
			if err := validateManagedBridge(bridge, entry); err != nil {
				observation = hostUnknown(err)
			} else if attachmentReady(snapshot, bridge) {
				evidence, evidenceErr := attachmentEvidenceFor(snapshot, bridge)
				observation, bridgeErr = hostPresent(evidence, evidenceErr)
			} else if attachmentAbsent(snapshot) {
				observation = hostAbsent()
			} else if cleanup && snapshot.HostMaster == bridge.Index {
				evidence, evidenceErr := attachmentCleanupEvidenceFor(snapshot, bridge)
				observation, bridgeErr = hostPresent(evidence, evidenceErr)
			} else {
				observation = hostUnknown(errors.New("bridge attachment is partial or foreign"))
			}
			return bridgeErr
		case ownership.KindNetworkConfiguration:
			linkPresent, linkErr := validateLinkSnapshot(snapshot, identity)
			if linkErr != nil {
				observation = hostUnknown(linkErr)
				return nil
			}
			if !linkPresent {
				observation = hostAbsent()
				return nil
			}
			wanted := netip.PrefixFrom(spec.Scope.Address, spec.Scope.Network.Prefix.Bits())
			ready, safe := configurationState(snapshot, wanted, spec.Scope.Network.Gateway)
			if !safe {
				observation = hostUnknown(errors.New("namespace address or route state is partial or foreign"))
			} else if ready {
				evidence, evidenceErr := configurationEvidenceFor(snapshot, wanted, spec.Scope.Network.Gateway, namespaceSHA)
				observation, inspectErr = hostPresent(evidence, evidenceErr)
			} else if configurationAbsent(snapshot) {
				observation = hostAbsent()
			} else if cleanup {
				evidence, evidenceErr := configurationCleanupEvidenceFor(snapshot, wanted, spec.Scope.Network.Gateway, namespaceSHA)
				observation, inspectErr = hostPresent(evidence, evidenceErr)
			} else {
				observation = hostUnknown(errors.New("namespace address or route state is incomplete"))
			}
			return inspectErr
		default:
			return errors.New("unsupported Linux host resource kind")
		}
	})
	if err != nil {
		return HostObservation{}, err
	}
	return observation, observation.Validate()
}

// RemoveResource deletes only an exact stage identity after provider-level
// receipt evidence and dependent-absence checks have succeeded. Configuration
// removal additionally requires a fresh exact-link and full-absence readback.
func (host *LinuxHostOps) RemoveResource(ctx context.Context, spec ResourceSpec) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	entry, identity, err := host.resolveScope(spec.Scope)
	if err != nil {
		return err
	}
	if spec.Receipt.Kind == ownership.KindFirewallRules {
		plan, compileErr := compileLinuxFirewallPlan(spec.Scope, entry.config, identity)
		if compileErr != nil {
			return compileErr
		}
		if err := host.firewall.Remove(ctx, plan); err != nil {
			return err
		}
		present, _, err := host.firewall.Inspect(ctx, plan)
		if err != nil || present {
			return errors.Join(err, errors.New("owner firewall deletion was not proven absent"))
		}
		return nil
	}
	return host.withNamespace(ctx, spec.Scope, func(actionContext context.Context, namespaceFD int, namespaceSHA string) error {
		snapshot, inspectErr := host.routes.InspectLink(actionContext, identity, namespaceFD)
		if inspectErr != nil {
			return inspectErr
		}
		linkPresent, linkErr := validateLinkSnapshot(snapshot, identity)
		if linkErr != nil {
			return linkErr
		}
		if !linkPresent {
			return nil
		}
		switch spec.Receipt.Kind {
		case ownership.KindNetworkConfiguration:
			wanted := netip.PrefixFrom(spec.Scope.Address, spec.Scope.Network.Prefix.Bits())
			_, safe := configurationState(snapshot, wanted, spec.Scope.Network.Gateway)
			if !safe {
				return fmt.Errorf("%w: refuse to remove partial or foreign network configuration", ErrUnsafeObservation)
			}
			if !configurationAbsent(snapshot) {
				if err := host.routes.RemoveNetworkConfiguration(actionContext, identity, namespaceFD, wanted, spec.Scope.Network.Gateway); err != nil {
					return err
				}
				snapshot, inspectErr = host.routes.InspectLink(actionContext, identity, namespaceFD)
				if inspectErr != nil {
					return inspectErr
				}
				present, validateErr := validateLinkSnapshot(snapshot, identity)
				if validateErr != nil {
					return validateErr
				}
				if present && !configurationAbsent(snapshot) {
					return fmt.Errorf("%w: network configuration deletion was not proven absent", ErrUnsafeObservation)
				}
			}
		case ownership.KindBridgeAttachment:
			bridge, err := host.routes.InspectBridge(actionContext, entry.config)
			if err != nil {
				return err
			}
			if snapshot.HostMaster == bridge.Index {
				if err := host.routes.DetachBridge(actionContext, identity, entry.config); err != nil {
					return err
				}
			} else if snapshot.HostMaster != 0 {
				return fmt.Errorf("%w: refuse to remove partial or foreign bridge attachment", ErrUnsafeObservation)
			}
		case ownership.KindNetworkLink:
			if err := host.routes.DeleteLink(actionContext, identity); err != nil {
				return err
			}
		default:
			return errors.New("unsupported Linux host resource kind")
		}
		_ = namespaceSHA
		return nil
	})
}

// resolveScope matches public HostScope topology to this adapter's immutable catalog.
func (host *LinuxHostOps) resolveScope(scope HostScope) (catalogEntry, linuxLinkIdentity, error) {
	if host == nil || host.catalog == nil {
		return catalogEntry{}, linuxLinkIdentity{}, errors.New("Linux HostOps is not configured")
	}
	entry, err := host.catalog.Resolve(scope.Network.NetworkID)
	if err != nil {
		return catalogEntry{}, linuxLinkIdentity{}, err
	}
	if entry.digest != scope.Network.ConfigurationSHA256 || entry.prefix != scope.Network.Prefix || entry.gateway != scope.Network.Gateway ||
		entry.config.BridgeName != scope.Network.BridgeName || entry.config.FirewallTable != scope.Network.FirewallTable {
		return catalogEntry{}, linuxLinkIdentity{}, ErrConfigurationDrift
	}
	identity, err := deriveLinuxLinkIdentity(scope, entry.config)
	return entry, identity, err
}

// withNamespace verifies the retained Linux receipt and lends its FD for one action.
func (host *LinuxHostOps) withNamespace(ctx context.Context, scope HostScope, action func(context.Context, int, string) error) error {
	return host.namespaces.WithNetworkNamespace(ctx, providerapi.OwnedReceiptRequest{Owner: scope.Owner, Receipt: scope.Namespace.Clone()}, action)
}

// validateManagedBridge requires exact kind, marker, state, and gateway prefix.
func validateManagedBridge(snapshot linuxBridgeSnapshot, entry catalogEntry) error {
	expectedAddress := netip.PrefixFrom(entry.gateway, entry.prefix.Bits())
	if !snapshot.Present || snapshot.Kind != "bridge" || snapshot.Name != entry.config.BridgeName || snapshot.Alias != entry.config.BridgeOwnerAlias || !snapshot.Up {
		return fmt.Errorf("%w: operator-managed bridge identity or state differs", ErrUnsafeObservation)
	}
	if len(snapshot.IPv4Addresses) != 1 || snapshot.IPv4Addresses[0] != expectedAddress {
		return fmt.Errorf("%w: operator-managed bridge gateway prefix differs", ErrUnsafeObservation)
	}
	return nil
}

// validateLinkSnapshot distinguishes exact presence, exact absence, and unsafe partial identity.
func validateLinkSnapshot(snapshot linuxLinkSnapshot, identity linuxLinkIdentity) (bool, error) {
	if !snapshot.HostPresent && !snapshot.PeerPresent {
		return false, nil
	}
	if !snapshot.HostPresent || !snapshot.PeerPresent {
		return false, fmt.Errorf("%w: only one veth endpoint is present", ErrUnsafeObservation)
	}
	if snapshot.HostKind != "veth" || snapshot.PeerKind != "veth" || snapshot.HostName != identity.HostName || snapshot.PeerName != identity.PeerName ||
		snapshot.HostAlias != identity.HostAlias || snapshot.PeerAlias != identity.PeerAlias ||
		snapshot.HostMAC != identity.HostMAC.String() || snapshot.PeerMAC != identity.PeerMAC.String() ||
		snapshot.HostPeer != snapshot.PeerIndex || snapshot.PeerHost != snapshot.HostIndex {
		return false, fmt.Errorf("%w: live veth identity differs from deterministic owner identity", ErrUnsafeObservation)
	}
	return true, nil
}

// linkEvidenceFor hashes only link identity fields that later stages never mutate.
func linkEvidenceFor(snapshot linuxLinkSnapshot, namespaceSHA string) (HostEvidence, error) {
	return hostEvidenceFor(linuxLinkEvidence{
		SchemaVersion: linuxEvidenceSchemaVersion, Kind: "link",
		Host: linuxInterfaceEvidence{Name: snapshot.HostName, Index: snapshot.HostIndex, Alias: snapshot.HostAlias, HardwareAddr: snapshot.HostMAC, PeerIfIndex: snapshot.HostPeer},
		Peer: linuxInterfaceEvidence{Name: snapshot.PeerName, Index: snapshot.PeerIndex, Alias: snapshot.PeerAlias, HardwareAddr: snapshot.PeerMAC, PeerIfIndex: snapshot.PeerHost, NamespaceSHA: namespaceSHA},
	})
}

// attachmentReady reports exact bridge membership, link state, and lateral isolation.
func attachmentReady(snapshot linuxLinkSnapshot, bridge linuxBridgeSnapshot) bool {
	return snapshot.HostPresent && bridge.Present && snapshot.HostMaster == bridge.Index && snapshot.HostUp && snapshot.PortIsolated
}

// attachmentAbsent recognizes the only clean pre/post attachment state.
func attachmentAbsent(snapshot linuxLinkSnapshot) bool {
	return !snapshot.HostPresent || snapshot.HostMaster == 0 && !snapshot.HostUp && !snapshot.PortIsolated
}

// attachmentEvidenceFor returns stable bridge-stage evidence.
func attachmentEvidenceFor(snapshot linuxLinkSnapshot, bridge linuxBridgeSnapshot) (HostEvidence, error) {
	return hostEvidenceFor(linuxAttachmentEvidence{
		SchemaVersion: linuxEvidenceSchemaVersion, Kind: "attachment",
		HostName: snapshot.HostName, HostIfIndex: snapshot.HostIndex,
		BridgeName: bridge.Name, BridgeIfIndex: bridge.Index, BridgeAlias: bridge.Alias,
		HostUp: snapshot.HostUp, PortIsolated: snapshot.PortIsolated,
	})
}

// attachmentCleanupEvidenceFor reconstructs the exact acquired-stage digest
// only after the owned link remains on the expected bridge during an inverse.
func attachmentCleanupEvidenceFor(snapshot linuxLinkSnapshot, bridge linuxBridgeSnapshot) (HostEvidence, error) {
	canonical := snapshot
	canonical.HostUp = true
	canonical.PortIsolated = true
	return attachmentEvidenceFor(canonical, bridge)
}

// configurationState accepts only subsets of the address, its three
// kernel-created main/local-table routes, and the static default route that
// this stage owns. The exact address/local-route pair on a down peer is also a
// safe interrupted setup prefix; every foreign route or duplicate is unsafe.
// Only a pristine down peer may start with IPv6 enabled; configured attachments
// require the actual disabled switch even when no IPv6 address is visible.
func configurationState(snapshot linuxLinkSnapshot, wanted netip.Prefix, gateway netip.Addr) (ready, safe bool) {
	if !snapshot.PeerPresent {
		return false, len(snapshot.IPv4) == 0 && len(snapshot.IPv6) == 0 && len(snapshot.IPv4Routes) == 0
	}
	if len(snapshot.IPv6) != 0 || len(snapshot.IPv4) > 1 || len(snapshot.IPv4) == 1 && snapshot.IPv4[0] != wanted {
		return false, false
	}
	if !snapshot.PeerIPv6Disabled && (snapshot.PeerUp || len(snapshot.IPv4) != 0 || len(snapshot.IPv4Routes) != 0) {
		return false, false
	}
	connected, local, broadcast, defaultRoute := 0, 0, 0, 0
	expectedConnected := expectedConnectedRoute(wanted, snapshot.PeerIndex)
	expectedLocal := expectedLocalRoute(wanted, snapshot.PeerIndex)
	expectedBroadcast := expectedBroadcastRoute(wanted, snapshot.PeerIndex)
	expectedDefault := expectedDefaultRoute(gateway, snapshot.PeerIndex)
	for _, route := range snapshot.IPv4Routes {
		switch {
		case sameLinuxRoute(route, expectedConnected):
			connected++
		case sameLinuxRoute(route, expectedLocal):
			local++
		case sameLinuxRoute(route, expectedBroadcast):
			broadcast++
		case sameLinuxRoute(route, expectedDefault):
			defaultRoute++
		default:
			return false, false
		}
		if connected > 1 || local > 1 || broadcast > 1 || defaultRoute > 1 {
			return false, false
		}
	}
	addressPresent := len(snapshot.IPv4) == 1
	automaticRoutesPresent := connected == 1 && local == 1 && broadcast == 1
	automaticRoutesAbsent := connected == 0 && local == 0 && broadcast == 0
	if addressPresent && !snapshot.PeerUp && local == 1 && connected == 0 && broadcast == 0 && defaultRoute == 0 {
		return false, true
	}
	if addressPresent && !automaticRoutesPresent || !addressPresent && !automaticRoutesAbsent {
		return false, false
	}
	return addressPresent && defaultRoute == 1 && snapshot.PeerUp && snapshot.PeerIPv6Disabled, true
}

// configurationAbsent recognizes the exact down, address-free link-stage state.
// A disabled peer switch may remain until veth deletion; cleanup never reenables it.
func configurationAbsent(snapshot linuxLinkSnapshot) bool {
	return snapshot.PeerPresent && !snapshot.PeerUp && len(snapshot.IPv4) == 0 && len(snapshot.IPv6) == 0 && len(snapshot.IPv4Routes) == 0
}

// expectedConnectedRoute binds the main-table route installed by Linux to the
// owned address, including its preferred source, when configuring the veth.
func expectedConnectedRoute(wanted netip.Prefix, linkIndex int) linuxRouteSnapshot {
	destination := wanted.Masked()
	return linuxRouteSnapshot{
		Destination: &destination,
		Source:      wanted.Addr(),
		LinkIndex:   linkIndex,
		Table:       unix.RT_TABLE_MAIN,
		Scope:       unix.RT_SCOPE_LINK,
		Type:        unix.RTN_UNICAST,
		Protocol:    unix.RTPROT_KERNEL,
	}
}

// expectedLocalRoute binds the host-scope local-table route and its preferred
// source to the exact IPv4 address assigned to the target veth.
func expectedLocalRoute(wanted netip.Prefix, linkIndex int) linuxRouteSnapshot {
	destination := netip.PrefixFrom(wanted.Addr(), 32)
	return linuxRouteSnapshot{
		Destination: &destination,
		Source:      wanted.Addr(),
		LinkIndex:   linkIndex,
		Table:       unix.RT_TABLE_LOCAL,
		Scope:       unix.RT_SCOPE_HOST,
		Type:        unix.RTN_LOCAL,
		Protocol:    unix.RTPROT_KERNEL,
	}
}

// expectedBroadcastRoute binds the link-scope local-table broadcast route to
// the owned preferred source and the broadcast address derived for M4C pools.
func expectedBroadcastRoute(wanted netip.Prefix, linkIndex int) linuxRouteSnapshot {
	_, broadcast := prefixBounds(wanted)
	destination := netip.PrefixFrom(uint32IPv4(broadcast), 32)
	return linuxRouteSnapshot{
		Destination: &destination,
		Source:      wanted.Addr(),
		LinkIndex:   linkIndex,
		Table:       unix.RT_TABLE_LOCAL,
		Scope:       unix.RT_SCOPE_LINK,
		Type:        unix.RTN_BROADCAST,
		Protocol:    unix.RTPROT_KERNEL,
	}
}

// expectedDefaultRoute describes the explicit route installed by this stage;
// it has no preferred source, and all metadata participates in authorization.
func expectedDefaultRoute(gateway netip.Addr, linkIndex int) linuxRouteSnapshot {
	return linuxRouteSnapshot{
		Gateway:   gateway,
		LinkIndex: linkIndex,
		Table:     unix.RT_TABLE_MAIN,
		Scope:     unix.RT_SCOPE_UNIVERSE,
		Type:      unix.RTN_UNICAST,
		Protocol:  unix.RTPROT_STATIC,
	}
}

// sameLinuxRoute compares every retained identity field after netlink snapshot
// canonicalization, so equivalent default representations match while foreign
// destinations, preferred sources, or route metadata still fail closed.
func sameLinuxRoute(left, right linuxRouteSnapshot) bool {
	if left.Source != right.Source || left.Gateway != right.Gateway || left.LinkIndex != right.LinkIndex || left.Table != right.Table ||
		left.Scope != right.Scope || left.Type != right.Type || left.Protocol != right.Protocol {
		return false
	}
	if left.Destination == nil || right.Destination == nil {
		return left.Destination == nil && right.Destination == nil
	}
	return *left.Destination == *right.Destination
}

// requireHostIPv6Disabled verifies the operator's host-only IPv6 preflight
// without mutation; new network namespaces do not inherit these host settings.
func requireHostIPv6Disabled() error {
	missing := 0
	for _, path := range []string{"/proc/sys/net/ipv6/conf/all/disable_ipv6", "/proc/sys/net/ipv6/conf/default/disable_ipv6"} {
		value, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			missing++
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect host IPv6 policy: %w", err)
		}
		if strings.TrimSpace(string(value)) != "1" {
			return errors.New("operator must disable host IPv6 all/default for network preflight")
		}
	}
	if missing == 1 {
		return errors.New("host exposes an incomplete IPv6 sysctl policy")
	}
	return nil
}

// localHostIPv4Addresses returns canonical local addresses used to authorize
// explicit control and preview publication endpoints during read-only preflight.
func localHostIPv4Addresses() (map[string]struct{}, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("inspect host publish addresses: %w", err)
	}
	result := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Is4() {
			result[prefix.Addr().String()] = struct{}{}
		}
	}
	return result, nil
}

// configurationEvidenceFor binds configuration to the actual owned peer IPv6
// switch; loopback and namespace-global IPv6 settings are outside this evidence.
func configurationEvidenceFor(snapshot linuxLinkSnapshot, address netip.Prefix, gateway netip.Addr, namespaceSHA string) (HostEvidence, error) {
	if !snapshot.PeerIPv6Disabled || len(snapshot.IPv6) != 0 {
		return HostEvidence{}, fmt.Errorf("%w: configuration requires a disabled peer IPv6 switch and no IPv6 addresses", ErrUnsafeObservation)
	}
	return hostEvidenceFor(linuxConfigurationEvidence{
		SchemaVersion: linuxEvidenceSchemaVersion, Kind: "configuration",
		PeerName: snapshot.PeerName, PeerIfIndex: snapshot.PeerIndex, PeerUp: snapshot.PeerUp,
		Address: address.Addr().String(), PrefixBits: address.Bits(), DefaultGateway: gateway.String(),
		IPv6Disabled: snapshot.PeerIPv6Disabled, NamespaceSHA: namespaceSHA,
	})
}

// configurationCleanupEvidenceFor reconstructs the exact acquired-stage
// digest from an exact owned link and a safe subset left by its inverse.
func configurationCleanupEvidenceFor(snapshot linuxLinkSnapshot, address netip.Prefix, gateway netip.Addr, namespaceSHA string) (HostEvidence, error) {
	canonical := snapshot
	canonical.PeerUp = true
	return configurationEvidenceFor(canonical, address, gateway, namespaceSHA)
}

// hostPresent validates evidence before returning a present observation.
func hostPresent(evidence HostEvidence, err error) (HostObservation, error) {
	if err != nil {
		return HostObservation{}, err
	}
	observation := HostObservation{Presence: providerapi.PresencePresent, Evidence: evidence}
	return observation, observation.Validate()
}

// hostAbsent returns the canonical evidence-free absence observation.
func hostAbsent() HostObservation {
	return HostObservation{Presence: providerapi.PresenceAbsent}
}

// hostUnknown returns a bounded, non-authorizing observation.
func hostUnknown(cause error) HostObservation {
	reason := "network host identity is unknown"
	if cause != nil {
		reason = strings.ReplaceAll(cause.Error(), "\x00", "?")
	}
	return HostObservation{Presence: providerapi.PresenceUnknown, Reason: reason}
}
