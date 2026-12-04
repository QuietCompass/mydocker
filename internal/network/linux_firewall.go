package network

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

const (
	linuxFirewallInputChain       = "input"
	linuxFirewallForwardChain     = "forward"
	linuxFirewallPreroutingChain  = "prerouting"
	linuxFirewallOutputChain      = "output"
	linuxFirewallSourceGuardChain = "source_guard"
)

// compileLinuxFirewallPlan binds per-veth IPv4/ARP source guards to the inet
// ruleset. New outbound connections remain denied unless explicitly allowed;
// source-validated replies and published inbound TCP/UDP are accepted.
func compileLinuxFirewallPlan(scope HostScope, config Config, identity linuxLinkIdentity) (linuxFirewallPlan, error) {
	if err := scope.Validate(); err != nil {
		return linuxFirewallPlan{}, err
	}
	markerDigest, err := ownership.EvidenceDigest(struct {
		SchemaVersion uint32 `json:"schema_version"`
		Owner         string `json:"owner"`
		Network       string `json:"network"`
		Configuration string `json:"configuration"`
		Revision      uint64 `json:"revision"`
	}{linuxEvidenceSchemaVersion, scope.Owner.Token, string(scope.Network.NetworkID), scope.Network.ConfigurationSHA256, uint64(scope.AllocationRevision)})
	if err != nil {
		return linuxFirewallPlan{}, err
	}
	marker := linuxOwnerMarkerPrefix + ":firewall:" + markerDigest
	plan := linuxFirewallPlan{TableName: identity.FirewallTable, OwnerMarker: marker, BridgeName: config.BridgeName, Address: scope.Address}
	for _, chain := range []string{linuxFirewallInputChain, linuxFirewallForwardChain, linuxFirewallPreroutingChain, linuxFirewallOutputChain, linuxFirewallSourceGuardChain} {
		plan.Rules = append(plan.Rules, linuxFirewallRule{Chain: chain, Role: "marker", Verdict: "continue"})
	}
	plan.Rules = append(plan.Rules,
		linuxFirewallRule{Chain: linuxFirewallSourceGuardChain, Role: "source-ipv4", InputIfName: identity.HostName, SourceIPv4: scope.Address.String(), SourceMAC: identity.PeerMAC.String(), IPv4: true, Verdict: "accept"},
		linuxFirewallRule{Chain: linuxFirewallSourceGuardChain, Role: "source-arp-request", InputIfName: identity.HostName, SourceIPv4: scope.Address.String(), SourceMAC: identity.PeerMAC.String(), ARPOperation: 1, Verdict: "accept"},
		linuxFirewallRule{Chain: linuxFirewallSourceGuardChain, Role: "source-arp-reply", InputIfName: identity.HostName, SourceIPv4: scope.Address.String(), SourceMAC: identity.PeerMAC.String(), ARPOperation: 2, Verdict: "accept"},
		linuxFirewallRule{Chain: linuxFirewallSourceGuardChain, Role: "source-default-deny", InputIfName: identity.HostName, Verdict: "drop"},
		linuxFirewallRule{Chain: linuxFirewallInputChain, Role: "host-established", InputIfName: config.BridgeName, SourceIPv4: scope.Address.String(), IPv4: true, Verdict: "accept"},
		linuxFirewallRule{Chain: linuxFirewallForwardChain, Role: "egress-established", InputIfName: config.BridgeName, SourceIPv4: scope.Address.String(), IPv4: true, Verdict: "accept"},
		linuxFirewallRule{Chain: linuxFirewallForwardChain, Role: "ingress-established", OutputIfName: config.BridgeName, DestinationIPv4: scope.Address.String(), IPv4: true, Verdict: "accept"},
	)
	for _, mapping := range scope.ControlPortMappings {
		if mapping.HostAddress == "" || mapping.HostAddress == "0.0.0.0" || !containsString(config.ControlPublishAddresses, mapping.HostAddress) ||
			!containsPublishPort(config.ControlPublishPorts, mapping.Protocol, mapping.HostPort) {
			return linuxFirewallPlan{}, errors.New("control port mapping address is outside the configured explicit publish allowlist")
		}
		if err := appendPublishRules(&plan, scope.Address, "control", mapping); err != nil {
			return linuxFirewallPlan{}, err
		}
	}
	for _, mapping := range scope.PreviewPortMappings {
		wildcard := mapping.HostAddress == "" || mapping.HostAddress == "0.0.0.0"
		if (wildcard && !config.AllowWildcardPreview) || (!wildcard && !containsString(config.PreviewPublishAddresses, mapping.HostAddress)) ||
			!containsPublishPort(config.PreviewPublishPorts, mapping.Protocol, mapping.HostPort) {
			return linuxFirewallPlan{}, errors.New("preview port mapping address is outside the configured publish policy")
		}
		if err := appendPublishRules(&plan, scope.Address, "preview", mapping); err != nil {
			return linuxFirewallPlan{}, err
		}
	}
	for _, endpoint := range scope.EgressAllowlist {
		if !containsEgress(config.AllowedEgress, endpoint) {
			return linuxFirewallPlan{}, fmt.Errorf("egress endpoint %s/%s:%d is outside the configured allowlist", endpoint.Protocol, endpoint.IPv4Address, endpoint.Port)
		}
		plan.Rules = append(plan.Rules, linuxFirewallRule{
			Chain: linuxFirewallForwardChain, Role: "egress-allow", InputIfName: config.BridgeName,
			SourceIPv4: scope.Address.String(), DestinationIPv4: endpoint.IPv4Address,
			Protocol: endpoint.Protocol, ContainerPort: endpoint.Port, IPv4: true, Verdict: "accept",
		}, linuxFirewallRule{
			Chain: linuxFirewallInputChain, Role: "host-egress-allow", InputIfName: config.BridgeName,
			SourceIPv4: scope.Address.String(), DestinationIPv4: endpoint.IPv4Address,
			Protocol: endpoint.Protocol, ContainerPort: endpoint.Port, IPv4: true, Verdict: "accept",
		})
	}
	plan.Rules = append(plan.Rules,
		linuxFirewallRule{Chain: linuxFirewallInputChain, Role: "host-default-deny", InputIfName: config.BridgeName, SourceIPv4: scope.Address.String(), IPv4: true, Verdict: "drop"},
		linuxFirewallRule{Chain: linuxFirewallForwardChain, Role: "egress-default-deny", InputIfName: config.BridgeName, SourceIPv4: scope.Address.String(), IPv4: true, Verdict: "drop"},
		linuxFirewallRule{Chain: linuxFirewallForwardChain, Role: "ingress-default-deny", OutputIfName: config.BridgeName, DestinationIPv4: scope.Address.String(), IPv4: true, Verdict: "drop"},
	)
	for index := range plan.Rules {
		rule := &plan.Rules[index]
		digest, digestErr := ownership.EvidenceDigest(struct {
			Marker string            `json:"marker"`
			Index  int               `json:"index"`
			Rule   linuxFirewallRule `json:"rule"`
		}{marker, index, *rule})
		if digestErr != nil {
			return linuxFirewallPlan{}, digestErr
		}
		rule.UserData = strings.Join([]string{marker, strconv.Itoa(index), digest}, ":")
	}
	return plan, nil
}

// appendPublishRules keeps control publication host-private by using OUTPUT
// only; preview additionally admits host-bound ingress through PREROUTING and
// an exact DNAT-tracked bridge-port forward rule.
func appendPublishRules(plan *linuxFirewallPlan, target netip.Addr, role string, mapping domain.PortMapping) error {
	hostAddress := mapping.HostAddress
	if hostAddress == "0.0.0.0" {
		hostAddress = ""
	}
	if hostAddress != "" {
		parsed, err := netip.ParseAddr(hostAddress)
		if err != nil || !parsed.Is4() || parsed.String() != hostAddress {
			return fmt.Errorf("host port mapping address %q is not canonical IPv4", hostAddress)
		}
	}
	plan.Rules = append(plan.Rules, linuxFirewallRule{Chain: linuxFirewallOutputChain, Role: role + "-output-dnat", DestinationIPv4: hostAddress,
		Protocol: mapping.Protocol, HostPort: mapping.HostPort, ContainerPort: mapping.ContainerPort,
		IPv4: true, RequireLocalDestination: true, Verdict: "dnat"})
	if role == "control" {
		return nil
	}
	plan.Rules = append(plan.Rules,
		linuxFirewallRule{Chain: linuxFirewallPreroutingChain, Role: role + "-dnat", DestinationIPv4: hostAddress,
			Protocol: mapping.Protocol, HostPort: mapping.HostPort, ContainerPort: mapping.ContainerPort,
			IPv4: true, RequireLocalDestination: true, Verdict: "dnat"},
		linuxFirewallRule{Chain: linuxFirewallForwardChain, Role: role + "-forward", OutputIfName: plan.BridgeName,
			DestinationIPv4: target.String(), Protocol: mapping.Protocol, ContainerPort: mapping.ContainerPort,
			IPv4: true, RequireDestinationNAT: true, Verdict: "accept"},
	)
	return nil
}

// containsString reports exact membership in a canonical configured allowlist.
func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

// containsPublishPort reports exact membership in the operator-authorized
// protocol/host-port set; address authority is checked independently.
func containsPublishPort(values []PublishPort, protocol string, port uint32) bool {
	for _, value := range values {
		if value.Protocol == protocol && value.Port == port {
			return true
		}
	}
	return false
}

// containsEgress reports exact membership in the operator-authorized endpoint set.
func containsEgress(values []domain.EgressEndpoint, wanted domain.EgressEndpoint) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

// firewallEvidenceFor binds the exact semantic plan to one receipt digest.
func firewallEvidenceFor(plan linuxFirewallPlan) (HostEvidence, error) {
	rulesDigest, err := ownership.EvidenceDigest(plan.Rules)
	if err != nil {
		return HostEvidence{}, err
	}
	return hostEvidenceFor(linuxFirewallEvidence{
		SchemaVersion: linuxEvidenceSchemaVersion, Kind: "firewall",
		TableName: plan.TableName, OwnerMarker: plan.OwnerMarker, RulesSHA256: rulesDigest,
	})
}
