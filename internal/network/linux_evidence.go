package network

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"mydocker/internal/ownership"
)

const (
	linuxEvidenceSchemaVersion = 1
	linuxHostNamePrefix        = "mh"
	linuxPeerName              = "eth0"
	linuxOwnerMarkerPrefix     = "mydocker:m4c:v1"
)

// linuxLinkIdentity contains deterministic lookup names and cryptographic
// ownership markers; short Linux names are never sufficient authority.
type linuxLinkIdentity struct {
	HostName      string
	PeerName      string
	HostAlias     string
	PeerAlias     string
	HostMAC       net.HardwareAddr
	PeerMAC       net.HardwareAddr
	FirewallTable string
}

// deriveLinuxLinkIdentity binds every per-Sandbox host object to the complete
// owner, network configuration, and durable allocation revision.
func deriveLinuxLinkIdentity(scope HostScope, config Config) (linuxLinkIdentity, error) {
	if err := scope.Validate(); err != nil {
		return linuxLinkIdentity{}, err
	}
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", scope.Owner.Token, scope.Network.NetworkID, scope.Network.ConfigurationSHA256, scope.AllocationRevision)))
	short := hex.EncodeToString(digest[:])
	hostName := linuxHostNamePrefix + short[:12]
	if len(hostName) > maxBridgeNameBytes {
		return linuxLinkIdentity{}, errors.New("derived host veth name exceeds Linux IFNAMSIZ")
	}
	hostAlias := fmt.Sprintf("%s:host:%s:%s", linuxOwnerMarkerPrefix, config.BridgeOwnerAlias, short)
	peerAlias := fmt.Sprintf("%s:peer:%s:%s", linuxOwnerMarkerPrefix, config.BridgeOwnerAlias, short)
	if len(hostAlias) > 255 || len(peerAlias) > 255 {
		return linuxLinkIdentity{}, errors.New("derived veth ownership alias exceeds the Linux limit")
	}
	tableSuffix := short[:16]
	tablePrefixLimit := maxFirewallNameBytes - len(tableSuffix) - 1
	tablePrefix := config.FirewallTable
	if len(tablePrefix) > tablePrefixLimit {
		tablePrefix = tablePrefix[:tablePrefixLimit]
	}
	return linuxLinkIdentity{
		HostName: hostName, PeerName: linuxPeerName,
		HostAlias: hostAlias, PeerAlias: peerAlias,
		HostMAC: deterministicMAC(digest, 0), PeerMAC: deterministicMAC(digest, 1),
		FirewallTable: tablePrefix + "_" + tableSuffix,
	}, nil
}

// deterministicMAC derives distinct locally administered unicast addresses
// without consulting mutable host state.
func deterministicMAC(digest [sha256.Size]byte, role byte) net.HardwareAddr {
	mac := make(net.HardwareAddr, 6)
	copy(mac, digest[:6])
	mac[0] = (mac[0] | 0x02) & 0xfe
	mac[5] ^= role
	return mac
}

// linuxInterfaceEvidence is the stable link identity retained by the link
// stage; flags, master, address, and routes deliberately belong to later stages.
type linuxInterfaceEvidence struct {
	Name         string `json:"name"`
	Index        int    `json:"index"`
	Alias        string `json:"alias"`
	HardwareAddr string `json:"hardware_address"`
	PeerIfIndex  int    `json:"peer_ifindex"`
	NamespaceSHA string `json:"namespace_sha256,omitempty"`
}

// linuxLinkEvidence binds both veth endpoints and their cross-namespace peer relation.
type linuxLinkEvidence struct {
	SchemaVersion uint32                 `json:"schema_version"`
	Kind          string                 `json:"kind"`
	Host          linuxInterfaceEvidence `json:"host"`
	Peer          linuxInterfaceEvidence `json:"peer"`
}

// linuxAttachmentEvidence records only bridge membership and isolation facts
// that remain stable after target address configuration.
type linuxAttachmentEvidence struct {
	SchemaVersion uint32 `json:"schema_version"`
	Kind          string `json:"kind"`
	HostName      string `json:"host_name"`
	HostIfIndex   int    `json:"host_ifindex"`
	BridgeName    string `json:"bridge_name"`
	BridgeIfIndex int    `json:"bridge_ifindex"`
	BridgeAlias   string `json:"bridge_alias"`
	HostUp        bool   `json:"host_up"`
	PortIsolated  bool   `json:"port_isolated"`
}

// linuxConfigurationEvidence records the exact namespace-local IPv4 and route
// state plus the independently read owned-peer disable_ipv6 switch. The Boolean
// does not describe namespace all/default/loopback or any host IPv6 policy.
type linuxConfigurationEvidence struct {
	SchemaVersion  uint32 `json:"schema_version"`
	Kind           string `json:"kind"`
	PeerName       string `json:"peer_name"`
	PeerIfIndex    int    `json:"peer_ifindex"`
	PeerUp         bool   `json:"peer_up"`
	Address        string `json:"address"`
	PrefixBits     int    `json:"prefix_bits"`
	DefaultGateway string `json:"default_gateway"`
	IPv6Disabled   bool   `json:"ipv6_disabled"`
	NamespaceSHA   string `json:"namespace_sha256"`
}

// linuxFirewallEvidence records the complete per-Sandbox tables and canonical
// rule-set digest; names and user data are lookup aids, not standalone authority.
type linuxFirewallEvidence struct {
	SchemaVersion uint32 `json:"schema_version"`
	Kind          string `json:"kind"`
	TableName     string `json:"table_name"`
	OwnerMarker   string `json:"owner_marker"`
	RulesSHA256   string `json:"rules_sha256"`
}

// linuxFirewallRule is the backend-neutral semantic firewall representation
// compiled before any nftables mutation.
type linuxFirewallRule struct {
	Chain                   string `json:"chain"`
	Role                    string `json:"role"`
	InputIfName             string `json:"input_ifname,omitempty"`
	OutputIfName            string `json:"output_ifname,omitempty"`
	SourceIPv4              string `json:"source_ipv4,omitempty"`
	SourceMAC               string `json:"source_mac,omitempty"`
	ARPOperation            uint16 `json:"arp_operation,omitempty"`
	DestinationIPv4         string `json:"destination_ipv4,omitempty"`
	Protocol                string `json:"protocol,omitempty"`
	HostPort                uint32 `json:"host_port,omitempty"`
	ContainerPort           uint32 `json:"container_port,omitempty"`
	IPv4                    bool   `json:"ipv4,omitempty"`
	RequireLocalDestination bool   `json:"require_local_destination,omitempty"`
	RequireDestinationNAT   bool   `json:"require_destination_nat,omitempty"`
	Verdict                 string `json:"verdict"`
	UserData                string `json:"user_data"`
}

// linuxFirewallPlan binds an atomic inet/bridge table pair; the bridge source
// guard supplies the veth-to-address authority consumed by inet rules.
type linuxFirewallPlan struct {
	TableName   string              `json:"table_name"`
	OwnerMarker string              `json:"owner_marker"`
	BridgeName  string              `json:"bridge_name"`
	Address     netip.Addr          `json:"-"`
	Rules       []linuxFirewallRule `json:"rules"`
}

// hostEvidenceFor returns the canonical digest expected by network receipts.
func hostEvidenceFor(value any) (HostEvidence, error) {
	digest, err := ownership.EvidenceDigest(value)
	if err != nil {
		return HostEvidence{}, err
	}
	evidence := HostEvidence{SHA256: digest}
	return evidence, evidence.Validate()
}
