// Package network implements the durable M4C bridge-network provider core.
// Linux link and firewall syscalls deliberately remain behind HostOps so this
// package can be verified without privileges and cannot assemble shell input.
package network

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"unicode/utf8"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

const (
	maxBridgeNameBytes   = 15
	maxFirewallNameBytes = 64
	maxBridgeAliasBytes  = 128
	minimumIPv4PoolBits  = 16
	maxPublishPorts      = 128
)

// PublishPort is one exact operator-authorized host transport port. Address
// authorization remains separate so one catalog can permit the same bounded
// port set on multiple explicitly managed host addresses.
type PublishPort struct {
	Protocol string `json:"protocol"`
	Port     uint32 `json:"port"`
}

// Config maps one public opaque network identity to provider-private host
// topology. Callers may supply it only while constructing an immutable Catalog.
type Config struct {
	NetworkID               providerapi.OpaqueID    `json:"network_id"`
	IPv4CIDR                string                  `json:"ipv4_cidr"`
	Gateway                 string                  `json:"gateway"`
	ReservedAddresses       []string                `json:"reserved_addresses,omitempty"`
	BridgeName              string                  `json:"bridge_name"`
	BridgeOwnerAlias        string                  `json:"bridge_owner_alias"`
	FirewallTable           string                  `json:"firewall_table"`
	ControlPublishAddresses []string                `json:"control_publish_addresses,omitempty"`
	ControlPublishPorts     []PublishPort           `json:"control_publish_ports,omitempty"`
	PreviewPublishAddresses []string                `json:"preview_publish_addresses,omitempty"`
	PreviewPublishPorts     []PublishPort           `json:"preview_publish_ports,omitempty"`
	AllowWildcardPreview    bool                    `json:"allow_wildcard_preview,omitempty"`
	AllowedEgress           []domain.EgressEndpoint `json:"allowed_egress,omitempty"`
}

// Clone returns independent reserved-address storage for safe catalog construction.
func (config Config) Clone() Config {
	clone := config
	clone.ReservedAddresses = append([]string(nil), config.ReservedAddresses...)
	clone.ControlPublishAddresses = append([]string(nil), config.ControlPublishAddresses...)
	clone.ControlPublishPorts = append([]PublishPort(nil), config.ControlPublishPorts...)
	clone.PreviewPublishAddresses = append([]string(nil), config.PreviewPublishAddresses...)
	clone.PreviewPublishPorts = append([]PublishPort(nil), config.PreviewPublishPorts...)
	clone.AllowedEgress = append([]domain.EgressEndpoint(nil), config.AllowedEgress...)
	return clone
}

// Catalog is an immutable, validated mapping from public IDs to private host
// configuration and stable configuration evidence.
type Catalog struct {
	entries map[providerapi.OpaqueID]catalogEntry
}

// catalogEntry retains the parsed address arithmetic and canonical digest used
// by allocation and every owner-bound HostOps request.
type catalogEntry struct {
	config   Config
	prefix   netip.Prefix
	gateway  netip.Addr
	reserved map[netip.Addr]struct{}
	digest   string
}

// NewCatalog validates the complete configuration set before publishing any
// resolvable network ID and rejects duplicate private host object names.
func NewCatalog(configs ...Config) (*Catalog, error) {
	if len(configs) == 0 {
		return nil, errors.New("network catalog requires at least one configuration")
	}
	catalog := &Catalog{entries: make(map[providerapi.OpaqueID]catalogEntry, len(configs))}
	bridges := make(map[string]providerapi.OpaqueID, len(configs))
	firewallTables := make(map[string]providerapi.OpaqueID, len(configs))
	for index, input := range configs {
		entry, err := parseConfig(input)
		if err != nil {
			return nil, fmt.Errorf("network configuration %d: %w", index, err)
		}
		if _, duplicate := catalog.entries[entry.config.NetworkID]; duplicate {
			return nil, fmt.Errorf("network ID %q is configured more than once", entry.config.NetworkID)
		}
		if owner, duplicate := bridges[entry.config.BridgeName]; duplicate {
			return nil, fmt.Errorf("bridge name %q is shared by networks %q and %q", entry.config.BridgeName, owner, entry.config.NetworkID)
		}
		if owner, duplicate := firewallTables[entry.config.FirewallTable]; duplicate {
			return nil, fmt.Errorf("firewall table %q is shared by networks %q and %q", entry.config.FirewallTable, owner, entry.config.NetworkID)
		}
		for existingID, existing := range catalog.entries {
			if prefixesOverlap(entry.prefix, existing.prefix) {
				return nil, fmt.Errorf("IPv4 CIDR %q for network %q overlaps %q for network %q", entry.prefix, entry.config.NetworkID, existing.prefix, existingID)
			}
		}
		catalog.entries[entry.config.NetworkID] = entry
		bridges[entry.config.BridgeName] = entry.config.NetworkID
		firewallTables[entry.config.FirewallTable] = entry.config.NetworkID
	}
	return catalog, nil
}

// Resolve returns a private immutable entry only for an exact opaque network ID.
func (catalog *Catalog) Resolve(networkID providerapi.OpaqueID) (catalogEntry, error) {
	if catalog == nil {
		return catalogEntry{}, errors.New("network catalog is nil")
	}
	if err := networkID.Validate(); err != nil {
		return catalogEntry{}, fmt.Errorf("network ID: %w", err)
	}
	entry, found := catalog.entries[networkID]
	if !found {
		return catalogEntry{}, fmt.Errorf("%w: %s", ErrNetworkNotFound, networkID)
	}
	return entry.clone(), nil
}

// clone prevents parsed reservation and source slices from escaping the catalog.
func (entry catalogEntry) clone() catalogEntry {
	clone := entry
	clone.config = entry.config.Clone()
	clone.reserved = make(map[netip.Addr]struct{}, len(entry.reserved))
	for address := range entry.reserved {
		clone.reserved[address] = struct{}{}
	}
	return clone
}

// parseConfig canonicalizes trusted topology, rejects unusable IPv4 pools, and
// computes the digest persisted in state without depending on input slice order.
func parseConfig(input Config) (catalogEntry, error) {
	config := input.Clone()
	if err := config.NetworkID.Validate(); err != nil {
		return catalogEntry{}, fmt.Errorf("network ID: %w", err)
	}
	if len(config.NetworkID) > 128 || strings.ContainsRune(string(config.NetworkID), ':') {
		return catalogEntry{}, errors.New("network ID must fit the durable state opaque-ID contract")
	}
	prefix, err := netip.ParsePrefix(config.IPv4CIDR)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() < minimumIPv4PoolBits || prefix.Bits() > 30 || prefix.Masked() != prefix || prefix.String() != config.IPv4CIDR {
		return catalogEntry{}, fmt.Errorf("IPv4 CIDR must be a canonical IPv4 network between /%d and /30", minimumIPv4PoolBits)
	}
	gateway, err := parseCanonicalIPv4("gateway", config.Gateway)
	if err != nil {
		return catalogEntry{}, err
	}
	if !prefix.Contains(gateway) || isNetworkOrBroadcast(prefix, gateway) {
		return catalogEntry{}, errors.New("gateway must be a usable address inside the configured IPv4 CIDR")
	}
	if err := validatePrivateName("bridge name", config.BridgeName, maxBridgeNameBytes); err != nil {
		return catalogEntry{}, err
	}
	if err := validateBridgeOwnerAlias(config.BridgeOwnerAlias); err != nil {
		return catalogEntry{}, err
	}
	if err := validatePrivateName("firewall table", config.FirewallTable, maxFirewallNameBytes); err != nil {
		return catalogEntry{}, err
	}
	controlAddresses, err := canonicalAddressSet("control publish address", config.ControlPublishAddresses)
	if err != nil {
		return catalogEntry{}, err
	}
	previewAddresses, err := canonicalAddressSet("preview publish address", config.PreviewPublishAddresses)
	if err != nil {
		return catalogEntry{}, err
	}
	controlPorts, err := canonicalPublishPorts("control publish port", config.ControlPublishPorts)
	if err != nil {
		return catalogEntry{}, err
	}
	previewPorts, err := canonicalPublishPorts("preview publish port", config.PreviewPublishPorts)
	if err != nil {
		return catalogEntry{}, err
	}
	if (len(controlAddresses) == 0) != (len(controlPorts) == 0) {
		return catalogEntry{}, errors.New("control publication requires both explicit host addresses and transport ports")
	}
	previewAddressAuthority := len(previewAddresses) > 0 || config.AllowWildcardPreview
	if previewAddressAuthority != (len(previewPorts) > 0) {
		return catalogEntry{}, errors.New("preview publication requires both explicit address authority and transport ports")
	}
	allowedEgress := append([]domain.EgressEndpoint(nil), config.AllowedEgress...)
	for index, endpoint := range allowedEgress {
		if err := endpoint.Validate(fmt.Sprintf("network configuration allowed_egress[%d]", index)); err != nil {
			return catalogEntry{}, err
		}
	}
	sort.Slice(allowedEgress, func(left, right int) bool {
		if allowedEgress[left].IPv4Address != allowedEgress[right].IPv4Address {
			return allowedEgress[left].IPv4Address < allowedEgress[right].IPv4Address
		}
		if allowedEgress[left].Protocol != allowedEgress[right].Protocol {
			return allowedEgress[left].Protocol < allowedEgress[right].Protocol
		}
		return allowedEgress[left].Port < allowedEgress[right].Port
	})
	for index := 1; index < len(allowedEgress); index++ {
		if allowedEgress[index] == allowedEgress[index-1] {
			return catalogEntry{}, errors.New("network configuration allowed_egress contains a duplicate endpoint")
		}
	}
	config.ControlPublishAddresses = controlAddresses
	config.ControlPublishPorts = controlPorts
	config.PreviewPublishAddresses = previewAddresses
	config.PreviewPublishPorts = previewPorts
	config.AllowedEgress = allowedEgress
	reserved := make(map[netip.Addr]struct{}, len(config.ReservedAddresses)+1)
	reserved[gateway] = struct{}{}
	canonicalReserved := make([]string, 0, len(config.ReservedAddresses))
	for index, value := range config.ReservedAddresses {
		address, parseErr := parseCanonicalIPv4(fmt.Sprintf("reserved address %d", index), value)
		if parseErr != nil {
			return catalogEntry{}, parseErr
		}
		if !prefix.Contains(address) || isNetworkOrBroadcast(prefix, address) {
			return catalogEntry{}, fmt.Errorf("reserved address %q must be usable inside the configured IPv4 CIDR", value)
		}
		if _, duplicate := reserved[address]; duplicate {
			return catalogEntry{}, fmt.Errorf("reserved address %q duplicates the gateway or another reservation", value)
		}
		reserved[address] = struct{}{}
		canonicalReserved = append(canonicalReserved, address.String())
	}
	sort.Strings(canonicalReserved)
	config.ReservedAddresses = canonicalReserved
	network, broadcast := prefixBounds(prefix)
	usable := uint64(broadcast) - uint64(network) - 1
	if usable <= uint64(len(reserved)) {
		return catalogEntry{}, errors.New("IPv4 CIDR has no allocatable address after gateway and reservations")
	}
	digest, err := ownership.EvidenceDigest(struct {
		SchemaVersion           uint32                  `json:"schema_version"`
		NetworkID               string                  `json:"network_id"`
		IPv4CIDR                string                  `json:"ipv4_cidr"`
		Gateway                 string                  `json:"gateway"`
		ReservedAddresses       []string                `json:"reserved_addresses"`
		BridgeName              string                  `json:"bridge_name"`
		BridgeOwnerAlias        string                  `json:"bridge_owner_alias"`
		FirewallTable           string                  `json:"firewall_table"`
		ControlPublishAddresses []string                `json:"control_publish_addresses"`
		ControlPublishPorts     []PublishPort           `json:"control_publish_ports"`
		PreviewPublishAddresses []string                `json:"preview_publish_addresses"`
		PreviewPublishPorts     []PublishPort           `json:"preview_publish_ports"`
		AllowWildcardPreview    bool                    `json:"allow_wildcard_preview"`
		AllowedEgress           []domain.EgressEndpoint `json:"allowed_egress"`
	}{3, string(config.NetworkID), prefix.String(), gateway.String(), canonicalReserved, config.BridgeName, config.BridgeOwnerAlias, config.FirewallTable,
		controlAddresses, controlPorts, previewAddresses, previewPorts, config.AllowWildcardPreview, allowedEgress})
	if err != nil {
		return catalogEntry{}, fmt.Errorf("digest network configuration: %w", err)
	}
	return catalogEntry{config: config, prefix: prefix, gateway: gateway, reserved: reserved, digest: digest}, nil
}

// canonicalPublishPorts validates and orders an operator's exact transport
// authority. Port zero and aliases for TCP/UDP are deliberately rejected.
func canonicalPublishPorts(field string, values []PublishPort) ([]PublishPort, error) {
	if len(values) > maxPublishPorts {
		return nil, fmt.Errorf("%s contains more than %d entries", field, maxPublishPorts)
	}
	result := append([]PublishPort(nil), values...)
	for index, value := range result {
		if value.Protocol != "tcp" && value.Protocol != "udp" {
			return nil, fmt.Errorf("%s %d protocol must be tcp or udp", field, index)
		}
		if value.Port == 0 || value.Port > 65535 {
			return nil, fmt.Errorf("%s %d port must be between 1 and 65535", field, index)
		}
	}
	sort.Slice(result, func(left, right int) bool {
		if result[left].Protocol != result[right].Protocol {
			return result[left].Protocol < result[right].Protocol
		}
		return result[left].Port < result[right].Port
	})
	for index := 1; index < len(result); index++ {
		if result[index] == result[index-1] {
			return nil, fmt.Errorf("%s contains duplicate %s/%d", field, result[index].Protocol, result[index].Port)
		}
	}
	return result, nil
}

// canonicalAddressSet validates, sorts, and deduplicates a trusted host publish allowlist.
func canonicalAddressSet(field string, values []string) ([]string, error) {
	result := append([]string(nil), values...)
	for index, value := range result {
		address, err := parseCanonicalIPv4(fmt.Sprintf("%s %d", field, index), value)
		if err != nil || address.IsUnspecified() || address.IsMulticast() || value == "255.255.255.255" {
			return nil, fmt.Errorf("%s %q must identify one canonical unicast IPv4 address", field, value)
		}
	}
	sort.Strings(result)
	for index := 1; index < len(result); index++ {
		if result[index] == result[index-1] {
			return nil, fmt.Errorf("%s %q is configured more than once", field, result[index])
		}
	}
	return result, nil
}

// validateBridgeOwnerAlias requires an explicit, bounded operator marker so a
// bridge name alone can never authorize attachment or cleanup.
func validateBridgeOwnerAlias(value string) error {
	if value == "" || len(value) > maxBridgeAliasBytes || !utf8.ValidString(value) || strings.ContainsAny(value, "/\\\x00\r\n\t ") {
		return errors.New("bridge owner alias must be one non-empty bounded token")
	}
	for _, character := range []byte(value) {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '_' && character != '-' && character != '.' && character != ':' {
			return errors.New("bridge owner alias contains a character outside the safe marker vocabulary")
		}
	}
	return nil
}

// prefixesOverlap reports whether two canonical IPv4 pools share any address.
func prefixesOverlap(left, right netip.Prefix) bool {
	return left.Contains(right.Addr()) || right.Contains(left.Addr())
}

// parseCanonicalIPv4 accepts only the stable dotted-decimal representation
// persisted in state and passed to host adapters.
func parseCanonicalIPv4(field, value string) (netip.Addr, error) {
	address, err := netip.ParseAddr(value)
	if err != nil || !address.Is4() || address.String() != value {
		return netip.Addr{}, fmt.Errorf("%s must be canonical IPv4", field)
	}
	return address, nil
}

// validatePrivateName constrains provider-private Linux object names to one
// bounded token and prevents them from becoming path or shell input.
func validatePrivateName(field, value string, maximum int) error {
	if value == "" || value == "." || value == ".." || len(value) > maximum || !utf8.ValidString(value) || strings.ContainsAny(value, `/\\`) {
		return fmt.Errorf("%s must be a non-empty bounded non-path token", field)
	}
	for _, character := range []byte(value) {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '_' && character != '-' && character != '.' {
			return fmt.Errorf("%s contains a character outside the safe object-name vocabulary", field)
		}
	}
	return nil
}

// isNetworkOrBroadcast reports IPv4 endpoints that must never be allocated to
// a Sandbox under the traditional subnet/broadcast address contract.
func isNetworkOrBroadcast(prefix netip.Prefix, address netip.Addr) bool {
	network, broadcast := prefixBounds(prefix)
	value := ipv4Uint32(address)
	return value == network || value == broadcast
}

// prefixBounds returns inclusive numeric IPv4 network and broadcast addresses.
func prefixBounds(prefix netip.Prefix) (uint32, uint32) {
	network := ipv4Uint32(prefix.Masked().Addr())
	hostBits := uint32(32 - prefix.Bits())
	return network, network | uint32((uint64(1)<<hostBits)-1)
}

// ipv4Uint32 converts a previously validated IPv4 address to sortable network order.
func ipv4Uint32(address netip.Addr) uint32 {
	bytes := address.As4()
	return uint32(bytes[0])<<24 | uint32(bytes[1])<<16 | uint32(bytes[2])<<8 | uint32(bytes[3])
}

// uint32IPv4 converts network-order arithmetic back to canonical IPv4.
func uint32IPv4(value uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}
