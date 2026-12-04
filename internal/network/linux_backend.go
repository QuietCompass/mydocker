package network

import (
	"context"
	"net/netip"
)

// linuxBridgeSnapshot is read-only operator-managed bridge evidence.
type linuxBridgeSnapshot struct {
	Present       bool
	Name          string
	Kind          string
	Index         int
	Alias         string
	Up            bool
	IPv4Addresses []netip.Prefix
}

// linuxRouteSnapshot retains the identity of plain IPv4 routes after rejecting
// unsupported behavior attributes. Source distinguishes the kernel's exact
// address-derived routes from same-prefix routes with another preferred source.
type linuxRouteSnapshot struct {
	Destination *netip.Prefix
	Source      netip.Addr
	Gateway     netip.Addr
	LinkIndex   int
	Table       int
	Scope       int
	Type        int
	Protocol    int
}

// linuxLinkSnapshot records host and target link evidence, including the real
// owned peer disable_ipv6 switch; an empty address list cannot prove that switch.
type linuxLinkSnapshot struct {
	HostPresent      bool
	PeerPresent      bool
	HostKind         string
	PeerKind         string
	HostName         string
	PeerName         string
	HostIndex        int
	PeerIndex        int
	HostPeer         int
	PeerHost         int
	HostAlias        string
	PeerAlias        string
	HostMAC          string
	PeerMAC          string
	HostMaster       int
	HostUp           bool
	PeerUp           bool
	PeerIPv6Disabled bool
	PortIsolated     bool
	IPv4             []netip.Prefix
	IPv6             []netip.Prefix
	IPv4Routes       []linuxRouteSnapshot
}

// linuxRouteBackend is the typed, injectable rtnetlink boundary used by HostOps.
type linuxRouteBackend interface {
	InspectBridge(context.Context, Config) (linuxBridgeSnapshot, error)
	InspectLink(context.Context, linuxLinkIdentity, int) (linuxLinkSnapshot, error)
	InspectHostLinkAbsence(context.Context, linuxLinkIdentity) (bool, error)
	CreateLink(context.Context, linuxLinkIdentity, int) error
	AttachBridge(context.Context, linuxLinkIdentity, Config) error
	ConfigureNetwork(context.Context, linuxLinkIdentity, int, netip.Prefix, netip.Addr) error
	RemoveNetworkConfiguration(context.Context, linuxLinkIdentity, int, netip.Prefix, netip.Addr) error
	DetachBridge(context.Context, linuxLinkIdentity, Config) error
	DeleteLink(context.Context, linuxLinkIdentity) error
}

// linuxFirewallBackend is the typed, injectable nftables boundary used by HostOps.
type linuxFirewallBackend interface {
	Preflight(context.Context) error
	Inspect(context.Context, linuxFirewallPlan) (bool, string, error)
	Ensure(context.Context, linuxFirewallPlan) error
	Remove(context.Context, linuxFirewallPlan) error
}
