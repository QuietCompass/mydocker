//go:build linux

package network

import (
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestNetlinkRouteSnapshotCanonicalizesKernelDefault verifies that a default
// returned by an IPv4 netlink dump has the same identity as the route requested
// during configuration, including both valid net.IP representations of zero.
func TestNetlinkRouteSnapshotCanonicalizesKernelDefault(t *testing.T) {
	for _, test := range []struct {
		name        string
		destination *net.IPNet
	}{
		{name: "omitted"},
		{name: "kernel-four-byte-zero", destination: &net.IPNet{IP: net.IP{0, 0, 0, 0}, Mask: net.CIDRMask(0, 32)}},
		{name: "netlink-synthesized-mapped-zero", destination: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			route := dumpedDefaultIPv4Route()
			route.Dst = test.destination
			lister := &recordingRouteLister{routes: []netlink.Route{route}}
			got, err := collectLinkIPv4Routes(lister, 42)
			if err != nil || len(got) != 1 {
				t.Fatalf("collect default dump = %#v, %v", got, err)
			}
			want := expectedDefaultRoute(netip.MustParseAddr("10.216.0.1"), 42)
			if got[0].Destination != nil || !sameLinuxRoute(got[0], want) {
				t.Fatalf("default dump = %#v, want %#v", got[0], want)
			}
		})
	}
}

// TestNetlinkRouteSnapshotDefaultKeepsForeignIdentity verifies default-prefix
// canonicalization cannot authorize another gateway, peer, table, scope, route
// type, or protocol as the engine's exact installed route.
func TestNetlinkRouteSnapshotDefaultKeepsForeignIdentity(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*netlink.Route)
	}{
		{name: "gateway", mutate: func(route *netlink.Route) { route.Gw = net.IP{10, 216, 0, 2} }},
		{name: "missing-gateway", mutate: func(route *netlink.Route) { route.Gw = nil }},
		{name: "interface", mutate: func(route *netlink.Route) { route.LinkIndex++ }},
		{name: "table", mutate: func(route *netlink.Route) { route.Table = 123 }},
		{name: "scope", mutate: func(route *netlink.Route) { route.Scope = netlink.SCOPE_LINK }},
		{name: "type", mutate: func(route *netlink.Route) { route.Type = unix.RTN_BLACKHOLE }},
		{name: "protocol", mutate: func(route *netlink.Route) { route.Protocol = netlink.RouteProtocol(unix.RTPROT_BOOT) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			route := dumpedDefaultIPv4Route()
			test.mutate(&route)
			got, err := netlinkRouteSnapshot(route)
			if err != nil {
				t.Fatalf("snapshot valid foreign route: %v", err)
			}
			if sameLinuxRoute(got, expectedDefaultRoute(netip.MustParseAddr("10.216.0.1"), 42)) {
				t.Fatalf("foreign %s route matched owned default: %#v", test.name, got)
			}
		})
	}
}

// TestNetlinkRouteSnapshotKeepsNonDefaultDestination verifies explicit IPv4
// prefixes, including 0.0.0.0/32, retain their exact identity instead of being
// collapsed to the default route based only on a zero address.
func TestNetlinkRouteSnapshotKeepsNonDefaultDestination(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/32", "0.0.0.0/1", "10.216.0.0/24", "10.216.0.2/32"} {
		t.Run(cidr, func(t *testing.T) {
			route := dumpedDefaultIPv4Route()
			route.Dst = mustLinuxRouteCIDR(t, cidr)
			got, err := netlinkRouteSnapshot(route)
			want := netip.MustParsePrefix(cidr)
			if err != nil || got.Destination == nil || *got.Destination != want {
				t.Fatalf("snapshot %s = %#v, %v", cidr, got, err)
			}
			if sameLinuxRoute(got, expectedDefaultRoute(netip.MustParseAddr("10.216.0.1"), 42)) {
				t.Fatalf("non-default %s matched default", cidr)
			}
		})
	}
}

// TestNetlinkRouteSnapshotRejectsMalformedDestination verifies normalization
// never hides invalid address families, masks, or nonzero host bits, especially
// a nonzero address paired with /0 that could otherwise masquerade as default.
func TestNetlinkRouteSnapshotRejectsMalformedDestination(t *testing.T) {
	for _, test := range []struct {
		name string
		ip   net.IP
		mask net.IPMask
	}{
		{name: "empty-ip", mask: net.CIDRMask(0, 32)},
		{name: "short-ip", ip: net.IP{0, 0, 0}, mask: net.CIDRMask(0, 32)},
		{name: "ipv6", ip: net.IPv6zero, mask: net.CIDRMask(0, 32)},
		{name: "ipv6-mask", ip: net.IPv4zero, mask: net.CIDRMask(0, 128)},
		{name: "missing-mask", ip: net.IPv4zero},
		{name: "short-mask", ip: net.IPv4zero, mask: net.IPMask{0, 0, 0}},
		{name: "noncontiguous-mask", ip: net.IPv4zero, mask: net.IPMask{255, 0, 255, 0}},
		{name: "nonzero-default", ip: net.IP{10, 216, 0, 1}, mask: net.CIDRMask(0, 32)},
		{name: "noncanonical-subnet", ip: net.IP{10, 216, 0, 1}, mask: net.CIDRMask(24, 32)},
	} {
		t.Run(test.name, func(t *testing.T) {
			route := dumpedDefaultIPv4Route()
			route.Dst = &net.IPNet{IP: test.ip, Mask: test.mask}
			if got, err := netlinkRouteSnapshot(route); err == nil {
				t.Fatalf("malformed destination accepted: %#v", got)
			}
		})
	}
}

// dumpedDefaultIPv4Route reproduces the explicit destination and route metadata
// observed from the disposable Linux guest after RouteReplace installed the
// engine's default route; it requires no host network inspection or mutation.
func dumpedDefaultIPv4Route() netlink.Route {
	return netlink.Route{
		LinkIndex: 42,
		Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		Gw:        net.IP{10, 216, 0, 1},
		Table:     unix.RT_TABLE_MAIN,
		Scope:     netlink.SCOPE_UNIVERSE,
		Type:      unix.RTN_UNICAST,
		Protocol:  netlink.RouteProtocol(unix.RTPROT_STATIC),
	}
}
