//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// recordingRouteLister captures the exact production filter and supplies a
// deterministic kernel-route projection without requiring network privilege.
type recordingRouteLister struct {
	routes []netlink.Route
	err    error

	family int
	filter netlink.Route
	mask   uint64
}

// RouteListFiltered records one collector call and returns independent route
// values so the test cannot be satisfied by mutating its fixture.
func (lister *recordingRouteLister) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	lister.family = family
	if filter != nil {
		lister.filter = *filter
	}
	lister.mask = mask
	return append([]netlink.Route(nil), lister.routes...), lister.err
}

// TestCollectLinkIPv4RoutesRequestsAllTablesBeforePeerSelection verifies the
// pinned netlink API retains local and foreign tables without a top-level OIF
// filter that would hide a multipath route referencing the exact peer.
func TestCollectLinkIPv4RoutesRequestsAllTablesBeforePeerSelection(t *testing.T) {
	const linkIndex = 42
	lister := &recordingRouteLister{routes: []netlink.Route{
		{
			LinkIndex: linkIndex, Dst: mustLinuxRouteCIDR(t, "10.216.0.0/24"),
			Table: unix.RT_TABLE_MAIN, Scope: netlink.SCOPE_LINK,
			Type: unix.RTN_UNICAST, Protocol: netlink.RouteProtocol(unix.RTPROT_KERNEL),
		},
		{
			LinkIndex: linkIndex, Dst: mustLinuxRouteCIDR(t, "10.216.0.2/32"),
			Table: unix.RT_TABLE_LOCAL, Scope: netlink.SCOPE_HOST,
			Type: unix.RTN_LOCAL, Protocol: netlink.RouteProtocol(unix.RTPROT_KERNEL),
		},
		{
			LinkIndex: linkIndex, Dst: mustLinuxRouteCIDR(t, "10.216.0.255/32"),
			Table: unix.RT_TABLE_LOCAL, Scope: netlink.SCOPE_LINK,
			Type: unix.RTN_BROADCAST, Protocol: netlink.RouteProtocol(unix.RTPROT_KERNEL),
		},
		{
			LinkIndex: linkIndex, Dst: mustLinuxRouteCIDR(t, "203.0.113.0/24"),
			Table: 123, Scope: netlink.SCOPE_LINK,
			Type: unix.RTN_UNICAST, Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
		},
	}}

	routes, err := collectLinkIPv4Routes(lister, linkIndex)
	if err != nil {
		t.Fatalf("collectLinkIPv4Routes() error = %v", err)
	}
	if lister.family != netlink.FAMILY_V4 || lister.filter.LinkIndex != 0 || lister.filter.Table != unix.RT_TABLE_UNSPEC {
		t.Fatalf("route filter = family %d filter %+v", lister.family, lister.filter)
	}
	wantMask := uint64(netlink.RT_FILTER_TABLE)
	if lister.mask != wantMask {
		t.Fatalf("route filter mask = %#x, want %#x", lister.mask, wantMask)
	}
	if len(routes) != len(lister.routes) {
		t.Fatalf("collected route count = %d, want %d", len(routes), len(lister.routes))
	}
	if routes[1].Table != unix.RT_TABLE_LOCAL || routes[2].Type != unix.RTN_BROADCAST || routes[3].Table != 123 {
		t.Fatalf("non-main route projections were not retained: %#v", routes)
	}
}

// TestCollectLinkIPv4RoutesIgnoresUnrelatedOIF verifies a route on another
// interface in the namespace is not mistaken for configuration of this peer.
func TestCollectLinkIPv4RoutesIgnoresUnrelatedOIF(t *testing.T) {
	lister := &recordingRouteLister{routes: []netlink.Route{{
		LinkIndex: 43, Dst: mustLinuxRouteCIDR(t, "203.0.113.0/24"),
		Table: 123, Scope: netlink.SCOPE_LINK, Type: unix.RTN_UNICAST,
		Protocol: netlink.RouteProtocol(unix.RTPROT_STATIC),
	}}}
	if got, err := collectLinkIPv4Routes(lister, 42); err != nil || len(got) != 0 {
		t.Fatalf("collectLinkIPv4Routes() = %#v, %v, want no related routes", got, err)
	}
}

// mustLinuxRouteCIDR constructs an exact route destination for deterministic
// collector fixtures and fails the owning test on malformed constants.
func mustLinuxRouteCIDR(t *testing.T, value string) *net.IPNet {
	t.Helper()
	_, destination, err := net.ParseCIDR(value)
	if err != nil {
		t.Fatalf("parse route destination %q: %v", value, err)
	}
	return destination
}

// recordingIPv4Configuration models Linux's address/down-peer local route and
// up-peer connected route dependency while injecting one precise kernel error.
type recordingIPv4Configuration struct {
	calls          []string
	failAt         string
	failErr        error
	missingRoute   error
	addressPresent bool
	up             bool
	defaultPresent bool
	lastRoute      netlink.Route
}

// record marks a mutation boundary and stops the simulated syscall before any
// state change when the test has selected that boundary for failure.
func (kernel *recordingIPv4Configuration) record(action string) error {
	kernel.calls = append(kernel.calls, action)
	if kernel.failAt == action {
		return kernel.failErr
	}
	return nil
}

// AddrReplace models the one owned IPv4 address, whose local route exists even
// while the peer remains administratively down.
func (kernel *recordingIPv4Configuration) AddrReplace(netlink.Link, *netlink.Addr) error {
	if err := kernel.record("address"); err != nil {
		return err
	}
	kernel.addressPresent = true
	return nil
}

// LinkSetUp supplies the connected route required by gateway validation only
// after the owned address has already been installed.
func (kernel *recordingIPv4Configuration) LinkSetUp(netlink.Link) error {
	if err := kernel.record("up"); err != nil {
		return err
	}
	kernel.up = true
	return nil
}

// RouteReplace reproduces Linux's ENETUNREACH when the gateway has no connected
// route, making an incorrect production ordering fail without host mutation.
func (kernel *recordingIPv4Configuration) RouteReplace(route *netlink.Route) error {
	if err := kernel.record("default"); err != nil {
		return err
	}
	if !kernel.addressPresent || !kernel.up {
		return unix.ENETUNREACH
	}
	kernel.lastRoute = *route
	kernel.defaultPresent = true
	return nil
}

// RouteDel removes the exact requested default route or returns the configured
// Linux absence errno without changing address or link state.
func (kernel *recordingIPv4Configuration) RouteDel(route *netlink.Route) error {
	if err := kernel.record("delete-default"); err != nil {
		return err
	}
	kernel.lastRoute = *route
	if !kernel.defaultPresent {
		if kernel.missingRoute != nil {
			return kernel.missingRoute
		}
		return unix.ESRCH
	}
	kernel.defaultPresent = false
	return nil
}

// AddrDel removes the owned address and automatic routes, preserving Linux's
// address-specific absence result for an already completed inverse.
func (kernel *recordingIPv4Configuration) AddrDel(netlink.Link, *netlink.Addr) error {
	if err := kernel.record("delete-address"); err != nil {
		return err
	}
	if !kernel.addressPresent {
		return unix.EADDRNOTAVAIL
	}
	kernel.addressPresent = false
	return nil
}

// LinkSetDown records the final inverse boundary and is idempotent when the
// target peer was already lowered by an earlier cleanup attempt.
func (kernel *recordingIPv4Configuration) LinkSetDown(netlink.Link) error {
	if err := kernel.record("down"); err != nil {
		return err
	}
	kernel.up = false
	return nil
}

// snapshot projects the documented kernel route sets after each simulated
// syscall after peer IPv6 enforcement, so tests classify interrupted prefixes.
func (kernel *recordingIPv4Configuration) snapshot(address netip.Prefix, gateway netip.Addr, linkIndex int) linuxLinkSnapshot {
	result := linuxLinkSnapshot{PeerPresent: true, PeerIndex: linkIndex, PeerUp: kernel.up, PeerIPv6Disabled: true}
	if kernel.addressPresent {
		result.IPv4 = []netip.Prefix{address}
		result.IPv4Routes = append(result.IPv4Routes, expectedLocalRoute(address, linkIndex))
		if kernel.up {
			result.IPv4Routes = append(result.IPv4Routes, expectedConnectedRoute(address, linkIndex), expectedBroadcastRoute(address, linkIndex))
		}
	}
	if kernel.defaultPresent {
		result.IPv4Routes = append(result.IPv4Routes, expectedDefaultRoute(gateway, linkIndex))
	}
	return result
}

// TestConfigureLinkIPv4EstablishesGatewayReachability verifies setup raises the
// peer before installing its default route and preserves the exact route identity.
func TestConfigureLinkIPv4EstablishesGatewayReachability(t *testing.T) {
	address := netip.MustParsePrefix("10.216.0.2/24")
	gateway := netip.MustParseAddr("10.216.0.1")
	peer := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Index: 30}}
	kernel := &recordingIPv4Configuration{}
	for attempt := 0; attempt < 2; attempt++ {
		kernel.calls = nil
		if err := configureLinkIPv4(context.Background(), kernel, peer, netlinkAddr(address), gateway); err != nil {
			t.Fatalf("configureLinkIPv4(attempt=%d) error = %v", attempt, err)
		}
		if !reflect.DeepEqual(kernel.calls, []string{"address", "up", "default"}) {
			t.Fatalf("setup syscall order = %v", kernel.calls)
		}
		if ready, safe := configurationState(kernel.snapshot(address, gateway, 30), address, gateway); !ready || !safe {
			t.Fatalf("completed setup = ready %t safe %t", ready, safe)
		}
	}
	route, err := netlinkRouteSnapshot(kernel.lastRoute)
	if err != nil || !sameLinuxRoute(route, expectedDefaultRoute(gateway, 30)) {
		t.Fatalf("installed default route = %+v, %v", route, err)
	}
}

// TestConfigureLinkIPv4InterruptedPrefixesRemainRemovable verifies each failed
// setup syscall stops the sequence and leaves an exact state that can be rolled
// back, including address/local-only while the peer is still down.
func TestConfigureLinkIPv4InterruptedPrefixesRemainRemovable(t *testing.T) {
	address := netip.MustParsePrefix("10.216.0.2/24")
	gateway := netip.MustParseAddr("10.216.0.1")
	peer := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Index: 30}}
	steps := []string{"address", "up", "default"}
	for index, step := range steps {
		t.Run(step, func(t *testing.T) {
			kernel := &recordingIPv4Configuration{failAt: step, failErr: unix.EPERM}
			if err := configureLinkIPv4(context.Background(), kernel, peer, netlinkAddr(address), gateway); !errors.Is(err, unix.EPERM) {
				t.Fatalf("setup failure = %v, want EPERM", err)
			}
			if !reflect.DeepEqual(kernel.calls, steps[:index+1]) {
				t.Fatalf("syscalls after injected failure = %v", kernel.calls)
			}
			if ready, safe := configurationState(kernel.snapshot(address, gateway, 30), address, gateway); ready || !safe {
				t.Fatalf("interrupted prefix = ready %t safe %t", ready, safe)
			}
			kernel.failAt = ""
			for retry := 0; retry < 2; retry++ {
				if err := removeLinkIPv4(context.Background(), kernel, peer, address, gateway); err != nil {
					t.Fatalf("cleanup retry %d = %v", retry, err)
				}
				if !configurationAbsent(kernel.snapshot(address, gateway, 30)) {
					t.Fatal("cleanup did not restore the down, unconfigured peer")
				}
			}
		})
	}
}

// TestRemoveLinkIPv4UsesOnlyExactRouteAbsenceErrors verifies Linux ESRCH and
// ENOENT permit the inverse to continue, while permission and malformed-request
// errors stop before deleting the address or lowering the peer.
func TestRemoveLinkIPv4UsesOnlyExactRouteAbsenceErrors(t *testing.T) {
	address := netip.MustParsePrefix("10.216.0.2/24")
	gateway := netip.MustParseAddr("10.216.0.1")
	peer := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Index: 30}}
	for _, routeError := range []error{unix.ESRCH, unix.ENOENT, unix.EPERM, unix.EINVAL} {
		t.Run(routeError.Error(), func(t *testing.T) {
			kernel := &recordingIPv4Configuration{addressPresent: true, up: true, missingRoute: fmt.Errorf("netlink ack: %w", routeError)}
			err := removeLinkIPv4(context.Background(), kernel, peer, address, gateway)
			allowed := errors.Is(routeError, unix.ESRCH) || errors.Is(routeError, unix.ENOENT)
			if allowed {
				if err != nil || !configurationAbsent(kernel.snapshot(address, gateway, 30)) {
					t.Fatalf("missing-route cleanup = %v, state %+v", err, kernel)
				}
				if !reflect.DeepEqual(kernel.calls, []string{"delete-default", "delete-address", "down"}) {
					t.Fatalf("cleanup sequence = %v", kernel.calls)
				}
			} else if !errors.Is(err, routeError) || !reflect.DeepEqual(kernel.calls, []string{"delete-default"}) || !kernel.addressPresent || !kernel.up {
				t.Fatalf("foreign deletion error did not stop cleanup: %v, %+v", err, kernel)
			}
			route, convertErr := netlinkRouteSnapshot(kernel.lastRoute)
			if convertErr != nil || !sameLinuxRoute(route, expectedDefaultRoute(gateway, 30)) {
				t.Fatalf("deleted default route identity = %+v, %v", route, convertErr)
			}
		})
	}
	kernel := &recordingIPv4Configuration{addressPresent: true, up: true, failAt: "delete-address", failErr: unix.ESRCH}
	if err := removeLinkIPv4(context.Background(), kernel, peer, address, gateway); !errors.Is(err, unix.ESRCH) || !kernel.up {
		t.Fatalf("route-only absence errno escaped into address cleanup: %v, %+v", err, kernel)
	}
}
