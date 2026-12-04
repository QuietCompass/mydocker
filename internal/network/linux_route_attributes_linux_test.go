//go:build linux

package network

import (
	"encoding/json"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestLinuxRouteProjectionRejectsBehaviorExtensions verifies a route matching
// the owned prefix cannot gain cleanup authority when a decoded metric,
// alternate forwarding mechanism, policy selector, or route flag changes it.
func TestLinuxRouteProjectionRejectsBehaviorExtensions(t *testing.T) {
	integerFields := []string{
		"ILinkIndex", "Priority", "Tos", "Flags", "Realm", "MTU", "Window", "Rtt", "RttVar",
		"Ssthresh", "Cwnd", "AdvMSS", "Reordering", "Hoplimit", "InitCwnd", "Features", "RtoMin",
		"InitRwnd", "QuickACK", "FastOpenNoCookie",
	}
	for _, field := range integerFields {
		t.Run(field, func(t *testing.T) {
			route := guestIPv4RouteFixture(t)[0]
			reflect.ValueOf(&route).Elem().FieldByName(field).SetInt(1)
			if _, err := netlinkRouteSnapshot(route); err == nil {
				t.Fatalf("projection accepted non-default %s", field)
			}
		})
	}
	tests := []struct {
		name   string
		mutate func(*netlink.Route)
	}{
		{name: "MTULock", mutate: func(r *netlink.Route) { r.MTULock = true }},
		{name: "RtoMinLock", mutate: func(r *netlink.Route) { r.RtoMinLock = true }},
		{name: "Congctl", mutate: func(r *netlink.Route) { r.Congctl = "cubic" }},
		{name: "MultiPath", mutate: func(r *netlink.Route) { r.MultiPath = []*netlink.NexthopInfo{{LinkIndex: r.LinkIndex}} }},
		{name: "nil MultiPath entry", mutate: func(r *netlink.Route) { r.MultiPath = []*netlink.NexthopInfo{nil} }},
		{name: "MPLSDst", mutate: func(r *netlink.Route) { label := 16; r.MPLSDst = &label }},
		{name: "NewDst", mutate: func(r *netlink.Route) { r.NewDst = &netlink.MPLSDestination{} }},
		{name: "Encap", mutate: func(r *netlink.Route) { r.Encap = &netlink.MPLSEncap{} }},
		{name: "Via", mutate: func(r *netlink.Route) { r.Via = &netlink.Via{} }},
		{name: "IPv6 family", mutate: func(r *netlink.Route) { r.Family = netlink.FAMILY_V6 }},
		{name: "unknown family", mutate: func(r *netlink.Route) { r.Family = -1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			route := guestIPv4RouteFixture(t)[0]
			test.mutate(&route)
			if _, err := netlinkRouteSnapshot(route); err == nil {
				t.Fatalf("projection accepted non-default %s", test.name)
			}
		})
	}
}

// TestLinuxRouteProjectionPreservesGuestIPv4Dump verifies the four actual
// guest route records, including preferred sources and all decoded zero-value
// attributes, match the owned route contract. This does not assert readiness
// of the original guest's unrelated address, IPv6, or interface configuration.
func TestLinuxRouteProjectionPreservesGuestIPv4Dump(t *testing.T) {
	wanted := netip.MustParsePrefix("198.18.64.2/24")
	gateway := netip.MustParseAddr("198.18.64.1")
	lister := &recordingRouteLister{routes: guestIPv4RouteFixture(t)}
	routes, err := collectLinkIPv4Routes(lister, 2)
	if err != nil {
		t.Fatal(err)
	}
	expected := []linuxRouteSnapshot{
		expectedDefaultRoute(gateway, 2), expectedConnectedRoute(wanted, 2),
		expectedLocalRoute(wanted, 2), expectedBroadcastRoute(wanted, 2),
	}
	if len(routes) != len(expected) {
		t.Fatalf("guest route count = %d, want %d", len(routes), len(expected))
	}
	for index, route := range routes {
		if !sameLinuxRoute(route, expected[index]) {
			t.Fatalf("guest route %d = %#v, want %#v", index, route, expected[index])
		}
	}
	if lister.family != netlink.FAMILY_V4 || lister.filter.Table != unix.RT_TABLE_UNSPEC || lister.mask != netlink.RT_FILTER_TABLE {
		t.Fatalf("collector restricted the all-table IPv4 dump: family %d filter %+v mask %#x", lister.family, lister.filter, lister.mask)
	}
	localRequest := guestIPv4RouteFixture(t)[0]
	localRequest.Family = 0
	projected, err := netlinkRouteSnapshot(localRequest)
	if err != nil || !sameLinuxRoute(projected, expected[0]) {
		t.Fatalf("unspecified-family typed request = %#v, %v; want expected default", projected, err)
	}
}

// TestLinuxRouteProjectionKeepsPreferredSourceInOwnership verifies changing
// or omitting the preferred source prevents an otherwise matching route from
// being classified as owned, including an explicit source on the default route.
func TestLinuxRouteProjectionKeepsPreferredSourceInOwnership(t *testing.T) {
	for index, name := range []string{"default", "connected", "local", "broadcast"} {
		t.Run(name, func(t *testing.T) {
			route := guestIPv4RouteFixture(t)[index]
			original, err := netlinkRouteSnapshot(route)
			if err != nil {
				t.Fatal(err)
			}
			route.Src = net.ParseIP("198.18.64.99")
			changed, err := netlinkRouteSnapshot(route)
			if err != nil {
				t.Fatal(err)
			}
			if sameLinuxRoute(original, changed) {
				t.Fatal("source drift retained owned route identity")
			}
			if index != 0 {
				route.Src = nil
				missing, err := netlinkRouteSnapshot(route)
				if err != nil || sameLinuxRoute(original, missing) {
					t.Fatalf("missing automatic preferred source = %#v, %v; want distinct identity", missing, err)
				}
			}
		})
	}
	route := guestIPv4RouteFixture(t)[0]
	original, err := netlinkRouteSnapshot(route)
	if err != nil {
		t.Fatal(err)
	}
	route.Src = net.IPv4zero
	explicitZero, err := netlinkRouteSnapshot(route)
	if err == nil && sameLinuxRoute(original, explicitZero) {
		t.Fatal("explicit zero source was silently normalized to unspecified")
	}
}

// TestLinuxRouteProjectionRejectsMalformedSources verifies malformed or IPv6
// preferred-source data fails conversion instead of disappearing from identity.
func TestLinuxRouteProjectionRejectsMalformedSources(t *testing.T) {
	for name, source := range map[string]net.IP{
		"short IP": {198, 18, 64},
		"IPv6":     net.ParseIP("2001:db8::2"),
	} {
		t.Run(name, func(t *testing.T) {
			route := guestIPv4RouteFixture(t)[1]
			route.Src = source
			if _, err := netlinkRouteSnapshot(route); err == nil {
				t.Fatal("projection accepted malformed or non-IPv4 preferred source")
			}
		})
	}
}

// TestLinuxRouteCollectorRejectsRelatedMultipath verifies a peer referenced
// only by a nexthop cannot evade inspection through a zero or different top OIF.
func TestLinuxRouteCollectorRejectsRelatedMultipath(t *testing.T) {
	for name, route := range map[string]netlink.Route{
		"peer only in second nexthop": {LinkIndex: 0, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 9}, {LinkIndex: 2}}},
		"different top OIF":           {LinkIndex: 9, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2}}},
		"peer in top OIF":             {LinkIndex: 2, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 9}}},
	} {
		t.Run(name, func(t *testing.T) {
			lister := &recordingRouteLister{routes: []netlink.Route{route}}
			if _, err := collectLinkIPv4Routes(lister, 2); err == nil {
				t.Fatal("related multipath was ignored or classified as an owned route")
			}
			if lister.mask != netlink.RT_FILTER_TABLE || lister.filter.Table != unix.RT_TABLE_UNSPEC {
				t.Fatalf("multipath observation used a restrictive filter: %+v mask %#x", lister.filter, lister.mask)
			}
		})
	}
}

// TestLinuxRouteCollectorIgnoresUnrelatedMalformedRoutes verifies all-table
// observation does not apply this peer's ownership parser to routes whose
// top-level and every nexthop output interface belong elsewhere.
func TestLinuxRouteCollectorIgnoresUnrelatedMalformedRoutes(t *testing.T) {
	routes := guestIPv4RouteFixture(t)
	routes = append(routes,
		netlink.Route{LinkIndex: 9, Dst: &net.IPNet{IP: net.IP{1}, Mask: net.IPMask{1}}, Src: net.IP{2}},
		netlink.Route{LinkIndex: 0, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 8}, {LinkIndex: 9}}, Src: net.IP{3}},
	)
	lister := &recordingRouteLister{routes: routes}
	projected, err := collectLinkIPv4Routes(lister, 2)
	if err != nil || len(projected) != 4 {
		t.Fatalf("unrelated routes affected peer projection: %d routes, %v", len(projected), err)
	}
}

// guestIPv4RouteFixture decodes the exact four eth0 records from the disposable
// run m4c-857f7e7-20260907t023737z, namespace-diagnostic/readback.stdout. Only the
// route records are retained; every call creates independent mutable net.IP data.
func guestIPv4RouteFixture(t *testing.T) []netlink.Route {
	t.Helper()
	const records = `[
{"LinkIndex":2,"ILinkIndex":0,"Scope":0,"Dst":{"IP":"0.0.0.0","Mask":"AAAAAA=="},"Src":"","Gw":"198.18.64.1","MultiPath":null,"Protocol":4,"Priority":0,"Family":2,"Table":254,"Type":1,"Tos":0,"Flags":0,"MPLSDst":null,"NewDst":null,"Encap":null,"Via":null,"Realm":0,"MTU":0,"MTULock":false,"Window":0,"Rtt":0,"RttVar":0,"Ssthresh":0,"Cwnd":0,"AdvMSS":0,"Reordering":0,"Hoplimit":0,"InitCwnd":0,"Features":0,"RtoMin":0,"RtoMinLock":false,"InitRwnd":0,"QuickACK":0,"Congctl":"","FastOpenNoCookie":0},
{"LinkIndex":2,"ILinkIndex":0,"Scope":253,"Dst":{"IP":"198.18.64.0","Mask":"////AA=="},"Src":"198.18.64.2","Gw":"","MultiPath":null,"Protocol":2,"Priority":0,"Family":2,"Table":254,"Type":1,"Tos":0,"Flags":0,"MPLSDst":null,"NewDst":null,"Encap":null,"Via":null,"Realm":0,"MTU":0,"MTULock":false,"Window":0,"Rtt":0,"RttVar":0,"Ssthresh":0,"Cwnd":0,"AdvMSS":0,"Reordering":0,"Hoplimit":0,"InitCwnd":0,"Features":0,"RtoMin":0,"RtoMinLock":false,"InitRwnd":0,"QuickACK":0,"Congctl":"","FastOpenNoCookie":0},
{"LinkIndex":2,"ILinkIndex":0,"Scope":254,"Dst":{"IP":"198.18.64.2","Mask":"/////w=="},"Src":"198.18.64.2","Gw":"","MultiPath":null,"Protocol":2,"Priority":0,"Family":2,"Table":255,"Type":2,"Tos":0,"Flags":0,"MPLSDst":null,"NewDst":null,"Encap":null,"Via":null,"Realm":0,"MTU":0,"MTULock":false,"Window":0,"Rtt":0,"RttVar":0,"Ssthresh":0,"Cwnd":0,"AdvMSS":0,"Reordering":0,"Hoplimit":0,"InitCwnd":0,"Features":0,"RtoMin":0,"RtoMinLock":false,"InitRwnd":0,"QuickACK":0,"Congctl":"","FastOpenNoCookie":0},
{"LinkIndex":2,"ILinkIndex":0,"Scope":253,"Dst":{"IP":"198.18.64.255","Mask":"/////w=="},"Src":"198.18.64.2","Gw":"","MultiPath":null,"Protocol":2,"Priority":0,"Family":2,"Table":255,"Type":3,"Tos":0,"Flags":0,"MPLSDst":null,"NewDst":null,"Encap":null,"Via":null,"Realm":0,"MTU":0,"MTULock":false,"Window":0,"Rtt":0,"RttVar":0,"Ssthresh":0,"Cwnd":0,"AdvMSS":0,"Reordering":0,"Hoplimit":0,"InitCwnd":0,"Features":0,"RtoMin":0,"RtoMinLock":false,"InitRwnd":0,"QuickACK":0,"Congctl":"","FastOpenNoCookie":0}
]`
	var routes []netlink.Route
	if err := json.Unmarshal([]byte(records), &routes); err != nil {
		t.Fatalf("decode recorded guest IPv4 routes: %v", err)
	}
	return routes
}
