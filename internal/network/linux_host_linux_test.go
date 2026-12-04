//go:build linux

package network

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// TestLinuxDownPeerConfigurationRecoversCleanupEvidence verifies an address
// assigned before LinkSetUp is owned but incomplete, and cleanup can retain
// its original acquired-stage authority without promoting it to Ready.
func TestLinuxDownPeerConfigurationRecoversCleanupEvidence(t *testing.T) {
	host, spec, routes := newLinuxConfigurationRemovalFixture(t)
	wanted := netip.PrefixFrom(spec.Scope.Address, spec.Scope.Network.Prefix.Bits())
	readySnapshot := routes.current
	readySnapshot.PeerUp = true
	readySnapshot.IPv4Routes = []linuxRouteSnapshot{
		expectedConnectedRoute(wanted, readySnapshot.PeerIndex),
		expectedLocalRoute(wanted, readySnapshot.PeerIndex),
		expectedBroadcastRoute(wanted, readySnapshot.PeerIndex),
		expectedDefaultRoute(spec.Scope.Network.Gateway, readySnapshot.PeerIndex),
	}
	expectedEvidence, err := configurationEvidenceFor(readySnapshot, wanted, spec.Scope.Network.Gateway, spec.Scope.Namespace.EvidenceSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if ready, safe := configurationState(routes.current, wanted, spec.Scope.Network.Gateway); ready || !safe || configurationAbsent(routes.current) {
		t.Fatalf("address/local-only down peer = ready %t safe %t absent %t", ready, safe, configurationAbsent(routes.current))
	}
	observation, err := host.InspectResource(context.Background(), spec)
	if err != nil || observation.Presence != providerapi.PresenceUnknown {
		t.Fatalf("ordinary inspection = %#v, %v; want incomplete/unknown", observation, err)
	}
	cleanup, err := host.InspectResourceForCleanup(context.Background(), spec)
	if err != nil || cleanup.Presence != providerapi.PresencePresent || cleanup.Evidence != expectedEvidence {
		t.Fatalf("cleanup inspection = %#v, %v; want present with evidence %#v", cleanup, err, expectedEvidence)
	}
	if routes.removes != 0 {
		t.Fatalf("read-only classification performed %d removals", routes.removes)
	}
}

// TestLinuxDownPeerConfigurationRejectsForeignState verifies the newly
// accepted interrupted setup prefix does not authorize foreign routes,
// duplicate components, IPv6, or an incomplete configuration on an up peer.
func TestLinuxDownPeerConfigurationRejectsForeignState(t *testing.T) {
	wanted := netip.MustParsePrefix("10.218.0.2/24")
	gateway := netip.MustParseAddr("10.218.0.1")
	tests := []struct {
		name   string
		mutate func(*linuxLinkSnapshot)
	}{
		{name: "peer already up", mutate: func(s *linuxLinkSnapshot) { s.PeerUp = true }},
		{name: "wrong address", mutate: func(s *linuxLinkSnapshot) { s.IPv4[0] = netip.MustParsePrefix("10.218.0.3/24") }},
		{name: "missing local route", mutate: func(s *linuxLinkSnapshot) { s.IPv4Routes = nil }},
		{name: "wrong local destination", mutate: func(s *linuxLinkSnapshot) {
			destination := netip.MustParsePrefix("10.218.0.3/32")
			s.IPv4Routes[0].Destination = &destination
		}},
		{name: "wrong local gateway", mutate: func(s *linuxLinkSnapshot) { s.IPv4Routes[0].Gateway = gateway }},
		{name: "wrong local output link", mutate: func(s *linuxLinkSnapshot) { s.IPv4Routes[0].LinkIndex++ }},
		{name: "wrong local table", mutate: func(s *linuxLinkSnapshot) { s.IPv4Routes[0].Table++ }},
		{name: "wrong local scope", mutate: func(s *linuxLinkSnapshot) { s.IPv4Routes[0].Scope++ }},
		{name: "wrong local type", mutate: func(s *linuxLinkSnapshot) { s.IPv4Routes[0].Type++ }},
		{name: "wrong local protocol", mutate: func(s *linuxLinkSnapshot) { s.IPv4Routes[0].Protocol++ }},
		{name: "duplicate local", mutate: func(s *linuxLinkSnapshot) { s.IPv4Routes = append(s.IPv4Routes, s.IPv4Routes[0]) }},
		{name: "unexpected IPv6", mutate: func(s *linuxLinkSnapshot) { s.IPv6 = []netip.Prefix{netip.MustParsePrefix("fe80::2/64")} }},
		{name: "foreign table route", mutate: func(s *linuxLinkSnapshot) {
			foreign := expectedConnectedRoute(wanted, s.PeerIndex)
			foreign.Table = 123
			s.IPv4Routes = append(s.IPv4Routes, foreign)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			snapshot := linuxLinkSnapshot{
				PeerPresent: true, PeerIndex: 30, PeerIPv6Disabled: true,
				IPv4: []netip.Prefix{wanted}, IPv4Routes: []linuxRouteSnapshot{expectedLocalRoute(wanted, 30)},
			}
			test.mutate(&snapshot)
			if ready, safe := configurationState(snapshot, wanted, gateway); ready || safe {
				t.Fatalf("foreign/incomplete state = ready %t safe %t; want false false", ready, safe)
			}
		})
	}
}

// TestLinuxRemoveConfigurationRequiresExactReadback verifies a successful
// backend call is insufficient: cleanup succeeds only after live address,
// route, peer state, and link ownership checks prove the configuration absent.
func TestLinuxRemoveConfigurationRequiresExactReadback(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func(*linuxLinkSnapshot)
		readbackErr error
		wantError   bool
	}{
		{name: "empty and down"},
		{name: "address remains", wantError: true, mutate: func(s *linuxLinkSnapshot) {
			s.IPv4 = []netip.Prefix{netip.MustParsePrefix("10.218.0.2/24")}
		}},
		{name: "local route remains", wantError: true, mutate: func(s *linuxLinkSnapshot) {
			s.IPv4Routes = []linuxRouteSnapshot{expectedLocalRoute(netip.MustParsePrefix("10.218.0.2/24"), s.PeerIndex)}
		}},
		{name: "peer remains up", wantError: true, mutate: func(s *linuxLinkSnapshot) { s.PeerUp = true }},
		{name: "foreign IPv6", wantError: true, mutate: func(s *linuxLinkSnapshot) {
			s.IPv6 = []netip.Prefix{netip.MustParsePrefix("fe80::2/64")}
		}},
		{name: "foreign link identity", wantError: true, mutate: func(s *linuxLinkSnapshot) { s.PeerAlias = "foreign" }},
		{name: "only host endpoint remains", wantError: true, mutate: func(s *linuxLinkSnapshot) { s.PeerPresent = false }},
		{name: "readback failed", wantError: true, readbackErr: errors.New("injected route inspection failure")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host, spec, routes := newLinuxConfigurationRemovalFixture(t)
			routes.after = routes.current
			routes.after.IPv4 = nil
			routes.after.IPv4Routes = nil
			routes.after.PeerUp = false
			routes.readbackErr = test.readbackErr
			if test.mutate != nil {
				test.mutate(&routes.after)
			}
			err := host.RemoveResource(context.Background(), spec)
			if test.wantError && err == nil {
				t.Fatal("RemoveResource() accepted an unproven absence")
			}
			if !test.wantError && err != nil {
				t.Fatalf("RemoveResource() error = %v", err)
			}
			if test.readbackErr != nil && !errors.Is(err, test.readbackErr) {
				t.Fatalf("RemoveResource() error = %v, want original readback error", err)
			}
			if test.wantError && test.readbackErr == nil && !errors.Is(err, ErrUnsafeObservation) {
				t.Fatalf("RemoveResource() error = %v, want unsafe observation", err)
			}
			if routes.removes != 1 || routes.inspections != 2 {
				t.Fatalf("RemoveResource() performed %d removals and %d inspections; want 1 and 2", routes.removes, routes.inspections)
			}
		})
	}
}

// configurationRemovalRoutes changes only in-memory snapshots; embedding the
// unused backend methods makes accidental unrelated operations fail the test.
type configurationRemovalRoutes struct {
	linuxRouteBackend
	current     linuxLinkSnapshot
	after       linuxLinkSnapshot
	readbackErr error
	inspections int
	removes     int
}

// InspectLink returns the current in-memory observation and can fail the
// post-mutation readback without touching any host network namespace.
func (routes *configurationRemovalRoutes) InspectLink(context.Context, linuxLinkIdentity, int) (linuxLinkSnapshot, error) {
	routes.inspections++
	if routes.removes != 0 && routes.readbackErr != nil {
		return linuxLinkSnapshot{}, routes.readbackErr
	}
	return routes.current, nil
}

// RemoveNetworkConfiguration reports mutation success while supplying the
// independent after-state needed to test the production HostOps readback gate.
func (routes *configurationRemovalRoutes) RemoveNetworkConfiguration(context.Context, linuxLinkIdentity, int, netip.Prefix, netip.Addr) error {
	routes.removes++
	routes.current = routes.after
	return nil
}

// configurationTestNamespaces lends a synthetic descriptor only to fake
// routes while preserving the callback's expected namespace receipt evidence.
type configurationTestNamespaces struct{}

// InspectNamespace supplies the fake's exact present receipt without opening
// a descriptor; retired-owner tests use a separate controllable observer.
func (configurationTestNamespaces) InspectNamespace(_ context.Context, request providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	if err := request.ValidateFor(ownership.ProviderLinux, ownership.KindNetworkNamespace); err != nil {
		return providerapi.ResourceObservation{}, err
	}
	return providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: request.Receipt.EvidenceSHA256}, nil
}

// WithNetworkNamespace validates the requested receipt and invokes the test
// callback directly; it never opens a descriptor or switches namespaces.
func (configurationTestNamespaces) WithNetworkNamespace(ctx context.Context, request providerapi.OwnedReceiptRequest, action func(context.Context, int, string) error) error {
	if err := request.ValidateFor(ownership.ProviderLinux, ownership.KindNetworkNamespace); err != nil {
		return err
	}
	return action(ctx, 123, request.Receipt.EvidenceSHA256)
}

// newLinuxConfigurationRemovalFixture constructs the real HostOps around
// fake routes and namespace access with an exact owner-bound down veth whose
// address assignment has produced only its kernel local route.
func newLinuxConfigurationRemovalFixture(t *testing.T) (*LinuxHostOps, ResourceSpec, *configurationRemovalRoutes) {
	t.Helper()
	config := testConfig("hostops-remove", "10.218.0.0/24", "10.218.0.1", "md-hr", "md_hr")
	routes := &configurationRemovalRoutes{}
	host, err := newLinuxHostOps(configurationTestNamespaces{}, routes, nftablesFirewallBackend{}, config)
	if err != nil {
		t.Fatal(err)
	}
	scope := linuxTestScope(t, config)
	entry, err := host.catalog.Resolve(config.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	scope.Network.ConfigurationSHA256 = entry.digest
	_, identity, err := host.resolveScope(scope)
	if err != nil {
		t.Fatal(err)
	}
	wanted := netip.PrefixFrom(scope.Address, scope.Network.Prefix.Bits())
	routes.current = linuxLinkSnapshot{
		HostPresent: true, PeerPresent: true, HostKind: "veth", PeerKind: "veth",
		HostName: identity.HostName, PeerName: identity.PeerName, HostIndex: 20, PeerIndex: 30,
		HostPeer: 30, PeerHost: 20, HostAlias: identity.HostAlias, PeerAlias: identity.PeerAlias,
		HostMAC: identity.HostMAC.String(), PeerMAC: identity.PeerMAC.String(),
		PeerIPv6Disabled: true,
		IPv4:             []netip.Prefix{wanted}, IPv4Routes: []linuxRouteSnapshot{expectedLocalRoute(wanted, 30)},
	}
	spec := ResourceSpec{Scope: scope, Receipt: ownership.Receipt{
		SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderNetwork,
		Kind: ownership.KindNetworkConfiguration, Owner: scope.Owner,
		LocalID:        localID(scope.Owner, scope.Network.NetworkID, ownership.KindNetworkConfiguration),
		EvidenceSHA256: strings.Repeat("c", 64),
	}}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	return host, spec, routes
}
