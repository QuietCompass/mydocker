package network

import (
	"net/netip"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// TestProductionConfigRejectsUnsafeSharedTopology verifies bridge ownership,
// bounded pools, and pairwise CIDR separation before any HostOps is constructed.
func TestProductionConfigRejectsUnsafeSharedTopology(t *testing.T) {
	base := testConfig("hostops-a", "10.210.0.0/24", "10.210.0.1", "md-ha", "md_ha")
	missingAlias := base.Clone()
	missingAlias.BridgeOwnerAlias = ""
	if _, err := NewCatalog(missingAlias); err == nil {
		t.Fatal("NewCatalog() accepted a bridge without an ownership alias")
	}
	large := base.Clone()
	large.IPv4CIDR = "10.0.0.0/15"
	large.Gateway = "10.0.0.1"
	if _, err := NewCatalog(large); err == nil {
		t.Fatal("NewCatalog() accepted an address pool larger than /16")
	}
	overlap := testConfig("hostops-b", "10.210.0.128/25", "10.210.0.129", "md-hb", "md_hb")
	if _, err := NewCatalog(base, overlap); err == nil {
		t.Fatal("NewCatalog() accepted overlapping IPv4 pools")
	}
}

// TestFirewallCompilerDefaultsDenyAndBindsOwnership verifies every rule carries
// an exact owner marker and requested publication/egress must fit operator policy.
func TestFirewallCompilerDefaultsDenyAndBindsOwnership(t *testing.T) {
	config := testConfig("hostops-firewall", "10.211.0.0/24", "10.211.0.1", "md-hf", "md_hf")
	config.ControlPublishAddresses = []string{"127.0.0.1"}
	config.ControlPublishPorts = []PublishPort{{Protocol: "tcp", Port: 18080}}
	config.PreviewPublishAddresses = []string{"192.0.2.10"}
	config.PreviewPublishPorts = []PublishPort{{Protocol: "tcp", Port: 18081}, {Protocol: "tcp", Port: 19090}}
	config.AllowedEgress = []domain.EgressEndpoint{{IPv4Address: "203.0.113.10", Protocol: "tcp", Port: 443}}
	scope := linuxTestScope(t, config)
	scope.ControlPortMappings = []domain.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080}}
	scope.PreviewPortMappings = []domain.PortMapping{{Protocol: "tcp", HostAddress: "192.0.2.10", HostPort: 18081, ContainerPort: 8081}}
	scope.EgressAllowlist = []domain.EgressEndpoint{{IPv4Address: "203.0.113.10", Protocol: "tcp", Port: 443}}
	catalog, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := catalog.Resolve(config.NetworkID)
	scope.Network.ConfigurationSHA256 = entry.digest
	identity, err := deriveLinuxLinkIdentity(scope, entry.config)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := compileLinuxFirewallPlan(scope, entry.config, identity)
	if err != nil {
		t.Fatalf("compileLinuxFirewallPlan() error = %v", err)
	}
	roles := make(map[string]bool)
	for _, rule := range plan.Rules {
		roles[rule.Role] = true
		if !strings.HasPrefix(rule.UserData, plan.OwnerMarker+":") {
			t.Fatalf("rule %q lacks exact owner UserData: %q", rule.Role, rule.UserData)
		}
	}
	for _, role := range []string{"control-output-dnat", "preview-forward", "egress-allow", "host-egress-allow", "egress-default-deny", "ingress-default-deny", "host-default-deny"} {
		if !roles[role] {
			t.Fatalf("compiled rules omit %q: %#v", role, roles)
		}
	}
	var hostAllowIndex, hostDenyIndex = -1, -1
	for index, rule := range plan.Rules {
		switch rule.Role {
		case "control-output-dnat":
			if !rule.RequireLocalDestination {
				t.Fatalf("explicit publish rule %q is not restricted to a current local destination", rule.Role)
			}
		case "control-dnat", "control-forward":
			t.Fatalf("host-private control unexpectedly compiled an ingress rule: %#v", rule)
		case "host-egress-allow":
			hostAllowIndex = index
			if rule.InputIfName != config.BridgeName || rule.SourceIPv4 != scope.Address.String() || rule.DestinationIPv4 != "203.0.113.10" || rule.Protocol != "tcp" || rule.ContainerPort != 443 {
				t.Fatalf("host egress allow is not exact: %#v", rule)
			}
		case "host-default-deny":
			hostDenyIndex = index
		case "ingress-established", "preview-forward", "ingress-default-deny":
			if rule.OutputIfName != config.BridgeName || !rule.IPv4 || rule.DestinationIPv4 != scope.Address.String() {
				t.Fatalf("inbound forward rule %q is not bridge-bound with an exact target: %#v", rule.Role, rule)
			}
		}
	}
	if hostAllowIndex < 0 || hostDenyIndex < 0 || hostAllowIndex >= hostDenyIndex {
		t.Fatalf("host egress allow must precede host default deny: allow=%d deny=%d", hostAllowIndex, hostDenyIndex)
	}
	if len(identity.HostName) > 15 || len(identity.FirewallTable) > maxFirewallNameBytes {
		t.Fatalf("derived Linux names exceed bounds: %#v", identity)
	}

	unauthorized := scope.Clone()
	unauthorized.EgressAllowlist = []domain.EgressEndpoint{{IPv4Address: "203.0.113.11", Protocol: "tcp", Port: 443}}
	if _, err := compileLinuxFirewallPlan(unauthorized, entry.config, identity); err == nil {
		t.Fatal("compiler accepted egress outside operator allowlist")
	}
	wildcard := scope.Clone()
	wildcard.ControlPortMappings = nil
	wildcard.EgressAllowlist = nil
	wildcard.PreviewPortMappings = []domain.PortMapping{{Protocol: "tcp", HostPort: 19090, ContainerPort: 9090}}
	if _, err := compileLinuxFirewallPlan(wildcard, entry.config, identity); err == nil {
		t.Fatal("compiler accepted wildcard preview without explicit configuration")
	}
	entry.config.AllowWildcardPreview = true
	wildcardPlan, err := compileLinuxFirewallPlan(wildcard, entry.config, identity)
	if err != nil {
		t.Fatalf("compiler rejected explicitly authorized wildcard preview: %v", err)
	}
	localRules := 0
	for _, rule := range wildcardPlan.Rules {
		if rule.Role == "preview-dnat" || rule.Role == "preview-output-dnat" {
			localRules++
			if !rule.RequireLocalDestination || !rule.IPv4 || rule.DestinationIPv4 != "" {
				t.Fatalf("wildcard DNAT is not constrained to a local IPv4 destination: %#v", rule)
			}
		}
	}
	if localRules != 2 {
		t.Fatalf("wildcard DNAT local-destination rule count = %d, want 2", localRules)
	}
}

// TestLinuxIdentityAndEvidenceAreDeterministic verifies retries produce exact
// identities while a different durable allocation revision cannot alias them.
func TestLinuxIdentityAndEvidenceAreDeterministic(t *testing.T) {
	config := testConfig("hostops-evidence", "10.212.0.0/24", "10.212.0.1", "md-he", "md_he")
	scope := linuxTestScope(t, config)
	catalog, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := catalog.Resolve(config.NetworkID)
	scope.Network.ConfigurationSHA256 = entry.digest
	first, err := deriveLinuxLinkIdentity(scope, entry.config)
	if err != nil {
		t.Fatal(err)
	}
	retry, _ := deriveLinuxLinkIdentity(scope, entry.config)
	if first.HostName != retry.HostName || first.HostAlias != retry.HostAlias || first.FirewallTable != retry.FirewallTable {
		t.Fatalf("retry identity drifted: %#v != %#v", first, retry)
	}
	next := scope.Clone()
	next.AllocationRevision++
	different, _ := deriveLinuxLinkIdentity(next, entry.config)
	if different.HostName == first.HostName || different.HostAlias == first.HostAlias {
		t.Fatal("different allocation revision reused Linux identity")
	}
}

// TestLinuxConfigurationStateAcceptsOnlyOwnedRouteSubsets verifies exact
// readiness and interrupted-cleanup subsets remain distinguishable from routes
// whose destination or kernel identity metadata is foreign.
func TestLinuxConfigurationStateAcceptsOnlyOwnedRouteSubsets(t *testing.T) {
	wanted := netip.MustParsePrefix("10.216.0.2/24")
	gateway := netip.MustParseAddr("10.216.0.1")
	connected := expectedConnectedRoute(wanted, 30)
	local := expectedLocalRoute(wanted, 30)
	broadcast := expectedBroadcastRoute(wanted, 30)
	defaultRoute := expectedDefaultRoute(gateway, 30)
	automaticRoutes := []linuxRouteSnapshot{connected, local, broadcast}
	ownedRoutes := append(append([]linuxRouteSnapshot(nil), automaticRoutes...), defaultRoute)
	exact := linuxLinkSnapshot{
		PeerPresent:      true,
		PeerIndex:        30,
		PeerUp:           true,
		PeerIPv6Disabled: true,
		IPv4:             []netip.Prefix{wanted},
		IPv4Routes:       ownedRoutes,
	}
	if ready, safe := configurationState(exact, wanted, gateway); !ready || !safe {
		t.Fatalf("exact configuration = ready %t safe %t, want true true", ready, safe)
	}
	partial := exact
	partial.IPv4Routes = append([]linuxRouteSnapshot(nil), automaticRoutes...)
	if ready, safe := configurationState(partial, wanted, gateway); ready || !safe {
		t.Fatalf("owned subset = ready %t safe %t, want false true", ready, safe)
	}
	missingConnected := exact
	missingConnected.IPv4Routes = []linuxRouteSnapshot{local, broadcast, defaultRoute}
	if _, safe := configurationState(missingConnected, wanted, gateway); safe {
		t.Fatal("configurationState() accepted an address without its kernel connected route")
	}
	missingLocal := exact
	missingLocal.IPv4Routes = []linuxRouteSnapshot{connected, broadcast, defaultRoute}
	if _, safe := configurationState(missingLocal, wanted, gateway); safe {
		t.Fatal("configurationState() accepted an address without its kernel local route")
	}
	missingBroadcast := exact
	missingBroadcast.IPv4Routes = []linuxRouteSnapshot{connected, local, defaultRoute}
	if _, safe := configurationState(missingBroadcast, wanted, gateway); safe {
		t.Fatal("configurationState() accepted an address without its kernel broadcast route")
	}
	orphanConnected := exact
	orphanConnected.IPv4 = nil
	orphanConnected.IPv4Routes = append([]linuxRouteSnapshot(nil), automaticRoutes...)
	if _, safe := configurationState(orphanConnected, wanted, gateway); safe {
		t.Fatal("configurationState() accepted automatic address routes without their owned address")
	}

	wrongTable := defaultRoute
	wrongTable.Table++
	wrongScope := defaultRoute
	wrongScope.Scope++
	wrongType := defaultRoute
	wrongType.Type++
	wrongProtocol := defaultRoute
	wrongProtocol.Protocol++
	foreignDestination := netip.MustParsePrefix("198.51.100.0/24")
	foreignRoute := connected
	foreignRoute.Destination = &foreignDestination
	foreignRoute.Table = 123
	foreignNetworkBroadcast := broadcast
	foreignNetworkDestination := netip.PrefixFrom(wanted.Masked().Addr(), 32)
	foreignNetworkBroadcast.Destination = &foreignNetworkDestination
	tests := []struct {
		name   string
		routes []linuxRouteSnapshot
	}{
		{name: "foreign non-main table destination", routes: append(append([]linuxRouteSnapshot(nil), ownedRoutes...), foreignRoute)},
		{name: "foreign network-address broadcast", routes: append(append([]linuxRouteSnapshot(nil), ownedRoutes...), foreignNetworkBroadcast)},
		{name: "wrong table", routes: append(append([]linuxRouteSnapshot(nil), automaticRoutes...), wrongTable)},
		{name: "wrong scope", routes: append(append([]linuxRouteSnapshot(nil), automaticRoutes...), wrongScope)},
		{name: "wrong type", routes: append(append([]linuxRouteSnapshot(nil), automaticRoutes...), wrongType)},
		{name: "wrong protocol", routes: append(append([]linuxRouteSnapshot(nil), automaticRoutes...), wrongProtocol)},
		{name: "duplicate expected route", routes: append(append([]linuxRouteSnapshot(nil), ownedRoutes...), connected)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := exact
			candidate.IPv4Routes = test.routes
			if _, safe := configurationState(candidate, wanted, gateway); safe {
				t.Fatalf("configurationState() accepted foreign routes: %#v", test.routes)
			}
		})
	}

	notAbsent := linuxLinkSnapshot{PeerPresent: true, PeerIndex: 30, IPv4Routes: []linuxRouteSnapshot{connected}}
	if configurationAbsent(notAbsent) {
		t.Fatal("configurationAbsent() ignored a remaining connected route")
	}
}

// TestLinuxPartialCleanupEvidenceMatchesAcquiredReceipt verifies only safe
// inverse subsets reconstruct the original stage evidence used to authorize a
// retry, while foreign address state remains non-authorizing.
func TestLinuxPartialCleanupEvidenceMatchesAcquiredReceipt(t *testing.T) {
	config := testConfig("hostops-partial", "10.215.0.0/24", "10.215.0.1", "md-hp", "md_hp")
	scope := linuxTestScope(t, config)
	catalog, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := catalog.Resolve(config.NetworkID)
	scope.Network.ConfigurationSHA256 = entry.digest
	identity, err := deriveLinuxLinkIdentity(scope, entry.config)
	if err != nil {
		t.Fatal(err)
	}
	wanted := netip.PrefixFrom(scope.Address, scope.Network.Prefix.Bits())
	bridge := linuxBridgeSnapshot{
		Present: true, Name: config.BridgeName, Kind: "bridge", Index: 10,
		Alias: config.BridgeOwnerAlias, Up: true,
		IPv4Addresses: []netip.Prefix{netip.PrefixFrom(scope.Network.Gateway, scope.Network.Prefix.Bits())},
	}
	exact := linuxLinkSnapshot{
		HostPresent: true, PeerPresent: true, HostKind: "veth", PeerKind: "veth",
		HostName: identity.HostName, PeerName: identity.PeerName, HostIndex: 20, PeerIndex: 30,
		HostPeer: 30, PeerHost: 20, HostAlias: identity.HostAlias, PeerAlias: identity.PeerAlias,
		HostMAC: identity.HostMAC.String(), PeerMAC: identity.PeerMAC.String(),
		HostMaster: bridge.Index, HostUp: true, PeerUp: true, PortIsolated: true,
		PeerIPv6Disabled: true,
		IPv4:             []netip.Prefix{wanted},
		IPv4Routes: []linuxRouteSnapshot{
			expectedConnectedRoute(wanted, 30), expectedLocalRoute(wanted, 30),
			expectedBroadcastRoute(wanted, 30), expectedDefaultRoute(scope.Network.Gateway, 30),
		},
	}
	const namespaceSHA = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	exactConfiguration, err := configurationEvidenceFor(exact, wanted, scope.Network.Gateway, namespaceSHA)
	if err != nil {
		t.Fatal(err)
	}
	partialConfiguration := exact
	partialConfiguration.IPv4Routes = append([]linuxRouteSnapshot(nil), exact.IPv4Routes[:3]...)
	if ready, safe := configurationState(partialConfiguration, wanted, scope.Network.Gateway); ready || !safe || configurationAbsent(partialConfiguration) {
		t.Fatalf("partial configuration classification = ready %t safe %t absent %t", ready, safe, configurationAbsent(partialConfiguration))
	}
	retryConfiguration, err := configurationCleanupEvidenceFor(partialConfiguration, wanted, scope.Network.Gateway, namespaceSHA)
	if err != nil || retryConfiguration != exactConfiguration {
		t.Fatalf("partial configuration retry evidence = %#v, %v; want %#v", retryConfiguration, err, exactConfiguration)
	}
	foreignConfiguration := partialConfiguration
	foreignConfiguration.IPv4 = []netip.Prefix{netip.MustParsePrefix("10.215.0.99/24")}
	if _, safe := configurationState(foreignConfiguration, wanted, scope.Network.Gateway); safe {
		t.Fatal("foreign address state was classified cleanup-safe")
	}

	exactAttachment, err := attachmentEvidenceFor(exact, bridge)
	if err != nil {
		t.Fatal(err)
	}
	partialAttachment := exact
	partialAttachment.HostUp = false
	partialAttachment.PortIsolated = false
	if attachmentReady(partialAttachment, bridge) || attachmentAbsent(partialAttachment) {
		t.Fatal("expected-master partial attachment was misclassified as ready or absent")
	}
	retryAttachment, err := attachmentCleanupEvidenceFor(partialAttachment, bridge)
	if err != nil || retryAttachment != exactAttachment {
		t.Fatalf("partial attachment retry evidence = %#v, %v; want %#v", retryAttachment, err, exactAttachment)
	}
}

// linuxTestScope constructs one valid strong-receipt HostScope without touching host state.
func linuxTestScope(t *testing.T, config Config) HostScope {
	t.Helper()
	owner, err := ownership.NewOwnerKey("op-linux-hostops", operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-linux-hostops"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	namespace := ownership.Receipt{
		SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderLinux, Kind: ownership.KindNetworkNamespace,
		LocalID: "network-namespace", Owner: owner, EvidenceSHA256: strings.Repeat("a", 64),
	}
	gateway := netip.MustParseAddr(config.Gateway)
	return HostScope{
		Owner: owner, SandboxID: "sandbox-linux-hostops", Namespace: namespace,
		Network: HostNetworkConfig{
			NetworkID: config.NetworkID, ConfigurationSHA256: strings.Repeat("b", 64),
			Prefix: netip.MustParsePrefix(config.IPv4CIDR), Gateway: gateway,
			BridgeName: config.BridgeName, FirewallTable: config.FirewallTable,
		},
		Address: gateway.Next(), AllocationRevision: 1,
	}
}
