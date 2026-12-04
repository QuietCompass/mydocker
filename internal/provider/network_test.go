package provider

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

// networkContractFixture contains one valid pending M4C acquisition chain for request-validation tests.
type networkContractFixture struct {
	owner         ownership.OwnerKey
	intent        domain.NetworkIntent
	resolved      ResolvedNetworkIntent
	namespace     ownership.Receipt
	allocation    ownership.Receipt
	link          ownership.Receipt
	attachment    ownership.Receipt
	configuration ownership.Receipt
	firewall      ownership.Receipt
}

// newNetworkContractFixture constructs one complete pending passive prefix plus five pending bridge effects.
func newNetworkContractFixture(t *testing.T) networkContractFixture {
	t.Helper()
	owner := testSandboxOwner(t, "op-network-contract")
	intent := domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"network-blue"}, RequestedAddress: "10.42.0.8",
		ControlPortMappings: []domain.PortMapping{
			{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 8080, ContainerPort: 80},
		},
		PreviewPortMappings: []domain.PortMapping{
			{Protocol: "tcp", HostPort: 8081, ContainerPort: 81},
		},
		EgressAllowlist: []domain.EgressEndpoint{
			{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53},
		},
	}
	configDigest, err := ownership.EvidenceDigest(struct {
		NetworkID string `json:"network_id"`
		Revision  uint32 `json:"revision"`
	}{NetworkID: "network-blue", Revision: 1})
	if err != nil {
		t.Fatal(err)
	}
	return networkContractFixture{
		owner:         owner,
		intent:        intent,
		resolved:      ResolvedNetworkIntent{NetworkID: "network-blue", ConfigDigest: configDigest},
		namespace:     networkReceipt(t, owner, ownership.ProviderLinux, ownership.KindNetworkNamespace, "namespace", false),
		allocation:    networkReceipt(t, owner, ownership.ProviderNetwork, ownership.KindNetworkAllocation, "allocation", false),
		link:          networkReceipt(t, owner, ownership.ProviderNetwork, ownership.KindNetworkLink, "link", false),
		attachment:    networkReceipt(t, owner, ownership.ProviderNetwork, ownership.KindBridgeAttachment, "attachment", false),
		configuration: networkReceipt(t, owner, ownership.ProviderNetwork, ownership.KindNetworkConfiguration, "configuration", false),
		firewall:      networkReceipt(t, owner, ownership.ProviderNetwork, ownership.KindFirewallRules, "firewall", false),
	}
}

// networkReceipt constructs a valid receipt through an explicitly selected provider/kind route.
func networkReceipt(t *testing.T, owner ownership.OwnerKey, providerName ownership.Provider, kind ownership.Kind, localID string, adopted bool) ownership.Receipt {
	t.Helper()
	evidence, err := ownership.EvidenceDigest(struct {
		Kind    ownership.Kind `json:"kind"`
		LocalID string         `json:"local_id"`
	}{Kind: kind, LocalID: localID})
	if err != nil {
		t.Fatal(err)
	}
	return ownership.Receipt{
		SchemaVersion: ownership.SchemaVersion, Provider: providerName, Kind: kind,
		LocalID: localID, Owner: owner, EvidenceSHA256: evidence, Adopted: adopted,
	}
}

// validNetworkRequests projects the fixture into every progressively dependent acquisition request.
func validNetworkRequests(fixture networkContractFixture) (NetworkAllocationRequest, NetworkLinkRequest, BridgeAttachmentRequest, NetworkConfigurationRequest, FirewallRequest, NetworkVerificationRequest) {
	allocation := NetworkAllocationRequest{
		Owner: fixture.owner, SandboxID: "sandbox-contract", Namespace: fixture.namespace,
		Intent: fixture.intent, Network: fixture.resolved,
	}
	link := NetworkLinkRequest{
		Owner: fixture.owner, SandboxID: "sandbox-contract", Namespace: fixture.namespace,
		Intent: fixture.intent, Network: fixture.resolved, Allocation: fixture.allocation,
	}
	attachment := BridgeAttachmentRequest{
		Owner: fixture.owner, SandboxID: "sandbox-contract", Namespace: fixture.namespace,
		Intent: fixture.intent, Network: fixture.resolved, Allocation: fixture.allocation, Link: fixture.link,
	}
	configuration := NetworkConfigurationRequest{
		Owner: fixture.owner, SandboxID: "sandbox-contract", Namespace: fixture.namespace,
		Intent: fixture.intent, Network: fixture.resolved, Allocation: fixture.allocation,
		Link: fixture.link, Attachment: fixture.attachment,
	}
	firewall := FirewallRequest{
		Owner: fixture.owner, SandboxID: "sandbox-contract", Namespace: fixture.namespace,
		Intent: fixture.intent, Network: fixture.resolved, Allocation: fixture.allocation,
		Link: fixture.link, Attachment: fixture.attachment, Configuration: fixture.configuration,
	}
	verification := NetworkVerificationRequest{
		Owner: fixture.owner, SandboxID: "sandbox-contract", Namespace: fixture.namespace,
		Intent: fixture.intent, Network: fixture.resolved, Allocation: fixture.allocation,
		Link: fixture.link, Attachment: fixture.attachment, Configuration: fixture.configuration,
		Firewall: fixture.firewall,
	}
	return allocation, link, attachment, configuration, firewall, verification
}

// TestNetworkCapabilitiesRequireEveryM4CFeature verifies preflight fails closed on each missing kernel feature.
func TestNetworkCapabilitiesRequireEveryM4CFeature(t *testing.T) {
	requirements := M4CNetworkRequirements()
	capabilities := NetworkCapabilities{Rootful: true, IPv4: true, Veth: true, Bridge: true, NFTables: true}
	if err := capabilities.Satisfies(requirements); err != nil {
		t.Fatalf("NetworkCapabilities.Satisfies() error = %v", err)
	}
	missing := []struct {
		name   string
		mutate func(*NetworkCapabilities)
	}{
		{name: "rootful", mutate: func(value *NetworkCapabilities) { value.Rootful = false }},
		{name: "IPv4", mutate: func(value *NetworkCapabilities) { value.IPv4 = false }},
		{name: "veth", mutate: func(value *NetworkCapabilities) { value.Veth = false }},
		{name: "bridge", mutate: func(value *NetworkCapabilities) { value.Bridge = false }},
		{name: "nftables", mutate: func(value *NetworkCapabilities) { value.NFTables = false }},
	}
	for _, test := range missing {
		t.Run(test.name, func(t *testing.T) {
			candidate := capabilities
			test.mutate(&candidate)
			if err := candidate.Satisfies(requirements); err == nil || !strings.Contains(err.Error(), test.name) {
				t.Fatalf("Satisfies() error = %v, want missing %s", err, test.name)
			}
		})
	}
	partial := requirements
	partial.NFTables = false
	if err := partial.Validate(); err == nil {
		t.Fatal("NetworkRequirements.Validate() accepted a weakened M4C contract")
	}
}

// TestResolveNetworkIntentIsBridgeOnlyAndOpaque verifies provider resolution accepts only one public network ID and digest.
func TestResolveNetworkIntentIsBridgeOnlyAndOpaque(t *testing.T) {
	fixture := newNetworkContractFixture(t)
	request := ResolveNetworkIntentRequest{SandboxID: "sandbox-contract", Intent: fixture.intent}
	if err := request.Validate(); err != nil {
		t.Fatalf("ResolveNetworkIntentRequest.Validate() error = %v", err)
	}
	if err := fixture.resolved.ValidateFor(request); err != nil {
		t.Fatalf("ResolvedNetworkIntent.ValidateFor() error = %v", err)
	}

	for _, mode := range []string{domain.NetworkModeNone, domain.NetworkModeLoopback} {
		candidate := request
		candidate.Intent = domain.NetworkIntent{Mode: mode}
		if err := candidate.Validate(); err == nil {
			t.Fatalf("ResolveNetworkIntentRequest.Validate() accepted mode %q", mode)
		}
	}
	wrongNetwork := fixture.resolved
	wrongNetwork.NetworkID = "network-red"
	if err := wrongNetwork.ValidateFor(request); err == nil {
		t.Fatal("ResolvedNetworkIntent.ValidateFor() accepted another network ID")
	}
	badDigest := fixture.resolved
	badDigest.ConfigDigest = "bad"
	if err := badDigest.ValidateFor(request); err == nil {
		t.Fatal("ResolvedNetworkIntent.ValidateFor() accepted malformed configuration evidence")
	}
	pathID := fixture.resolved
	pathID.NetworkID = "/host/bridge"
	if err := pathID.ValidateFor(request); err == nil {
		t.Fatal("ResolvedNetworkIntent.ValidateFor() accepted path-shaped discovery input")
	}
}

// TestNetworkStageRequestsRequirePendingNamespaceAndOrderedReceipts verifies every acquisition dependency boundary.
func TestNetworkStageRequestsRequirePendingNamespaceAndOrderedReceipts(t *testing.T) {
	fixture := newNetworkContractFixture(t)
	allocation, link, attachment, configuration, firewall, verification := validNetworkRequests(fixture)
	validators := []struct {
		name     string
		validate func() error
	}{
		{name: "allocation", validate: allocation.Validate},
		{name: "link", validate: link.Validate},
		{name: "attachment", validate: attachment.Validate},
		{name: "configuration", validate: configuration.Validate},
		{name: "firewall", validate: firewall.Validate},
		{name: "verification", validate: verification.Validate},
	}
	for _, validator := range validators {
		if err := validator.validate(); err != nil {
			t.Fatalf("%s Validate() error = %v", validator.name, err)
		}
	}

	adoptedNamespace := allocation
	adoptedNamespace.Namespace.Adopted = true
	if err := adoptedNamespace.Validate(); err == nil {
		t.Fatal("NetworkAllocationRequest.Validate() accepted an already adopted passive namespace")
	}
	wrongSandbox := allocation
	wrongSandbox.SandboxID = "sandbox-other"
	if err := wrongSandbox.Validate(); err == nil {
		t.Fatal("NetworkAllocationRequest.Validate() accepted owner/Sandbox drift")
	}
	wrongKind := link
	wrongKind.Allocation = fixture.link
	if err := wrongKind.Validate(); err == nil {
		t.Fatal("NetworkLinkRequest.Validate() accepted a link as its allocation dependency")
	}
	adoptedDependency := firewall
	adoptedDependency.Configuration.Adopted = true
	if err := adoptedDependency.Validate(); err == nil {
		t.Fatal("FirewallRequest.Validate() accepted a prematurely adopted configuration")
	}
	missingFirewall := verification
	missingFirewall.Firewall = ownership.Receipt{}
	if err := missingFirewall.Validate(); err == nil {
		t.Fatal("NetworkVerificationRequest.Validate() accepted an incomplete five-effect prefix")
	}
}

// TestNetworkVerificationStatusIsBoundToImmutableIntent verifies ready status
// cannot drift in network, address, either publication role, or egress policy.
func TestNetworkVerificationStatusIsBoundToImmutableIntent(t *testing.T) {
	fixture := newNetworkContractFixture(t)
	_, _, _, _, _, request := validNetworkRequests(fixture)
	status := domain.NetworkStatus{
		Mode: domain.NetworkModeBridge, Ready: true,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID: "network-blue", Address: "10.42.0.8", Gateway: "10.42.0.1",
			ControlPortMappings: append([]domain.PortMapping(nil), fixture.intent.ControlPortMappings...),
			PreviewPortMappings: append([]domain.PortMapping(nil), fixture.intent.PreviewPortMappings...),
			EgressAllowlist:     append([]domain.EgressEndpoint(nil), fixture.intent.EgressAllowlist...), Ready: true,
		}},
	}
	if err := request.ValidateStatus(status); err != nil {
		t.Fatalf("NetworkVerificationRequest.ValidateStatus() error = %v", err)
	}

	tests := map[string]func(*domain.NetworkStatus){
		"not ready":                 func(value *domain.NetworkStatus) { value.Ready = false },
		"wrong network":             func(value *domain.NetworkStatus) { value.Attachments[0].NetworkID = "network-red" },
		"wrong address":             func(value *domain.NetworkStatus) { value.Attachments[0].Address = "10.42.0.9" },
		"different control mapping": func(value *domain.NetworkStatus) { value.Attachments[0].ControlPortMappings[0].HostPort++ },
		"different preview mapping": func(value *domain.NetworkStatus) { value.Attachments[0].PreviewPortMappings[0].HostPort++ },
		"different egress endpoint": func(value *domain.NetworkStatus) { value.Attachments[0].EgressAllowlist[0].Port++ },
		"missing egress allowlist":  func(value *domain.NetworkStatus) { value.Attachments[0].EgressAllowlist = nil },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			candidate := status.Clone()
			mutate(&candidate)
			if err := request.ValidateStatus(candidate); err == nil {
				t.Fatal("ValidateStatus() error = nil, want drift rejection")
			}
		})
	}
}

// TestNetworkContractsDoNotExposeHostTopology verifies serialized provider requests contain no host bridge, CIDR, interface, ruleset, or path authority.
func TestNetworkContractsDoNotExposeHostTopology(t *testing.T) {
	fixture := newNetworkContractFixture(t)
	_, _, _, _, _, request := validNetworkRequests(fixture)
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	serialized := strings.ToLower(string(encoded))
	for _, required := range []string{"control_port_mappings", "preview_port_mappings", "egress_allowlist"} {
		if !strings.Contains(serialized, required) {
			t.Fatalf("network request omitted policy field %q: %s", required, serialized)
		}
	}
	if strings.Contains(serialized, `"port_mappings"`) {
		t.Fatalf("network request flattened authorization into retired generic field: %s", serialized)
	}
	for _, forbidden := range []string{"host_bridge", "cidr", "interface_name", "ruleset_name", "filesystem_path"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("network request exposed forbidden host topology field %q: %s", forbidden, serialized)
		}
	}
	requestType := reflect.TypeOf(request)
	for index := 0; index < requestType.NumField(); index++ {
		field := strings.ToLower(requestType.Field(index).Name)
		for _, forbidden := range []string{"hostbridge", "cidr", "interface", "ruleset", "path"} {
			if strings.Contains(field, forbidden) {
				t.Fatalf("NetworkVerificationRequest field %q exposes host topology", requestType.Field(index).Name)
			}
		}
	}
}

// TestNetworkRollbackRegistryRoutesEveryInverse verifies all five network cleanup actions survive durable descriptor reconstruction.
func TestNetworkRollbackRegistryRoutesEveryInverse(t *testing.T) {
	fixture := newNetworkContractFixture(t)
	routes := []struct {
		receipt ownership.Receipt
		action  ownership.Action
	}{
		{receipt: fixture.allocation, action: ownership.ActionReleaseNetworkAllocation},
		{receipt: fixture.link, action: ownership.ActionDeleteNetworkLink},
		{receipt: fixture.attachment, action: ownership.ActionDetachBridge},
		{receipt: fixture.configuration, action: ownership.ActionRemoveNetworkConfiguration},
		{receipt: fixture.firewall, action: ownership.ActionRemoveFirewallRules},
	}
	registrations := make([]RollbackRegistration, 0, len(routes))
	called := make(map[ownership.Kind]int, len(routes))
	for _, route := range routes {
		kind := route.receipt.Kind
		registrations = append(registrations, RollbackRegistration{
			Provider: ownership.ProviderNetwork,
			Action:   route.action,
			Handler: func(_ context.Context, _ ownership.OwnerKey, receipt ownership.Receipt) (CleanupObservation, error) {
				called[receipt.Kind]++
				return CleanupObservation{Disposition: CleanupRemoved, After: ResourceObservation{Presence: PresenceAbsent, Verified: true}}, nil
			},
		})
		if kind == "" {
			t.Fatal("test route has empty ownership kind")
		}
	}
	registry, err := NewRollbackRegistry(registrations...)
	if err != nil {
		t.Fatalf("NewRollbackRegistry() error = %v", err)
	}
	resolver, err := registry.Resolver(fixture.owner)
	if err != nil {
		t.Fatalf("RollbackRegistry.Resolver() error = %v", err)
	}
	for _, route := range routes {
		descriptor, descriptorErr := ownership.InverseDescriptor(route.receipt, route.action)
		if descriptorErr != nil {
			t.Fatalf("InverseDescriptor(%s) error = %v", route.action, descriptorErr)
		}
		inverse, resolveErr := resolver(descriptor)
		if resolveErr != nil {
			t.Fatalf("resolver(%s) error = %v", route.action, resolveErr)
		}
		if runErr := inverse(context.Background()); runErr != nil {
			t.Fatalf("inverse(%s) error = %v", route.action, runErr)
		}
	}
	for _, route := range routes {
		if called[route.receipt.Kind] != 1 {
			t.Fatalf("rollback handler calls for %s = %d, want 1", route.receipt.Kind, called[route.receipt.Kind])
		}
	}
	if _, err := NewRollbackRegistry(RollbackRegistration{
		Provider: ownership.ProviderNetwork,
		Action:   ownership.ActionRemoveBundle,
		Handler: func(context.Context, ownership.OwnerKey, ownership.Receipt) (CleanupObservation, error) {
			return CleanupObservation{}, errors.New("must not run")
		},
	}); err == nil {
		t.Fatal("NewRollbackRegistry() accepted a filesystem action through the network provider")
	}
}
