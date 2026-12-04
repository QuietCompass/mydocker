package v1

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/strictjson"
)

// TestCreateSandboxNetworkContract verifies legacy modes stay closed while a
// bridge accepts separated publication roles and an exact default-deny egress policy.
func TestCreateSandboxNetworkContract(t *testing.T) {
	valid := []NetworkIntent{
		{Mode: NetworkModeNone},
		{Mode: NetworkModeLoopback},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}},
		validAPIBridgeIntent(),
	}
	for index, intent := range valid {
		request := CreateSandboxRequest{SandboxID: "sandbox-network", Spec: SandboxSpec{Network: intent}}
		if err := request.Validate(); err != nil {
			t.Fatalf("valid NetworkIntent[%d] error = %v", index, err)
		}
	}

	invalid := []NetworkIntent{
		{},
		{Mode: "isolated"},
		{Mode: NetworkModeNone, Attachments: []string{"frontend"}},
		{Mode: NetworkModeLoopback, RequestedAddress: "192.0.2.10"},
		{Mode: NetworkModeNone, ControlPortMappings: []PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 80, ContainerPort: 80}}},
		{Mode: NetworkModeLoopback, PreviewPortMappings: []PortMapping{{Protocol: "tcp", HostPort: 80, ContainerPort: 80}}},
		{Mode: NetworkModeNone, EgressAllowlist: []EgressEndpoint{{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53}}},
		{Mode: NetworkModeBridge},
		{Mode: NetworkModeBridge, Attachments: []string{"one", "two"}},
		{Mode: NetworkModeBridge, Attachments: []string{"../host-network"}},
		{Mode: NetworkModeBridge, Attachments: []string{"front:end"}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, RequestedAddress: "192.0.2.10/24"},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, RequestedAddress: "2001:db8::10"},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, ControlPortMappings: []PortMapping{{Protocol: "TCP", HostAddress: "127.0.0.1", HostPort: 80, ContainerPort: 80}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, ControlPortMappings: []PortMapping{{Protocol: "tcp", HostAddress: "2001:db8::1", HostPort: 80, ContainerPort: 80}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, ControlPortMappings: []PortMapping{{Protocol: "tcp", HostPort: 80, ContainerPort: 80}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, ControlPortMappings: []PortMapping{{Protocol: "tcp", HostAddress: "0.0.0.0", HostPort: 80, ContainerPort: 80}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, PreviewPortMappings: []PortMapping{{Protocol: "tcp", HostPort: 0, ContainerPort: 80}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, PreviewPortMappings: []PortMapping{{Protocol: "tcp", HostPort: 65536, ContainerPort: 80}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, PreviewPortMappings: []PortMapping{{Protocol: "tcp", HostPort: 80, ContainerPort: 0}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, PreviewPortMappings: []PortMapping{
			{Protocol: "tcp", HostAddress: "192.0.2.20", HostPort: 8080, ContainerPort: 80},
			{Protocol: "tcp", HostAddress: "192.0.2.20", HostPort: 8080, ContainerPort: 81},
		}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "", Protocol: "tcp", Port: 443}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "2001:db8::1", Protocol: "tcp", Port: 443}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "0.0.0.0", Protocol: "tcp", Port: 443}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "255.255.255.255", Protocol: "udp", Port: 53}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "224.0.0.1", Protocol: "udp", Port: 53}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "192.0.2.10", Protocol: "TCP", Port: 443}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "192.0.2.10", Protocol: "tcp", Port: 0}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{
			{IPv4Address: "192.0.2.10", Protocol: "tcp", Port: 443},
			{IPv4Address: "192.0.2.10", Protocol: "tcp", Port: 443},
		}},
	}
	invalid = append(invalid, NetworkIntent{
		Mode: NetworkModeBridge, Attachments: []string{"frontend"},
		ControlPortMappings: make([]PortMapping, maximumNetworkPortMappings/2),
		PreviewPortMappings: make([]PortMapping, maximumNetworkPortMappings/2+1),
	})
	invalid = append(invalid, NetworkIntent{
		Mode: NetworkModeBridge, Attachments: []string{"frontend"},
		EgressAllowlist: make([]EgressEndpoint, maximumNetworkEgress+1),
	})
	for index, intent := range invalid {
		request := CreateSandboxRequest{SandboxID: "sandbox-network", Spec: SandboxSpec{Network: intent}}
		if err := request.Validate(); !isAPIErrorCode(err, CodeInvalidArgument) {
			t.Fatalf("invalid NetworkIntent[%d] error = %v, want invalid_argument", index, err)
		}
	}
}

// TestCreateSandboxRejectsCrossRolePortConflicts verifies preview wildcard and
// exact bindings collide with control bindings in the shared host namespace.
func TestCreateSandboxRejectsCrossRolePortConflicts(t *testing.T) {
	intents := []NetworkIntent{
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, PreviewPortMappings: []PortMapping{
			{Protocol: "tcp", HostPort: 8080, ContainerPort: 80},
			{Protocol: "tcp", HostAddress: "192.0.2.20", HostPort: 8080, ContainerPort: 81},
		}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, PreviewPortMappings: []PortMapping{
			{Protocol: "tcp", HostAddress: "192.0.2.20", HostPort: 8080, ContainerPort: 80},
			{Protocol: "tcp", HostAddress: "0.0.0.0", HostPort: 8080, ContainerPort: 81},
		}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"},
			ControlPortMappings: []PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 8080, ContainerPort: 80}},
			PreviewPortMappings: []PortMapping{{Protocol: "tcp", HostPort: 8080, ContainerPort: 81}},
		},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"},
			ControlPortMappings: []PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 8080, ContainerPort: 80}},
			PreviewPortMappings: []PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 8080, ContainerPort: 81}},
		},
	}
	for index, intent := range intents {
		request := CreateSandboxRequest{SandboxID: "sandbox-network", Spec: SandboxSpec{Network: intent}}
		if err := request.Validate(); !isAPIErrorCode(err, CodeInvalidArgument) {
			t.Fatalf("cross-role conflict %d error = %v, want invalid_argument", index, err)
		}
	}
}

// TestNetworkIntentJSONRoundTripSeparatesPolicyRoles verifies canonical wire
// names preserve every policy value and reject the removed generic mapping key.
func TestNetworkIntentJSONRoundTripSeparatesPolicyRoles(t *testing.T) {
	if NetworkPolicyWireRevision != 2 {
		t.Fatalf("NetworkPolicyWireRevision = %d, want pre-release split-policy revision 2", NetworkPolicyWireRevision)
	}
	intent := validAPIBridgeIntent()
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatalf("json.Marshal(NetworkIntent) error = %v", err)
	}
	projection := string(payload)
	for _, required := range []string{`"control_port_mappings"`, `"preview_port_mappings"`, `"egress_allowlist"`, `"ipv4_address"`} {
		if !strings.Contains(projection, required) {
			t.Fatalf("NetworkIntent JSON omitted %q: %s", required, projection)
		}
	}
	if strings.Contains(projection, `"port_mappings"`) {
		t.Fatalf("NetworkIntent JSON retained removed generic field: %s", projection)
	}
	var decoded NetworkIntent
	if err := strictjson.Decode(payload, &decoded); err != nil {
		t.Fatalf("strictjson.Decode(NetworkIntent) error = %v", err)
	}
	if !reflect.DeepEqual(decoded, intent) {
		t.Fatalf("NetworkIntent round trip = %#v, want %#v", decoded, intent)
	}

	legacy := []byte(`{"mode":"bridge","attachments":["frontend"],"port_mappings":[{"protocol":"tcp","host_port":8080,"container_port":80}]}`)
	if err := strictjson.Decode(legacy, &decoded); err == nil {
		t.Fatal("strict decoder accepted retired generic port_mappings authorization")
	}
}

// TestSandboxResponseRequiresMatchingReadyBridgeAttachment verifies a Creating bridge may be empty but Ready cannot invent or omit network facts.
func TestSandboxResponseRequiresMatchingReadyBridgeAttachment(t *testing.T) {
	intent := validAPIBridgeIntent()
	creating := Sandbox{ID: "sandbox-network", Spec: SandboxSpec{Network: intent}, Status: SandboxStatus{Phase: "creating", Generation: 1}}
	if err := creating.Validate(); err != nil {
		t.Fatalf("Creating bridge Sandbox with empty status error = %v", err)
	}
	ready := creating
	ready.Status.Phase = "ready"
	ready.Status.ObservedGeneration = 1
	if err := ready.Validate(); err == nil {
		t.Fatal("Ready bridge Sandbox accepted empty network status")
	}
	ready.Status.Network = validAPIBridgeStatus()
	if err := ready.Validate(); err != nil {
		t.Fatalf("Ready bridge Sandbox validation error = %v", err)
	}

	candidates := []NetworkStatus{
		{Mode: NetworkModeBridge},
		{Mode: NetworkModeBridge, Ready: true},
		func() NetworkStatus {
			status := validAPIBridgeStatus()
			status.Attachments[0].NetworkID = "backend"
			return status
		}(),
		func() NetworkStatus {
			status := validAPIBridgeStatus()
			status.Attachments[0].Address = "192.0.2.11"
			return status
		}(),
		func() NetworkStatus {
			status := validAPIBridgeStatus()
			status.Attachments[0].ControlPortMappings[0].ContainerPort++
			return status
		}(),
		func() NetworkStatus {
			status := validAPIBridgeStatus()
			status.Attachments[0].PreviewPortMappings[0], status.Attachments[0].PreviewPortMappings[1] = status.Attachments[0].PreviewPortMappings[1], status.Attachments[0].PreviewPortMappings[0]
			return status
		}(),
		func() NetworkStatus {
			status := validAPIBridgeStatus()
			status.Attachments[0].EgressAllowlist[0].Port++
			return status
		}(),
	}
	for index, status := range candidates {
		candidate := ready
		candidate.Status.Network = status
		if err := candidate.Validate(); err == nil {
			t.Fatalf("network status drift candidate %d was accepted", index)
		}
	}
}

// TestSandboxResponseKeepsLegacyNetworkProjectionCompatible verifies old none/loopback responses remain accepted with zero or bounded status.
func TestSandboxResponseKeepsLegacyNetworkProjectionCompatible(t *testing.T) {
	legacy := Sandbox{ID: "sandbox-legacy", Spec: SandboxSpec{Network: NetworkIntent{Mode: NetworkModeNone}}, Status: SandboxStatus{Phase: "ready", Generation: 1, ObservedGeneration: 1}}
	if err := legacy.Validate(); err != nil {
		t.Fatalf("legacy none Sandbox validation error = %v", err)
	}
	for _, mode := range []string{NetworkModeNone, NetworkModeLoopback} {
		candidate := legacy
		candidate.ID = "sandbox-" + mode
		candidate.Spec.Network.Mode = mode
		candidate.Status.Network = NetworkStatus{Mode: mode, Ready: true}
		if err := candidate.Validate(); err != nil {
			t.Fatalf("explicit %s status validation error = %v", mode, err)
		}
	}
}

// TestNetworkStatusJSONExposesOnlyPublicPolicy verifies bridge status serializes
// separated policy facts without leaking host topology or the generic mapping key.
func TestNetworkStatusJSONExposesOnlyPublicPolicy(t *testing.T) {
	encoded, err := json.Marshal(validAPIBridgeStatus())
	if err != nil {
		t.Fatalf("json.Marshal(NetworkStatus) error = %v", err)
	}
	projection := string(encoded)
	for _, required := range []string{`"mode"`, `"network_id"`, `"address"`, `"gateway"`, `"control_port_mappings"`, `"preview_port_mappings"`, `"egress_allowlist"`, `"ready"`} {
		if !strings.Contains(projection, required) {
			t.Fatalf("NetworkStatus JSON omitted %q: %s", required, projection)
		}
	}
	for _, forbidden := range []string{`"port_mappings"`, "host_bridge", "cidr", "interface", `"path"`} {
		if strings.Contains(projection, forbidden) {
			t.Fatalf("NetworkStatus JSON leaked %q: %s", forbidden, projection)
		}
	}
}

// validAPIBridgeIntent constructs the canonical immutable request used by response contract tests.
func validAPIBridgeIntent() NetworkIntent {
	return NetworkIntent{
		Mode: NetworkModeBridge, Attachments: []string{"frontend"}, RequestedAddress: "192.0.2.10",
		ControlPortMappings: []PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080}},
		PreviewPortMappings: []PortMapping{
			{Protocol: "tcp", HostAddress: "192.0.2.20", HostPort: 8080, ContainerPort: 80},
			{Protocol: "udp", HostPort: 5353, ContainerPort: 53},
		},
		EgressAllowlist: []EgressEndpoint{
			{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53},
			{IPv4Address: "198.51.100.20", Protocol: "tcp", Port: 443},
		},
	}
}

// validAPIBridgeStatus constructs one verified public result that exactly matches validAPIBridgeIntent.
func validAPIBridgeStatus() NetworkStatus {
	intent := validAPIBridgeIntent()
	return NetworkStatus{
		Mode: NetworkModeBridge, Ready: true,
		Attachments: []NetworkAttachmentStatus{{
			NetworkID: "frontend", Address: "192.0.2.10", Gateway: "192.0.2.1",
			ControlPortMappings: append([]PortMapping(nil), intent.ControlPortMappings...),
			PreviewPortMappings: append([]PortMapping(nil), intent.PreviewPortMappings...),
			EgressAllowlist:     append([]EgressEndpoint(nil), intent.EgressAllowlist...), Ready: true,
		}},
	}
}
