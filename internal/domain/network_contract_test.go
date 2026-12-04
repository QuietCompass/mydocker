package domain

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/strictjson"
)

// TestNetworkIntentValidationLocksM4CTopology verifies legacy modes remain valid while bridge input is bounded and canonical.
func TestNetworkIntentValidationLocksM4CTopology(t *testing.T) {
	valid := []NetworkIntent{
		{},
		{Mode: NetworkModeNone},
		{Mode: NetworkModeLoopback},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}},
		{
			Mode: NetworkModeBridge, Attachments: []string{"frontend"}, RequestedAddress: "192.0.2.10",
			ControlPortMappings: []PortMapping{
				{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 8080, ContainerPort: 80},
			},
			PreviewPortMappings: []PortMapping{
				{Protocol: "tcp", HostAddress: "192.0.2.21", HostPort: 8080, ContainerPort: 81},
				{Protocol: "udp", HostPort: 8080, ContainerPort: 8080},
			},
			EgressAllowlist: []EgressEndpoint{
				{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53},
				{IPv4Address: "198.51.100.20", Protocol: "tcp", Port: 443},
			},
		},
	}
	for index, intent := range valid {
		if err := intent.Validate(); err != nil {
			t.Fatalf("valid NetworkIntent[%d] error = %v", index, err)
		}
	}

	invalid := []NetworkIntent{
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
		{
			Mode: NetworkModeBridge, Attachments: []string{"frontend"},
			PreviewPortMappings: []PortMapping{
				{Protocol: "tcp", HostAddress: "192.0.2.20", HostPort: 8080, ContainerPort: 80},
				{Protocol: "tcp", HostAddress: "192.0.2.20", HostPort: 8080, ContainerPort: 81},
			},
		},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "", Protocol: "tcp", Port: 443}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "2001:db8::1", Protocol: "tcp", Port: 443}}},
		{Mode: NetworkModeBridge, Attachments: []string{"frontend"}, EgressAllowlist: []EgressEndpoint{{IPv4Address: "0.0.0.0", Protocol: "tcp", Port: 443}}},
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
		ControlPortMappings: make([]PortMapping, maxSandboxPortMappings/2),
		PreviewPortMappings: make([]PortMapping, maxSandboxPortMappings/2+1),
	})
	invalid = append(invalid, NetworkIntent{
		Mode: NetworkModeBridge, Attachments: []string{"frontend"},
		EgressAllowlist: make([]EgressEndpoint, maxSandboxEgressEndpoints+1),
	})
	for index, intent := range invalid {
		if err := intent.Validate(); !IsCode(err, CodeInvalidArgument) {
			t.Fatalf("invalid NetworkIntent[%d] error = %v, want invalid_argument", index, err)
		}
	}
}

// TestNetworkIntentRejectsWildcardPortConflicts verifies preview wildcard
// bindings conflict with concrete bindings both within preview and across the
// separate control authorization surface.
func TestNetworkIntentRejectsWildcardPortConflicts(t *testing.T) {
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
		if err := intent.Validate(); !IsCode(err, CodeInvalidArgument) {
			t.Fatalf("wildcard conflict %d error = %v, want invalid_argument", index, err)
		}
	}
}

// TestNetworkIntentJSONRoundTripSeparatesPolicyRoles verifies persisted domain
// JSON keeps publication roles and egress exact, and rejects the retired generic key.
func TestNetworkIntentJSONRoundTripSeparatesPolicyRoles(t *testing.T) {
	intent := validDomainBridgeIntent()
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

// TestBridgeNetworkStatusBindsReadyProjectionToIntent verifies Creating may be empty but Ready requires one matching verified attachment.
func TestBridgeNetworkStatusBindsReadyProjectionToIntent(t *testing.T) {
	intent := validDomainBridgeIntent()
	sandbox, err := NewSandbox("sandbox-network", SandboxSpec{Network: intent})
	if err != nil {
		t.Fatalf("NewSandbox() error = %v", err)
	}
	if err := sandbox.Validate(); err != nil {
		t.Fatalf("Creating Sandbox with empty network status error = %v", err)
	}
	if err := sandbox.Transition(SandboxReady); !IsCode(err, CodeInvalidArgument) {
		t.Fatalf("Transition(Ready without attachment) error = %v, want invalid_argument", err)
	}
	if sandbox.Status.Phase != SandboxCreating {
		t.Fatalf("failed transition changed phase to %q", sandbox.Status.Phase)
	}

	status := NetworkStatus{
		Mode: NetworkModeBridge, Ready: true,
		Attachments: []NetworkAttachmentStatus{{
			NetworkID: "frontend", Address: "192.0.2.10", Gateway: "192.0.2.1",
			ControlPortMappings: append([]PortMapping(nil), intent.ControlPortMappings...),
			PreviewPortMappings: append([]PortMapping(nil), intent.PreviewPortMappings...),
			EgressAllowlist:     append([]EgressEndpoint(nil), intent.EgressAllowlist...), Ready: true,
		}},
	}
	if err := sandbox.SetNetworkStatus(status); err != nil {
		t.Fatalf("SetNetworkStatus() error = %v", err)
	}
	status.Attachments[0].Address = "192.0.2.99"
	status.Attachments[0].ControlPortMappings[0].HostPort = 9999
	status.Attachments[0].PreviewPortMappings[0].HostPort = 9998
	status.Attachments[0].EgressAllowlist[0].Port = 9997
	if sandbox.Status.Network.Attachments[0].Address != "192.0.2.10" ||
		sandbox.Status.Network.Attachments[0].ControlPortMappings[0].HostPort != 18080 ||
		sandbox.Status.Network.Attachments[0].PreviewPortMappings[0].HostPort != 8080 ||
		sandbox.Status.Network.Attachments[0].EgressAllowlist[0].Port != 53 {
		t.Fatal("SetNetworkStatus() retained caller-owned aliases")
	}
	if err := sandbox.Transition(SandboxReady); err != nil {
		t.Fatalf("Transition(Ready with verified attachment) error = %v", err)
	}

	clone := sandbox.Clone()
	clone.Spec.Network.ControlPortMappings[0].ContainerPort = 9999
	clone.Status.Network.Attachments[0].PreviewPortMappings[0].ContainerPort = 9998
	clone.Status.Network.Attachments[0].EgressAllowlist[0].Port = 9997
	if sandbox.Spec.Network.ControlPortMappings[0].ContainerPort != 8080 ||
		sandbox.Status.Network.Attachments[0].PreviewPortMappings[0].ContainerPort != 80 ||
		sandbox.Status.Network.Attachments[0].EgressAllowlist[0].Port != 53 {
		t.Fatal("Sandbox.Clone() aliased network policy slices")
	}
}

// TestBridgeNetworkStatusRejectsIntentDrift verifies status cannot change network identity, requested address, or mapping order.
func TestBridgeNetworkStatusRejectsIntentDrift(t *testing.T) {
	intent := validDomainBridgeIntent()
	valid := NetworkStatus{
		Mode: NetworkModeBridge, Ready: true,
		Attachments: []NetworkAttachmentStatus{{
			NetworkID: "frontend", Address: "192.0.2.10", Gateway: "192.0.2.1",
			ControlPortMappings: append([]PortMapping(nil), intent.ControlPortMappings...),
			PreviewPortMappings: append([]PortMapping(nil), intent.PreviewPortMappings...),
			EgressAllowlist:     append([]EgressEndpoint(nil), intent.EgressAllowlist...), Ready: true,
		}},
	}
	candidates := []NetworkStatus{
		{Mode: NetworkModeBridge},
		{Mode: NetworkModeBridge, Ready: true},
		func() NetworkStatus {
			candidate := valid.Clone()
			candidate.Attachments[0].NetworkID = "backend"
			return candidate
		}(),
		func() NetworkStatus {
			candidate := valid.Clone()
			candidate.Attachments[0].Address = "192.0.2.11"
			return candidate
		}(),
		func() NetworkStatus {
			candidate := valid.Clone()
			candidate.Attachments[0].ControlPortMappings[0].ContainerPort++
			return candidate
		}(),
		func() NetworkStatus {
			candidate := valid.Clone()
			candidate.Attachments[0].PreviewPortMappings[0], candidate.Attachments[0].PreviewPortMappings[1] = candidate.Attachments[0].PreviewPortMappings[1], candidate.Attachments[0].PreviewPortMappings[0]
			return candidate
		}(),
		func() NetworkStatus {
			candidate := valid.Clone()
			candidate.Attachments[0].EgressAllowlist[0].Port++
			return candidate
		}(),
	}
	for index, candidate := range candidates {
		sandbox, err := NewSandbox("sandbox-network-drift", SandboxSpec{Network: intent})
		if err != nil {
			t.Fatalf("NewSandbox() error = %v", err)
		}
		if err := sandbox.SetNetworkStatus(candidate); err == nil {
			if err := sandbox.Transition(SandboxReady); err == nil {
				t.Fatalf("network drift candidate %d reached Ready", index)
			}
		}
	}
}

// TestPublishedNetworkStatusIsImmutable verifies dynamically allocated addresses, gateways, and mappings cannot drift after Ready or Stopped.
func TestPublishedNetworkStatusIsImmutable(t *testing.T) {
	intent := validDomainBridgeIntent()
	intent.RequestedAddress = ""
	status := NetworkStatus{
		Mode: NetworkModeBridge, Ready: true,
		Attachments: []NetworkAttachmentStatus{{
			NetworkID: "frontend", Address: "192.0.2.10", Gateway: "192.0.2.1",
			ControlPortMappings: append([]PortMapping(nil), intent.ControlPortMappings...),
			PreviewPortMappings: append([]PortMapping(nil), intent.PreviewPortMappings...),
			EgressAllowlist:     append([]EgressEndpoint(nil), intent.EgressAllowlist...), Ready: true,
		}},
	}
	sandbox, err := NewSandbox("sandbox-published-network", SandboxSpec{Network: intent})
	if err != nil {
		t.Fatalf("NewSandbox() error = %v", err)
	}
	if err := sandbox.SetNetworkStatus(status); err != nil {
		t.Fatalf("SetNetworkStatus(Creating) error = %v", err)
	}
	if err := sandbox.Transition(SandboxReady); err != nil {
		t.Fatalf("Transition(Ready) error = %v", err)
	}
	if err := sandbox.SetNetworkStatus(status.Clone()); err != nil {
		t.Fatalf("SetNetworkStatus(idempotent Ready replay) error = %v", err)
	}

	drifts := []NetworkStatus{
		func() NetworkStatus {
			candidate := status.Clone()
			candidate.Attachments[0].Address = "192.0.2.11"
			return candidate
		}(),
		func() NetworkStatus {
			candidate := status.Clone()
			candidate.Attachments[0].Gateway = "192.0.2.254"
			return candidate
		}(),
		func() NetworkStatus {
			candidate := status.Clone()
			candidate.Attachments[0].ControlPortMappings[0].ContainerPort++
			return candidate
		}(),
		func() NetworkStatus {
			candidate := status.Clone()
			candidate.Attachments[0].PreviewPortMappings[0].ContainerPort++
			return candidate
		}(),
		func() NetworkStatus {
			candidate := status.Clone()
			candidate.Attachments[0].EgressAllowlist[0].Port++
			return candidate
		}(),
	}
	for index, candidate := range drifts {
		before := sandbox.Clone()
		if err := sandbox.SetNetworkStatus(candidate); !IsCode(err, CodeFailedPrecondition) {
			t.Fatalf("Ready network drift %d error = %v, want failed_precondition", index, err)
		}
		if !reflect.DeepEqual(sandbox, before) {
			t.Fatalf("Ready network drift %d mutated Sandbox", index)
		}
	}

	if err := sandbox.Transition(SandboxStopping); err != nil {
		t.Fatalf("Transition(Stopping) error = %v", err)
	}
	if err := sandbox.Transition(SandboxStopped); err != nil {
		t.Fatalf("Transition(Stopped) error = %v", err)
	}
	stoppedDrift := status.Clone()
	stoppedDrift.Attachments[0].Gateway = "192.0.2.254"
	if err := sandbox.SetNetworkStatus(stoppedDrift); !IsCode(err, CodeFailedPrecondition) {
		t.Fatalf("SetNetworkStatus(Stopped drift) error = %v, want failed_precondition", err)
	}
}

// TestLegacyNetworkModesAllowBoundedReadyStatus verifies none's historical zero projection and explicit none/loopback projections remain valid.
func TestLegacyNetworkModesAllowBoundedReadyStatus(t *testing.T) {
	legacy, err := NewSandbox("sandbox-legacy-none", SandboxSpec{})
	if err != nil {
		t.Fatalf("NewSandbox(legacy none) error = %v", err)
	}
	if err := legacy.Transition(SandboxReady); err != nil {
		t.Fatalf("Transition(legacy none Ready) error = %v", err)
	}
	for _, mode := range []string{NetworkModeNone, NetworkModeLoopback} {
		sandbox, err := NewSandbox(SandboxID("sandbox-explicit-"+mode), SandboxSpec{Network: NetworkIntent{Mode: mode}})
		if err != nil {
			t.Fatalf("NewSandbox(%s) error = %v", mode, err)
		}
		if err := sandbox.SetNetworkStatus(NetworkStatus{Mode: mode, Ready: true}); err != nil {
			t.Fatalf("SetNetworkStatus(%s) error = %v", mode, err)
		}
		if err := sandbox.Transition(SandboxReady); err != nil {
			t.Fatalf("Transition(%s Ready) error = %v", mode, err)
		}
	}
}

// TestNetworkStatusJSONOmitsHostTopology verifies the persisted domain projection carries no host bridge, CIDR, path, or interface fields.
func TestNetworkStatusJSONOmitsHostTopology(t *testing.T) {
	status := NetworkStatus{
		Mode: NetworkModeBridge, Ready: true,
		Attachments: []NetworkAttachmentStatus{{
			NetworkID: "frontend", Address: "192.0.2.10", Gateway: "192.0.2.1", Ready: true,
		}},
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("json.Marshal(NetworkStatus) error = %v", err)
	}
	projection := string(encoded)
	for _, forbidden := range []string{"host_bridge", "cidr", "interface", `"path"`} {
		if strings.Contains(projection, forbidden) {
			t.Fatalf("NetworkStatus JSON leaked %q: %s", forbidden, projection)
		}
	}
}

// validDomainBridgeIntent constructs one canonical bridge request shared by status-invariant tests.
func validDomainBridgeIntent() NetworkIntent {
	return NetworkIntent{
		Mode: NetworkModeBridge, Attachments: []string{"frontend"}, RequestedAddress: "192.0.2.10",
		ControlPortMappings: []PortMapping{
			{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080},
		},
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
