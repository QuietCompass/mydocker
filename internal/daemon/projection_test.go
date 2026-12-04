package daemon

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
)

// TestSandboxSpecToDomainDeepCopiesM4CNetwork verifies caller mutations cannot
// alter captured bridge attachments, publication roles, or egress policy after conversion.
func TestSandboxSpecToDomainDeepCopiesM4CNetwork(t *testing.T) {
	spec := v1.SandboxSpec{
		Network: v1.NetworkIntent{
			Mode: v1.NetworkModeBridge, Attachments: []string{"managed-net-a"}, RequestedAddress: "10.44.0.19",
			ControlPortMappings: []v1.PortMapping{{
				Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080,
			}},
			PreviewPortMappings: []v1.PortMapping{{Protocol: "tcp", HostPort: 18081, ContainerPort: 8081}},
			EgressAllowlist:     []v1.EgressEndpoint{{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53}},
		},
	}
	converted := sandboxSpecToDomain(spec)
	spec.Network.Attachments[0] = "mutated-network"
	spec.Network.ControlPortMappings[0].HostPort = 19090
	spec.Network.PreviewPortMappings[0].HostPort = 19091
	spec.Network.EgressAllowlist[0].Port = 19092
	if converted.Network.Attachments[0] != "managed-net-a" || converted.Network.ControlPortMappings[0].HostPort != 18080 ||
		converted.Network.PreviewPortMappings[0].HostPort != 18081 || converted.Network.EgressAllowlist[0].Port != 53 {
		t.Fatalf("converted bridge intent aliases caller memory: %#v", converted.Network)
	}
}

// TestProjectSandboxReturnsReadyBridgeStatus verifies the public projection
// retains only immutable intent and bounded address/gateway/port readiness.
func TestProjectSandboxReturnsReadyBridgeStatus(t *testing.T) {
	sandbox := readyBridgeSandbox()
	projected, err := projectSandbox(sandbox)
	if err != nil {
		t.Fatalf("projectSandbox() error = %v", err)
	}
	if projected.Spec.Network.Mode != v1.NetworkModeBridge || projected.Spec.Network.RequestedAddress != "10.44.0.19" ||
		len(projected.Spec.Network.Attachments) != 1 || projected.Spec.Network.Attachments[0] != "managed-net-a" ||
		len(projected.Status.Network.Attachments) != 1 {
		t.Fatalf("projected bridge Sandbox = %#v", projected)
	}
	attachment := projected.Status.Network.Attachments[0]
	if !projected.Status.Network.Ready || !attachment.Ready || attachment.NetworkID != "managed-net-a" ||
		attachment.Address != "10.44.0.19" || attachment.Gateway != "10.44.0.1" ||
		len(attachment.ControlPortMappings) != 1 || attachment.ControlPortMappings[0].HostPort != 18080 ||
		len(attachment.PreviewPortMappings) != 1 || attachment.PreviewPortMappings[0].HostPort != 18081 ||
		len(attachment.EgressAllowlist) != 1 || attachment.EgressAllowlist[0].Port != 53 {
		t.Fatalf("projected bridge status = %#v", projected.Status.Network)
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		t.Fatalf("json.Marshal(projected) error = %v", err)
	}
	for _, privateField := range []string{"bridge_name", "cidr", "host_interface", "namespace_path"} {
		if strings.Contains(string(encoded), privateField) {
			t.Fatalf("public projection contains private host field %q: %s", privateField, encoded)
		}
	}

	projected.Spec.Network.Attachments[0] = "mutated-public-network"
	projected.Spec.Network.ControlPortMappings[0].HostPort = 19090
	projected.Spec.Network.PreviewPortMappings[0].HostPort = 19091
	projected.Spec.Network.EgressAllowlist[0].Port = 19092
	projected.Status.Network.Attachments[0].ControlPortMappings[0].HostPort = 19093
	projected.Status.Network.Attachments[0].PreviewPortMappings[0].HostPort = 19094
	projected.Status.Network.Attachments[0].EgressAllowlist[0].Port = 19095
	if sandbox.Spec.Network.Attachments[0] != "managed-net-a" || sandbox.Spec.Network.ControlPortMappings[0].HostPort != 18080 ||
		sandbox.Spec.Network.PreviewPortMappings[0].HostPort != 18081 || sandbox.Spec.Network.EgressAllowlist[0].Port != 53 ||
		sandbox.Status.Network.Attachments[0].ControlPortMappings[0].HostPort != 18080 ||
		sandbox.Status.Network.Attachments[0].PreviewPortMappings[0].HostPort != 18081 ||
		sandbox.Status.Network.Attachments[0].EgressAllowlist[0].Port != 53 {
		t.Fatal("public bridge projection aliases persisted domain slices")
	}
}

// TestProjectSandboxRejectsInconsistentBridgeStatus verifies corrupt persisted
// readiness, identity, and immutable mapping facts fail closed at the adapter.
func TestProjectSandboxRejectsInconsistentBridgeStatus(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.Sandbox)
	}{
		{name: "missing status", mutate: func(sandbox *domain.Sandbox) { sandbox.Status.Network = domain.NetworkStatus{} }},
		{name: "wrong network", mutate: func(sandbox *domain.Sandbox) { sandbox.Status.Network.Attachments[0].NetworkID = "managed-net-other" }},
		{name: "wrong requested address", mutate: func(sandbox *domain.Sandbox) { sandbox.Status.Network.Attachments[0].Address = "10.44.0.20" }},
		{name: "control mapping drift", mutate: func(sandbox *domain.Sandbox) {
			sandbox.Status.Network.Attachments[0].ControlPortMappings[0].HostPort = 19090
		}},
		{name: "preview mapping drift", mutate: func(sandbox *domain.Sandbox) {
			sandbox.Status.Network.Attachments[0].PreviewPortMappings[0].HostPort = 19091
		}},
		{name: "egress drift", mutate: func(sandbox *domain.Sandbox) { sandbox.Status.Network.Attachments[0].EgressAllowlist[0].Port = 54 }},
		{name: "not ready", mutate: func(sandbox *domain.Sandbox) {
			sandbox.Status.Network.Ready = false
			sandbox.Status.Network.Attachments[0].Ready = false
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sandbox := readyBridgeSandbox()
			test.mutate(&sandbox)
			if projected, err := projectSandbox(sandbox); err == nil {
				t.Fatalf("projectSandbox() = %#v, nil; want inconsistent persisted status rejection", projected)
			}
		})
	}
}

// readyBridgeSandbox returns a valid aggregate whose host-independent network
// result can be mutated by focused projection tests.
func readyBridgeSandbox() domain.Sandbox {
	control := []domain.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080}}
	preview := []domain.PortMapping{{Protocol: "tcp", HostPort: 18081, ContainerPort: 8081}}
	egress := []domain.EgressEndpoint{{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53}}
	return domain.Sandbox{
		SchemaVersion: domain.SchemaVersion,
		ID:            "sandbox-bridge-projection",
		Spec: domain.SandboxSpec{Network: domain.NetworkIntent{
			Mode: domain.NetworkModeBridge, Attachments: []string{"managed-net-a"},
			RequestedAddress:    "10.44.0.19",
			ControlPortMappings: append([]domain.PortMapping(nil), control...),
			PreviewPortMappings: append([]domain.PortMapping(nil), preview...),
			EgressAllowlist:     append([]domain.EgressEndpoint(nil), egress...),
		}},
		Status: domain.SandboxStatus{
			Phase: domain.SandboxReady, Generation: domain.InitialGeneration, ObservedGeneration: domain.InitialGeneration,
			Network: domain.NetworkStatus{
				Mode: domain.NetworkModeBridge, Ready: true,
				Attachments: []domain.NetworkAttachmentStatus{{
					NetworkID: "managed-net-a", Address: "10.44.0.19", Gateway: "10.44.0.1",
					ControlPortMappings: append([]domain.PortMapping(nil), control...),
					PreviewPortMappings: append([]domain.PortMapping(nil), preview...),
					EgressAllowlist:     append([]domain.EgressEndpoint(nil), egress...), Ready: true,
				}},
			},
		},
	}
}

// TestProjectEventPreservesOptionalDuration verifies daemon projection neither invents zero for missing evidence nor drops a measured zero sample.
func TestProjectEventPreservesOptionalDuration(t *testing.T) {
	event := operation.Event{
		SchemaVersion: operation.EventSchemaVersion,
		Sequence:      1,
		OperationID:   "operation-duration-projection",
		Type:          operation.TypeCreate,
		Target:        operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-duration-projection"},
		Resources:     []operation.Target{{Kind: operation.TargetSandbox, ID: "sandbox-duration-projection"}},
		Stage:         operation.StagePersistIntent,
		Result:        operation.ResultPending,
		Reason:        operation.ReasonNone,
		OccurredAt:    time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC),
		Details:       []byte(`{"phase":"creating"}`),
	}
	projected, err := projectEvent(event)
	if err != nil {
		t.Fatalf("projectEvent(missing) error = %v", err)
	}
	if projected.DurationNanoseconds != nil {
		t.Fatalf("projected missing duration = %d, want nil", *projected.DurationNanoseconds)
	}
	zero := operation.Duration(0)
	event.Duration = &zero
	projected, err = projectEvent(event)
	if err != nil {
		t.Fatalf("projectEvent(zero) error = %v", err)
	}
	if projected.DurationNanoseconds == nil || *projected.DurationNanoseconds != 0 {
		t.Fatalf("projected measured zero duration = %#v, want explicit zero", projected.DurationNanoseconds)
	}
}
