package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	networkpkg "mydocker/internal/network"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

const validNetworkConfigJSON = `{"schema_version":1,"networks":[{"network_id":"local","ipv4_cidr":"10.88.0.0/24","gateway":"10.88.0.1","reserved_addresses":["10.88.0.2"],"bridge_name":"mydocker0","bridge_owner_alias":"mydocker:local","firewall_table":"mydocker_local","control_publish_addresses":["127.0.0.1"],"control_publish_ports":[{"protocol":"tcp","port":18080}],"preview_publish_addresses":["192.0.2.10"],"preview_publish_ports":[{"protocol":"tcp","port":18081}],"allow_wildcard_preview":true,"allowed_egress":[{"ipv4_address":"1.1.1.1","protocol":"tcp","port":443}]}]}`

// writeNetworkConfigFixture publishes one test-owned catalog with an explicit
// final mode so security cases are independent of the process umask.
func writeNetworkConfigFixture(t *testing.T, path, payload string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create network-config parent: %v", err)
	}
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		t.Fatalf("write network-config: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod network-config: %v", err)
	}
}

// TestParseDaemonConfigLoadsOptionalStrictNetworkCatalog verifies omission
// preserves M3 startup while an explicit v1 document becomes immutable input.
func TestParseDaemonConfigLoadsOptionalStrictNetworkCatalog(t *testing.T) {
	root := t.TempDir()
	withoutNetwork, err := parseDaemonConfig(validDaemonArguments(root))
	if err != nil {
		t.Fatalf("parse config without network catalog: %v", err)
	}
	if withoutNetwork.networkConfigPath != "" || len(withoutNetwork.networkConfigs) != 0 {
		t.Fatalf("omitted network configuration = %#v", withoutNetwork.networkConfigs)
	}
	if _, err := parseDaemonConfig(append(validDaemonArguments(root), "--network-config", "relative.json")); err == nil {
		t.Fatal("relative network-config path was accepted")
	}

	configPath := filepath.Join(root, "configuration", "networks.json")
	writeNetworkConfigFixture(t, configPath, validNetworkConfigJSON, 0o640)
	configured, err := parseDaemonConfig(append(validDaemonArguments(root), "--network-config", configPath))
	if err != nil {
		t.Fatalf("parse config with network catalog: %v", err)
	}
	if configured.networkConfigPath != configPath || len(configured.networkConfigs) != 1 {
		t.Fatalf("loaded network configuration = %#v", configured.networkConfigs)
	}
	network := configured.networkConfigs[0]
	if network.NetworkID != "local" || network.IPv4CIDR != "10.88.0.0/24" || network.Gateway != "10.88.0.1" || network.BridgeName != "mydocker0" || network.BridgeOwnerAlias != "mydocker:local" || network.FirewallTable != "mydocker_local" ||
		!reflect.DeepEqual(network.ReservedAddresses, []string{"10.88.0.2"}) || !reflect.DeepEqual(network.ControlPublishAddresses, []string{"127.0.0.1"}) ||
		!reflect.DeepEqual(network.ControlPublishPorts, []networkpkg.PublishPort{{Protocol: "tcp", Port: 18080}}) ||
		!reflect.DeepEqual(network.PreviewPublishAddresses, []string{"192.0.2.10"}) ||
		!reflect.DeepEqual(network.PreviewPublishPorts, []networkpkg.PublishPort{{Protocol: "tcp", Port: 18081}}) || !network.AllowWildcardPreview ||
		!reflect.DeepEqual(network.AllowedEgress, []domain.EgressEndpoint{{IPv4Address: "1.1.1.1", Protocol: "tcp", Port: 443}}) {
		t.Fatalf("loaded network = %#v", network)
	}
}

// TestLoadNetworkConfigsRejectsAmbiguousOrInvalidDocuments verifies schema,
// strict-JSON, whole-catalog, and single-document checks all fail closed.
func TestLoadNetworkConfigsRejectsAmbiguousOrInvalidDocuments(t *testing.T) {
	tests := []struct {
		name    string
		payload string
	}{
		{name: "missing schema", payload: `{"networks":[{"network_id":"local","ipv4_cidr":"10.88.0.0/24","gateway":"10.88.0.1","bridge_name":"mydocker0","firewall_table":"mydocker_local"}]}`},
		{name: "future schema", payload: `{"schema_version":2,"networks":[{"network_id":"local","ipv4_cidr":"10.88.0.0/24","gateway":"10.88.0.1","bridge_name":"mydocker0","firewall_table":"mydocker_local"}]}`},
		{name: "missing networks", payload: `{"schema_version":1}`},
		{name: "null networks", payload: `{"schema_version":1,"networks":null}`},
		{name: "empty networks", payload: `{"schema_version":1,"networks":[]}`},
		{name: "unknown document field", payload: `{"schema_version":1,"networks":[],"extra":true}`},
		{name: "case aliased document field", payload: `{"Schema_Version":1,"networks":[]}`},
		{name: "unknown network field", payload: `{"schema_version":1,"networks":[{"network_id":"local","ipv4_cidr":"10.88.0.0/24","gateway":"10.88.0.1","bridge_name":"mydocker0","firewall_table":"mydocker_local","extra":true}]}`},
		{name: "duplicate document field", payload: `{"schema_version":1,"schema_version":1,"networks":[]}`},
		{name: "duplicate network field", payload: `{"schema_version":1,"networks":[{"network_id":"local","network_id":"other","ipv4_cidr":"10.88.0.0/24","gateway":"10.88.0.1","bridge_name":"mydocker0","firewall_table":"mydocker_local"}]}`},
		{name: "second value", payload: validNetworkConfigJSON + ` {}`},
		{name: "invalid UTF-8", payload: string([]byte{0xff})},
		{name: "duplicate catalog identity", payload: `{"schema_version":1,"networks":[{"network_id":"local","ipv4_cidr":"10.88.0.0/24","gateway":"10.88.0.1","bridge_name":"mydocker0","firewall_table":"mydocker_local"},{"network_id":"local","ipv4_cidr":"10.89.0.0/24","gateway":"10.89.0.1","bridge_name":"mydocker1","firewall_table":"mydocker_other"}]}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "networks.json")
			writeNetworkConfigFixture(t, path, test.payload, 0o600)
			if _, err := loadNetworkConfigs(path); err == nil {
				t.Fatal("invalid network-config was accepted")
			}
		})
	}
}

// TestLoadNetworkConfigsRejectsUnsafeFileIdentity verifies the loader never
// follows final or ancestor symlinks and requires an owner-controlled file.
func TestLoadNetworkConfigsRejectsUnsafeFileIdentity(t *testing.T) {
	t.Run("group writable", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "networks.json")
		writeNetworkConfigFixture(t, path, validNetworkConfigJSON, 0o660)
		if _, err := loadNetworkConfigs(path); err == nil {
			t.Fatal("group-writable network-config was accepted")
		}
	})

	t.Run("special mode bit", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "networks.json")
		writeNetworkConfigFixture(t, path, validNetworkConfigJSON, 0o600|os.ModeSetuid)
		if _, err := loadNetworkConfigs(path); err == nil {
			t.Fatal("setuid network-config was accepted")
		}
	})

	t.Run("wrong owner", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "networks.json")
		writeNetworkConfigFixture(t, path, validNetworkConfigJSON, 0o600)
		wrongUID := uint32(os.Geteuid()) ^ 1
		if _, err := loadNetworkConfigsForOwner(path, wrongUID); err == nil {
			t.Fatal("foreign-owned network-config was accepted")
		}
	})

	t.Run("final symlink", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target.json")
		link := filepath.Join(root, "networks.json")
		writeNetworkConfigFixture(t, target, validNetworkConfigJSON, 0o600)
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("create final symlink: %v", err)
		}
		if _, err := loadNetworkConfigs(link); err == nil {
			t.Fatal("final network-config symlink was followed")
		}
	})

	t.Run("ancestor symlink", func(t *testing.T) {
		root := t.TempDir()
		realParent := filepath.Join(root, "real")
		target := filepath.Join(realParent, "networks.json")
		writeNetworkConfigFixture(t, target, validNetworkConfigJSON, 0o600)
		linkParent := filepath.Join(root, "linked")
		if err := os.Symlink(realParent, linkParent); err != nil {
			t.Fatalf("create ancestor symlink: %v", err)
		}
		if _, err := loadNetworkConfigs(filepath.Join(linkParent, "networks.json")); err == nil {
			t.Fatal("ancestor network-config symlink was followed")
		}
	})
}

// TestLoadNetworkConfigsRejectsOversizedInput verifies sparse or ordinary
// files cannot force an unbounded startup allocation or partial decode.
func TestLoadNetworkConfigsRejectsOversizedInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "networks.json")
	writeNetworkConfigFixture(t, path, validNetworkConfigJSON, 0o600)
	if err := os.Truncate(path, maxNetworkConfigBytes+1); err != nil {
		t.Fatalf("grow network-config: %v", err)
	}
	if _, err := loadNetworkConfigs(path); err == nil {
		t.Fatal("oversized network-config was accepted")
	}
}

// TestLoadNetworkConfigsRejectsExcessCatalogEntries verifies the schema has a
// deterministic cardinality bound below the broader byte-size ceiling.
func TestLoadNetworkConfigsRejectsExcessCatalogEntries(t *testing.T) {
	entry := `{"network_id":"local","ipv4_cidr":"10.88.0.0/24","gateway":"10.88.0.1","bridge_name":"mydocker0","bridge_owner_alias":"mydocker:local","firewall_table":"mydocker_local"}`
	payload := `{"schema_version":1,"networks":[` + strings.TrimSuffix(strings.Repeat(entry+",", maxNetworkConfigurations+1), ",") + `]}`
	path := filepath.Join(t.TempDir(), "networks.json")
	writeNetworkConfigFixture(t, path, payload, 0o600)
	if _, err := loadNetworkConfigs(path); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("excess network catalog error = %v", err)
	}
}

// fakeNetworkCleaner records the exact receipt-bound request dispatched by a
// production rollback route without performing any host operation.
type fakeNetworkCleaner struct {
	requests []provider.OwnedReceiptRequest
}

// RemoveNetworkResource records one request and returns verified absence so a
// test can exercise the same callback contract used by RollbackRegistry.
func (cleaner *fakeNetworkCleaner) RemoveNetworkResource(_ context.Context, request provider.OwnedReceiptRequest) (provider.CleanupObservation, error) {
	cleaner.requests = append(cleaner.requests, request)
	return provider.CleanupObservation{
		Disposition: provider.CleanupRemoved,
		After:       provider.ResourceObservation{Presence: provider.PresenceAbsent, Verified: true},
	}, nil
}

// TestProductionNetworkRollbackRegistrationsCoverEveryInverse verifies all
// five persisted routes delegate the unchanged owner and receipt exactly once.
func TestProductionNetworkRollbackRegistrationsCoverEveryInverse(t *testing.T) {
	cleaner := &fakeNetworkCleaner{}
	registrations := productionNetworkRollbackRegistrations(cleaner)
	wantActions := []ownership.Action{
		ownership.ActionReleaseNetworkAllocation,
		ownership.ActionDeleteNetworkLink,
		ownership.ActionDetachBridge,
		ownership.ActionRemoveNetworkConfiguration,
		ownership.ActionRemoveFirewallRules,
	}
	wantKinds := []ownership.Kind{
		ownership.KindNetworkAllocation,
		ownership.KindNetworkLink,
		ownership.KindBridgeAttachment,
		ownership.KindNetworkConfiguration,
		ownership.KindFirewallRules,
	}
	if len(registrations) != len(wantActions) {
		t.Fatalf("network rollback registrations = %d, want %d", len(registrations), len(wantActions))
	}
	owner, err := ownership.NewOwnerKey("operation-network", operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-network"}, domain.Generation(1))
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	for index, registration := range registrations {
		if registration.Provider != ownership.ProviderNetwork || registration.Action != wantActions[index] || registration.Handler == nil {
			t.Fatalf("registration %d = %#v", index, registration)
		}
		receipt := ownership.Receipt{
			SchemaVersion:  ownership.SchemaVersion,
			Provider:       ownership.ProviderNetwork,
			Kind:           wantKinds[index],
			LocalID:        "network-resource-" + string(wantKinds[index]),
			Owner:          owner,
			EvidenceSHA256: strings.Repeat("a", 64),
		}
		if err := receipt.Validate(); err != nil {
			t.Fatalf("validate receipt %d: %v", index, err)
		}
		observation, err := registration.Handler(context.Background(), owner, receipt)
		if err != nil || observation.Validate() != nil {
			t.Fatalf("handler %d observation/error = %#v/%v", index, observation, err)
		}
		wantRequest := provider.OwnedReceiptRequest{Owner: owner, Receipt: receipt}
		if !reflect.DeepEqual(cleaner.requests[index], wantRequest) {
			t.Fatalf("handler request %d = %#v, want %#v", index, cleaner.requests[index], wantRequest)
		}
	}
	if got := productionNetworkRollbackRegistrations(nil); got != nil {
		t.Fatalf("nil network provider registrations = %#v", got)
	}
}

// fakeNetworkInspector exposes only the read-only network preflight boundary.
type fakeNetworkInspector struct {
	called       bool
	requirements provider.NetworkRequirements
	capabilities provider.NetworkCapabilities
	err          error
}

// InspectNetworkCapabilities records the exact bridge requirements and
// returns the deterministic observation configured by the test.
func (inspector *fakeNetworkInspector) InspectNetworkCapabilities(_ context.Context, requirements provider.NetworkRequirements) (provider.NetworkCapabilities, error) {
	inspector.called = true
	inspector.requirements = requirements
	return inspector.capabilities, inspector.err
}

// TestPreflightHostChecksConfiguredNetworkAfterM2 verifies bridge capability
// discovery is additive and omitted network configuration preserves M3.
func TestPreflightHostChecksConfiguredNetworkAfterM2(t *testing.T) {
	requirements := provider.M2Requirements()
	isolationInspector := &fakeIsolationInspector{capabilities: provider.IsolationCapabilities{
		Rootful: requirements.Isolation.Rootful, PIDFD: requirements.Isolation.PIDFD,
		PivotRoot: requirements.Isolation.PivotRoot, StartGate: requirements.Isolation.StartGate,
		Streams: requirements.Isolation.Streams, Namespaces: requirements.Isolation.Namespaces,
	}}
	cgroupInspector := &fakeCgroupInspector{capabilities: provider.CgroupCapabilities{
		UnifiedV2: requirements.Cgroup.UnifiedV2, Delegated: requirements.Cgroup.Delegated,
		Controllers: requirements.Cgroup.Controllers,
	}}
	if err := preflightHost(context.Background(), cgroupInspector, isolationInspector, nil); err != nil {
		t.Fatalf("M3-only preflight: %v", err)
	}
	networkRequirements := provider.M4CNetworkRequirements()
	networkInspector := &fakeNetworkInspector{capabilities: provider.NetworkCapabilities{
		Rootful: networkRequirements.Rootful, IPv4: networkRequirements.IPv4, Veth: networkRequirements.Veth,
		Bridge: networkRequirements.Bridge, NFTables: networkRequirements.NFTables,
	}}
	if err := preflightHost(context.Background(), cgroupInspector, isolationInspector, networkInspector); err != nil {
		t.Fatalf("M4C preflight: %v", err)
	}
	if !networkInspector.called || networkInspector.requirements != networkRequirements {
		t.Fatalf("network preflight called/requirements = %v/%#v", networkInspector.called, networkInspector.requirements)
	}
}

// TestPreflightHostRejectsMissingNetworkCapability verifies a configured
// bridge catalog cannot reach recovery when the host lacks nftables support.
func TestPreflightHostRejectsMissingNetworkCapability(t *testing.T) {
	requirements := provider.M2Requirements()
	isolationInspector := &fakeIsolationInspector{capabilities: provider.IsolationCapabilities{
		Rootful: true, PIDFD: true, PivotRoot: true, StartGate: true, Streams: true,
		Namespaces: requirements.Isolation.Namespaces,
	}}
	cgroupInspector := &fakeCgroupInspector{capabilities: provider.CgroupCapabilities{
		UnifiedV2: true, Delegated: true, Controllers: requirements.Cgroup.Controllers,
	}}
	networkInspector := &fakeNetworkInspector{capabilities: provider.NetworkCapabilities{
		Rootful: true, IPv4: true, Veth: true, Bridge: true, NFTables: false,
	}}
	err := preflightHost(context.Background(), cgroupInspector, isolationInspector, networkInspector)
	if err == nil || !strings.Contains(err.Error(), "nftables") {
		t.Fatalf("missing nftables error = %v", err)
	}
	if !networkInspector.called {
		t.Fatal("configured network preflight was skipped")
	}

	injected := errors.New("injected network inspection failure")
	networkInspector = &fakeNetworkInspector{err: injected}
	err = preflightHost(context.Background(), cgroupInspector, isolationInspector, networkInspector)
	if !errors.Is(err, injected) {
		t.Fatalf("network inspection error = %v, want injected failure", err)
	}
}
