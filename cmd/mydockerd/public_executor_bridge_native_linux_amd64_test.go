//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	networkpkg "mydocker/internal/network"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
)

const (
	publicBridgeConfigPath = "/mrt/m5e-network.json"
	publicBridgeListener   = "0.0.0.0:8765"
	publicBridgeEndpoint   = "198.18.64.1:28080"
)

// TestNativePublicExecutorBridgeControl verifies the reference application's
// authenticated discovery through one guest-local M4C TCP control mapping.
func TestNativePublicExecutorBridgeControl(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "bridge-control" {
		t.Skip("dedicated public bridge guest disabled")
	}
	runNativePublicExecutor(t, nil, "bridge-control")
}

// publicBridgeIntent selects one control mapping with no preview or egress endpoints.
func publicBridgeIntent() v1.NetworkIntent {
	return v1.NetworkIntent{Mode: v1.NetworkModeBridge, Attachments: []string{string(rootfulM4CNetworkID)},
		ControlPortMappings: []v1.PortMapping{{Protocol: "tcp", HostAddress: rootfulM4CGateway, HostPort: rootfulM4CControlHostPort, ContainerPort: 8765}}}
}

type publicBridgeControl struct {
	config      networkpkg.Config
	bridgeIndex int
	bridgeMAC   string
	store       *state.FileStore
	network     interface {
		InspectNetworkResource(context.Context, provider.OwnedReceiptRequest) (provider.ResourceObservation, error)
	}
	originals []ownership.Receipt
}

// preparePublicBridgeControl requires the exact operator bridge and clean
// host inventory before creating a daemon or sending any network request.
func preparePublicBridgeControl(t *testing.T) *publicBridgeControl {
	t.Helper()
	config := networkpkg.Config{NetworkID: rootfulM4CNetworkID, IPv4CIDR: rootfulM4CPrefix, Gateway: rootfulM4CGateway,
		BridgeName: rootfulM4CBridgeName, BridgeOwnerAlias: rootfulM4CBridgeAlias, FirewallTable: rootfulM4CFirewallPrefix,
		ControlPublishAddresses: []string{rootfulM4CGateway}, ControlPublishPorts: []networkpkg.PublishPort{{Protocol: "tcp", Port: rootfulM4CControlHostPort}}}
	parsed, err := loadNetworkConfigs(publicBridgeConfigPath)
	if err != nil || !reflect.DeepEqual(parsed, []networkpkg.Config{config}) {
		t.Fatal("private bridge catalog differs from the single control policy", err)
	}
	if err := inspectRootfulM4CNetworkPreflight(config); err != nil {
		t.Fatal(err)
	}
	assertNoRootfulM4COwnedHostObjects(t, config)
	link, err := netlink.LinkByName(config.BridgeName)
	if err != nil {
		t.Fatal(err)
	}
	a := link.Attrs()
	if a.Index <= 0 || len(a.HardwareAddr) != 6 || a.MasterIndex != 0 {
		t.Fatal("invalid original operator bridge")
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/bridge-preflight.json", map[string]any{"config": config, "ifindex": a.Index, "mac": a.HardwareAddr.String()})
	return &publicBridgeControl{config: config, bridgeIndex: a.Index, bridgeMAC: a.HardwareAddr.String()}
}

// openRuntime remembers the production provider's observation method and the
// locked store for evidence. Daemon construction and requests use normal wiring.
func (b *publicBridgeControl) openRuntime(ctx context.Context, config daemonConfig) (daemonRuntime, error) {
	r, err := openProductionRuntime(ctx, config)
	if err != nil {
		return nil, err
	}
	prod := r.(*productionRuntime)
	net, ok := prod.network.(provider.NetworkProvider)
	if !ok {
		return nil, errors.Join(errors.New("production bridge provider missing"), r.Close())
	}
	b.store, b.network = prod.store, net
	return r, nil
}

// discover validates the original allocation and all five live, owner-bound
// network resources before any authenticated HTTP is sent. The private
// controller's firewall inspection re-reads the complete typed nftables rules.
func (b *publicBridgeControl) discover(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, sandbox v1.Sandbox, records []state.SandboxRecord, token string) {
	t.Helper()
	if sandbox.ID != "smoke-sandbox" {
		t.Fatal("unexpected bridge discovery scope")
	}
	b.observeOriginals(t, ctx, sandbox, records, "bridge-live")
	raw := readPublicReadinessFrame(t, ctx, h.Client(), "smoke-container", "smoke-attempt")
	var ready publicExecutorReady
	if err := strictjson.Decode(raw, &ready); err != nil {
		t.Fatal(err)
	}
	if err := validateBridgeReady(ready); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/application-ready.json", raw)
	transport := &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, MaxResponseHeaderBytes: 8192}
	httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+publicBridgeEndpoint+"/v1/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := httpClient.Do(req)
	if err != nil {
		t.Fatal("fixed private control discovery", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, publicApplicationResponseLimit+1))
	if err := errors.Join(readErr, response.Body.Close()); err != nil || response.StatusCode != http.StatusOK || len(body) > publicApplicationResponseLimit {
		t.Fatal("bounded authenticated response", response.StatusCode, err)
	}
	var info publicExecutorInfo
	if json.Unmarshal(body, &info) != nil || checkExecutorDiscovery(ready, info, 1) != nil {
		t.Fatal("private control target differs from the published Executor")
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/bridge-discovery.json", body)
}

// observeOriginals binds the Sandbox, reserved control port, complete live nft rules
// and original veth to the same five production provider receipts before teardown.
func (b *publicBridgeControl) observeOriginals(t *testing.T, ctx context.Context, sandbox v1.Sandbox, records []state.SandboxRecord, label string) {
	t.Helper()
	attachment := assertRootfulM4CSandboxStatus(t, sandbox, publicBridgeIntent())
	if len(records) != 1 || string(records[0].Sandbox.ID) != sandbox.ID || len(records[0].HostResources) != 11 {
		t.Fatal("original bridge Sandbox inventory differs")
	}
	var allocation state.NetworkAllocationRecord
	err := b.store.View(ctx, func(reader state.Reader) error {
		var err error
		allocation, err = reader.GetNetworkAllocation(string(b.config.NetworkID), domain.SandboxID(sandbox.ID))
		return err
	})
	if err != nil || allocation.Validate() != nil || allocation.Address != attachment.Address || allocation.Owner != records[0].HostResources[0].Owner ||
		len(allocation.ControlPortMappings) != 1 || allocation.ControlPortMappings[0].Protocol != "tcp" || allocation.ControlPortMappings[0].HostAddress != rootfulM4CGateway ||
		allocation.ControlPortMappings[0].HostPort != rootfulM4CControlHostPort || allocation.ControlPortMappings[0].ContainerPort != 8765 ||
		len(allocation.PreviewPortMappings) != 0 || len(allocation.EgressAllowlist) != 0 {
		t.Fatal("original private allocation differs", err)
	}
	b.originals = records[0].HostResources
	facts := make(map[ownership.Kind]provider.ResourceObservation)
	for _, r := range b.originals {
		if r.Provider != ownership.ProviderNetwork {
			continue
		}
		o, err := b.network.InspectNetworkResource(ctx, provider.OwnedReceiptRequest{Owner: r.Owner, Receipt: r})
		if !r.Adopted || r.Owner != allocation.Owner || err != nil || o.Validate() != nil || o.Presence != provider.PresencePresent || o.EvidenceSHA256 != r.EvidenceSHA256 {
			t.Fatal("live original network resource", r.Kind, o, err)
		}
		facts[r.Kind] = o
	}
	for _, kind := range []ownership.Kind{ownership.KindNetworkAllocation, ownership.KindNetworkLink, ownership.KindBridgeAttachment, ownership.KindNetworkConfiguration, ownership.KindFirewallRules} {
		if _, ok := facts[kind]; !ok {
			t.Fatal("missing original network effect", kind)
		}
	}
	assertRootfulM4CHostTopology(t, b.config, allocation.Address)
	live, err := inspectRootfulM4CHostInventory(b.config)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+".json", map[string]any{"allocation": allocation, "attachment": attachment, "originals": facts, "inventory": live})
}

// validateBridgeReady checks the fixed in-namespace listener and 24-byte
// application incarnation; only the operator-owned mapping is ever dialled.
func validateBridgeReady(r publicExecutorReady) error {
	raw, err := hex.DecodeString(r.Owner.Incarnation)
	if r.Address != publicBridgeListener || r.Owner.Sandbox != "smoke-sandbox" || r.Owner.Attempt != "smoke-attempt" || err != nil || len(raw) != 24 || hex.EncodeToString(raw) != r.Owner.Incarnation {
		return errors.New("public bridge readiness differs from the admitted workload")
	}
	return nil
}

// verifyRetired joins all eleven original Sandbox releases to their Delete,
// checks the allocation and exact host link/table inventory disappeared, and
// confirms that the operator-owned bridge kept its identity.
func (b *publicBridgeControl) verifyRetired(t *testing.T, ctx context.Context, h *rootfulDaemonHarness) {
	t.Helper()
	b.observeRetirement(t, ctx, h, "smoke-sandbox", "op-smoke-delete-sandbox", "bridge-retired", "bridge-revoked")
}

// observeRetirement verifies the exact Delete releases and empty allocation,
// link and rule inventories before a subsequent Sandbox can reserve the same port.
func (b *publicBridgeControl) observeRetirement(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, sandbox, operationID, storeLabel, networkLabel string) {
	t.Helper()
	record := captureRootfulM5WorkspaceState(t, h, executorEvidence, storeLabel)
	if len(record.Sandboxes) != 0 || len(record.Pairs) != 0 {
		t.Fatal("deleted objects still published")
	}
	err := b.store.View(ctx, func(r state.Reader) error {
		if _, err := r.GetNetworkAllocation(string(b.config.NetworkID), domain.SandboxID(sandbox)); !errors.Is(err, state.ErrNotFound) {
			return errors.New("original address/port allocation remains")
		}
		last, err := r.GetOperation(operation.OperationID(operationID))
		if err != nil || last.Operation.State != operation.StateSucceeded || len(last.Releases) != len(b.originals) {
			return errors.New("incomplete Sandbox Delete")
		}
		seen := map[ownership.Kind]ownership.Receipt{}
		for _, rel := range last.Releases {
			if rel.Validate() != nil || rel.CleanupOperationID != last.Operation.ID {
				return errors.New("wrong release proof")
			}
			seen[rel.Resource.Kind] = rel.Resource
		}
		for _, orig := range b.originals {
			if !reflect.DeepEqual(orig, seen[orig.Kind]) {
				return errors.New("unreleased original Sandbox receipt")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoRootfulM4COwnedHostObjects(t, b.config)
	if err := inspectRootfulM4CNetworkPreflight(b.config); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName(b.config.BridgeName)
	if err != nil || link.Attrs().Index != b.bridgeIndex || link.Attrs().HardwareAddr.String() != b.bridgeMAC {
		t.Fatal("operator bridge identity changed", err)
	}
	gone, err := inspectRootfulM4CHostInventory(b.config)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+networkLabel+".json", map[string]any{"inventory": gone, "ifindex": b.bridgeIndex, "mac": b.bridgeMAC})
}

// TestPublicBridgeControlContract covers the separate fixed listener and sole
// control mapping without a live network, a token, or a privileged namespace.
func TestPublicBridgeControlContract(t *testing.T) {
	owner := publicExecutorOwner{Sandbox: "smoke-sandbox", Attempt: "smoke-attempt", Incarnation: "010203040506070809101112131415161718192021222324"}
	good := publicExecutorReady{Address: publicBridgeListener, Owner: owner}
	if err := validateBridgeReady(good); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"127.0.0.1:8765", publicBridgeEndpoint, "0.0.0.0:0"} {
		changed := good
		changed.Address = address
		if validateBridgeReady(changed) == nil {
			t.Fatal("accepted non-fixture listener", address)
		}
	}
	good.Owner.Attempt = "another-attempt"
	if validateBridgeReady(good) == nil {
		t.Fatal("accepted foreign discovery owner")
	}
	intent := publicBridgeIntent()
	if len(intent.ControlPortMappings) != 1 || len(intent.PreviewPortMappings) != 0 || len(intent.EgressAllowlist) != 0 {
		t.Fatal("unexpected endpoint authorization")
	}
	for _, bridge := range []bool{false, true} {
		raw, err := publicExecutorApplicationConfig([32]byte{}, 2, 1, 8, 0, bridge)
		var c struct {
			Address string `json:"listen_address"`
		}
		if err != nil || json.Unmarshal(raw, &c) != nil || bridge && c.Address != publicBridgeListener || !bridge && c.Address != "" {
			t.Fatal("unexpected image listener", bridge, c.Address, err)
		}
	}
}
