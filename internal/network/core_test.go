package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/state"
)

// TestCatalogValidationDigestAndReadOnlyPreflight verifies strict private
// configuration, order-independent evidence, opaque resolution, and side-effect-free capability checks.
func TestCatalogValidationDigestAndReadOnlyPreflight(t *testing.T) {
	first := testConfig("blue", "10.80.0.0/29", "10.80.0.1", "md-blue", "md_blue", "10.80.0.4", "10.80.0.3")
	second := first.Clone()
	second.ReservedAddresses = []string{"10.80.0.3", "10.80.0.4"}
	left, err := NewCatalog(first)
	if err != nil {
		t.Fatalf("NewCatalog(first) error = %v", err)
	}
	right, err := NewCatalog(second)
	if err != nil {
		t.Fatalf("NewCatalog(second) error = %v", err)
	}
	leftEntry, _ := left.Resolve("blue")
	rightEntry, _ := right.Resolve("blue")
	if leftEntry.digest != rightEntry.digest {
		t.Fatalf("configuration digests differ by reserved input order: %s != %s", leftEntry.digest, rightEntry.digest)
	}

	invalid := map[string]Config{
		"host bits in CIDR": testConfig("bad-cidr", "10.80.0.1/29", "10.80.0.2", "md-cidr", "md_cidr"),
		"IPv6":              testConfig("bad-v6", "fd00::/64", "fd00::1", "md-v6", "md_v6"),
		"broadcast gateway": testConfig("bad-gateway", "10.81.0.0/29", "10.81.0.7", "md-gw", "md_gw"),
		"duplicate gateway": testConfig("bad-reserved", "10.82.0.0/29", "10.82.0.1", "md-res", "md_res", "10.82.0.1"),
		"empty pool":        testConfig("bad-empty", "10.82.1.0/30", "10.82.1.1", "md-empty", "md_empty", "10.82.1.2"),
		"path bridge":       testConfig("bad-bridge", "10.83.0.0/29", "10.83.0.1", "../bridge", "md_bridge"),
		"shell table":       testConfig("bad-table", "10.84.0.0/29", "10.84.0.1", "md-table", "table;flush"),
		"state-unsafe ID":   testConfig("bad:id", "10.85.0.0/29", "10.85.0.1", "md-id", "md_id"),
	}
	for name, config := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := NewCatalog(config); err == nil {
				t.Fatal("NewCatalog() error = nil")
			}
		})
	}
	missingControlPort := first.Clone()
	missingControlPort.ControlPublishAddresses = []string{"127.0.0.1"}
	if _, err := NewCatalog(missingControlPort); err == nil {
		t.Fatal("NewCatalog() accepted control address authority without any exact transport port")
	}
	invalidPublishPort := first.Clone()
	invalidPublishPort.AllowWildcardPreview = true
	invalidPublishPort.PreviewPublishPorts = []PublishPort{{Protocol: "TCP", Port: 18080}}
	if _, err := NewCatalog(invalidPublishPort); err == nil {
		t.Fatal("NewCatalog() accepted non-canonical preview transport protocol")
	}
	if _, err := NewCatalog(first, first); err == nil {
		t.Fatal("NewCatalog() accepted duplicate network ID")
	}
	sharedBridge := testConfig("red", "10.86.0.0/29", "10.86.0.1", first.BridgeName, "md_red")
	if _, err := NewCatalog(first, sharedBridge); err == nil {
		t.Fatal("NewCatalog() accepted a bridge shared across networks")
	}

	store := state.NewMemoryStore()
	host := newFakeHost()
	provider, err := NewProvider(store, host, first)
	if err != nil {
		t.Fatalf("NewProvider() error = %v", err)
	}
	intent := domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"blue"}}
	resolved, err := provider.ResolveIntent(context.Background(), providerapi.ResolveNetworkIntentRequest{SandboxID: "sandbox-resolve", Intent: intent})
	if err != nil {
		t.Fatalf("ResolveIntent() error = %v", err)
	}
	encoded, err := json.Marshal(resolved)
	if err != nil {
		t.Fatalf("Marshal(resolved) error = %v", err)
	}
	for _, private := range []string{first.IPv4CIDR, first.Gateway, first.BridgeName, first.FirewallTable} {
		if strings.Contains(string(encoded), private) {
			t.Fatalf("resolved intent leaked private value %q: %s", private, encoded)
		}
	}
	capabilities, err := provider.InspectNetworkCapabilities(context.Background(), providerapi.M4CNetworkRequirements())
	if err != nil || capabilities.Satisfies(providerapi.M4CNetworkRequirements()) != nil {
		t.Fatalf("InspectNetworkCapabilities() = %#v, %v", capabilities, err)
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if host.capabilityCalls != 1 || len(host.resources) != 0 || len(host.ensureCalls) != 0 {
		t.Fatalf("read-only preflight mutated host: capabilities=%d resources=%d ensures=%v", host.capabilityCalls, len(host.resources), host.ensureCalls)
	}
}

// TestResolveIntentRequiresExactConfiguredPublishPort proves an allowed host
// address does not authorize arbitrary protocols or ports.
func TestResolveIntentRequiresExactConfiguredPublishPort(t *testing.T) {
	config := testConfig("policy-port", "10.90.0.0/29", "10.90.0.1", "md-polport", "md_polport")
	config.ControlPublishAddresses = []string{"127.0.0.1"}
	config.ControlPublishPorts = []PublishPort{{Protocol: "tcp", Port: 18080}}
	provider, err := NewProvider(state.NewMemoryStore(), newFakeHost(), config)
	if err != nil {
		t.Fatal(err)
	}
	for name, mapping := range map[string]domain.PortMapping{
		"wrong port":     {Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18081, ContainerPort: 80},
		"wrong protocol": {Protocol: "udp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 80},
	} {
		t.Run(name, func(t *testing.T) {
			intent := domain.NetworkIntent{
				Mode: domain.NetworkModeBridge, Attachments: []string{"policy-port"},
				ControlPortMappings: []domain.PortMapping{mapping},
			}
			_, err := provider.ResolveIntent(context.Background(), providerapi.ResolveNetworkIntentRequest{SandboxID: "sandbox-policy-port", Intent: intent})
			if err == nil || !providerapi.IsNoEffect(err) || !domain.IsCode(err, domain.CodeInvalidArgument) {
				t.Fatalf("ResolveIntent() error = %v, want no-effect invalid_argument", err)
			}
		})
	}
}

// TestResolveIntentRejectsUnconfiguredPolicyWithoutSideEffects verifies the
// empty operator policy is deny-by-default before state IPAM or HostOps runs.
func TestResolveIntentRejectsUnconfiguredPolicyWithoutSideEffects(t *testing.T) {
	tests := map[string]domain.NetworkIntent{
		"control": {
			Mode: domain.NetworkModeBridge, Attachments: []string{"policy"},
			ControlPortMappings: []domain.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 80}},
		},
		"preview explicit": {
			Mode: domain.NetworkModeBridge, Attachments: []string{"policy"},
			PreviewPortMappings: []domain.PortMapping{{Protocol: "tcp", HostAddress: "192.0.2.10", HostPort: 18081, ContainerPort: 81}},
		},
		"preview wildcard": {
			Mode: domain.NetworkModeBridge, Attachments: []string{"policy"},
			PreviewPortMappings: []domain.PortMapping{{Protocol: "tcp", HostPort: 18082, ContainerPort: 82}},
		},
		"egress": {
			Mode: domain.NetworkModeBridge, Attachments: []string{"policy"},
			EgressAllowlist: []domain.EgressEndpoint{{IPv4Address: "203.0.113.10", Protocol: "tcp", Port: 443}},
		},
	}
	for name, intent := range tests {
		t.Run(name, func(t *testing.T) {
			store := &resolveAuditStore{Store: state.NewMemoryStore()}
			host := newFakeHost()
			provider, err := NewProvider(store, host, testConfig("policy", "10.89.0.0/29", "10.89.0.1", "md-policy", "md_policy"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = provider.ResolveIntent(context.Background(), providerapi.ResolveNetworkIntentRequest{SandboxID: "sandbox-policy", Intent: intent})
			if err == nil || !providerapi.IsNoEffect(err) {
				t.Fatalf("ResolveIntent() error = %v, want no-effect policy rejection", err)
			}
			if store.viewCalls != 0 || store.updateCalls != 0 {
				t.Fatalf("ResolveIntent() touched IPAM state: view=%d update=%d", store.viewCalls, store.updateCalls)
			}
			host.mu.Lock()
			defer host.mu.Unlock()
			if host.capabilityCalls != 0 || len(host.ensureCalls) != 0 || len(host.resources) != 0 {
				t.Fatalf("ResolveIntent() touched HostOps: capabilities=%d ensures=%v resources=%d", host.capabilityCalls, host.ensureCalls, len(host.resources))
			}
		})
	}
}

// TestEnsureAllocationDeterministicRetryRequestedAndExhaustion verifies lowest-address selection,
// gateway/reserved skipping, immutable retry, requested-address policy, and a typed exhausted pool.
func TestEnsureAllocationDeterministicRetryRequestedAndExhaustion(t *testing.T) {
	store := state.NewMemoryStore()
	host := newFakeHost()
	config := testConfig("small", "10.90.0.0/29", "10.90.0.1", "md-small", "md_small", "10.90.0.2")
	provider, err := NewProvider(store, host, config)
	if err != nil {
		t.Fatal(err)
	}
	auto := prepareSandbox(t, store, "sandbox-auto", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"small"}})
	resolved := resolveFixture(t, provider, auto)
	request := providerapi.NetworkAllocationRequest{
		Owner: auto.owner, SandboxID: auto.sandboxID, Namespace: auto.namespace.Clone(), Intent: auto.intent.Clone(), Network: resolved,
	}
	first, err := provider.EnsureAllocation(context.Background(), request)
	if err != nil {
		t.Fatalf("EnsureAllocation(auto) error = %v", err)
	}
	if got := first.Attributes[attributeAddress]; got != "10.90.0.3" {
		t.Fatalf("auto address = %q, want 10.90.0.3", got)
	}
	retry, err := provider.EnsureAllocation(context.Background(), request)
	if err != nil || !reflect.DeepEqual(first, retry) {
		t.Fatalf("EnsureAllocation(retry) = %#v, %v; want exact %#v", retry, err, first)
	}
	auto.checkpointReceipt(t, first)

	requested := prepareSandbox(t, store, "sandbox-requested", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"small"}, RequestedAddress: "10.90.0.6",
	})
	requestedReceipt := ensureAllocationFixture(t, provider, requested, resolveFixture(t, provider, requested))
	if got := requestedReceipt.Attributes[attributeAddress]; got != "10.90.0.6" {
		t.Fatalf("requested address = %q, want 10.90.0.6", got)
	}
	occupied := prepareSandbox(t, store, "sandbox-occupied", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"small"}, RequestedAddress: "10.90.0.6",
	})
	_, err = provider.EnsureAllocation(context.Background(), providerapi.NetworkAllocationRequest{
		Owner: occupied.owner, SandboxID: occupied.sandboxID, Namespace: occupied.namespace,
		Intent: occupied.intent, Network: resolveFixture(t, provider, occupied),
	})
	if !errors.Is(err, state.ErrNetworkAllocationConflict) || !errors.Is(err, ErrAddressUnavailable) || !providerapi.IsNoEffect(err) {
		t.Fatalf("occupied requested address error = %v, want no-effect state allocation conflict", err)
	}

	reserved := prepareSandbox(t, store, "sandbox-reserved", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"small"}, RequestedAddress: "10.90.0.2",
	})
	_, err = provider.EnsureAllocation(context.Background(), providerapi.NetworkAllocationRequest{
		Owner: reserved.owner, SandboxID: reserved.sandboxID, Namespace: reserved.namespace, Intent: reserved.intent, Network: resolveFixture(t, provider, reserved),
	})
	if !errors.Is(err, ErrAddressUnavailable) || errors.Is(err, state.ErrNetworkAllocationConflict) || !providerapi.IsNoEffect(err) {
		t.Fatalf("reserved requested address error = %v, want no-effect ErrAddressUnavailable", err)
	}
	outOfRange := prepareSandbox(t, store, "sandbox-out-of-range", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"small"}, RequestedAddress: "10.90.1.2",
	})
	_, err = provider.EnsureAllocation(context.Background(), providerapi.NetworkAllocationRequest{
		Owner: outOfRange.owner, SandboxID: outOfRange.sandboxID, Namespace: outOfRange.namespace,
		Intent: outOfRange.intent, Network: resolveFixture(t, provider, outOfRange),
	})
	if !errors.Is(err, ErrAddressUnavailable) || errors.Is(err, state.ErrNetworkAllocationConflict) || !providerapi.IsNoEffect(err) {
		t.Fatalf("out-of-range requested address error = %v, want non-conflict no-effect ErrAddressUnavailable", err)
	}

	exhaustStore := state.NewMemoryStore()
	exhaustProvider, err := NewProvider(exhaustStore, newFakeHost(), testConfig("tiny", "10.91.0.0/30", "10.91.0.1", "md-tiny", "md_tiny"))
	if err != nil {
		t.Fatal(err)
	}
	firstTiny := prepareSandbox(t, exhaustStore, "sandbox-tiny-a", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"tiny"}})
	ensureAllocationFixture(t, exhaustProvider, firstTiny, resolveFixture(t, exhaustProvider, firstTiny))
	secondTiny := prepareSandbox(t, exhaustStore, "sandbox-tiny-b", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"tiny"}})
	_, err = exhaustProvider.EnsureAllocation(context.Background(), providerapi.NetworkAllocationRequest{
		Owner: secondTiny.owner, SandboxID: secondTiny.sandboxID, Namespace: secondTiny.namespace,
		Intent: secondTiny.intent, Network: resolveFixture(t, exhaustProvider, secondTiny),
	})
	if !errors.Is(err, ErrAddressPoolExhausted) || errors.Is(err, state.ErrNetworkAllocationConflict) || !providerapi.IsNoEffect(err) {
		t.Fatalf("exhaustion error = %v, want no-effect ErrAddressPoolExhausted", err)
	}
}

// TestFinalStatePutConflictKeepsNoEffectDisposition verifies a conflict raised
// after the transaction pre-scan retains the state sentinel and aborts atomically.
func TestFinalStatePutConflictKeepsNoEffectDisposition(t *testing.T) {
	base := state.NewMemoryStore()
	wrapped := allocationConflictStore{Store: base}
	host := newFakeHost()
	provider, err := NewProvider(wrapped, host, testConfig("put-race", "10.103.0.0/29", "10.103.0.1", "md-race", "md_race"))
	if err != nil {
		t.Fatal(err)
	}
	sandbox := prepareSandbox(t, wrapped, "sandbox-put-race", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"put-race"}})
	_, err = provider.EnsureAllocation(context.Background(), providerapi.NetworkAllocationRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace,
		Intent: sandbox.intent, Network: resolveFixture(t, provider, sandbox),
	})
	if !errors.Is(err, state.ErrNetworkAllocationConflict) || !providerapi.IsNoEffect(err) {
		t.Fatalf("final Put conflict error = %v, want no-effect state conflict", err)
	}
	err = base.View(context.Background(), func(reader state.Reader) error {
		_, getErr := reader.GetNetworkAllocation("put-race", sandbox.sandboxID)
		return getErr
	})
	if !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("allocation persisted after injected conflict: %v", err)
	}
}

// TestConcurrentAllocationsAndWildcardPortConflict verifies Store transaction serialization gives
// every goroutine a unique address and rejects node-global wildcard conflicts across networks.
func TestConcurrentAllocationsAndWildcardPortConflict(t *testing.T) {
	const contenders = 10
	store := state.NewMemoryStore()
	host := newFakeHost()
	provider, err := NewProvider(store, host, testConfig("concurrent", "10.92.0.0/28", "10.92.0.1", "md-conc", "md_conc", "10.92.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	sandboxes := make([]preparedSandbox, contenders)
	requests := make([]providerapi.NetworkAllocationRequest, contenders)
	for index := range sandboxes {
		sandboxes[index] = prepareSandbox(t, store, fmt.Sprintf("sandbox-concurrent-%02d", index), domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"concurrent"}})
		requests[index] = providerapi.NetworkAllocationRequest{
			Owner: sandboxes[index].owner, SandboxID: sandboxes[index].sandboxID, Namespace: sandboxes[index].namespace,
			Intent: sandboxes[index].intent, Network: resolveFixture(t, provider, sandboxes[index]),
		}
	}
	start := make(chan struct{})
	results := make(chan struct {
		address string
		err     error
	}, contenders)
	var wait sync.WaitGroup
	for index := range requests {
		request := requests[index]
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			receipt, ensureErr := provider.EnsureAllocation(context.Background(), request)
			results <- struct {
				address string
				err     error
			}{receipt.Attributes[attributeAddress], ensureErr}
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	addresses := make(map[string]struct{}, contenders)
	for result := range results {
		if result.err != nil {
			t.Fatalf("concurrent EnsureAllocation() error = %v", result.err)
		}
		if _, duplicate := addresses[result.address]; duplicate {
			t.Fatalf("duplicate concurrent address %s", result.address)
		}
		addresses[result.address] = struct{}{}
	}
	if len(addresses) != contenders {
		t.Fatalf("unique concurrent addresses = %d, want %d", len(addresses), contenders)
	}

	portStore := state.NewMemoryStore()
	portsA := testConfig("ports-a", "10.93.0.0/29", "10.93.0.1", "md-pa", "md_pa")
	portsA.AllowWildcardPreview = true
	portsA.PreviewPublishPorts = []PublishPort{{Protocol: "tcp", Port: 18080}}
	portsB := testConfig("ports-b", "10.94.0.0/29", "10.94.0.1", "md-pb", "md_pb")
	portsB.ControlPublishAddresses = []string{"127.0.0.1"}
	portsB.ControlPublishPorts = []PublishPort{{Protocol: "tcp", Port: 18080}}
	portProvider, err := NewProvider(portStore, newFakeHost(),
		portsA, portsB,
	)
	if err != nil {
		t.Fatal(err)
	}
	firstPort := prepareSandbox(t, portStore, "sandbox-port-a", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"ports-a"},
		PreviewPortMappings: []domain.PortMapping{{Protocol: "tcp", HostPort: 18080, ContainerPort: 80}},
	})
	ensureAllocationFixture(t, portProvider, firstPort, resolveFixture(t, portProvider, firstPort))
	secondPort := prepareSandbox(t, portStore, "sandbox-port-b", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"ports-b"},
		ControlPortMappings: []domain.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080}},
	})
	_, err = portProvider.EnsureAllocation(context.Background(), providerapi.NetworkAllocationRequest{
		Owner: secondPort.owner, SandboxID: secondPort.sandboxID, Namespace: secondPort.namespace,
		Intent: secondPort.intent, Network: resolveFixture(t, portProvider, secondPort),
	})
	if !errors.Is(err, ErrHostPortConflict) || !errors.Is(err, state.ErrNetworkAllocationConflict) || !providerapi.IsNoEffect(err) {
		t.Fatalf("wildcard port conflict error = %v, want no-effect state allocation conflict", err)
	}
}

// TestFullLifecycleRetryVerificationAndInspection verifies all typed HostOps stages,
// exact retry receipts, public projection, and fresh evidence inspection.
func TestFullLifecycleRetryVerificationAndInspection(t *testing.T) {
	store := state.NewMemoryStore()
	host := newFakeHost()
	config := testConfig("blue", "10.95.0.0/29", "10.95.0.1", "md-blue", "md_blue")
	config.ControlPublishAddresses = []string{"127.0.0.1"}
	config.ControlPublishPorts = []PublishPort{{Protocol: "udp", Port: 15353}}
	provider, err := NewProvider(store, host, config)
	if err != nil {
		t.Fatal(err)
	}
	sandbox := prepareSandbox(t, store, "sandbox-full", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"blue"}, RequestedAddress: "10.95.0.2",
		ControlPortMappings: []domain.PortMapping{{Protocol: "udp", HostAddress: "127.0.0.1", HostPort: 15353, ContainerPort: 5353}},
	})
	fixture := acquireFullNetwork(t, provider, sandbox)
	linkRetry, err := provider.EnsureLink(context.Background(), providerapi.NetworkLinkRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent,
		Network: fixture.Resolved, Allocation: fixture.Allocation,
	})
	if err != nil || !reflect.DeepEqual(linkRetry, fixture.Link) {
		t.Fatalf("EnsureLink(retry) = %#v, %v; want exact receipt", linkRetry, err)
	}
	status, err := provider.VerifyNetwork(context.Background(), providerapi.NetworkVerificationRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent,
		Network: fixture.Resolved, Allocation: fixture.Allocation, Link: fixture.Link, Attachment: fixture.Attachment,
		Configuration: fixture.Configuration, Firewall: fixture.Firewall,
	})
	if err != nil {
		t.Fatalf("VerifyNetwork() error = %v", err)
	}
	if status.Mode != domain.NetworkModeBridge || !status.Ready || len(status.Attachments) != 1 || status.Attachments[0].Address != "10.95.0.2" || status.Attachments[0].Gateway != "10.95.0.1" {
		t.Fatalf("VerifyNetwork() status = %#v", status)
	}
	for _, receipt := range []ownership.Receipt{fixture.Allocation, fixture.Link, fixture.Attachment, fixture.Configuration, fixture.Firewall} {
		observation, inspectErr := provider.InspectNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: receipt})
		if inspectErr != nil || observation.Presence != providerapi.PresencePresent || !observation.Verified || observation.EvidenceSHA256 != receipt.EvidenceSHA256 {
			t.Fatalf("InspectNetworkResource(%s) = %#v, %v", receipt.Kind, observation, inspectErr)
		}
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.resources) != 4 || host.ensureCalls["link"] != 2 {
		t.Fatalf("fake resources/calls = %d/%v, want four resources and two idempotent link calls", len(host.resources), host.ensureCalls)
	}
}

// TestStageFailureDispositions verifies validation/read failures are no-effect,
// explicit HostOps dispositions survive, and unclassified mutation errors remain ambiguous.
func TestStageFailureDispositions(t *testing.T) {
	t.Run("link no effect", func(t *testing.T) {
		store := state.NewMemoryStore()
		host := newFakeHost()
		host.failures["link"] = providerapi.MarkNoEffect(errors.New("injected link failure"))
		provider, _ := NewProvider(store, host, testConfig("fail-link", "10.96.0.0/29", "10.96.0.1", "md-fl", "md_fl"))
		sandbox := prepareSandbox(t, store, "sandbox-fail-link", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"fail-link"}})
		resolved := resolveFixture(t, provider, sandbox)
		allocation := ensureAllocationFixture(t, provider, sandbox, resolved)
		_, err := provider.EnsureLink(context.Background(), providerapi.NetworkLinkRequest{
			Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent, Network: resolved, Allocation: allocation,
		})
		if !providerapi.IsNoEffect(err) {
			t.Fatalf("EnsureLink() error = %v, want explicit no-effect", err)
		}
	})

	t.Run("attachment ambiguity preserved", func(t *testing.T) {
		store := state.NewMemoryStore()
		host := newFakeHost()
		provider, _ := NewProvider(store, host, testConfig("fail-attach", "10.97.0.0/29", "10.97.0.1", "md-fa", "md_fa"))
		sandbox := prepareSandbox(t, store, "sandbox-fail-attach", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"fail-attach"}})
		resolved := resolveFixture(t, provider, sandbox)
		allocation := ensureAllocationFixture(t, provider, sandbox, resolved)
		link, err := provider.EnsureLink(context.Background(), providerapi.NetworkLinkRequest{
			Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent, Network: resolved, Allocation: allocation,
		})
		if err != nil {
			t.Fatal(err)
		}
		sandbox.checkpointReceipt(t, link)
		host.failures["attachment"] = errors.New("injected ambiguous attachment failure")
		_, err = provider.EnsureBridgeAttachment(context.Background(), providerapi.BridgeAttachmentRequest{
			Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent,
			Network: resolved, Allocation: allocation, Link: link,
		})
		if err == nil || providerapi.IsNoEffect(err) || providerapi.IsRollbackRequired(err) {
			t.Fatalf("EnsureBridgeAttachment() error = %v, want unclassified ambiguity", err)
		}
	})

	t.Run("configuration rollback disposition", func(t *testing.T) {
		store := state.NewMemoryStore()
		host := newFakeHost()
		provider, _ := NewProvider(store, host, testConfig("fail-config", "10.98.0.0/29", "10.98.0.1", "md-fc", "md_fc"))
		sandbox := prepareSandbox(t, store, "sandbox-fail-config", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"fail-config"}})
		resolved := resolveFixture(t, provider, sandbox)
		allocation := ensureAllocationFixture(t, provider, sandbox, resolved)
		link, err := provider.EnsureLink(context.Background(), providerapi.NetworkLinkRequest{
			Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent, Network: resolved, Allocation: allocation,
		})
		if err != nil {
			t.Fatal(err)
		}
		sandbox.checkpointReceipt(t, link)
		attachment, err := provider.EnsureBridgeAttachment(context.Background(), providerapi.BridgeAttachmentRequest{
			Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent,
			Network: resolved, Allocation: allocation, Link: link,
		})
		if err != nil {
			t.Fatal(err)
		}
		sandbox.checkpointReceipt(t, attachment)
		host.failures["configuration"] = providerapi.MarkRollbackRequired(errors.New("injected contained configuration failure"))
		_, err = provider.EnsureNetworkConfiguration(context.Background(), providerapi.NetworkConfigurationRequest{
			Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent,
			Network: resolved, Allocation: allocation, Link: link, Attachment: attachment,
		})
		if !providerapi.IsRollbackRequired(err) {
			t.Fatalf("EnsureNetworkConfiguration() error = %v, want rollback-required", err)
		}
	})

	t.Run("firewall no effect retry", func(t *testing.T) {
		store := state.NewMemoryStore()
		host := newFakeHost()
		provider, _ := NewProvider(store, host, testConfig("fail-firewall", "10.104.0.0/29", "10.104.0.1", "md-ff", "md_ff"))
		sandbox := prepareSandbox(t, store, "sandbox-fail-firewall", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"fail-firewall"}})
		fixture := acquireFullNetwork(t, provider, sandbox)
		host.failures["firewall"] = providerapi.MarkNoEffect(errors.New("injected firewall retry failure"))
		_, err := provider.EnsureFirewall(context.Background(), providerapi.FirewallRequest{
			Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent,
			Network: fixture.Resolved, Allocation: fixture.Allocation, Link: fixture.Link,
			Attachment: fixture.Attachment, Configuration: fixture.Configuration,
		})
		if !providerapi.IsNoEffect(err) {
			t.Fatalf("EnsureFirewall() error = %v, want explicit no-effect", err)
		}
	})

	t.Run("verify is read only", func(t *testing.T) {
		store := state.NewMemoryStore()
		host := newFakeHost()
		provider, _ := NewProvider(store, host, testConfig("fail-verify", "10.99.0.0/29", "10.99.0.1", "md-fv", "md_fv"))
		sandbox := prepareSandbox(t, store, "sandbox-fail-verify", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"fail-verify"}})
		fixture := acquireFullNetwork(t, provider, sandbox)
		host.failures["verify"] = errors.New("injected verify read failure")
		_, err := provider.VerifyNetwork(context.Background(), providerapi.NetworkVerificationRequest{
			Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent,
			Network: fixture.Resolved, Allocation: fixture.Allocation, Link: fixture.Link, Attachment: fixture.Attachment,
			Configuration: fixture.Configuration, Firewall: fixture.Firewall,
		})
		if !providerapi.IsNoEffect(err) {
			t.Fatalf("VerifyNetwork() error = %v, want no-effect read failure", err)
		}
	})
}

// TestConfigurationAndEvidenceDriftFailClosed verifies restart-time catalog drift
// and live host evidence drift never authorize inspection success or removal.
func TestConfigurationAndEvidenceDriftFailClosed(t *testing.T) {
	store := state.NewMemoryStore()
	host := newFakeHost()
	oldConfig := testConfig("drift", "10.100.0.0/29", "10.100.0.1", "md-old", "md_old")
	oldProvider, err := NewProvider(store, host, oldConfig)
	if err != nil {
		t.Fatal(err)
	}
	sandbox := prepareSandbox(t, store, "sandbox-drift", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"drift"}})
	fixture := acquireFullNetwork(t, oldProvider, sandbox)
	host.drift[ownership.KindNetworkLink] = true
	observation, err := oldProvider.InspectNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: fixture.Link})
	if err != nil || observation.Presence != providerapi.PresenceUnknown {
		t.Fatalf("InspectNetworkResource(live drift) = %#v, %v; want unknown", observation, err)
	}
	host.drift[ownership.KindNetworkLink] = false

	changedConfig := oldConfig.Clone()
	changedConfig.BridgeName = "md-new"
	newProvider, err := NewProvider(store, host, changedConfig)
	if err != nil {
		t.Fatal(err)
	}
	observation, err = newProvider.InspectNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: fixture.Link})
	if err != nil || observation.Presence != providerapi.PresenceUnknown {
		t.Fatalf("InspectNetworkResource(config drift) = %#v, %v; want unknown", observation, err)
	}
	_, err = newProvider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: fixture.Link})
	if err == nil {
		t.Fatal("RemoveNetworkResource(config drift) error = nil")
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.removalOrder) != 0 {
		t.Fatalf("config drift authorized host removal: %v", host.removalOrder)
	}
}

// TestReverseCleanupAndExactAllocationRelease verifies early release is blocked,
// all host effects are removed in strict inverse order, and allocation deletion is idempotent.
func TestReverseCleanupAndExactAllocationRelease(t *testing.T) {
	store := state.NewMemoryStore()
	host := newFakeHost()
	provider, err := NewProvider(store, host, testConfig("cleanup", "10.101.0.0/29", "10.101.0.1", "md-clean", "md_clean"))
	if err != nil {
		t.Fatal(err)
	}
	sandbox := prepareSandbox(t, store, "sandbox-cleanup", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"cleanup"}})
	fixture := acquireFullNetwork(t, provider, sandbox)
	_, err = provider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: fixture.Allocation})
	if !errors.Is(err, ErrResourceBusy) {
		t.Fatalf("early allocation removal error = %v, want ErrResourceBusy", err)
	}
	sandbox.beginRollback(t)
	host.failures["remove_"+string(ownership.KindFirewallRules)] = errors.New("injected firewall removal failure")
	_, err = provider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: fixture.Firewall})
	if err == nil {
		t.Fatal("RemoveNetworkResource(injected firewall failure) error = nil")
	}
	delete(host.failures, "remove_"+string(ownership.KindFirewallRules))
	ordered := []ownership.Receipt{fixture.Firewall, fixture.Configuration, fixture.Attachment, fixture.Link, fixture.Allocation}
	for index, receipt := range ordered {
		if receipt.Kind == ownership.KindNetworkAllocation {
			sandbox.markRollback(t, receipt, false)
		}
		cleanup, removeErr := provider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: receipt})
		if removeErr != nil {
			t.Fatalf("RemoveNetworkResource(%s) error = %v", receipt.Kind, removeErr)
		}
		if cleanup.Disposition != providerapi.CleanupRemoved || cleanup.After.Presence != providerapi.PresenceAbsent {
			t.Fatalf("cleanup %d = %#v", index, cleanup)
		}
		if receipt.Kind != ownership.KindNetworkAllocation {
			sandbox.markRollback(t, receipt, true)
		}
		retry, retryErr := provider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: receipt})
		if retryErr != nil || retry.Disposition != providerapi.CleanupAlreadyAbsent {
			t.Fatalf("cleanup retry %s = %#v, %v", receipt.Kind, retry, retryErr)
		}
	}
	host.mu.Lock()
	gotOrder := append([]ownership.Kind(nil), host.removalOrder...)
	host.mu.Unlock()
	wantOrder := []ownership.Kind{ownership.KindFirewallRules, ownership.KindNetworkConfiguration, ownership.KindBridgeAttachment, ownership.KindNetworkLink}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("host removal order = %v, want %v", gotOrder, wantOrder)
	}
	err = store.View(context.Background(), func(reader state.Reader) error {
		_, getErr := reader.GetNetworkAllocation("cleanup", sandbox.sandboxID)
		return getErr
	})
	if !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("GetNetworkAllocation(after release) error = %v, want ErrNotFound", err)
	}
}

// TestCleanupRetriesSafePartialHostInverse verifies recovery uses the
// cleanup-only observation path for interrupted configuration and attachment
// inverses while ordinary inspection continues to fail closed.
func TestCleanupRetriesSafePartialHostInverse(t *testing.T) {
	store := state.NewMemoryStore()
	host := newFakeHost()
	provider, err := NewProvider(store, host, testConfig("partial-cleanup", "10.105.0.0/29", "10.105.0.1", "md-pc", "md_pc"))
	if err != nil {
		t.Fatal(err)
	}
	sandbox := prepareSandbox(t, store, "sandbox-partial-cleanup", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"partial-cleanup"}})
	fixture := acquireFullNetwork(t, provider, sandbox)
	sandbox.beginRollback(t)
	if _, err := provider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: fixture.Firewall}); err != nil {
		t.Fatal(err)
	}
	sandbox.markRollback(t, fixture.Firewall, true)

	for _, receipt := range []ownership.Receipt{fixture.Configuration, fixture.Attachment} {
		host.mu.Lock()
		host.cleanupPartial[receipt.Kind] = true
		host.mu.Unlock()
		observation, inspectErr := provider.InspectNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: receipt})
		if inspectErr != nil || observation.Presence != providerapi.PresenceUnknown {
			t.Fatalf("ordinary inspection of partial %s = %#v, %v; want unknown", receipt.Kind, observation, inspectErr)
		}
		cleanup, removeErr := provider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{Owner: sandbox.owner, Receipt: receipt})
		if removeErr != nil || cleanup.Disposition != providerapi.CleanupRemoved || cleanup.After.Presence != providerapi.PresenceAbsent {
			t.Fatalf("cleanup retry of partial %s = %#v, %v", receipt.Kind, cleanup, removeErr)
		}
		sandbox.markRollback(t, receipt, true)
	}
}

// TestFileStoreReopenPreservesAllocationIdentity verifies daemon-reopen retry
// returns the same address and exact receipt from schema-v6 durable state.
func TestFileStoreReopenPreservesAllocationIdentity(t *testing.T) {
	path := filepath.Join(secureNetworkStateTestDir(t), "state.json")
	firstStore, err := state.NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(first) error = %v", err)
	}
	host := newFakeHost()
	config := testConfig("reopen", "10.102.0.0/29", "10.102.0.1", "md-open", "md_open", "10.102.0.2")
	firstProvider, err := NewProvider(firstStore, host, config)
	if err != nil {
		t.Fatal(err)
	}
	sandbox := prepareSandbox(t, firstStore, "sandbox-reopen", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"reopen"}})
	resolved := resolveFixture(t, firstProvider, sandbox)
	request := providerapi.NetworkAllocationRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace, Intent: sandbox.intent, Network: resolved,
	}
	firstReceipt, err := firstProvider.EnsureAllocation(context.Background(), request)
	if err != nil {
		t.Fatalf("EnsureAllocation(first daemon) error = %v", err)
	}
	if err := firstStore.Close(); err != nil {
		t.Fatalf("FileStore.Close(first daemon) error = %v", err)
	}
	secondStore, err := state.NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(reopen) error = %v", err)
	}
	defer secondStore.Close()
	secondProvider, err := NewProvider(secondStore, host, config)
	if err != nil {
		t.Fatal(err)
	}
	secondReceipt, err := secondProvider.EnsureAllocation(context.Background(), request)
	if err != nil {
		t.Fatalf("EnsureAllocation(reopened daemon) error = %v", err)
	}
	if !reflect.DeepEqual(firstReceipt, secondReceipt) {
		t.Fatalf("reopened receipt = %#v, want %#v", secondReceipt, firstReceipt)
	}
	changedConfig := config.Clone()
	changedConfig.BridgeName = "md-open-new"
	driftProvider, err := NewProvider(secondStore, host, changedConfig)
	if err != nil {
		t.Fatal(err)
	}
	driftSandbox := prepareSandbox(t, secondStore, "sandbox-reopen-drift", domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"reopen"}})
	_, err = driftProvider.EnsureAllocation(context.Background(), providerapi.NetworkAllocationRequest{
		Owner: driftSandbox.owner, SandboxID: driftSandbox.sandboxID, Namespace: driftSandbox.namespace,
		Intent: driftSandbox.intent, Network: resolveFixture(t, driftProvider, driftSandbox),
	})
	if !errors.Is(err, ErrConfigurationDrift) || !errors.Is(err, state.ErrNetworkConfigurationConflict) || !providerapi.IsNoEffect(err) {
		t.Fatalf("reopened config-drift allocation error = %v, want no-effect network/state configuration conflict", err)
	}
	var addresses []string
	err = secondStore.View(context.Background(), func(reader state.Reader) error {
		records, listErr := reader.ListNetworkAllocations()
		if listErr != nil {
			return listErr
		}
		for _, record := range records {
			addresses = append(addresses, record.Address)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(addresses)
	if !reflect.DeepEqual(addresses, []string{"10.102.0.3"}) {
		t.Fatalf("reopened allocations = %v", addresses)
	}
}

// TestFileStoreReopenReconstructsDeletedAllocationAuthority exercises the
// crash window after the final IPAM delete but before its rollback-success
// checkpoint. Reopen must still prove already-removed dependent host effects
// absent instead of turning the operation into an unrecoverable unknown state.
func TestFileStoreReopenReconstructsDeletedAllocationAuthority(t *testing.T) {
	path := filepath.Join(secureNetworkStateTestDir(t), "state.json")
	firstStore, err := state.NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(first) error = %v", err)
	}
	host := newFakeHost()
	config := testConfig("rollback-reopen", "10.103.0.0/29", "10.103.0.1", "md-rr", "md_rr")
	firstProvider, err := NewProvider(firstStore, host, config)
	if err != nil {
		t.Fatal(err)
	}
	sandbox := prepareSandbox(t, firstStore, "sandbox-rollback-reopen", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"rollback-reopen"},
	})
	fixture := acquireFullNetwork(t, firstProvider, sandbox)
	sandbox.beginRollback(t)
	dependents := []ownership.Receipt{fixture.Firewall, fixture.Configuration, fixture.Attachment, fixture.Link}
	for _, receipt := range dependents {
		if _, err := firstProvider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{
			Owner: sandbox.owner, Receipt: receipt,
		}); err != nil {
			t.Fatalf("RemoveNetworkResource(%s) error = %v", receipt.Kind, err)
		}
		sandbox.markRollback(t, receipt, true)
	}
	sandbox.markRollback(t, fixture.Allocation, false)
	if _, err := firstProvider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{
		Owner: sandbox.owner, Receipt: fixture.Allocation,
	}); err != nil {
		t.Fatalf("RemoveNetworkResource(allocation) error = %v", err)
	}
	if err := firstStore.Close(); err != nil {
		t.Fatalf("FileStore.Close(first) error = %v", err)
	}

	secondStore, err := state.NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(reopen) error = %v", err)
	}
	defer secondStore.Close()
	secondProvider, err := NewProvider(secondStore, host, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, receipt := range dependents {
		observation, inspectErr := secondProvider.InspectNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{
			Owner: sandbox.owner, Receipt: receipt,
		})
		if inspectErr != nil || observation.Presence != providerapi.PresenceAbsent || !observation.Verified {
			t.Fatalf("InspectNetworkResource(%s after reopen) = %#v, %v", receipt.Kind, observation, inspectErr)
		}
		cleanup, removeErr := secondProvider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{
			Owner: sandbox.owner, Receipt: receipt,
		})
		if removeErr != nil || cleanup.Disposition != providerapi.CleanupAlreadyAbsent {
			t.Fatalf("RemoveNetworkResource(%s after reopen) = %#v, %v", receipt.Kind, cleanup, removeErr)
		}
	}
}

// secureNetworkStateTestDir creates an owner-only state directory outside the
// insecure /tmp ancestry and removes FileStore's sibling lock anchor afterward.
func secureNetworkStateTestDir(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp(".", ".network-state-test-")
	if err != nil {
		t.Fatalf("MkdirTemp(secure network state directory) error = %v", err)
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		_ = os.RemoveAll(directory)
		t.Fatalf("Abs(secure network state directory) error = %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(absolute); err != nil {
			t.Errorf("RemoveAll(secure network state directory) error = %v", err)
		}
		pattern := filepath.Join(filepath.Dir(absolute), "."+filepath.Base(absolute)+"-*.state.lock")
		anchors, globErr := filepath.Glob(pattern)
		if globErr != nil {
			t.Errorf("Glob(network state lock anchors) error = %v", globErr)
			return
		}
		for _, anchor := range anchors {
			if err := os.Remove(anchor); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Errorf("Remove(network state lock anchor %q) error = %v", anchor, err)
			}
		}
	})
	return absolute
}
