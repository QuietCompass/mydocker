//go:build linux

package network

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// retiredNamespaceObservation separates strong ownership observation from FD
// lending so tests can prove an absent owner never enters a namespace callback.
type retiredNamespaceObservation struct {
	observation providerapi.ResourceObservation
	inspectErr  error
	withErr     error
	inspections int
	withCalls   int
}

// InspectNamespace validates the exact requested receipt and returns an
// independent test observation without reading processes or namespaces.
func (namespace *retiredNamespaceObservation) InspectNamespace(_ context.Context, request providerapi.OwnedReceiptRequest) (providerapi.ResourceObservation, error) {
	namespace.inspections++
	if err := request.ValidateFor(ownership.ProviderLinux, ownership.KindNetworkNamespace); err != nil {
		return providerapi.ResourceObservation{}, err
	}
	return namespace.observation, namespace.inspectErr
}

// WithNetworkNamespace records any callback attempt and uses only a synthetic
// descriptor when the test explicitly models a still-present namespace owner.
func (namespace *retiredNamespaceObservation) WithNetworkNamespace(ctx context.Context, request providerapi.OwnedReceiptRequest, action func(context.Context, int, string) error) error {
	namespace.withCalls++
	if namespace.withErr != nil {
		return namespace.withErr
	}
	return configurationTestNamespaces{}.WithNetworkNamespace(ctx, request, action)
}

// retiredRouteInventory exposes only read methods. Any accidental mutation
// reaches the nil embedded backend and fails instead of touching the host.
type retiredRouteInventory struct {
	linuxRouteBackend
	links            []netlink.Link
	inventoryErr     error
	inventoryCalls   int
	linkInspectCalls int
}

// InspectHostLinkAbsence exercises the production identity matching predicate
// over in-memory links and preserves inventory errors such as interrupted dumps.
func (routes *retiredRouteInventory) InspectHostLinkAbsence(_ context.Context, identity linuxLinkIdentity) (bool, error) {
	routes.inventoryCalls++
	if routes.inventoryErr != nil {
		return false, routes.inventoryErr
	}
	return hostLinkInventoryAbsent(routes.links, identity)
}

// InspectLink supplies an absent pair only for the original namespace-present
// readback path, letting tests distinguish it from the retired-owner path.
func (routes *retiredRouteInventory) InspectLink(context.Context, linuxLinkIdentity, int) (linuxLinkSnapshot, error) {
	routes.linkInspectCalls++
	return linuxLinkSnapshot{}, nil
}

// retiredFirewallInventory runs the production exact-pair inspector over
// fixture tables; unused mutation methods deliberately have no implementation.
type retiredFirewallInventory struct {
	linuxFirewallBackend
	readback    *nftReadbackFixture
	err         error
	inspections int
}

// Inspect performs the same family/chain/rule checks as the live backend and
// never assumes that a missing namespace implies missing firewall objects.
func (firewall *retiredFirewallInventory) Inspect(_ context.Context, plan linuxFirewallPlan) (bool, string, error) {
	firewall.inspections++
	if firewall.err != nil {
		return false, "", firewall.err
	}
	present, err := inspectNFTFirewall(firewall.readback, plan)
	return present, "", err
}

// retiredNetworkFixture models the final readback after all acquired network
// inverses and keeper retirement, while retaining exact catalog/receipt inputs.
func retiredNetworkFixture(t *testing.T) (*LinuxHostOps, ResourceSpec, *retiredNamespaceObservation, *retiredRouteInventory, *retiredFirewallInventory) {
	t.Helper()
	host, spec, _ := newLinuxConfigurationRemovalFixture(t)
	spec.allocationReleased = true
	namespace := &retiredNamespaceObservation{observation: providerapi.ResourceObservation{Presence: providerapi.PresenceAbsent, Verified: true}}
	routes := &retiredRouteInventory{links: []netlink.Link{&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "unrelated", Alias: "another owner"}}}}
	firewall := &retiredFirewallInventory{readback: &nftReadbackFixture{}}
	host.namespaces, host.routes, host.firewall = namespace, routes, firewall
	return host, spec, namespace, routes, firewall
}

// TestLinuxReleasedNetworkRequiresIndependentAbsence proves both ordinary and
// cleanup readback can close the final rollback sweep without borrowing a dead
// owner's FD, while requiring fresh host inventory and both firewall families.
func TestLinuxReleasedNetworkRequiresIndependentAbsence(t *testing.T) {
	for _, kind := range []ownership.Kind{ownership.KindNetworkLink, ownership.KindBridgeAttachment, ownership.KindNetworkConfiguration} {
		for _, cleanup := range []bool{false, true} {
			t.Run(string(kind)+map[bool]string{false: "/ordinary", true: "/cleanup"}[cleanup], func(t *testing.T) {
				host, spec, namespace, routes, firewall := retiredNetworkFixture(t)
				spec.Receipt.Kind = kind
				spec.Receipt.LocalID = localID(spec.Scope.Owner, spec.Scope.Network.NetworkID, kind)
				inspect := host.InspectResource
				if cleanup {
					inspect = host.InspectResourceForCleanup
				}
				for replay := 0; replay < 2; replay++ {
					observed, err := inspect(context.Background(), spec)
					if err != nil || observed.Presence != providerapi.PresenceAbsent || observed.Validate() != nil {
						t.Fatalf("retired readback %d = %#v, %v; want valid absence", replay, observed, err)
					}
				}
				if namespace.inspections != 2 || namespace.withCalls != 0 || routes.inventoryCalls != 2 || routes.linkInspectCalls != 0 || firewall.inspections != 2 {
					t.Fatalf("readback calls = namespace %d with %d inventory %d pair %d firewall %d", namespace.inspections, namespace.withCalls, routes.inventoryCalls, routes.linkInspectCalls, firewall.inspections)
				}
			})
		}
	}
}

// TestLinuxReleasedNetworkRejectsAmbiguity verifies no namespace error, weak
// observation, host collision, or remaining/partial nftables state can replace
// the conjunction of fresh absence proofs required after allocation release.
func TestLinuxReleasedNetworkRejectsAmbiguity(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*LinuxHostOps, ResourceSpec, *retiredNamespaceObservation, *retiredRouteInventory, *retiredFirewallInventory)
	}{
		{name: "namespace unavailable", mutate: func(_ *LinuxHostOps, _ ResourceSpec, ns *retiredNamespaceObservation, _ *retiredRouteInventory, _ *retiredFirewallInventory) {
			ns.inspectErr = errors.New("namespace read unavailable")
		}},
		{name: "namespace unknown", mutate: func(_ *LinuxHostOps, _ ResourceSpec, ns *retiredNamespaceObservation, _ *retiredRouteInventory, _ *retiredFirewallInventory) {
			ns.observation = providerapi.ResourceObservation{Presence: providerapi.PresenceUnknown, Reason: "identity drift"}
		}},
		{name: "unverified namespace absence", mutate: func(_ *LinuxHostOps, _ ResourceSpec, ns *retiredNamespaceObservation, _ *retiredRouteInventory, _ *retiredFirewallInventory) {
			ns.observation.Verified = false
		}},
		{name: "absence with stale evidence", mutate: func(_ *LinuxHostOps, _ ResourceSpec, ns *retiredNamespaceObservation, _ *retiredRouteInventory, _ *retiredFirewallInventory) {
			ns.observation.EvidenceSHA256 = strings.Repeat("e", 64)
		}},
		{name: "different present namespace", mutate: func(_ *LinuxHostOps, _ ResourceSpec, ns *retiredNamespaceObservation, _ *retiredRouteInventory, _ *retiredFirewallInventory) {
			ns.observation = providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: strings.Repeat("e", 64)}
		}},
		{name: "inventory interrupted", mutate: func(_ *LinuxHostOps, _ ResourceSpec, _ *retiredNamespaceObservation, routes *retiredRouteInventory, _ *retiredFirewallInventory) {
			routes.inventoryErr = netlink.ErrDumpInterrupted
		}},
		{name: "foreign same host name", mutate: func(host *LinuxHostOps, spec ResourceSpec, _ *retiredNamespaceObservation, routes *retiredRouteInventory, _ *retiredFirewallInventory) {
			_, identity, _ := host.resolveScope(spec.Scope)
			routes.links = []netlink.Link{&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 44, Name: identity.HostName}}}
		}},
		{name: "firewall unavailable", mutate: func(_ *LinuxHostOps, _ ResourceSpec, _ *retiredNamespaceObservation, _ *retiredRouteInventory, fw *retiredFirewallInventory) {
			fw.err = errors.New("nftables read unavailable")
		}},
		{name: "partial firewall pair", mutate: func(host *LinuxHostOps, spec ResourceSpec, _ *retiredNamespaceObservation, _ *retiredRouteInventory, fw *retiredFirewallInventory) {
			_, identity, _ := host.resolveScope(spec.Scope)
			fw.readback.tables = []*nftables.Table{{Name: identity.FirewallTable, Family: nftables.TableFamilyINet}}
		}},
		{name: "complete firewall remains", mutate: func(host *LinuxHostOps, spec ResourceSpec, _ *retiredNamespaceObservation, _ *retiredRouteInventory, fw *retiredFirewallInventory) {
			entry, identity, _ := host.resolveScope(spec.Scope)
			plan, err := compileLinuxFirewallPlan(spec.Scope, entry.config, identity)
			if err != nil {
				t.Fatal(err)
			}
			fw.readback = firewallReadbackFixture(t, plan)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			host, spec, ns, routes, firewall := retiredNetworkFixture(t)
			test.mutate(host, spec, ns, routes, firewall)
			observed, err := host.InspectResource(context.Background(), spec)
			if err == nil && observed.Presence != providerapi.PresenceUnknown {
				t.Fatalf("ambiguous retired readback = %#v, %v", observed, err)
			}
			if ns.withCalls != 0 || routes.linkInspectCalls != 0 {
				t.Fatal("ambiguous retired state borrowed a namespace descriptor")
			}
		})
	}
}

// TestLinuxReleasedNetworkPreservesLiveNamespacePath verifies an exact still-
// present namespace keeps the original readback path and that later FD errors
// are never replaced by a successful host-only absence fallback.
func TestLinuxReleasedNetworkPreservesLiveNamespacePath(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		host, spec, ns, routes, firewall := retiredNetworkFixture(t)
		ns.observation = providerapi.ResourceObservation{Presence: providerapi.PresencePresent, Verified: true, EvidenceSHA256: spec.Scope.Namespace.EvidenceSHA256}
		if unavailable {
			ns.withErr = errors.New("owner disappeared before FD borrowing")
		}
		observed, err := host.InspectResource(context.Background(), spec)
		if unavailable && !errors.Is(err, ns.withErr) || !unavailable && (err != nil || observed.Presence != providerapi.PresenceAbsent) {
			t.Fatalf("present owner path = %#v, %v", observed, err)
		}
		if ns.withCalls != 1 || routes.inventoryCalls != 0 || firewall.inspections != 0 {
			t.Fatal("present owner unexpectedly used retired-state inventory")
		}
	}
}

// TestLinuxUnreleasedNetworkCannotUseRetiredAbsence ensures an absent owner
// without the provider's durable tombstone authority still fails FD borrowing.
func TestLinuxUnreleasedNetworkCannotUseRetiredAbsence(t *testing.T) {
	host, spec, ns, routes, firewall := retiredNetworkFixture(t)
	spec.allocationReleased = false
	ns.withErr = errors.New("namespace owner process is not verified present")
	if _, err := host.InspectResource(context.Background(), spec); !errors.Is(err, ns.withErr) {
		t.Fatalf("unreleased network error = %v", err)
	}
	if ns.inspections != 0 || ns.withCalls != 1 || routes.inventoryCalls != 0 || firewall.inspections != 0 {
		t.Fatal("unreleased network gained retired-owner absence authority")
	}
}

// TestHostLinkInventoryAbsenceRejectsRenamedIdentities verifies a name change,
// alias erasure, or different link type cannot hide either endpoint's retained
// identity; matches only reject absence and never invoke a deletion.
func TestHostLinkInventoryAbsenceRejectsRenamedIdentities(t *testing.T) {
	host, spec, _, _, _ := retiredNetworkFixture(t)
	_, identity, err := host.resolveScope(spec.Scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		attributes netlink.LinkAttrs
	}{
		{name: "same name foreign", attributes: netlink.LinkAttrs{Name: identity.HostName}},
		{name: "renamed host alias", attributes: netlink.LinkAttrs{Name: "renamed", Alias: identity.HostAlias}},
		{name: "moved peer alias", attributes: netlink.LinkAttrs{Name: "moved", Alias: identity.PeerAlias}},
		{name: "host MAC only", attributes: netlink.LinkAttrs{Name: "renamed", HardwareAddr: identity.HostMAC}},
		{name: "peer MAC only", attributes: netlink.LinkAttrs{Name: "moved", HardwareAddr: identity.PeerMAC}},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.attributes.Index = 44
			absent, err := hostLinkInventoryAbsent([]netlink.Link{&netlink.Dummy{LinkAttrs: test.attributes}}, identity)
			if err != nil || absent {
				t.Fatalf("matching inventory absent=%t err=%v", absent, err)
			}
		})
	}
	for _, links := range [][]netlink.Link{nil, {&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 2, Name: "eth0", HardwareAddr: net.HardwareAddr{2, 3, 4, 5, 6, 7}}}}} {
		if absent, err := hostLinkInventoryAbsent(links, identity); err != nil || !absent {
			t.Fatalf("unrelated inventory absent=%t err=%v", absent, err)
		}
	}
	for _, links := range [][]netlink.Link{{nil}, {&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "invalid-index"}}}} {
		if absent, err := hostLinkInventoryAbsent(links, identity); err == nil || absent {
			t.Fatalf("malformed inventory absent=%t err=%v", absent, err)
		}
	}
}

// TestLinuxReleasedNetworkCancellationRemainsVisible verifies caller
// cancellation cannot be converted into an absence observation.
func TestLinuxReleasedNetworkCancellationRemainsVisible(t *testing.T) {
	host, spec, _, _, _ := retiredNetworkFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := host.InspectResource(ctx, spec); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled readback error = %v", err)
	}
}
