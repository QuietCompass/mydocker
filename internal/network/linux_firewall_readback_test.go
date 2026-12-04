//go:build linux

package network

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	mnl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// TestNFTDNATMatchesKernelCanonicalDump reproduces the NAT attributes emitted
// by Linux, including implied max registers and PROTO_SPECIFIED, without root.
func TestNFTDNATMatchesKernelCanonicalDump(t *testing.T) {
	attributes := []mnl.Attribute{
		{Type: unix.NFTA_NAT_TYPE, Data: binaryutil.BigEndian.PutUint32(unix.NFT_NAT_DNAT)},
		{Type: unix.NFTA_NAT_FAMILY, Data: binaryutil.BigEndian.PutUint32(unix.NFPROTO_IPV4)},
		{Type: unix.NFTA_NAT_REG_ADDR_MIN, Data: binaryutil.BigEndian.PutUint32(1)},
		{Type: unix.NFTA_NAT_REG_ADDR_MAX, Data: binaryutil.BigEndian.PutUint32(1)},
		{Type: unix.NFTA_NAT_REG_PROTO_MIN, Data: binaryutil.BigEndian.PutUint32(2)},
		{Type: unix.NFTA_NAT_REG_PROTO_MAX, Data: binaryutil.BigEndian.PutUint32(2)},
		{Type: unix.NFTA_NAT_FLAGS, Data: binaryutil.BigEndian.PutUint32(3)}, // MAP_IPS | PROTO_SPECIFIED
	}
	wire, err := mnl.MarshalAttributes(attributes)
	if err != nil {
		t.Fatal(err)
	}
	actual := &expr.NAT{}
	if err := expr.Unmarshal(byte(nftables.TableFamilyINet), wire, actual); err != nil {
		t.Fatal(err)
	}
	expressions, err := nftExpressions(linuxFirewallPlan{Address: netip.MustParseAddr("10.213.0.2")}, linuxFirewallRule{Verdict: "dnat", ContainerPort: 8080})
	if err != nil {
		t.Fatal(err)
	}
	if expected := expressions[len(expressions)-1]; !reflect.DeepEqual(actual, expected) {
		t.Fatalf("kernel NAT dump = %#v, compiled = %#v", actual, expected)
	}
}

// nftReadbackFixture supplies already-decoded kernel evidence for fail-closed
// owner-pair tests; it cannot perform any host mutation.
type nftReadbackFixture struct {
	tables []*nftables.Table
	chains []*nftables.Chain
	rules  map[string][]*nftables.Rule
}

// ListTables returns the fixture inventory for both nftables families.
func (fixture *nftReadbackFixture) ListTables() ([]*nftables.Table, error) {
	return fixture.tables, nil
}

// ListChains returns the fixture base-chain inventory, including corruptions.
func (fixture *nftReadbackFixture) ListChains() ([]*nftables.Chain, error) {
	return fixture.chains, nil
}

// GetRules returns the fixture's ordered rules for the unique chain name.
func (fixture *nftReadbackFixture) GetRules(_ *nftables.Table, chain *nftables.Chain) ([]*nftables.Rule, error) {
	return fixture.rules[chain.Name], nil
}

// firewallReadbackFixture compiles a complete expected pair for corruption
// tests, retaining independently mutable inventories and expression slices.
func firewallReadbackFixture(t *testing.T, plan linuxFirewallPlan) *nftReadbackFixture {
	t.Helper()
	fixture := &nftReadbackFixture{rules: make(map[string][]*nftables.Rule)}
	for _, family := range []nftables.TableFamily{nftables.TableFamilyINet, nftables.TableFamilyBridge} {
		table := &nftables.Table{Name: plan.TableName, Family: family}
		fixture.tables = append(fixture.tables, table)
		for _, chain := range nftBaseChains(table) {
			fixture.chains = append(fixture.chains, chain)
			rules, err := nftRulesForChain(plan, table, chain)
			if err != nil {
				t.Fatal(err)
			}
			fixture.rules[chain.Name] = rules
		}
	}
	return fixture
}

// TestNFTReadbackRequiresAtomicExactPair verifies partial/legacy pairs, dormant
// tables, reordered rules, altered expressions and missing markers fail closed.
func TestNFTReadbackRequiresAtomicExactPair(t *testing.T) {
	plan, _ := firewallPacketTestPlan(t, "10.211.0.2")
	exact := firewallReadbackFixture(t, plan)
	if present, err := inspectNFTFirewall(exact, plan); err != nil || !present {
		t.Fatalf("complete readback = %t, %v", present, err)
	}
	if present, err := inspectNFTFirewall(&nftReadbackFixture{}, plan); err != nil || present {
		t.Fatalf("absent readback = %t, %v", present, err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*nftReadbackFixture)
	}{
		{"legacy-inet-only", func(f *nftReadbackFixture) { f.tables = f.tables[:1] }},
		{"bridge-only", func(f *nftReadbackFixture) { f.tables = f.tables[1:] }},
		{"dormant", func(f *nftReadbackFixture) { f.tables[0].Flags = 1 }},
		{"foreign-family", func(f *nftReadbackFixture) { f.tables[1].Family = nftables.TableFamilyIPv4 }},
		{"wrong-marker", func(f *nftReadbackFixture) { f.rules[linuxFirewallSourceGuardChain][0].UserData = nil }},
		{"missing-guard", func(f *nftReadbackFixture) { f.rules[linuxFirewallSourceGuardChain] = nil }},
		{"reordered-guard", func(f *nftReadbackFixture) {
			rules := f.rules[linuxFirewallSourceGuardChain]
			rules[1], rules[4] = rules[4], rules[1]
		}},
		{"wrong-expression", func(f *nftReadbackFixture) {
			f.rules[linuxFirewallSourceGuardChain][1].Exprs = []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := firewallReadbackFixture(t, plan)
			test.mutate(fixture)
			if present, err := inspectNFTFirewall(fixture, plan); present || !errors.Is(err, ErrUnsafeObservation) {
				t.Fatalf("unsafe readback = %t, %v", present, err)
			}
		})
	}
}
