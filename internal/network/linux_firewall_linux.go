//go:build linux

package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sort"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	linuxConntrackStatusDestinationNAT uint32 = 1 << 5

	// The bridge source guard runs before NF_BR_PRI_BRNF (0), so inet hooks
	// invoked by br_netfilter cannot observe an unvalidated Sandbox source.
	linuxNFTSourceGuardPriority nftables.ChainPriority = -300
)

// nftablesFirewallBackend applies complete per-Sandbox tables through atomic
// netfilter batches and verifies exact rules plus owner UserData on readback.
type nftablesFirewallBackend struct{}

// nftFirewallReadback is the read-only kernel boundary used to verify both
// families together, including during acquisition and cleanup retries.
type nftFirewallReadback interface {
	ListTables() ([]*nftables.Table, error)
	ListChains() ([]*nftables.Chain, error)
	GetRules(*nftables.Table, *nftables.Chain) ([]*nftables.Rule, error)
}

// Preflight proves nftables ruleset read access without creating any object.
func (nftablesFirewallBackend) Preflight(ctx context.Context) error {
	if err := requireLinuxContext(ctx); err != nil {
		return err
	}
	_, err := (&nftables.Conn{}).ListTables()
	if err != nil {
		return fmt.Errorf("inspect nftables tables: %w", err)
	}
	return ctx.Err()
}

// Inspect reports absence only when neither owner table exists. Partial pairs,
// foreign families and non-exact chains/rules never authorize adoption/removal.
func (nftablesFirewallBackend) Inspect(ctx context.Context, plan linuxFirewallPlan) (bool, string, error) {
	if err := requireLinuxContext(ctx); err != nil {
		return false, "", err
	}
	present, err := inspectNFTFirewall(&nftables.Conn{}, plan)
	if err != nil || !present {
		return false, "", err
	}
	evidence, err := firewallEvidenceFor(plan)
	if err != nil {
		return false, "", err
	}
	return true, evidence.SHA256, ctx.Err()
}

// inspectNFTFirewall requires the full atomic inet/bridge pair and compares
// each table against the exact compiled topology before claiming presence.
func inspectNFTFirewall(connection nftFirewallReadback, plan linuxFirewallPlan) (bool, error) {
	tables, err := connection.ListTables()
	if err != nil {
		return false, fmt.Errorf("list nftables tables: %w", err)
	}
	owned := make(map[nftables.TableFamily]*nftables.Table, 2)
	for _, candidate := range tables {
		if candidate.Name == plan.TableName {
			if candidate.Family != nftables.TableFamilyINet && candidate.Family != nftables.TableFamilyBridge || owned[candidate.Family] != nil || candidate.Flags != 0 {
				return false, fmt.Errorf("%w: firewall table has foreign family, flags or duplicate identity", ErrUnsafeObservation)
			}
			owned[candidate.Family] = candidate
		}
	}
	if len(owned) == 0 {
		return false, nil
	}
	if len(owned) != 2 {
		return false, fmt.Errorf("%w: owner firewall table pair is incomplete", ErrUnsafeObservation)
	}
	chains, err := connection.ListChains()
	if err != nil {
		return false, fmt.Errorf("list nftables chains: %w", err)
	}
	for _, family := range []nftables.TableFamily{nftables.TableFamilyINet, nftables.TableFamilyBridge} {
		if err := inspectNFTTable(connection, plan, owned[family], chains); err != nil {
			return false, err
		}
	}
	return true, nil
}

// inspectNFTTable validates every base-chain attribute and ordered expression
// plus owner marker within one member of the atomic firewall pair.
func inspectNFTTable(connection nftFirewallReadback, plan linuxFirewallPlan, table *nftables.Table, chains []*nftables.Chain) error {
	expectedChains := nftBaseChains(table)
	actualChains := make(map[string]*nftables.Chain, len(expectedChains))
	for _, chain := range chains {
		if chain.Table != nil && chain.Table.Name == table.Name && chain.Table.Family == table.Family {
			actualChains[chain.Name] = chain
		}
	}
	if len(actualChains) != len(expectedChains) {
		return fmt.Errorf("%w: owner firewall table has an unexpected chain set", ErrUnsafeObservation)
	}
	for name, expected := range expectedChains {
		actual := actualChains[name]
		if actual == nil || !sameNFTChain(actual, expected) {
			return fmt.Errorf("%w: owner firewall chain %q differs", ErrUnsafeObservation, name)
		}
		expectedRules, compileErr := nftRulesForChain(plan, table, expected)
		if compileErr != nil {
			return compileErr
		}
		actualRules, getErr := connection.GetRules(table, actual)
		if getErr != nil {
			return fmt.Errorf("read nftables rules for %q: %w", name, getErr)
		}
		if len(actualRules) != len(expectedRules) {
			return fmt.Errorf("%w: owner firewall chain %q has an unexpected rule count", ErrUnsafeObservation, name)
		}
		for index := range expectedRules {
			if !bytes.Equal(actualRules[index].UserData, expectedRules[index].UserData) || !reflect.DeepEqual(actualRules[index].Exprs, expectedRules[index].Exprs) {
				return fmt.Errorf("%w: owner firewall rule %s[%d] differs", ErrUnsafeObservation, name, index)
			}
		}
	}
	return nil
}

// Ensure creates the entire source-guard/policy pair in one atomic batch and
// never replaces existing or partially present unverified tables.
func (backend nftablesFirewallBackend) Ensure(ctx context.Context, plan linuxFirewallPlan) error {
	present, _, err := backend.Inspect(ctx, plan)
	if err != nil || present {
		return err
	}
	connection := &nftables.Conn{}
	for _, family := range []nftables.TableFamily{nftables.TableFamilyINet, nftables.TableFamilyBridge} {
		table := connection.AddTable(&nftables.Table{Name: plan.TableName, Family: family})
		chains := nftBaseChains(table)
		names := make([]string, 0, len(chains))
		for name := range chains {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			chain := connection.AddChain(chains[name])
			rules, compileErr := nftRulesForChain(plan, table, chain)
			if compileErr != nil {
				return compileErr
			}
			for _, rule := range rules {
				connection.AddRule(rule)
			}
		}
	}
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("commit owner nftables table: %w", err)
	}
	return ctx.Err()
}

// Remove atomically deletes both families only after their full exact
// readback has authorized cleanup; an incomplete pair is never adopted.
func (backend nftablesFirewallBackend) Remove(ctx context.Context, plan linuxFirewallPlan) error {
	present, _, err := backend.Inspect(ctx, plan)
	if err != nil || !present {
		return err
	}
	connection := &nftables.Conn{}
	connection.DelTable(&nftables.Table{Name: plan.TableName, Family: nftables.TableFamilyINet})
	connection.DelTable(&nftables.Table{Name: plan.TableName, Family: nftables.TableFamilyBridge})
	if err := connection.Flush(); err != nil {
		return fmt.Errorf("delete owner nftables table: %w", err)
	}
	return ctx.Err()
}

// nftBaseChains returns the exact family-specific topology. The bridge guard
// precedes br_netfilter and identifies the physical veth with ordinary iifname.
func nftBaseChains(table *nftables.Table) map[string]*nftables.Chain {
	accept := nftables.ChainPolicyAccept
	if table.Family == nftables.TableFamilyBridge {
		priority := linuxNFTSourceGuardPriority
		return map[string]*nftables.Chain{
			linuxFirewallSourceGuardChain: {Name: linuxFirewallSourceGuardChain, Table: table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookPrerouting, Priority: &priority, Policy: &accept},
		}
	}
	return map[string]*nftables.Chain{
		linuxFirewallPreroutingChain: {Name: linuxFirewallPreroutingChain, Table: table, Type: nftables.ChainTypeNAT, Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityNATDest, Policy: &accept},
		linuxFirewallOutputChain:     {Name: linuxFirewallOutputChain, Table: table, Type: nftables.ChainTypeNAT, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityNATDest, Policy: &accept},
		linuxFirewallInputChain:      {Name: linuxFirewallInputChain, Table: table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &accept},
		linuxFirewallForwardChain:    {Name: linuxFirewallForwardChain, Table: table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &accept},
	}
}

// sameNFTChain compares every behavior-bearing base-chain attribute.
func sameNFTChain(actual, expected *nftables.Chain) bool {
	return actual.Name == expected.Name && actual.Type == expected.Type &&
		equalChainHook(actual.Hooknum, expected.Hooknum) && equalChainPriority(actual.Priority, expected.Priority) &&
		equalChainPolicy(actual.Policy, expected.Policy) && actual.Device == expected.Device
}

// equalChainHook compares optional hook values rather than pointer identity.
func equalChainHook(left, right *nftables.ChainHook) bool {
	return left != nil && right != nil && *left == *right
}

// equalChainPriority compares optional priority values rather than pointer identity.
func equalChainPriority(left, right *nftables.ChainPriority) bool {
	return left != nil && right != nil && *left == *right
}

// equalChainPolicy compares optional policy values rather than pointer identity.
func equalChainPolicy(left, right *nftables.ChainPolicy) bool {
	return left != nil && right != nil && *left == *right
}

// nftRulesForChain compiles backend-neutral semantics to typed nft expressions.
func nftRulesForChain(plan linuxFirewallPlan, table *nftables.Table, chain *nftables.Chain) ([]*nftables.Rule, error) {
	var result []*nftables.Rule
	for _, semantic := range plan.Rules {
		if semantic.Chain != chain.Name {
			continue
		}
		expressions, err := nftExpressions(plan, semantic)
		if err != nil {
			return nil, err
		}
		result = append(result, &nftables.Rule{Table: table, Chain: chain, Exprs: expressions, UserData: []byte(semantic.UserData)})
	}
	return result, nil
}

// nftExpressions compiles exact inet or bridge source-guard predicates. Wire
// defaults that Linux canonicalizes are explicit so dump equality is stable.
func nftExpressions(plan linuxFirewallPlan, rule linuxFirewallRule) ([]expr.Any, error) {
	var expressions []expr.Any
	if rule.IPv4 {
		if rule.Chain == linuxFirewallSourceGuardChain {
			expressions = append(expressions, &expr.Meta{Key: expr.MetaKeyPROTOCOL, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(unix.ETH_P_IP)})
		} else {
			expressions = append(expressions,
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
			)
		}
	}
	if rule.InputIfName != "" {
		// Bridge prerouting observes the physical veth; inet observes the
		// master and requires the address validated by that earlier guard.
		expressions = append(expressions, nftInterfaceMatch(expr.MetaKeyIIFNAME, rule.InputIfName)...)
	}
	if rule.SourceMAC != "" {
		mac, err := net.ParseMAC(rule.SourceMAC)
		if err != nil || len(mac) != 6 || mac.String() != rule.SourceMAC {
			return nil, errors.New("firewall source MAC must be canonical Ethernet")
		}
		expressions = append(expressions, nftPayloadMatch(expr.PayloadBaseLLHeader, 6, mac)...)
	}
	if rule.ARPOperation != 0 {
		arp, err := nftARPSourceMatch(rule)
		if err != nil {
			return nil, err
		}
		expressions = append(expressions, arp...)
	}
	if rule.OutputIfName != "" {
		// Routed traffic exits through the bridge master in an inet chain;
		// exact destination matching supplies the per-Sandbox boundary.
		expressions = append(expressions, nftInterfaceMatch(expr.MetaKeyOIFNAME, rule.OutputIfName)...)
	}
	if rule.RequireLocalDestination {
		expressions = append(expressions,
			&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
		)
	}
	if rule.SourceIPv4 != "" && rule.ARPOperation == 0 {
		address, err := canonicalIPv4Bytes(rule.SourceIPv4)
		if err != nil {
			return nil, err
		}
		expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: address})
	}
	if rule.DestinationIPv4 != "" {
		address, err := canonicalIPv4Bytes(rule.DestinationIPv4)
		if err != nil {
			return nil, err
		}
		expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: address})
	}
	if rule.Protocol != "" {
		protocol, err := nftProtocol(rule.Protocol)
		if err != nil {
			return nil, err
		}
		expressions = append(expressions, &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}})
	}
	port := rule.HostPort
	if rule.Role == "egress-allow" || rule.Role == "host-egress-allow" || len(rule.Role) >= len("-forward") && rule.Role[len(rule.Role)-len("-forward"):] == "-forward" {
		port = rule.ContainerPort
	}
	if port != 0 {
		expressions = append(expressions, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(uint16(port))})
	}
	if rule.Role == "host-established" || rule.Role == "egress-established" || rule.Role == "ingress-established" {
		mask := expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED
		expressions = append(expressions,
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(mask), Xor: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		)
	}
	if rule.RequireDestinationNAT {
		expressions = append(expressions,
			&expr.Ct{Register: 1, Key: expr.CtKeySTATUS},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(linuxConntrackStatusDestinationNAT), Xor: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		)
	}
	switch rule.Verdict {
	case "continue":
		expressions = append(expressions, &expr.Verdict{Kind: expr.VerdictContinue})
	case "accept":
		expressions = append(expressions, &expr.Verdict{Kind: expr.VerdictAccept})
	case "drop":
		expressions = append(expressions, &expr.Verdict{Kind: expr.VerdictDrop})
	case "dnat":
		if !plan.Address.Is4() || rule.ContainerPort == 0 {
			return nil, errors.New("DNAT rule requires target IPv4 address and port")
		}
		expressions = append(expressions,
			&expr.Immediate{Register: 1, Data: plan.Address.AsSlice()},
			&expr.Immediate{Register: 2, Data: binaryutil.BigEndian.PutUint16(uint16(rule.ContainerPort))},
			&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegAddrMax: 1, RegProtoMin: 2, RegProtoMax: 2, Specified: true},
		)
	default:
		return nil, fmt.Errorf("unsupported firewall verdict %q", rule.Verdict)
	}
	return expressions, nil
}

// nftARPSourceMatch admits only Ethernet/IPv4 ARP request/reply messages with
// the allocated sender IP and peer MAC. Header widths and opcode are checked
// before fixed sender offsets (RFC 826), preventing alternate-layout spoofing.
func nftARPSourceMatch(rule linuxFirewallRule) ([]expr.Any, error) {
	if rule.Chain != linuxFirewallSourceGuardChain || rule.ARPOperation != 1 && rule.ARPOperation != 2 {
		return nil, errors.New("ARP source guard requires the bridge chain and request/reply opcode")
	}
	address, err := canonicalIPv4Bytes(rule.SourceIPv4)
	if err != nil {
		return nil, err
	}
	mac, err := net.ParseMAC(rule.SourceMAC)
	if err != nil || len(mac) != 6 {
		return nil, errors.New("ARP source guard requires an Ethernet sender MAC")
	}
	header := []byte{0, unix.ARPHRD_ETHER, 0x08, 0x00, 6, 4, 0, byte(rule.ARPOperation)}
	expressions := []expr.Any{&expr.Meta{Key: expr.MetaKeyPROTOCOL, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(unix.ETH_P_ARP)}}
	expressions = append(expressions, nftPayloadMatch(expr.PayloadBaseNetworkHeader, 0, header)...)
	expressions = append(expressions, nftPayloadMatch(expr.PayloadBaseNetworkHeader, 8, mac)...)
	expressions = append(expressions, nftPayloadMatch(expr.PayloadBaseNetworkHeader, 14, address)...)
	return expressions, nil
}

// nftPayloadMatch compares exact bytes at a checked link/network header offset
// without host-endian integer conversions or shell-generated predicates.
func nftPayloadMatch(base expr.PayloadBase, offset uint32, data []byte) []expr.Any {
	return []expr.Any{&expr.Payload{DestRegister: 1, Base: base, Offset: offset, Len: uint32(len(data))}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data}}
}

// nftInterfaceMatch loads and compares one fixed-size Linux interface name.
func nftInterfaceMatch(key expr.MetaKey, name string) []expr.Any {
	data := make([]byte, unix.IFNAMSIZ)
	copy(data, name)
	return []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data}}
}

// canonicalIPv4Bytes returns one four-byte canonical address.
func canonicalIPv4Bytes(value string) ([]byte, error) {
	address, err := netip.ParseAddr(value)
	if err != nil || !address.Is4() || address.String() != value {
		return nil, fmt.Errorf("firewall address %q is not canonical IPv4", value)
	}
	octets := address.As4()
	return octets[:], nil
}

// nftProtocol maps the only protocols accepted by the public M4C schema.
func nftProtocol(value string) (byte, error) {
	switch value {
	case "tcp":
		return unix.IPPROTO_TCP, nil
	case "udp":
		return unix.IPPROTO_UDP, nil
	default:
		return 0, fmt.Errorf("unsupported firewall protocol %q", value)
	}
}
