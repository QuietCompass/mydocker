//go:build linux

package network

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// firewallPacketTestPlan creates a distinct Sandbox on a shared bridge so
// compiled-packet tests can check source identity and cross-Sandbox isolation.
func firewallPacketTestPlan(t *testing.T, address string) (linuxFirewallPlan, linuxLinkIdentity) {
	t.Helper()
	config := testConfig("packet-test", "10.211.0.0/24", "10.211.0.1", "md-packet", "md_packet")
	config.AllowedEgress = []domain.EgressEndpoint{{IPv4Address: "203.0.113.10", Protocol: "udp", Port: 443}}
	scope := linuxTestScope(t, config)
	scope.Address = netip.MustParseAddr(address)
	scope.EgressAllowlist = append([]domain.EgressEndpoint(nil), config.AllowedEgress...)
	owner, err := ownership.NewOwnerKey(operation.OperationID("op-"+address), operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-" + address}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	scope.Owner, scope.SandboxID, scope.Namespace.Owner = owner, domain.SandboxID(owner.Target.ID), owner
	catalog, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := catalog.Resolve(config.NetworkID)
	scope.Network.ConfigurationSHA256 = entry.digest
	identity, err := deriveLinuxLinkIdentity(scope, config)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := compileLinuxFirewallPlan(scope, config, identity)
	if err != nil {
		t.Fatal(err)
	}
	return plan, identity
}

// nftTestPacket supplies independent Ethernet and network-header bytes to a
// small compiled-expression evaluator; tests never enter a network namespace.
type nftTestPacket struct {
	input     string
	family    byte
	ethernet  []byte
	network   []byte
	transport []byte
}

// evalNFTTestChain interprets only the production predicate subset used here.
// Unknown opcodes fail tests instead of silently assuming the rule matched.
func evalNFTTestChain(t *testing.T, plan linuxFirewallPlan, chain string, packet nftTestPacket) expr.VerdictKind {
	t.Helper()
	for _, rule := range plan.Rules {
		if rule.Chain != chain {
			continue
		}
		expressions, err := nftExpressions(plan, rule)
		if err != nil {
			t.Fatal(err)
		}
		registers := make(map[uint32][]byte)
		matched := true
		for _, expression := range expressions {
			if !matched {
				break
			}
			switch value := expression.(type) {
			case *expr.Meta:
				switch value.Key {
				case expr.MetaKeyIIFNAME:
					registers[value.Register] = make([]byte, unix.IFNAMSIZ)
					copy(registers[value.Register], packet.input)
				case expr.MetaKeyOIFNAME:
					registers[value.Register] = make([]byte, unix.IFNAMSIZ)
					copy(registers[value.Register], "operator-egress")
				case expr.MetaKeyPROTOCOL:
					registers[value.Register] = packet.ethernet[12:14]
				case expr.MetaKeyNFPROTO:
					registers[value.Register] = []byte{packet.family}
				case expr.MetaKeyL4PROTO:
					registers[value.Register] = packet.network[9:10]
				default:
					t.Fatalf("unsupported test metadata key %d", value.Key)
				}
			case *expr.Payload:
				var data []byte
				switch value.Base {
				case expr.PayloadBaseLLHeader:
					data = packet.ethernet
				case expr.PayloadBaseNetworkHeader:
					data = packet.network
				case expr.PayloadBaseTransportHeader:
					data = packet.transport
				default:
					t.Fatalf("unsupported payload base %d", value.Base)
				}
				if uint64(value.Offset)+uint64(value.Len) > uint64(len(data)) {
					matched = false
				} else {
					registers[value.DestRegister] = data[value.Offset : value.Offset+value.Len]
				}
			case *expr.Cmp:
				equal := bytes.Equal(registers[value.Register], value.Data)
				matched = value.Op == expr.CmpOpEq && equal || value.Op == expr.CmpOpNeq && !equal
			case *expr.Ct:
				if value.Key != expr.CtKeySTATE {
					t.Fatalf("unsupported conntrack key %d", value.Key)
				}
				registers[value.Register] = binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW)
			case *expr.Bitwise:
				data := registers[value.SourceRegister]
				result := make([]byte, value.Len)
				for index := range result {
					result[index] = data[index]&value.Mask[index] ^ value.Xor[index]
				}
				registers[value.DestRegister] = result
			case *expr.Verdict:
				if value.Kind != expr.VerdictContinue {
					return value.Kind
				}
			default:
				t.Fatalf("unsupported test expression %T", expression)
			}
		}
	}
	return expr.VerdictAccept // all production base chains have accept policy
}

// nftIPv4TestPacket constructs fixed network-order bytes independently of the
// compiler; source identity and UDP destination drive the policy expectations.
func nftIPv4TestPacket(identity linuxLinkIdentity, source, destination string) nftTestPacket {
	ethernet := make([]byte, 14)
	copy(ethernet[6:12], identity.PeerMAC)
	copy(ethernet[12:14], []byte{0x08, 0x00})
	network := make([]byte, 20)
	network[0], network[9] = 0x45, unix.IPPROTO_UDP
	copy(network[12:16], net.ParseIP(source).To4())
	copy(network[16:20], net.ParseIP(destination).To4())
	return nftTestPacket{input: identity.HostName, family: unix.NFPROTO_BRIDGE, ethernet: ethernet, network: network, transport: []byte{0x30, 0x39, 0x01, 0xbb, 0, 8, 0, 0}}
}

// TestNFTBridgeGuardRejectsSpoofingAndAlternateProtocols exercises compiled
// offsets and byte order against IPv4, ARP, IPv6 and malformed raw frames.
func TestNFTBridgeGuardRejectsSpoofingAndAlternateProtocols(t *testing.T) {
	plan, identity := firewallPacketTestPlan(t, "10.211.0.2")
	base := nftIPv4TestPacket(identity, "10.211.0.2", "203.0.113.10")
	for _, test := range []struct {
		name   string
		mutate func(*nftTestPacket)
		want   expr.VerdictKind
	}{
		{"exact-ipv4", func(*nftTestPacket) {}, expr.VerdictAccept},
		{"foreign-interface", func(p *nftTestPacket) { p.input = "operator0" }, expr.VerdictAccept},
		{"spoof-ipv4", func(p *nftTestPacket) { p.network[15] = 3 }, expr.VerdictDrop},
		{"spoof-mac", func(p *nftTestPacket) { p.ethernet[11] ^= 1 }, expr.VerdictDrop},
		{"ipv6", func(p *nftTestPacket) { copy(p.ethernet[12:14], []byte{0x86, 0xdd}) }, expr.VerdictDrop},
		{"vlan", func(p *nftTestPacket) { copy(p.ethernet[12:14], []byte{0x81, 0x00}) }, expr.VerdictDrop},
		{"arp-request", func(p *nftTestPacket) { nftARPTestPacket(p, identity, 1) }, expr.VerdictAccept},
		{"arp-reply", func(p *nftTestPacket) { nftARPTestPacket(p, identity, 2) }, expr.VerdictAccept},
		{"arp-spoof-ip", func(p *nftTestPacket) { nftARPTestPacket(p, identity, 2); p.network[17] = 3 }, expr.VerdictDrop},
		{"arp-spoof-sender-mac", func(p *nftTestPacket) { nftARPTestPacket(p, identity, 2); p.network[13] ^= 1 }, expr.VerdictDrop},
		{"arp-hardware-width", func(p *nftTestPacket) { nftARPTestPacket(p, identity, 1); p.network[4] = 8 }, expr.VerdictDrop},
		{"arp-rarp", func(p *nftTestPacket) { nftARPTestPacket(p, identity, 3) }, expr.VerdictDrop},
		{"truncated-arp", func(p *nftTestPacket) { nftARPTestPacket(p, identity, 1); p.network = p.network[:10] }, expr.VerdictDrop},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet := base
			packet.ethernet, packet.network = append([]byte(nil), base.ethernet...), append([]byte(nil), base.network...)
			test.mutate(&packet)
			if got := evalNFTTestChain(t, plan, linuxFirewallSourceGuardChain, packet); got != test.want {
				t.Fatalf("compiled source guard verdict = %v, want %v", got, test.want)
			}
		})
	}
	chain := nftBaseChains(&nftables.Table{Family: nftables.TableFamilyBridge})[linuxFirewallSourceGuardChain]
	if *chain.Hooknum != *nftables.ChainHookPrerouting || *chain.Priority >= 0 || *chain.Policy != nftables.ChainPolicyAccept {
		t.Fatalf("source guard must precede br_netfilter on bridge prerouting: %+v", chain)
	}
}

// nftARPTestPacket constructs RFC 826 bytes with Ethernet/IPv4 widths and the
// owned sender fields; callers deliberately corrupt independent offsets.
func nftARPTestPacket(packet *nftTestPacket, identity linuxLinkIdentity, opcode byte) {
	copy(packet.ethernet[12:14], []byte{0x08, 0x06})
	packet.network = make([]byte, 28)
	copy(packet.network[:8], []byte{0, 1, 8, 0, 6, 4, 0, opcode})
	copy(packet.network[8:14], identity.PeerMAC)
	copy(packet.network[14:18], []byte{10, 211, 0, 2})
	copy(packet.network[24:28], []byte{10, 211, 0, 1})
}

// TestNFTSharedBridgePoliciesRemainIndependent verifies two Sandbox tables
// accept each other's authorized traffic but cannot borrow each other's source
// identity to evade default-deny in either host input or routed forwarding.
func TestNFTSharedBridgePoliciesRemainIndependent(t *testing.T) {
	first, firstIdentity := firewallPacketTestPlan(t, "10.211.0.2")
	second, secondIdentity := firewallPacketTestPlan(t, "10.211.0.3")
	for index, own := range []struct {
		plan     linuxFirewallPlan
		identity linuxLinkIdentity
	}{{first, firstIdentity}, {second, secondIdentity}} {
		for _, destination := range []string{"203.0.113.10", "203.0.113.11"} {
			packet := nftIPv4TestPacket(own.identity, own.plan.Address.String(), destination)
			for _, guard := range []linuxFirewallPlan{first, second} {
				if evalNFTTestChain(t, guard, linuxFirewallSourceGuardChain, packet) != expr.VerdictAccept {
					t.Fatalf("Sandbox %d was rejected by another owner's source guard", index)
				}
			}
			packet.input, packet.family = own.plan.BridgeName, unix.NFPROTO_IPV4
			for _, chain := range []string{linuxFirewallInputChain, linuxFirewallForwardChain} {
				dropped := false
				for _, policy := range []linuxFirewallPlan{first, second} {
					dropped = dropped || evalNFTTestChain(t, policy, chain, packet) == expr.VerdictDrop
				}
				if dropped != (destination == "203.0.113.11") {
					t.Fatalf("Sandbox %d %s destination %s dropped=%t", index, chain, destination, dropped)
				}
			}
		}
	}
	spoof := nftIPv4TestPacket(firstIdentity, second.Address.String(), "203.0.113.10")
	if evalNFTTestChain(t, first, linuxFirewallSourceGuardChain, spoof) != expr.VerdictDrop {
		t.Fatal("first Sandbox borrowed the second Sandbox source address")
	}
}
