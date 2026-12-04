//go:build linux

package network

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
)

// TestNFTPublishForwardRequiresDestinationNAT verifies the typed expression
// compiler gates publication on IPS_DST_NAT and scopes inet egress to the
// bridge master plus the source IP protected by the earlier bridge guard.
func TestNFTPublishForwardRequiresDestinationNAT(t *testing.T) {
	config := testConfig("hostops-dnat", "10.213.0.0/24", "10.213.0.1", "md-hd", "md_hd")
	config.ControlPublishAddresses = []string{"127.0.0.1"}
	config.ControlPublishPorts = []PublishPort{{Protocol: "tcp", Port: 18080}}
	config.PreviewPublishAddresses = []string{"192.0.2.10"}
	config.PreviewPublishPorts = []PublishPort{{Protocol: "tcp", Port: 18081}}
	config.AllowedEgress = []domain.EgressEndpoint{{IPv4Address: "203.0.113.10", Protocol: "tcp", Port: 443}}
	scope := linuxTestScope(t, config)
	scope.ControlPortMappings = []domain.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080}}
	scope.PreviewPortMappings = []domain.PortMapping{{Protocol: "tcp", HostAddress: "192.0.2.10", HostPort: 18081, ContainerPort: 8081}}
	scope.EgressAllowlist = append([]domain.EgressEndpoint(nil), config.AllowedEgress...)
	catalog, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := catalog.Resolve(config.NetworkID)
	scope.Network.ConfigurationSHA256 = entry.digest
	identity, err := deriveLinuxLinkIdentity(scope, entry.config)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := compileLinuxFirewallPlan(scope, entry.config, identity)
	if err != nil {
		t.Fatal(err)
	}
	var forward, egress linuxFirewallRule
	for _, rule := range plan.Rules {
		switch rule.Role {
		case "preview-forward":
			forward = rule
		case "egress-allow":
			egress = rule
		}
	}
	if !forward.RequireDestinationNAT {
		t.Fatal("preview forward semantic rule omits destination-NAT requirement")
	}
	expressions, err := nftExpressions(plan, forward)
	if err != nil {
		t.Fatal(err)
	}
	wantedMask := binaryutil.NativeEndian.PutUint32(linuxConntrackStatusDestinationNAT)
	var statusIndex, maskIndex, comparisonIndex, verdictIndex = -1, -1, -1, -1
	for index, expression := range expressions {
		switch value := expression.(type) {
		case *expr.Ct:
			if value.Key == expr.CtKeySTATUS {
				statusIndex = index
			}
		case *expr.Bitwise:
			if bytes.Equal(value.Mask, wantedMask) {
				maskIndex = index
			}
		case *expr.Cmp:
			if value.Op == expr.CmpOpNeq && bytes.Equal(value.Data, binaryutil.NativeEndian.PutUint32(0)) {
				comparisonIndex = index
			}
		case *expr.Verdict:
			if value.Kind == expr.VerdictAccept {
				verdictIndex = index
			}
		}
	}
	if statusIndex < 0 || maskIndex != statusIndex+1 || comparisonIndex != maskIndex+1 || verdictIndex <= comparisonIndex {
		t.Fatalf("DNAT conntrack expression sequence is incomplete: status=%d mask=%d comparison=%d verdict=%d expressions=%#v", statusIndex, maskIndex, comparisonIndex, verdictIndex, expressions)
	}
	var bridgeOutput bool
	for _, expression := range expressions {
		if metadata, ok := expression.(*expr.Meta); ok && metadata.Key == expr.MetaKeyOIFNAME {
			bridgeOutput = true
		}
		if metadata, ok := expression.(*expr.Meta); ok && (metadata.Key == expr.MetaKeyBRIOIFNAME || metadata.Key == expr.MetaKeyBRIIIFNAME) {
			t.Fatal("published forward rule used a bridge-family-only metadata key in an inet chain")
		}
	}
	if !bridgeOutput {
		t.Fatal("published forward rule lacks exact bridge-master oifname match")
	}
	egressExpressions, err := nftExpressions(plan, egress)
	if err != nil {
		t.Fatal(err)
	}
	var bridgeInput bool
	for _, expression := range egressExpressions {
		if metadata, ok := expression.(*expr.Meta); ok && metadata.Key == expr.MetaKeyIIFNAME {
			bridgeInput = true
		}
		if metadata, ok := expression.(*expr.Meta); ok && (metadata.Key == expr.MetaKey(34) || metadata.Key == expr.MetaKeyBRIIIFNAME || metadata.Key == expr.MetaKeyBRIOIFNAME) {
			t.Fatal("egress rule used a VRF-slave or bridge-family-only input metadata key")
		}
	}
	if !bridgeInput || egress.InputIfName != config.BridgeName || egress.SourceIPv4 != scope.Address.String() {
		t.Fatal("egress rule lacks exact bridge-master and source-IP match")
	}
}

// TestNetlinkRouteSnapshotRetainsIdentityMetadata verifies readback preserves
// every field used to reject a same-destination route created by another actor.
func TestNetlinkRouteSnapshotRetainsIdentityMetadata(t *testing.T) {
	destination := netip.MustParsePrefix("10.217.0.0/24")
	snapshot, err := netlinkRouteSnapshot(netlink.Route{
		LinkIndex: 42,
		Dst:       &net.IPNet{IP: net.IP(destination.Addr().AsSlice()), Mask: net.CIDRMask(destination.Bits(), 32)},
		Gw:        net.ParseIP("10.217.0.1").To4(),
		Table:     unix.RT_TABLE_MAIN,
		Scope:     netlink.SCOPE_LINK,
		Type:      unix.RTN_UNICAST,
		Protocol:  netlink.RouteProtocol(unix.RTPROT_KERNEL),
	})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Destination == nil || *snapshot.Destination != destination || snapshot.Gateway != netip.MustParseAddr("10.217.0.1") ||
		snapshot.LinkIndex != 42 || snapshot.Table != unix.RT_TABLE_MAIN || snapshot.Scope != unix.RT_SCOPE_LINK ||
		snapshot.Type != unix.RTN_UNICAST || snapshot.Protocol != unix.RTPROT_KERNEL {
		t.Fatalf("netlinkRouteSnapshot() lost route identity: %#v", snapshot)
	}
}

// TestNFTWildcardDNATRequiresLocalDestination verifies preview rules cannot
// rewrite forwarded traffic or host connections to non-local addresses.
func TestNFTWildcardDNATRequiresLocalDestination(t *testing.T) {
	config := testConfig("hostops-wildcard", "10.214.0.0/24", "10.214.0.1", "md-hw", "md_hw")
	config.AllowWildcardPreview = true
	config.PreviewPublishPorts = []PublishPort{{Protocol: "tcp", Port: 19090}}
	scope := linuxTestScope(t, config)
	scope.PreviewPortMappings = []domain.PortMapping{{Protocol: "tcp", HostPort: 19090, ContainerPort: 9090}}
	catalog, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := catalog.Resolve(config.NetworkID)
	scope.Network.ConfigurationSHA256 = entry.digest
	identity, err := deriveLinuxLinkIdentity(scope, entry.config)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := compileLinuxFirewallPlan(scope, entry.config, identity)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, rule := range plan.Rules {
		if rule.Role != "preview-dnat" && rule.Role != "preview-output-dnat" {
			continue
		}
		checked++
		expressions, compileErr := nftExpressions(plan, rule)
		if compileErr != nil {
			t.Fatal(compileErr)
		}
		var fibIndex, localIndex = -1, -1
		for index, expression := range expressions {
			switch value := expression.(type) {
			case *expr.Fib:
				if value.FlagDADDR && value.ResultADDRTYPE {
					fibIndex = index
				}
			case *expr.Cmp:
				if value.Op == expr.CmpOpEq && bytes.Equal(value.Data, binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)) {
					localIndex = index
				}
			}
		}
		if fibIndex < 0 || localIndex != fibIndex+1 {
			t.Fatalf("wildcard rule %q lacks fib daddr type local: %#v", rule.Role, expressions)
		}
	}
	if checked != 2 {
		t.Fatalf("checked wildcard DNAT rules = %d, want 2", checked)
	}
}
