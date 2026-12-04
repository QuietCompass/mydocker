//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// netlinkRouteBackend implements structured host and namespace-local network
// operations without shell command construction.
type netlinkRouteBackend struct{}

// InspectBridge reads the exact operator-managed bridge identity and IPv4 state.
func (netlinkRouteBackend) InspectBridge(ctx context.Context, config Config) (linuxBridgeSnapshot, error) {
	if err := requireLinuxContext(ctx); err != nil {
		return linuxBridgeSnapshot{}, err
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return linuxBridgeSnapshot{}, fmt.Errorf("open host rtnetlink handle: %w", err)
	}
	defer handle.Delete()
	link, err := handle.LinkByName(config.BridgeName)
	if isLinkNotFound(err) {
		return linuxBridgeSnapshot{}, nil
	}
	if err != nil {
		return linuxBridgeSnapshot{}, fmt.Errorf("inspect bridge %q: %w", config.BridgeName, err)
	}
	addresses, err := handle.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return linuxBridgeSnapshot{}, fmt.Errorf("inspect bridge IPv4 addresses: %w", err)
	}
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		prefix, convertErr := netlinkAddressPrefix(address)
		if convertErr != nil {
			return linuxBridgeSnapshot{}, convertErr
		}
		prefixes = append(prefixes, prefix)
	}
	attributes := link.Attrs()
	return linuxBridgeSnapshot{
		Present: true, Name: attributes.Name, Kind: link.Type(), Index: attributes.Index,
		Alias: attributes.Alias, Up: attributes.Flags&net.FlagUp != 0, IPv4Addresses: prefixes,
	}, ctx.Err()
}

// InspectLink reads both veth endpoints through separate netlink sockets, with
// the target socket created from the receipt-bound namespace descriptor. A
// disposable namespace helper independently reads the exact peer IPv6 switch.
func (netlinkRouteBackend) InspectLink(ctx context.Context, identity linuxLinkIdentity, namespaceFD int) (linuxLinkSnapshot, error) {
	if err := requireNamespaceFD(ctx, namespaceFD); err != nil {
		return linuxLinkSnapshot{}, err
	}
	host, target, err := openRouteHandles(namespaceFD)
	if err != nil {
		return linuxLinkSnapshot{}, err
	}
	defer host.Delete()
	defer target.Delete()

	snapshot := linuxLinkSnapshot{HostName: identity.HostName, PeerName: identity.PeerName}
	hostLink, hostErr := host.LinkByName(identity.HostName)
	if hostErr != nil && !isLinkNotFound(hostErr) {
		return linuxLinkSnapshot{}, fmt.Errorf("inspect host veth: %w", hostErr)
	}
	peerLink, peerErr := target.LinkByName(identity.PeerName)
	if peerErr != nil && !isLinkNotFound(peerErr) {
		return linuxLinkSnapshot{}, fmt.Errorf("inspect target veth: %w", peerErr)
	}
	if hostErr == nil {
		attributes := hostLink.Attrs()
		snapshot.HostPresent = true
		snapshot.HostKind = hostLink.Type()
		snapshot.HostName = attributes.Name
		snapshot.HostIndex = attributes.Index
		snapshot.HostPeer = attributes.ParentIndex
		snapshot.HostAlias = attributes.Alias
		snapshot.HostMAC = attributes.HardwareAddr.String()
		snapshot.HostMaster = attributes.MasterIndex
		snapshot.HostUp = attributes.Flags&net.FlagUp != 0
		if attributes.MasterIndex != 0 {
			protocol, protocolErr := host.LinkGetProtinfo(hostLink)
			if protocolErr != nil {
				return linuxLinkSnapshot{}, fmt.Errorf("inspect bridge port flags: %w", protocolErr)
			}
			snapshot.PortIsolated = protocol.Isolated
		}
	}
	if peerErr == nil {
		attributes := peerLink.Attrs()
		snapshot.PeerPresent = true
		snapshot.PeerKind = peerLink.Type()
		snapshot.PeerName = attributes.Name
		snapshot.PeerIndex = attributes.Index
		snapshot.PeerHost = attributes.ParentIndex
		snapshot.PeerAlias = attributes.Alias
		snapshot.PeerMAC = attributes.HardwareAddr.String()
		snapshot.PeerUp = attributes.Flags&net.FlagUp != 0
		snapshot.PeerIPv6Disabled, err = peerIPv6Policy(ctx, namespaceFD, identity, attributes.Index, false)
		if err != nil {
			return linuxLinkSnapshot{}, fmt.Errorf("inspect owned peer IPv6 switch: %w", err)
		}
		addresses, listErr := target.AddrList(peerLink, netlink.FAMILY_ALL)
		if listErr != nil {
			return linuxLinkSnapshot{}, fmt.Errorf("inspect target addresses: %w", listErr)
		}
		for _, address := range addresses {
			prefix, convertErr := netlinkAddressPrefix(address)
			if convertErr != nil {
				return linuxLinkSnapshot{}, convertErr
			}
			if prefix.Addr().Is4() {
				snapshot.IPv4 = append(snapshot.IPv4, prefix)
			} else if prefix.Addr().Is6() {
				snapshot.IPv6 = append(snapshot.IPv6, prefix)
			}
		}
		routes, listErr := collectLinkIPv4Routes(target, attributes.Index)
		if listErr != nil {
			return linuxLinkSnapshot{}, fmt.Errorf("inspect target IPv4 routes: %w", listErr)
		}
		snapshot.IPv4Routes = routes
	}
	return snapshot, ctx.Err()
}

// netlinkRouteLister is the narrow production seam used to verify that route
// collection requests every table before checking all output-link references.
type netlinkRouteLister interface {
	RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error)
}

// collectLinkIPv4Routes obtains every IPv4 table before selecting routes whose
// top-level or multipath output references the exact peer. Filtering by OIF in
// netlink would hide multipath routes; RT_FILTER_TABLE with RT_TABLE_UNSPEC is
// also required to retain non-main tables in the pinned netlink dependency.
func collectLinkIPv4Routes(lister netlinkRouteLister, linkIndex int) ([]linuxRouteSnapshot, error) {
	if lister == nil || linkIndex <= 0 {
		return nil, errors.New("IPv4 route collection requires a lister and positive output-link index")
	}
	filter := &netlink.Route{Table: unix.RT_TABLE_UNSPEC}
	routes, err := lister.RouteListFiltered(netlink.FAMILY_V4, filter, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	result := make([]linuxRouteSnapshot, 0, len(routes))
	for _, route := range routes {
		referencesPeer := route.LinkIndex == linkIndex
		for _, nextHop := range route.MultiPath {
			if nextHop != nil && nextHop.LinkIndex == linkIndex {
				referencesPeer = true
			}
		}
		if !referencesPeer {
			continue
		}
		converted, convertErr := netlinkRouteSnapshot(route)
		if convertErr != nil {
			return nil, convertErr
		}
		result = append(result, converted)
	}
	return result, nil
}

// CreateLink creates a cross-namespace veth pair and explicitly sets both
// ownership aliases; Linux does not reliably apply IFLA_IFALIAS during LinkAdd.
// Only this successful creation call may initialize an alias-free fresh pair.
func (netlinkRouteBackend) CreateLink(ctx context.Context, identity linuxLinkIdentity, namespaceFD int) error {
	if err := requireNamespaceFD(ctx, namespaceFD); err != nil {
		return err
	}
	host, target, err := openRouteHandles(namespaceFD)
	if err != nil {
		return err
	}
	defer host.Delete()
	defer target.Delete()
	return createLinkPair(ctx, host, target, identity, namespaceFD)
}

// netlinkPairOps is the narrow creation seam shared by namespace-bound route
// handles and non-privileged tests of fresh-pair initialization and rollback.
type netlinkPairOps interface {
	LinkAdd(netlink.Link) error
	LinkByName(string) (netlink.Link, error)
	LinkSetAlias(netlink.Link, string) error
	LinkDel(netlink.Link) error
}

// freshLinkPairProof exists only inside one successful LinkAdd invocation.
// Its fixed indices and borrowed namespace FD never authorize later adoption
// or recovery of an incompletely initialized pair.
type freshLinkPairProof struct {
	hostIndex   int
	peerIndex   int
	namespaceFD int
}

// createLinkPair initializes aliases only after successful exclusive LinkAdd
// and reciprocal identity readback. Subsequent mutations retain that first
// proof; ambiguous observations leave resources untouched for explicit recovery.
func createLinkPair(ctx context.Context, host, target netlinkPairOps, identity linuxLinkIdentity, namespaceFD int) error {
	if err := requireNamespaceFD(ctx, namespaceFD); err != nil {
		return err
	}
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: identity.HostName, Alias: identity.HostAlias, HardwareAddr: identity.HostMAC},
		PeerName:  identity.PeerName, PeerHardwareAddr: identity.PeerMAC, PeerNamespace: netlink.NsFd(namespaceFD),
	}
	if err := host.LinkAdd(veth); err != nil {
		return fmt.Errorf("create owner-bound veth pair: %w", err)
	}
	hostLink, peer, err := inspectFreshLinkPair(host, target, identity, namespaceFD, nil)
	if err != nil {
		return fmt.Errorf("prove newly created veth pair before alias initialization: %w", err)
	}
	proof := freshLinkPairProof{hostIndex: hostLink.Attrs().Index, peerIndex: peer.Attrs().Index, namespaceFD: namespaceFD}
	if err := host.LinkSetAlias(hostLink, identity.HostAlias); err != nil {
		return rollbackCreatedLink(host, target, identity, proof, fmt.Errorf("set host veth owner alias: %w", err))
	}
	hostLink, peer, err = inspectFreshLinkPair(host, target, identity, namespaceFD, &proof)
	if err != nil || hostLink.Attrs().Alias != identity.HostAlias {
		return rollbackCreatedLink(host, target, identity, proof, errors.Join(err, errors.New("host veth owner alias lacks exact readback")))
	}
	if err := target.LinkSetAlias(peer, identity.PeerAlias); err != nil {
		return rollbackCreatedLink(host, target, identity, proof, fmt.Errorf("set target veth owner alias: %w", err))
	}
	hostLink, peer, err = inspectFreshLinkPair(host, target, identity, namespaceFD, &proof)
	if err != nil || hostLink.Attrs().Alias != identity.HostAlias || peer.Attrs().Alias != identity.PeerAlias {
		return rollbackCreatedLink(host, target, identity, proof, errors.Join(err, errors.New("veth owner aliases lack exact final readback")))
	}
	if err := ctx.Err(); err != nil {
		return rollbackCreatedLink(host, target, identity, proof, err)
	}
	return nil
}

// inspectFreshLinkPair permits empty aliases only during a current successful
// creation call. Names, kinds, MACs, reciprocal indices and any fixed proof must
// match; nonempty foreign aliases and changed indices never authorize mutation.
func inspectFreshLinkPair(host, target netlinkPairOps, identity linuxLinkIdentity, namespaceFD int, proof *freshLinkPairProof) (netlink.Link, netlink.Link, error) {
	hostLink, hostErr := host.LinkByName(identity.HostName)
	peer, peerErr := target.LinkByName(identity.PeerName)
	if hostErr != nil || peerErr != nil {
		return nil, nil, errors.Join(ErrUnsafeObservation, hostErr, peerErr, errors.New("cannot inspect both newly created veth endpoints"))
	}
	if hostLink == nil || peer == nil || hostLink.Attrs() == nil || peer.Attrs() == nil {
		return nil, nil, fmt.Errorf("%w: newly created veth endpoint has no link attributes", ErrUnsafeObservation)
	}
	hostAttrs, peerAttrs := hostLink.Attrs(), peer.Attrs()
	if hostLink.Type() != "veth" || peer.Type() != "veth" || hostAttrs.Name != identity.HostName || peerAttrs.Name != identity.PeerName ||
		hostAttrs.Index <= 0 || peerAttrs.Index <= 0 || hostAttrs.ParentIndex != peerAttrs.Index || peerAttrs.ParentIndex != hostAttrs.Index ||
		hostAttrs.HardwareAddr.String() != identity.HostMAC.String() || peerAttrs.HardwareAddr.String() != identity.PeerMAC.String() ||
		hostAttrs.Alias != "" && hostAttrs.Alias != identity.HostAlias || peerAttrs.Alias != "" && peerAttrs.Alias != identity.PeerAlias {
		return nil, nil, fmt.Errorf("%w: newly created veth pair identity differs", ErrUnsafeObservation)
	}
	if proof != nil && (proof.namespaceFD != namespaceFD || proof.hostIndex != hostAttrs.Index || proof.peerIndex != peerAttrs.Index) {
		return nil, nil, fmt.Errorf("%w: newly created veth pair changed since its first readback", ErrUnsafeObservation)
	}
	return hostLink, peer, nil
}

// rollbackCreatedLink removes only the fixed pair proven by this LinkAdd call.
// Empty aliases remain acceptable within that proof, but replacement identity
// is never deleted, and both namespaces must report absence after the inverse.
func rollbackCreatedLink(host, target netlinkPairOps, identity linuxLinkIdentity, proof freshLinkPairProof, cause error) error {
	link, _, err := inspectFreshLinkPair(host, target, identity, proof.namespaceFD, &proof)
	if err != nil {
		return errors.Join(cause, fmt.Errorf("revalidate just-created veth pair before rollback: %w", err))
	}
	deleteErr := host.LinkDel(link)
	_, hostErr := host.LinkByName(identity.HostName)
	_, peerErr := target.LinkByName(identity.PeerName)
	if !isLinkNotFound(hostErr) || !isLinkNotFound(peerErr) {
		return errors.Join(cause, deleteErr, hostErr, peerErr, fmt.Errorf("%w: just-created veth rollback was not proven absent", ErrUnsafeObservation))
	}
	return errors.Join(cause, deleteErr)
}

// AttachBridge attaches only the deterministic host veth, enables bridge-port
// isolation, and raises the host endpoint.
func (netlinkRouteBackend) AttachBridge(ctx context.Context, identity linuxLinkIdentity, config Config) error {
	if err := requireLinuxContext(ctx); err != nil {
		return err
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer handle.Delete()
	host, err := handle.LinkByName(identity.HostName)
	if err != nil {
		return err
	}
	bridge, err := handle.LinkByName(config.BridgeName)
	if err != nil {
		return err
	}
	if err := handle.LinkSetMaster(host, bridge); err != nil {
		return fmt.Errorf("attach owned veth to bridge: %w", err)
	}
	if err := handle.LinkSetIsolated(host, true); err != nil {
		return fmt.Errorf("isolate owned bridge port: %w", err)
	}
	if err := handle.LinkSetUp(host); err != nil {
		return fmt.Errorf("raise owned host veth: %w", err)
	}
	return ctx.Err()
}

// ConfigureNetwork first verifies and disables IPv6 on the exact owned peer,
// then installs its address, raises the peer to establish
// its connected route, and only then installs the gateway default route.
// HostOps verifies readiness and classifies interrupted prefixes for rollback.
func (netlinkRouteBackend) ConfigureNetwork(ctx context.Context, identity linuxLinkIdentity, namespaceFD int, address netip.Prefix, gateway netip.Addr) error {
	if err := requireNamespaceFD(ctx, namespaceFD); err != nil {
		return err
	}
	target, err := netlink.NewHandleAt(netns.NsHandle(namespaceFD), unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open target rtnetlink handle: %w", err)
	}
	defer target.Delete()
	peer, err := target.LinkByName(identity.PeerName)
	if err != nil {
		return err
	}
	wantedAddress := netlinkAddr(address)
	if _, err := peerIPv6Policy(ctx, namespaceFD, identity, peer.Attrs().Index, true); err != nil {
		return fmt.Errorf("disable owned peer IPv6 before IPv4 setup: %w", err)
	}
	return configureLinkIPv4(ctx, target, peer, wantedAddress, gateway)
}

// netlinkIPv4Configuration is the kernel-mutation seam used to exercise real
// setup ordering and exact inverse errno handling without network privileges.
type netlinkIPv4Configuration interface {
	AddrReplace(netlink.Link, *netlink.Addr) error
	LinkSetUp(netlink.Link) error
	RouteReplace(*netlink.Route) error
	RouteDel(*netlink.Route) error
	AddrDel(netlink.Link, *netlink.Addr) error
	LinkSetDown(netlink.Link) error
}

// configureLinkIPv4 mutates only the caller's validated peer; raising it after
// address assignment creates the connected route required by gateway routing.
// Each successfully applied prefix remains identifiable for HostOps rollback.
func configureLinkIPv4(ctx context.Context, target netlinkIPv4Configuration, peer netlink.Link, wantedAddress *netlink.Addr, gateway netip.Addr) error {
	if err := target.AddrReplace(peer, wantedAddress); err != nil {
		return fmt.Errorf("configure target IPv4 address: %w", err)
	}
	if err := target.LinkSetUp(peer); err != nil {
		return fmt.Errorf("raise target veth: %w", err)
	}
	route := &netlink.Route{
		LinkIndex: peer.Attrs().Index,
		Gw:        net.IP(gateway.AsSlice()),
		Table:     unix.RT_TABLE_MAIN,
		Scope:     netlink.SCOPE_UNIVERSE,
		Type:      unix.RTN_UNICAST,
		Protocol:  netlink.RouteProtocol(unix.RTPROT_STATIC),
	}
	if err := target.RouteReplace(route); err != nil {
		return fmt.Errorf("configure target default route: %w", err)
	}
	return ctx.Err()
}

// RemoveNetworkConfiguration removes only the exact expected default route and
// address before lowering the owned target endpoint. Route absence is tolerated
// only for precise Linux missing-route errors; HostOps still checks readback.
func (netlinkRouteBackend) RemoveNetworkConfiguration(ctx context.Context, identity linuxLinkIdentity, namespaceFD int, address netip.Prefix, gateway netip.Addr) error {
	if err := requireNamespaceFD(ctx, namespaceFD); err != nil {
		return err
	}
	target, err := netlink.NewHandleAt(netns.NsHandle(namespaceFD), unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer target.Delete()
	peer, err := target.LinkByName(identity.PeerName)
	if isLinkNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return removeLinkIPv4(ctx, target, peer, address, gateway)
}

// removeLinkIPv4 reverses configuration on the validated peer and accepts
// ENOENT/ESRCH only for the exact static route deletion. Its caller must prove
// absence by readback rather than treating an errno as cleanup evidence.
func removeLinkIPv4(ctx context.Context, target netlinkIPv4Configuration, peer netlink.Link, address netip.Prefix, gateway netip.Addr) error {
	route := &netlink.Route{
		LinkIndex: peer.Attrs().Index,
		Gw:        net.IP(gateway.AsSlice()),
		Table:     unix.RT_TABLE_MAIN,
		Scope:     netlink.SCOPE_UNIVERSE,
		Type:      unix.RTN_UNICAST,
		Protocol:  netlink.RouteProtocol(unix.RTPROT_STATIC),
	}
	if err := target.RouteDel(route); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("remove target default route: %w", err)
	}
	if err := target.AddrDel(peer, netlinkAddr(address)); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove target IPv4 address: %w", err)
	}
	if err := target.LinkSetDown(peer); err != nil {
		return fmt.Errorf("lower target veth: %w", err)
	}
	return ctx.Err()
}

// DetachBridge removes isolation and bridge membership only from the exact host endpoint.
func (netlinkRouteBackend) DetachBridge(ctx context.Context, identity linuxLinkIdentity, _ Config) error {
	if err := requireLinuxContext(ctx); err != nil {
		return err
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer handle.Delete()
	host, err := handle.LinkByName(identity.HostName)
	if isLinkNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := handle.LinkSetDown(host); err != nil {
		return fmt.Errorf("lower owned host veth: %w", err)
	}
	if err := handle.LinkSetIsolated(host, false); err != nil {
		return fmt.Errorf("clear owned bridge-port isolation: %w", err)
	}
	if err := handle.LinkSetNoMaster(host); err != nil {
		return fmt.Errorf("detach owned host veth: %w", err)
	}
	return ctx.Err()
}

// DeleteLink deletes only the deterministic host endpoint; the kernel removes its peer.
func (netlinkRouteBackend) DeleteLink(ctx context.Context, identity linuxLinkIdentity) error {
	if err := requireLinuxContext(ctx); err != nil {
		return err
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer handle.Delete()
	host, err := handle.LinkByName(identity.HostName)
	if isLinkNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := handle.LinkDel(host); err != nil && !isLinkNotFound(err) {
		return fmt.Errorf("delete owned veth pair: %w", err)
	}
	return ctx.Err()
}

// openRouteHandles creates host and target rtnetlink sockets without changing
// the calling goroutine's network namespace.
func openRouteHandles(namespaceFD int) (*netlink.Handle, *netlink.Handle, error) {
	host, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, nil, fmt.Errorf("open host rtnetlink handle: %w", err)
	}
	target, err := netlink.NewHandleAt(netns.NsHandle(namespaceFD), unix.NETLINK_ROUTE)
	if err != nil {
		host.Delete()
		return nil, nil, fmt.Errorf("open target rtnetlink handle: %w", err)
	}
	return host, target, nil
}

// requireLinuxContext validates cancellation and a positive borrowed descriptor.
func requireNamespaceFD(ctx context.Context, namespaceFD int) error {
	if namespaceFD < 0 {
		return errors.New("network namespace descriptor must be non-negative")
	}
	return requireLinuxContext(ctx)
}

// requireLinuxContext rejects nil and already-cancelled host operations.
func requireLinuxContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("Linux network context must not be nil")
	}
	return ctx.Err()
}

// isLinkNotFound recognizes the typed netlink absence result.
func isLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound)
}

// netlinkAddr converts a canonical netip prefix without lossy string parsing.
func netlinkAddr(prefix netip.Prefix) *netlink.Addr {
	return &netlink.Addr{IPNet: &net.IPNet{IP: net.IP(prefix.Addr().AsSlice()), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())}}
}

// netlinkAddressPrefix rejects malformed or non-canonical netlink address data.
func netlinkAddressPrefix(address netlink.Addr) (netip.Prefix, error) {
	if address.IPNet == nil {
		return netip.Prefix{}, errors.New("netlink address has no network prefix")
	}
	bits, total := address.IPNet.Mask.Size()
	parsed, ok := netip.AddrFromSlice(address.IPNet.IP)
	if !ok || (total != 32 && total != 128) {
		return netip.Prefix{}, errors.New("netlink address is not canonical IPv4 or IPv6")
	}
	return netip.PrefixFrom(parsed.Unmap(), bits), nil
}

// netlinkRouteSnapshot retains the plain route identity used for fail-closed
// ownership classification after rejecting unsupported behavior attributes.
// A canonical IPv4 default destination becomes nil because netlink dumps may
// express it as 0.0.0.0/0; malformed addresses are never normalized away.
func netlinkRouteSnapshot(route netlink.Route) (linuxRouteSnapshot, error) {
	if err := validatePlainIPv4Route(route); err != nil {
		return linuxRouteSnapshot{}, err
	}
	result := linuxRouteSnapshot{
		LinkIndex: route.LinkIndex,
		Table:     route.Table,
		Scope:     int(route.Scope),
		Type:      route.Type,
		Protocol:  int(route.Protocol),
	}
	if route.Dst != nil {
		bits, total := route.Dst.Mask.Size()
		address, ok := netip.AddrFromSlice(route.Dst.IP)
		if !ok || !address.Unmap().Is4() || total != 32 {
			return linuxRouteSnapshot{}, errors.New("target IPv4 route has a malformed destination")
		}
		prefix := netip.PrefixFrom(address.Unmap(), bits)
		if !prefix.IsValid() || prefix != prefix.Masked() {
			return linuxRouteSnapshot{}, errors.New("target IPv4 route has a noncanonical destination")
		}
		if bits != 0 {
			result.Destination = &prefix
		}
	}
	if len(route.Gw) != 0 {
		gateway, ok := netip.AddrFromSlice(route.Gw)
		if !ok || !gateway.Unmap().Is4() {
			return linuxRouteSnapshot{}, errors.New("target IPv4 route has a malformed gateway")
		}
		result.Gateway = gateway.Unmap()
	}
	if len(route.Src) != 0 {
		source, ok := netip.AddrFromSlice(route.Src)
		if !ok || !source.Unmap().Is4() {
			return linuxRouteSnapshot{}, errors.New("target IPv4 route has a malformed preferred source")
		}
		result.Source = source.Unmap()
	}
	return result, nil
}

// validatePlainIPv4Route prevents readback from silently dropping behavior
// fields exposed by netlink that M4C never installs. Zero Family is allowed for
// locally constructed requests; actual dumps are restricted to FAMILY_V4 by
// the collector. Unknown encodings hidden by netlink are outside this check.
func validatePlainIPv4Route(route netlink.Route) error {
	if route.Family != 0 && route.Family != netlink.FAMILY_V4 ||
		route.ILinkIndex != 0 || route.Priority != 0 || route.Tos != 0 || route.Realm != 0 || route.Flags != 0 ||
		len(route.MultiPath) != 0 || route.Via != nil || route.Encap != nil || route.NewDst != nil || route.MPLSDst != nil {
		return fmt.Errorf("%w: target IPv4 route has unsupported forwarding attributes", ErrUnsafeObservation)
	}
	if route.MTU != 0 || route.MTULock || route.Window != 0 || route.Rtt != 0 || route.RttVar != 0 ||
		route.Ssthresh != 0 || route.Cwnd != 0 || route.AdvMSS != 0 || route.Reordering != 0 ||
		route.Hoplimit != 0 || route.InitCwnd != 0 || route.Features != 0 || route.RtoMin != 0 || route.RtoMinLock ||
		route.InitRwnd != 0 || route.QuickACK != 0 || route.Congctl != "" || route.FastOpenNoCookie != 0 {
		return fmt.Errorf("%w: target IPv4 route has unsupported metrics", ErrUnsafeObservation)
	}
	return nil
}
