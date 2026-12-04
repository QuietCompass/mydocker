//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	providerapi "mydocker/internal/provider"
)

// InspectHostLinkAbsence independently reads the entire host link inventory
// after durable network cleanup. A matching name, full alias, or MAC only
// rejects absence; no inventory match ever authorizes adoption or deletion.
func (netlinkRouteBackend) InspectHostLinkAbsence(ctx context.Context, identity linuxLinkIdentity) (bool, error) {
	if err := requireLinuxContext(ctx); err != nil {
		return false, err
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return false, fmt.Errorf("open host rtnetlink inventory: %w", err)
	}
	defer handle.Delete()
	links, err := handle.LinkList()
	if err != nil {
		return false, fmt.Errorf("inspect complete host link inventory: %w", err)
	}
	absent, err := hostLinkInventoryAbsent(links, identity)
	return absent, errors.Join(err, ctx.Err())
}

// hostLinkInventoryAbsent rejects any same-name or identity-bearing endpoint,
// including renamed endpoints and foreign replacements. Malformed inventory
// fails closed, and MAC matches are conservative refusals rather than ownership.
func hostLinkInventoryAbsent(links []netlink.Link, identity linuxLinkIdentity) (bool, error) {
	if identity.HostName == "" || identity.HostAlias == "" || identity.PeerAlias == "" ||
		len(identity.HostMAC) != 6 || len(identity.PeerMAC) != 6 {
		return false, errors.New("host absence inventory requires complete expected veth identity")
	}
	for _, link := range links {
		if link == nil || link.Attrs() == nil || link.Attrs().Index <= 0 || link.Attrs().Name == "" {
			return false, errors.New("host link inventory contains a malformed identity")
		}
		attributes := link.Attrs()
		mac := attributes.HardwareAddr.String()
		if attributes.Name == identity.HostName || attributes.Alias == identity.HostAlias || attributes.Alias == identity.PeerAlias ||
			mac == identity.HostMAC.String() || mac == identity.PeerMAC.String() {
			return false, nil
		}
	}
	return true, nil
}

// inspectReleasedNetworkAbsence handles only provider-proven allocation
// tombstones. Retired namespace ownership, an empty host identity inventory,
// and absent owner firewall tables must agree before any network stage is
// declared absent; this read-only path never opens an unverified namespace.
func (host *LinuxHostOps) inspectReleasedNetworkAbsence(ctx context.Context, spec ResourceSpec, entry catalogEntry, identity linuxLinkIdentity) (HostObservation, bool, error) {
	if !spec.allocationReleased {
		return HostObservation{}, false, nil
	}
	if err := requireLinuxContext(ctx); err != nil {
		return HostObservation{}, true, err
	}
	namespace, err := host.namespaces.InspectNamespace(ctx, providerapi.OwnedReceiptRequest{Owner: spec.Scope.Owner, Receipt: spec.Scope.Namespace.Clone()})
	if err != nil {
		return HostObservation{}, true, err
	}
	if err := namespace.Validate(); err != nil {
		return HostObservation{}, true, fmt.Errorf("validate retired namespace ownership observation: %w", err)
	}
	switch namespace.Presence {
	case providerapi.PresencePresent:
		if namespace.EvidenceSHA256 != spec.Scope.Namespace.EvidenceSHA256 {
			return hostUnknown(errors.New("namespace ownership evidence differs from its receipt")), true, nil
		}
		return HostObservation{}, false, nil
	case providerapi.PresenceUnknown:
		return hostUnknown(errors.New(namespace.Reason)), true, nil
	case providerapi.PresenceAbsent:
		// Validate requires Verified=true. This is absence of the retained
		// owner authority, not proof that no external namespace FD exists.
	default:
		return hostUnknown(errors.New("unexpected namespace ownership presence")), true, nil
	}
	linkAbsent, err := host.routes.InspectHostLinkAbsence(ctx, identity)
	if err != nil {
		return HostObservation{}, true, err
	}
	if !linkAbsent {
		return hostUnknown(errors.New("retired network has a matching or conflicting host endpoint")), true, nil
	}
	plan, err := compileLinuxFirewallPlan(spec.Scope, entry.config, identity)
	if err != nil {
		return HostObservation{}, true, err
	}
	firewallPresent, _, err := host.firewall.Inspect(ctx, plan)
	if err != nil {
		return hostUnknown(err), true, nil
	}
	if firewallPresent {
		return hostUnknown(errors.New("retired network still has owner firewall tables")), true, nil
	}
	if err := ctx.Err(); err != nil {
		return HostObservation{}, true, err
	}
	return hostAbsent(), true, nil
}
