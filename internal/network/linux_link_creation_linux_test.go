//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
)

// TestCreateLinkPairExplicitlyInitializesBothAliases reproduces kernels that
// ignore LinkAdd's alias and verifies both namespace-bound setters and their
// independent readback, including valid equal ifindices in distinct namespaces.
func TestCreateLinkPairExplicitlyInitializesBothAliases(t *testing.T) {
	for _, sameIndex := range []bool{false, true} {
		t.Run(fmt.Sprintf("equal_namespace_local_indices_%t", sameIndex), func(t *testing.T) {
			pair := newCreationPairModel()
			if sameIndex {
				pair.peerIndex = pair.hostIndex
			}
			if err := createLinkPair(context.Background(), pair.host, pair.peer, pair.identity, pair.namespaceFD); err != nil {
				t.Fatalf("createLinkPair() error = %v", err)
			}
			if pair.host.link.Alias != pair.identity.HostAlias || pair.peer.link.Alias != pair.identity.PeerAlias {
				t.Fatalf("final aliases = host %q, peer %q", pair.host.link.Alias, pair.peer.link.Alias)
			}
			if !reflect.DeepEqual(pair.setters, []string{"host", "peer"}) || pair.adds != 1 || pair.deletes != 0 {
				t.Fatalf("mutations = add %d, setters %v, delete %d", pair.adds, pair.setters, pair.deletes)
			}
			if pair.host.reads < 3 || pair.peer.reads < 3 {
				t.Fatalf("missing independent initial/intermediate/final readback: host %d, peer %d", pair.host.reads, pair.peer.reads)
			}
			if pair.addRequest.PeerNamespace != netlink.NsFd(pair.namespaceFD) || pair.addRequest.Name != pair.identity.HostName || pair.addRequest.PeerName != pair.identity.PeerName {
				t.Fatalf("LinkAdd() request lost exact namespace or endpoint names: %+v", pair.addRequest)
			}
		})
	}
}

// TestCreateLinkPairDoesNotMutateAfterFailedExclusiveCreate verifies a failed
// LinkAdd, especially EEXIST, never authorizes relabeling or deleting any pair.
func TestCreateLinkPairDoesNotMutateAfterFailedExclusiveCreate(t *testing.T) {
	for _, cause := range []error{unix.EEXIST, unix.EPERM} {
		t.Run(cause.Error(), func(t *testing.T) {
			pair := newCreationPairModel()
			pair.addErr = cause
			err := createLinkPair(context.Background(), pair.host, pair.peer, pair.identity, pair.namespaceFD)
			if !errors.Is(err, cause) {
				t.Fatalf("createLinkPair() error = %v, want %v", err, cause)
			}
			if len(pair.setters) != 0 || pair.deletes != 0 || pair.host.reads != 0 || pair.peer.reads != 0 {
				t.Fatalf("failed LinkAdd triggered discovery or mutation: setters %v, deletes %d, reads %d/%d", pair.setters, pair.deletes, pair.host.reads, pair.peer.reads)
			}
		})
	}
}

// TestCreateLinkPairRejectsUnprovenInitialIdentity verifies successful LinkAdd
// alone cannot authorize setters or rollback when the first pair observation
// lacks exact reciprocal identity or contains a foreign ownership alias.
func TestCreateLinkPairRejectsUnprovenInitialIdentity(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*creationPairModel)
	}{
		{name: "missing host", mutate: func(p *creationPairModel) { p.host.link = nil }},
		{name: "missing peer", mutate: func(p *creationPairModel) { p.peer.link = nil }},
		{name: "nil host observation", mutate: func(p *creationPairModel) { p.host.nilObservation = true }},
		{name: "nil peer observation", mutate: func(p *creationPairModel) { p.peer.nilObservation = true }},
		{name: "host read error", mutate: func(p *creationPairModel) { p.host.readErr = errors.New("host read failed") }},
		{name: "peer read error", mutate: func(p *creationPairModel) { p.peer.readErr = errors.New("peer read failed") }},
		{name: "wrong host kind", mutate: func(p *creationPairModel) { p.host.link.LinkType = "bridge" }},
		{name: "wrong peer kind", mutate: func(p *creationPairModel) { p.peer.link.LinkType = "dummy" }},
		{name: "wrong host name", mutate: func(p *creationPairModel) { p.host.link.Name = "foreign-host" }},
		{name: "wrong peer name", mutate: func(p *creationPairModel) { p.peer.link.Name = "foreign-peer" }},
		{name: "wrong host MAC", mutate: func(p *creationPairModel) { p.host.link.HardwareAddr[5]++ }},
		{name: "wrong peer MAC", mutate: func(p *creationPairModel) { p.peer.link.HardwareAddr[5]++ }},
		{name: "zero host index", mutate: func(p *creationPairModel) { p.host.link.Index = 0 }},
		{name: "negative peer index", mutate: func(p *creationPairModel) { p.peer.link.Index = -1 }},
		{name: "host points elsewhere", mutate: func(p *creationPairModel) { p.host.link.ParentIndex++ }},
		{name: "peer points elsewhere", mutate: func(p *creationPairModel) { p.peer.link.ParentIndex++ }},
		{name: "foreign host alias", mutate: func(p *creationPairModel) { p.host.link.Alias = "foreign-owner" }},
		{name: "foreign peer alias", mutate: func(p *creationPairModel) { p.peer.link.Alias = "foreign-owner" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pair := newCreationPairModel()
			pair.afterAdd = test.mutate
			err := createLinkPair(context.Background(), pair.host, pair.peer, pair.identity, pair.namespaceFD)
			if !errors.Is(err, ErrUnsafeObservation) {
				t.Fatalf("createLinkPair() error = %v, want unsafe observation", err)
			}
			if len(pair.setters) != 0 || pair.deletes != 0 {
				t.Fatalf("unproven pair mutated: setters %v, deletes %d", pair.setters, pair.deletes)
			}
		})
	}
}

// TestCreateLinkPairRollsBackAliasFailure verifies both error returns and
// successful no-op setters fail creation and remove only the proven pair.
// The fake setters mutate their input copies even on no-op, so cached pointers
// cannot substitute for independent netlink readback.
func TestCreateLinkPairRollsBackAliasFailure(t *testing.T) {
	tests := []struct {
		name string
		side string
		noop bool
	}{
		{name: "host setter error", side: "host"},
		{name: "peer setter error", side: "peer"},
		{name: "host setter no-op", side: "host", noop: true},
		{name: "peer setter no-op", side: "peer", noop: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pair := newCreationPairModel()
			endpoint := pair.host
			if test.side == "peer" {
				endpoint = pair.peer
			}
			cause := errors.New("injected alias setter failure")
			endpoint.noopAlias = test.noop
			if !test.noop {
				endpoint.aliasErr = cause
			}
			err := createLinkPair(context.Background(), pair.host, pair.peer, pair.identity, pair.namespaceFD)
			if err == nil || !test.noop && !errors.Is(err, cause) {
				t.Fatalf("createLinkPair() error = %v; want original setter failure or failed readback", err)
			}
			if pair.deletes != 1 || pair.host.link != nil || pair.peer.link != nil {
				t.Fatalf("rollback did not remove exactly the fresh pair: deletes %d, host %#v, peer %#v", pair.deletes, pair.host.link, pair.peer.link)
			}
			wantSetters := []string{"host"}
			if test.side == "peer" {
				wantSetters = append(wantSetters, "peer")
			}
			if !reflect.DeepEqual(pair.setters, wantSetters) {
				t.Fatalf("setters = %v, want %v", pair.setters, wantSetters)
			}
		})
	}
}

// TestCreateLinkPairKeepsOriginalProofAcrossMutations verifies later discovery
// cannot authorize a replacement pair with new reciprocal indices or foreign
// aliases, including drift observed only when a setter failure triggers rollback.
func TestCreateLinkPairKeepsOriginalProofAcrossMutations(t *testing.T) {
	tests := []struct {
		name       string
		afterSide  string
		setterFail bool
		mutate     func(*creationPairModel)
	}{
		{name: "indices replaced before peer setter", afterSide: "host", mutate: replaceCreationPairIndices},
		{name: "indices replaced after peer setter", afterSide: "peer", mutate: replaceCreationPairIndices},
		{name: "replacement during failed host setter", afterSide: "host", setterFail: true, mutate: replaceCreationPairIndices},
		{name: "foreign alias before peer setter", afterSide: "host", mutate: func(p *creationPairModel) { p.peer.link.Alias = "foreign-owner" }},
		{name: "foreign alias after peer setter", afterSide: "peer", mutate: func(p *creationPairModel) { p.host.link.Alias = "foreign-owner" }},
		{name: "foreign MAC during failed peer setter", afterSide: "peer", setterFail: true, mutate: func(p *creationPairModel) { p.host.link.HardwareAddr[5]++ }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pair := newCreationPairModel()
			cause := errors.New("injected setter failure before identity drift")
			if test.setterFail {
				if test.afterSide == "host" {
					pair.host.aliasErr = cause
				} else {
					pair.peer.aliasErr = cause
				}
			}
			pair.afterAlias = func(p *creationPairModel, side string) {
				if side == test.afterSide {
					test.mutate(p)
				}
			}
			err := createLinkPair(context.Background(), pair.host, pair.peer, pair.identity, pair.namespaceFD)
			if !errors.Is(err, ErrUnsafeObservation) || test.setterFail && !errors.Is(err, cause) {
				t.Fatalf("createLinkPair() error = %v; want unsafe observation and any original setter error", err)
			}
			if pair.deletes != 0 || pair.host.link == nil || pair.peer.link == nil {
				t.Fatalf("replacement identity was deleted: deletes %d", pair.deletes)
			}
			if test.afterSide == "host" && !reflect.DeepEqual(pair.setters, []string{"host"}) {
				t.Fatalf("peer setter ran after host-side proof drift: %v", pair.setters)
			}
		})
	}
}

// TestCreateLinkPairRollbackRequiresBothAbsenceObservations verifies deletion
// errors, leftovers, and unreadable endpoints retain the original failure and
// cannot turn an unverified rollback into successful creation.
func TestCreateLinkPairRollbackRequiresBothAbsenceObservations(t *testing.T) {
	readFailure := errors.New("injected post-delete read failure")
	deleteFailure := errors.New("injected pair delete failure")
	tests := []struct {
		name      string
		configure func(*creationPairModel)
		wantCause error
	}{
		{name: "host remains", configure: func(p *creationPairModel) { p.keepHost = true }},
		{name: "peer remains", configure: func(p *creationPairModel) { p.keepPeer = true }},
		{name: "both remain", configure: func(p *creationPairModel) { p.keepHost, p.keepPeer = true, true }},
		{name: "host read fails", wantCause: readFailure, configure: func(p *creationPairModel) { p.host.postDeleteReadErr = readFailure }},
		{name: "peer read fails", wantCause: readFailure, configure: func(p *creationPairModel) { p.peer.postDeleteReadErr = readFailure }},
		{name: "delete fails", wantCause: deleteFailure, configure: func(p *creationPairModel) { p.deleteErr = deleteFailure }},
		{name: "delete reports missing but peer remains", configure: func(p *creationPairModel) { p.deleteErr = creationLinkNotFound{} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pair := newCreationPairModel()
			cause := errors.New("injected original alias failure")
			pair.peer.aliasErr = cause
			test.configure(pair)
			err := createLinkPair(context.Background(), pair.host, pair.peer, pair.identity, pair.namespaceFD)
			if !errors.Is(err, cause) || !errors.Is(err, ErrUnsafeObservation) || test.wantCause != nil && !errors.Is(err, test.wantCause) {
				t.Fatalf("rollback error = %v; want original and unsafe rollback errors, plus %v", err, test.wantCause)
			}
			if pair.deletes != 1 || pair.host.postDeleteReads != 1 || pair.peer.postDeleteReads != 1 {
				t.Fatalf("rollback counts = delete %d, post-delete reads %d/%d", pair.deletes, pair.host.postDeleteReads, pair.peer.postDeleteReads)
			}
		})
	}
}

// TestEnsureLinkRejectsPreexistingAliasFreePair verifies the fresh creation
// exception never authorizes adoption or relabeling through normal HostOps.
func TestEnsureLinkRejectsPreexistingAliasFreePair(t *testing.T) {
	host, configuration, routes := newLinuxConfigurationRemovalFixture(t)
	routes.current.HostAlias = ""
	routes.current.PeerAlias = ""
	tracker := &creationCountingRoutes{linuxRouteBackend: routes}
	host.routes = tracker
	allocation := configuration.Receipt.Clone()
	allocation.Kind = ownership.KindNetworkAllocation
	allocation.LocalID = localID(configuration.Scope.Owner, configuration.Scope.Network.NetworkID, allocation.Kind)
	spec := LinkSpec{
		Scope: configuration.Scope, Allocation: allocation,
		LocalID: localID(configuration.Scope.Owner, configuration.Scope.Network.NetworkID, ownership.KindNetworkLink),
	}
	_, err := host.EnsureLink(context.Background(), spec)
	if !errors.Is(err, ErrUnsafeObservation) || tracker.creates != 0 {
		t.Fatalf("EnsureLink() error = %v, creates %d; want unsafe with no relabeling attempt", err, tracker.creates)
	}
}

// creationCountingRoutes detects attempts to run exclusive creation against
// an already-present pair while delegating read-only fake observations.
type creationCountingRoutes struct {
	linuxRouteBackend
	creates int
}

// CreateLink records a forbidden adoption attempt without any host mutation.
func (routes *creationCountingRoutes) CreateLink(context.Context, linuxLinkIdentity, int) error {
	routes.creates++
	return errors.New("unexpected creation of preexisting pair")
}

// creationPairModel models separate namespace link stores and controlled
// syscall faults without opening sockets, changing namespaces, or using root.
type creationPairModel struct {
	identity    linuxLinkIdentity
	namespaceFD int
	hostIndex   int
	peerIndex   int
	host        *creationPairEndpoint
	peer        *creationPairEndpoint
	addRequest  netlink.Veth
	addErr      error
	deleteErr   error
	adds        int
	deletes     int
	setters     []string
	keepHost    bool
	keepPeer    bool
	afterAdd    func(*creationPairModel)
	afterAlias  func(*creationPairModel, string)
}

// creationPairEndpoint exposes one namespace-bound view of the shared veth
// model; each lookup returns fresh owned data independent of setter arguments.
type creationPairEndpoint struct {
	pair              *creationPairModel
	side              string
	link              *netlink.GenericLink
	reads             int
	postDeleteReads   int
	readErr           error
	postDeleteReadErr error
	aliasErr          error
	noopAlias         bool
	nilObservation    bool
}

// LinkAdd creates both in-memory endpoints while intentionally ignoring the
// request's host alias to reproduce the Linux creation behavior under test.
func (endpoint *creationPairEndpoint) LinkAdd(link netlink.Link) error {
	pair := endpoint.pair
	pair.adds++
	if endpoint.side != "host" {
		return errors.New("LinkAdd used the target namespace handle")
	}
	if pair.addErr != nil {
		return pair.addErr
	}
	veth, ok := link.(*netlink.Veth)
	if !ok {
		return errors.New("LinkAdd did not receive a structured veth")
	}
	pair.addRequest = *veth
	pair.addRequest.HardwareAddr = append(net.HardwareAddr(nil), veth.HardwareAddr...)
	pair.addRequest.PeerHardwareAddr = append(net.HardwareAddr(nil), veth.PeerHardwareAddr...)
	pair.host.link = &netlink.GenericLink{LinkType: "veth", LinkAttrs: netlink.LinkAttrs{
		Name: veth.Name, Index: pair.hostIndex, ParentIndex: pair.peerIndex,
		HardwareAddr: append(net.HardwareAddr(nil), veth.HardwareAddr...),
	}}
	pair.peer.link = &netlink.GenericLink{LinkType: "veth", LinkAttrs: netlink.LinkAttrs{
		Name: veth.PeerName, Index: pair.peerIndex, ParentIndex: pair.hostIndex,
		HardwareAddr: append(net.HardwareAddr(nil), veth.PeerHardwareAddr...),
	}}
	if pair.afterAdd != nil {
		pair.afterAdd(pair)
	}
	return nil
}

// LinkByName returns a deep copy of every populated mutable fixture field so
// changing an earlier lookup or setter argument never changes later readback.
func (endpoint *creationPairEndpoint) LinkByName(string) (netlink.Link, error) {
	endpoint.reads++
	if endpoint.pair.deletes != 0 {
		endpoint.postDeleteReads++
		if endpoint.postDeleteReadErr != nil {
			return nil, endpoint.postDeleteReadErr
		}
	}
	if endpoint.readErr != nil {
		return nil, endpoint.readErr
	}
	if endpoint.nilObservation {
		return nil, nil
	}
	if endpoint.link == nil {
		return nil, creationLinkNotFound{}
	}
	copy := *endpoint.link
	copy.HardwareAddr = append(net.HardwareAddr(nil), endpoint.link.HardwareAddr...)
	return &copy, nil
}

// LinkSetAlias mutates its input copy even on a no-op, while only successful
// kernel-modeled changes affect the separate live fixture used for readback.
func (endpoint *creationPairEndpoint) LinkSetAlias(link netlink.Link, alias string) error {
	pair := endpoint.pair
	pair.setters = append(pair.setters, endpoint.side)
	if endpoint.link == nil || link.Attrs().Index != endpoint.link.Index {
		return errors.New("setter received a stale or absent endpoint")
	}
	link.Attrs().Alias = alias
	if endpoint.aliasErr == nil && !endpoint.noopAlias {
		endpoint.link.Alias = alias
	}
	if pair.afterAlias != nil {
		pair.afterAlias(pair, endpoint.side)
	}
	return endpoint.aliasErr
}

// LinkDel deletes both modeled endpoints only from the current host identity,
// with explicit switches for failures and surviving endpoints in readback.
func (endpoint *creationPairEndpoint) LinkDel(link netlink.Link) error {
	pair := endpoint.pair
	pair.deletes++
	if endpoint.side != "host" || endpoint.link == nil || link.Attrs().Index != endpoint.link.Index {
		return errors.New("delete received a non-host or stale endpoint")
	}
	if pair.deleteErr != nil {
		return pair.deleteErr
	}
	if !pair.keepHost {
		pair.host.link = nil
	}
	if !pair.keepPeer {
		pair.peer.link = nil
	}
	return nil
}

// creationLinkNotFound supplies typed netlink absence without calling the
// real kernel or invoking LinkNotFoundError's nil embedded Error method.
type creationLinkNotFound struct{}

// Error makes modeled absence safe to retain and format in joined errors.
func (creationLinkNotFound) Error() string { return "modeled link not found" }

// As preserves production's narrow typed absence classifier in fake readback.
func (creationLinkNotFound) As(target any) bool {
	if notFound, ok := target.(*netlink.LinkNotFoundError); ok {
		*notFound = netlink.LinkNotFoundError{}
		return true
	}
	return false
}

// replaceCreationPairIndices models a different reciprocal pair occupying the
// same names and MACs; the original proof must not adopt these fresh indices.
func replaceCreationPairIndices(pair *creationPairModel) {
	pair.host.link.Index += 100
	pair.peer.link.Index += 100
	pair.host.link.ParentIndex = pair.peer.link.Index
	pair.peer.link.ParentIndex = pair.host.link.Index
}

// newCreationPairModel prepares isolated namespace views and fixed identities;
// only the fake LinkAdd populates endpoints, always with initially empty aliases.
func newCreationPairModel() *creationPairModel {
	pair := &creationPairModel{
		namespaceFD: 123, hostIndex: 20, peerIndex: 30,
		identity: linuxLinkIdentity{
			HostName: "mhfresh", PeerName: "eth0", HostAlias: "owner:host", PeerAlias: "owner:peer",
			HostMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, PeerMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2},
		},
	}
	pair.host = &creationPairEndpoint{pair: pair, side: "host"}
	pair.peer = &creationPairEndpoint{pair: pair, side: "peer"}
	return pair
}
