package network

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/state"
)

// TestProviderLiveAllocationDoesNotAuthorizeReleasedNamespace verifies ordinary
// receipt inspection retains the namespace requirement while IPAM state exists.
func TestProviderLiveAllocationDoesNotAuthorizeReleasedNamespace(t *testing.T) {
	provider, host, fixture := newReleasedNamespaceProviderFixture(t)
	for _, receipt := range releasedNamespaceHostReceipts(fixture) {
		observation, err := provider.InspectNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{
			Owner: fixture.Sandbox.owner, Receipt: receipt,
		})
		if err != nil || observation.Presence != providerapi.PresencePresent || !observation.Verified {
			t.Fatalf("InspectNetworkResource(%s) = %#v, %v; want verified present", receipt.Kind, observation, err)
		}
	}
	if len(host.inspected) != 4 {
		t.Fatalf("host inspections = %d, want 4", len(host.inspected))
	}
	for _, spec := range host.inspected {
		if spec.allocationReleased {
			t.Fatalf("live allocation granted released-namespace authority for %s", spec.Receipt.Kind)
		}
	}
}

// TestProviderReleasedAllocationUsesFreshInspectionAndIdempotentCleanup covers
// both sides of the allocation inverse's success checkpoint without recreating
// state or mutating the host when the same owner-bound cleanup is replayed.
func TestProviderReleasedAllocationUsesFreshInspectionAndIdempotentCleanup(t *testing.T) {
	for _, test := range []struct {
		name      string
		succeeded bool
	}{{name: "delete before success checkpoint"}, {name: "success checkpoint persisted", succeeded: true}} {
		t.Run(test.name, func(t *testing.T) {
			provider, host, fixture := newReleasedNamespaceProviderFixture(t)
			releaseNamespaceProviderAllocation(t, provider, fixture)
			if test.succeeded {
				fixture.Sandbox.markRollback(t, fixture.Allocation, true)
			}
			host.inspected = nil
			host.cleanupInspected = nil
			removalsBefore := len(host.removalOrder)
			ensuresBefore := make(map[string]int, len(host.ensureCalls))
			for stage, count := range host.ensureCalls {
				ensuresBefore[stage] = count
			}
			audit := &resolveAuditStore{Store: provider.store}
			provider.store = audit
			for replay := 0; replay < 2; replay++ {
				for _, receipt := range releasedNamespaceHostReceipts(fixture) {
					request := providerapi.OwnedReceiptRequest{Owner: fixture.Sandbox.owner, Receipt: receipt}
					before := len(host.inspected)
					observation, err := provider.InspectNetworkResource(context.Background(), request)
					if err != nil || observation.Presence != providerapi.PresenceAbsent || !observation.Verified {
						t.Fatalf("inspection %d of %s = %#v, %v", replay, receipt.Kind, observation, err)
					}
					if len(host.inspected) != before+1 {
						t.Fatalf("inspection of %s bypassed fresh HostOps readback", receipt.Kind)
					}
					cleanup, err := provider.RemoveNetworkResource(context.Background(), request)
					if err != nil || cleanup.Disposition != providerapi.CleanupAlreadyAbsent || !cleanup.After.Verified {
						t.Fatalf("cleanup replay %d of %s = %#v, %v", replay, receipt.Kind, cleanup, err)
					}
				}
			}
			if len(host.cleanupInspected) != 8 {
				t.Fatalf("cleanup inspections = %d, want 8", len(host.cleanupInspected))
			}
			for _, specs := range [][]ResourceSpec{host.inspected, host.cleanupInspected} {
				for _, spec := range specs {
					if !spec.allocationReleased {
						t.Fatalf("released allocation lost observation authority for %s", spec.Receipt.Kind)
					}
				}
			}
			if audit.updateCalls != 0 || len(host.removalOrder) != removalsBefore || !reflect.DeepEqual(host.ensureCalls, ensuresBefore) {
				t.Fatalf("released cleanup replay mutated state or host: writes=%d, removals=%v, ensures=%v", audit.updateCalls, host.removalOrder, host.ensureCalls)
			}
		})
	}
}

// TestProviderMissingAllocationWithoutReleaseAuthoritySkipsHost verifies a
// missing record alone, rollback stage alone, and completed dependents alone
// cannot authorize observation of a namespace whose owner may be gone.
func TestProviderMissingAllocationWithoutReleaseAuthoritySkipsHost(t *testing.T) {
	for _, phase := range []string{"create", "rollback with live dependents", "rollback before allocation inverse starts"} {
		t.Run(phase, func(t *testing.T) {
			provider, host, fixture := newReleasedNamespaceProviderFixture(t)
			if phase != "create" {
				fixture.Sandbox.beginRollback(t)
			}
			if phase == "rollback before allocation inverse starts" {
				removeReleasedNamespaceDependents(t, provider, fixture)
			}
			host.inspected = nil
			host.cleanupInspected = nil
			provider.store = releasedNamespaceMissingAllocationStore{Store: provider.store}
			for _, receipt := range releasedNamespaceHostReceipts(fixture) {
				request := providerapi.OwnedReceiptRequest{Owner: fixture.Sandbox.owner, Receipt: receipt}
				observation, err := provider.InspectNetworkResource(context.Background(), request)
				if err != nil || observation.Presence != providerapi.PresenceUnknown || observation.Verified {
					t.Fatalf("unauthorized inspection of %s = %#v, %v; want unverified unknown", receipt.Kind, observation, err)
				}
				if _, err := provider.RemoveNetworkResource(context.Background(), request); err == nil {
					t.Fatalf("unauthorized cleanup of %s returned no error", receipt.Kind)
				}
			}
			if len(host.inspected) != 0 || len(host.cleanupInspected) != 0 {
				t.Fatalf("missing allocation without authority reached HostOps: inspect=%d, cleanup=%d", len(host.inspected), len(host.cleanupInspected))
			}
		})
	}
}

// TestProviderReleasedAllocationCannotReplaceHostReadback verifies completed
// journal inverses grant an observation scope but never manufacture absence
// when fresh host evidence reports a retained resource, drift, or a read error.
func TestProviderReleasedAllocationCannotReplaceHostReadback(t *testing.T) {
	for _, test := range []struct {
		name     string
		presence providerapi.Presence
		verified bool
		readErr  bool
	}{{name: "absent", presence: providerapi.PresenceAbsent, verified: true},
		{name: "exact retained resource", presence: providerapi.PresencePresent, verified: true},
		{name: "foreign live evidence", presence: providerapi.PresenceUnknown},
		{name: "read error", readErr: true}} {
		t.Run(test.name, func(t *testing.T) {
			provider, host, fixture := newReleasedNamespaceProviderFixture(t)
			retained := host.resources[fixture.Link.LocalID]
			releaseNamespaceProviderAllocation(t, provider, fixture)
			fixture.Sandbox.markRollback(t, fixture.Allocation, true)
			host.inspected = nil
			if test.presence == providerapi.PresencePresent || test.presence == providerapi.PresenceUnknown {
				host.resources[fixture.Link.LocalID] = retained
				host.drift[ownership.KindNetworkLink] = test.presence == providerapi.PresenceUnknown
			}
			injected := errors.New("injected final host readback failure")
			if test.readErr {
				host.failures["inspect"] = injected
			}
			observation, err := provider.InspectNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{
				Owner: fixture.Sandbox.owner, Receipt: fixture.Link,
			})
			if len(host.inspected) != 1 || !host.inspected[0].allocationReleased {
				t.Fatalf("released receipt did not reach fresh authorized readback: %#v", host.inspected)
			}
			if test.readErr {
				if !errors.Is(err, injected) || !providerapi.IsObservationUnavailable(err) || observation.Verified {
					t.Fatalf("failed readback = %#v, %v; want unavailable, not verified absence", observation, err)
				}
				return
			}
			if err != nil || observation.Presence != test.presence || observation.Verified != test.verified {
				t.Fatalf("fresh readback = %#v, %v; want %s, verified=%t", observation, err, test.presence, test.verified)
			}
		})
	}
}

// TestResourceSpecClonePreservesReleasedAllocationAuthority verifies the
// private observation flag survives adapter copies while nested receipts stay
// isolated from mutations made by an adapter retaining its own copy.
func TestResourceSpecClonePreservesReleasedAllocationAuthority(t *testing.T) {
	for _, released := range []bool{false, true} {
		spec := ResourceSpec{
			allocationReleased: released,
			Scope: HostScope{Namespace: ownership.Receipt{
				Attributes: map[string]string{"namespace": "original"},
			}},
			Receipt: ownership.Receipt{Attributes: map[string]string{"resource": "original"}},
		}
		clone := spec.Clone()
		if clone.allocationReleased != released {
			t.Fatalf("Clone allocationReleased = %t, want %t", clone.allocationReleased, released)
		}
		clone.Scope.Namespace.Attributes["namespace"] = "changed"
		clone.Receipt.Attributes["resource"] = "changed"
		if spec.Scope.Namespace.Attributes["namespace"] != "original" || spec.Receipt.Attributes["resource"] != "original" {
			t.Fatal("Clone shares mutable receipt attributes with its source")
		}
	}
}

// releasedNamespaceRecordingHost retains scopes crossing both observation
// boundaries while delegating all host effects to the non-privileged fixture.
type releasedNamespaceRecordingHost struct {
	*fakeHost
	inspected        []ResourceSpec
	cleanupInspected []ResourceSpec
}

// InspectResource records exactly the authority received by ordinary readback.
func (host *releasedNamespaceRecordingHost) InspectResource(ctx context.Context, spec ResourceSpec) (HostObservation, error) {
	host.inspected = append(host.inspected, spec.Clone())
	return host.fakeHost.InspectResource(ctx, spec)
}

// InspectResourceForCleanup records cleanup authority without changing the
// ordinary fixture's ownership and partial-state validation rules.
func (host *releasedNamespaceRecordingHost) InspectResourceForCleanup(ctx context.Context, spec ResourceSpec) (HostObservation, error) {
	host.cleanupInspected = append(host.cleanupInspected, spec.Clone())
	return host.fakeHost.InspectResourceForCleanup(ctx, spec)
}

// newReleasedNamespaceProviderFixture acquires the real durable network
// receipt chain against an observable, non-privileged host adapter.
func newReleasedNamespaceProviderFixture(t *testing.T) (*Provider, *releasedNamespaceRecordingHost, fullNetworkFixture) {
	t.Helper()
	store := state.NewMemoryStore()
	host := &releasedNamespaceRecordingHost{fakeHost: newFakeHost()}
	provider, err := NewProvider(store, host, testConfig("released", "10.217.0.0/29", "10.217.0.1", "md-release", "md_release"))
	if err != nil {
		t.Fatal(err)
	}
	sandbox := prepareSandbox(t, store, "sandbox-released", domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"released"},
	})
	fixture := acquireFullNetwork(t, provider, sandbox)
	host.inspected = nil
	host.cleanupInspected = nil
	return provider, host, fixture
}

// releasedNamespaceHostReceipts returns dependent host effects in their exact
// inverse order, excluding IPAM's state-only allocation receipt.
func releasedNamespaceHostReceipts(fixture fullNetworkFixture) []ownership.Receipt {
	return []ownership.Receipt{fixture.Firewall, fixture.Configuration, fixture.Attachment, fixture.Link}
}

// removeReleasedNamespaceDependents removes and checkpoints the host effects
// required before allocation release, retaining all earlier namespace receipts.
func removeReleasedNamespaceDependents(t *testing.T, provider *Provider, fixture fullNetworkFixture) {
	t.Helper()
	for _, receipt := range releasedNamespaceHostReceipts(fixture) {
		if _, err := provider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{
			Owner: fixture.Sandbox.owner, Receipt: receipt,
		}); err != nil {
			t.Fatalf("remove dependent %s: %v", receipt.Kind, err)
		}
		fixture.Sandbox.markRollback(t, receipt, true)
	}
}

// releaseNamespaceProviderAllocation reaches the real delete-before-success
// checkpoint window through normal reverse cleanup and exact IPAM deletion.
func releaseNamespaceProviderAllocation(t *testing.T, provider *Provider, fixture fullNetworkFixture) {
	t.Helper()
	fixture.Sandbox.beginRollback(t)
	removeReleasedNamespaceDependents(t, provider, fixture)
	fixture.Sandbox.markRollback(t, fixture.Allocation, false)
	if _, err := provider.RemoveNetworkResource(context.Background(), providerapi.OwnedReceiptRequest{
		Owner: fixture.Sandbox.owner, Receipt: fixture.Allocation,
	}); err != nil {
		t.Fatalf("release allocation: %v", err)
	}
}

// releasedNamespaceMissingAllocationStore injects an inconsistent read-only
// missing allocation without weakening the real store's mutation validation.
type releasedNamespaceMissingAllocationStore struct {
	state.Store
}

// View changes only allocation lookup, retaining the actual create journal and
// Sandbox state needed to reject unauthorized reconstruction.
func (store releasedNamespaceMissingAllocationStore) View(ctx context.Context, callback func(state.Reader) error) error {
	return store.Store.View(ctx, func(reader state.Reader) error {
		return callback(releasedNamespaceMissingAllocationReader{Reader: reader})
	})
}

// releasedNamespaceMissingAllocationReader models missing IPAM state while
// preserving every other ownership lookup from the backing store.
type releasedNamespaceMissingAllocationReader struct {
	state.Reader
}

// GetNetworkAllocation injects absence independently of rollback authority.
func (reader releasedNamespaceMissingAllocationReader) GetNetworkAllocation(string, domain.SandboxID) (state.NetworkAllocationRecord, error) {
	return state.NetworkAllocationRecord{}, state.ErrNotFound
}
