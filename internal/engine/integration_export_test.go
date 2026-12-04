package engine

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// IntegrationFakeHost exposes the existing all-provider fake only to external
// engine tests that need to compose packages which themselves import engine.
type IntegrationFakeHost = fakeHost

// IntegrationHostSnapshot is a comparable physical-side-effect summary used
// to prove durable API replay does not reacquire or redeliver provider actions.
type IntegrationHostSnapshot struct {
	Created          int
	Present          int
	GateReleases     int
	SignalDeliveries int
}

// NewIntegrationFakeHost returns the same owner-validating provider fake used
// by focused engine tests; it performs no namespace, cgroup, mount, or process action.
func NewIntegrationFakeHost() *IntegrationFakeHost {
	return newFakeHost()
}

// IntegrationProviders wires the complete provider and rollback profile around one fake host.
func IntegrationProviders(t *testing.T, host *IntegrationFakeHost) Providers {
	t.Helper()
	return testProviders(t, host)
}

// SnapshotIntegrationHost captures counters without exposing the fake's mutable maps.
func SnapshotIntegrationHost(host *IntegrationFakeHost) IntegrationHostSnapshot {
	if host == nil {
		return IntegrationHostSnapshot{}
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	snapshot := IntegrationHostSnapshot{
		GateReleases: host.releaseCalls, SignalDeliveries: host.signalDeliveries,
	}
	for _, created := range host.created {
		snapshot.Created += created
	}
	for _, present := range host.present {
		if present {
			snapshot.Present++
		}
	}
	return snapshot
}

// NewIntegrationExecutorStreamsFailure supplies the UDS test with a dedicated
// engine, its exact synthetic OCI image, and a readback of original provider
// effects. The existing isolation double fails before creating Streams.
func NewIntegrationExecutorStreamsFailure(t *testing.T, store state.Store) (*Engine, domain.Image, func([]ownership.Receipt)) {
	t.Helper()
	host := newFakeHost()
	host.failBeforeEnsureKind = ownership.KindStreams
	actor := &executorBirthBoundaryActor{failure: errors.New("unexpected actor birth")}
	providers := testProviders(t, host)
	resolver, input := newExecutorImageResolver(t, []string{"A=1", "B=2"})
	providers.Filesystem = &executorResolvingHost{fakeHost: host, resolver: resolver}
	providers.Executor = actor
	process := domain.ProcessSpec{Argv: []string{"/opt/executor"}, WorkingDirectory: "/", Environment: []domain.EnvVar{{Name: "A", Value: "1"}, {Name: "B", Value: "2"}}}
	spool := &domain.ExecutorApplicationSpoolPolicy{Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("a", 64), EncodedBytes: 1 << 20, MaxCommands: 4, MaxActive: 1, MaxMutations: 8}
	catalog := executorNodeCatalogWithSpool(t, process, "b", spool)
	if err := catalog.ValidateApplicationSpools(); err != nil {
		t.Fatal(err)
	}
	runtime, err := NewWithExecutorCatalog(context.Background(), store, providers, catalog)
	if err != nil {
		t.Fatal(err)
	}
	return runtime, input.image, func(receipts []ownership.Receipt) {
		t.Helper()
		host.mu.Lock()
		defer host.mu.Unlock()
		if !host.failedOnce || host.created[ownership.KindStreams] != 0 || actor.shimChecks != 1 || len(actor.births) != 0 {
			t.Fatal("failure did not stop at the original pre-Streams boundary")
		}
		want := []ownership.Kind{ownership.KindStartGate, ownership.KindAttemptCgroup}
		if !reflect.DeepEqual(host.cleanupOrder, want) || len(receipts) != len(want) {
			t.Fatalf("provider cleanup = %v, receipts = %d", host.cleanupOrder, len(receipts))
		}
		for i, kind := range want {
			r := receipts[len(want)-1-i]
			if r.Kind != kind || !reflect.DeepEqual(r, host.receipts[kind]) || host.present[kind] || host.created[kind] != 1 {
				t.Fatalf("provider lost the original %s, retained it, or reacquired it", kind)
			}
		}
	}
}
