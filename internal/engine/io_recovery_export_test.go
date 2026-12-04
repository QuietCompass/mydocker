package engine

import (
	"context"
	"errors"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/state"
)

// IntegrationIORecoveryHost exposes only a deterministic provider boundary to
// external FileStore/UDS tests; it never runs a workload or writes a controller.
type IntegrationIORecoveryHost struct {
	host      *ioEngineHost
	admission *ioEngineAdmission
}

// NewIntegrationIORecoveryHost creates one synthetic original whose admission
// uses real state transactions and whose later terminal seal is unavailable.
func NewIntegrationIORecoveryHost(t *testing.T, store state.Store) *IntegrationIORecoveryHost {
	t.Helper()
	host := &ioEngineHost{fakeHost: newFakeHost(), sandbox: "sandbox-io-recovery", attemptID: "attempt-io-recovery"}
	return &IntegrationIORecoveryHost{host: host, admission: &ioEngineAdmission{t: t, store: store, host: host}}
}

// IntegrationIORecoveryEngine reconnects the same provider originals to a newly
// opened real FileStore; it cannot create a new host incarnation during reopen.
func IntegrationIORecoveryEngine(t *testing.T, store state.Store, host *IntegrationIORecoveryHost) *Engine {
	t.Helper()
	host.admission.store = store
	providers := testProviders(t, host.host.fakeHost)
	providers.Isolation = host.host
	providers.Cgroup = host.host
	providers.IO = host.admission
	engine, err := NewWithClock(store, providers, fixedClock{})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

// SetIntegrationIORecoveryExit supplies a captured natural exit and the same
// Terminal live-seal refusal as production, without modifying persisted state.
func SetIntegrationIORecoveryExit(host *IntegrationIORecoveryHost) {
	setReconnectExit(host.host.fakeHost, 23)
	host.admission.verifyErr = errors.New("I/O original live gate is terminal")
}

// SnapshotIntegrationIORecoveryHost separates provider effects from lifecycle
// writes so public recovery cannot hide an extra launch, signal or I/O write.
func SnapshotIntegrationIORecoveryHost(host *IntegrationIORecoveryHost) (IntegrationHostSnapshot, int) {
	return SnapshotIntegrationHost(host.host.fakeHost), host.admission.writes
}

// IntegrationIORecoveryRecord reads the actual durable aggregate without using
// a cached projection or mutating the Store across a provider callback.
func IntegrationIORecoveryRecord(t *testing.T, store state.Store) state.ContainerAttemptRecord {
	t.Helper()
	var result state.ContainerAttemptRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		result, err = reader.GetContainerAttempt(domain.ContainerID("container-io-recovery"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return result
}
