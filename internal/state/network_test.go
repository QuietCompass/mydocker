package state

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

// TestNetworkAllocationRecordValidateRejectsMalformedIdentity verifies the
// standalone persistence envelope fails closed before entering a transaction.
func TestNetworkAllocationRecordValidateRejectsMalformedIdentity(t *testing.T) {
	valid := testBridgeAllocationFixture(t, "sandbox-network-validate", "network-validate", "10.43.0.2", nil).allocation
	tests := map[string]func(*NetworkAllocationRecord){
		"future schema":              func(record *NetworkAllocationRecord) { record.SchemaVersion++ },
		"empty configuration digest": func(record *NetworkAllocationRecord) { record.ConfigurationSHA256 = "" },
		"noncanonical address":       func(record *NetworkAllocationRecord) { record.Address = "010.043.000.002" },
		"wrong namespace kind":       func(record *NetworkAllocationRecord) { record.NetworkNamespace.Kind = ownership.KindIPCNamespace },
		"adopted namespace":          func(record *NetworkAllocationRecord) { record.NetworkNamespace.Adopted = true },
		"foreign namespace owner": func(record *NetworkAllocationRecord) {
			owner, err := ownership.NewOwnerKey("op-network-validate-foreign", record.Owner.Target, domain.InitialGeneration)
			if err != nil {
				t.Fatalf("NewOwnerKey(foreign namespace) error = %v", err)
			}
			record.NetworkNamespace.Owner = owner
		},
		"wildcard conflict": func(record *NetworkAllocationRecord) {
			record.PreviewPortMappings = []domain.PortMapping{
				{Protocol: "tcp", HostPort: 18080, ContainerPort: 80},
				{Protocol: "tcp", HostAddress: "192.0.2.10", HostPort: 18080, ContainerPort: 81},
			}
		},
		"too many port mappings": func(record *NetworkAllocationRecord) {
			record.PreviewPortMappings = make([]domain.PortMapping, maximumPersistedPortMappings+1)
		},
		"wildcard control mapping": func(record *NetworkAllocationRecord) {
			record.ControlPortMappings = []domain.PortMapping{{Protocol: "tcp", HostPort: 18080, ContainerPort: 80}}
		},
		"cross-role conflict": func(record *NetworkAllocationRecord) {
			record.ControlPortMappings = []domain.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 80}}
			record.PreviewPortMappings = []domain.PortMapping{{Protocol: "tcp", HostPort: 18080, ContainerPort: 81}}
		},
		"duplicate egress endpoint": func(record *NetworkAllocationRecord) {
			endpoint := domain.EgressEndpoint{IPv4Address: "198.51.100.10", Protocol: "tcp", Port: 443}
			record.EgressAllowlist = []domain.EgressEndpoint{endpoint, endpoint}
		},
		"too many egress endpoints": func(record *NetworkAllocationRecord) {
			record.EgressAllowlist = make([]domain.EgressEndpoint, maximumPersistedEgressEndpoints+1)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			record := valid.Clone()
			mutate(&record)
			if err := record.Validate(); err == nil {
				t.Fatal("NetworkAllocationRecord.Validate() error = nil")
			}
		})
	}
}

// TestMemoryStoreNetworkAllocationCloneRetryAndCAS verifies independent
// returned values, exact retry, owner binding, immutable-value enforcement,
// stale writer rejection, and proof-gated deletion for one stable allocation key.
func TestMemoryStoreNetworkAllocationCloneRetryAndCAS(t *testing.T) {
	store := NewMemoryStore()
	fixture := testBridgeAllocationFixture(t, "sandbox-network-cas", "network-cas", "10.44.0.2", []domain.PortMapping{{
		Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080,
	}})
	fixture.allocation.EgressAllowlist = []domain.EgressEndpoint{{IPv4Address: "198.51.100.10", Protocol: "tcp", Port: 443}}
	fixture.sandbox.Sandbox.Spec.Network.EgressAllowlist = append([]domain.EgressEndpoint(nil), fixture.allocation.EgressAllowlist...)
	stored := putBridgeAllocationFixture(t, store, fixture)
	if stored.Revision != 1 {
		t.Fatalf("first allocation revision = %d, want 1", stored.Revision)
	}

	stored.ControlPortMappings[0].HostPort = 19090
	stored.EgressAllowlist[0].Port = 80
	stored.NetworkNamespace.Attributes["mutated"] = "outside-store"
	var observed NetworkAllocationRecord
	err := store.View(context.Background(), func(reader Reader) error {
		var getErr error
		observed, getErr = reader.GetNetworkAllocation(fixture.allocation.NetworkID, fixture.allocation.SandboxID)
		return getErr
	})
	if err != nil {
		t.Fatalf("View(network allocation) error = %v", err)
	}
	if observed.ControlPortMappings[0].HostPort != 18080 || observed.EgressAllowlist[0].Port != 443 ||
		observed.NetworkNamespace.Attributes["mutated"] != "" {
		t.Fatalf("stored allocation retained caller aliases: %#v", observed)
	}

	err = store.Update(context.Background(), func(tx Tx) error {
		retried, putErr := tx.PutNetworkAllocation(fixture.allocation, 0)
		if putErr == nil && retried.Revision != 1 {
			t.Fatalf("exact retry revision = %d, want unchanged 1", retried.Revision)
		}
		return putErr
	})
	if err != nil {
		t.Fatalf("PutNetworkAllocation(exact retry) error = %v", err)
	}

	changed := observed.Clone()
	changed.ConfigurationSHA256 = strings.Repeat("c", 64)
	err = store.Update(context.Background(), func(tx Tx) error {
		_, putErr := tx.PutNetworkAllocation(changed, observed.Revision)
		return putErr
	})
	if !errors.Is(err, ErrNetworkConfigurationConflict) {
		t.Fatalf("PutNetworkAllocation(changed configuration digest) error = %v, want ErrNetworkConfigurationConflict", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		_, putErr := tx.PutNetworkAllocation(observed, observed.Revision+1)
		return putErr
	})
	if !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("PutNetworkAllocation(stale CAS) error = %v, want ErrRevisionConflict", err)
	}

	foreign := observed.Clone()
	foreign.Revision = 0
	foreignOwner, ownerErr := ownership.NewOwnerKey("op-network-cas-foreign", foreign.Owner.Target, domain.InitialGeneration)
	if ownerErr != nil {
		t.Fatalf("NewOwnerKey(foreign) error = %v", ownerErr)
	}
	foreign.Owner = foreignOwner
	foreign.NetworkNamespace.Owner = foreignOwner
	err = store.Update(context.Background(), func(tx Tx) error {
		_, putErr := tx.PutNetworkAllocation(foreign, observed.Revision)
		return putErr
	})
	if !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("PutNetworkAllocation(foreign owner) error = %v, want ErrRevisionConflict", err)
	}

	err = store.Update(context.Background(), func(tx Tx) error {
		if deleteErr := tx.DeleteNetworkAllocation(observed.NetworkID, observed.SandboxID, observed.Revision+1); !errors.Is(deleteErr, ErrRevisionConflict) {
			t.Fatalf("DeleteNetworkAllocation(stale) error = %v, want ErrRevisionConflict", deleteErr)
		}
		return tx.DeleteNetworkAllocation(observed.NetworkID, observed.SandboxID, observed.Revision)
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("DeleteNetworkAllocation(unproved exact revision) error = %v, want ErrInvalidRecord", err)
	}
}

// TestMemoryStoreNetworkAllocationUniqueness verifies addresses are exclusive
// within one network and wildcard-aware host bindings conflict node-wide while
// distinct concrete host addresses can share one protocol/port.
func TestMemoryStoreNetworkAllocationUniqueness(t *testing.T) {
	t.Run("configuration digest within network", func(t *testing.T) {
		store := NewMemoryStore()
		putBridgeAllocationFixture(t, store, testBridgeAllocationFixture(t, "sandbox-config-a", "network-config", "10.44.1.2", nil))
		candidate := testBridgeAllocationFixture(t, "sandbox-config-b", "network-config", "10.44.1.3", nil)
		candidate.allocation.ConfigurationSHA256 = strings.Repeat("c", 64)
		err := updateBridgeAllocationFixture(store, candidate)
		if !errors.Is(err, ErrNetworkConfigurationConflict) {
			t.Fatalf("configuration digest conflict error = %v, want ErrNetworkConfigurationConflict", err)
		}
	})

	t.Run("address within network", func(t *testing.T) {
		store := NewMemoryStore()
		putBridgeAllocationFixture(t, store, testBridgeAllocationFixture(t, "sandbox-address-a", "network-address", "10.45.0.2", nil))
		candidate := testBridgeAllocationFixture(t, "sandbox-address-b", "network-address", "10.45.0.2", nil)
		err := updateBridgeAllocationFixture(store, candidate)
		if !errors.Is(err, ErrNetworkAllocationConflict) {
			t.Fatalf("duplicate address error = %v, want ErrNetworkAllocationConflict", err)
		}
	})

	t.Run("exact host binding across networks", func(t *testing.T) {
		store := NewMemoryStore()
		mapping := []domain.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18443, ContainerPort: 443}}
		putBridgeAllocationFixture(t, store, testBridgeAllocationFixture(t, "sandbox-port-a", "network-port-a", "10.46.0.2", mapping))
		candidate := testBridgeAllocationFixture(t, "sandbox-port-b", "network-port-b", "10.47.0.2", mapping)
		err := updateBridgeAllocationFixture(store, candidate)
		if !errors.Is(err, ErrNetworkAllocationConflict) {
			t.Fatalf("duplicate host binding error = %v, want ErrNetworkAllocationConflict", err)
		}
	})

	t.Run("wildcard host binding", func(t *testing.T) {
		store := NewMemoryStore()
		wildcard := []domain.PortMapping{{Protocol: "udp", HostAddress: "", HostPort: 15353, ContainerPort: 5353}}
		putBridgeAllocationFixture(t, store, testBridgeAllocationFixture(t, "sandbox-wildcard-a", "network-wildcard-a", "10.48.0.2", wildcard))
		concrete := []domain.PortMapping{{Protocol: "udp", HostAddress: "192.0.2.10", HostPort: 15353, ContainerPort: 5353}}
		candidate := testBridgeAllocationFixture(t, "sandbox-wildcard-b", "network-wildcard-b", "10.49.0.2", concrete)
		err := updateBridgeAllocationFixture(store, candidate)
		if !errors.Is(err, ErrNetworkAllocationConflict) {
			t.Fatalf("wildcard host binding error = %v, want ErrNetworkAllocationConflict", err)
		}
	})

	t.Run("distinct concrete host addresses", func(t *testing.T) {
		store := NewMemoryStore()
		first := []domain.PortMapping{{Protocol: "tcp", HostAddress: "192.0.2.10", HostPort: 10080, ContainerPort: 80}}
		second := []domain.PortMapping{{Protocol: "tcp", HostAddress: "192.0.2.11", HostPort: 10080, ContainerPort: 80}}
		putBridgeAllocationFixture(t, store, testBridgeAllocationFixture(t, "sandbox-concrete-b", "network-concrete-b", "10.51.0.2", second))
		putBridgeAllocationFixture(t, store, testBridgeAllocationFixture(t, "sandbox-concrete-a", "network-concrete-a", "10.50.0.2", first))
		err := store.View(context.Background(), func(reader Reader) error {
			records, listErr := reader.ListNetworkAllocations()
			if listErr != nil {
				return listErr
			}
			if len(records) != 2 || records[0].NetworkID != "network-concrete-a" || records[1].NetworkID != "network-concrete-b" {
				t.Fatalf("allocation order = %#v, want network-concrete-a then network-concrete-b", records)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("View(distinct concrete bindings) error = %v", err)
		}
	})
}

// TestNetworkAllocationGraphRejectsConfigurationDigestSplit verifies a
// persisted payload cannot bind one stable network ID to two catalog revisions
// even if its addresses and host-port claims otherwise remain disjoint.
func TestNetworkAllocationGraphRejectsConfigurationDigestSplit(t *testing.T) {
	store := NewMemoryStore()
	first := testBridgeAllocationFixture(t, "sandbox-config-graph-a", "network-config-graph", "10.44.2.2", nil)
	second := testBridgeAllocationFixture(t, "sandbox-config-graph-b", "network-config-graph", "10.44.2.3", nil)
	putBridgeAllocationFixture(t, store, first)
	putBridgeAllocationFixture(t, store, second)
	data := store.data.clone()
	key := second.allocation.key()
	rewritten := data.networkAllocations[key]
	rewritten.ConfigurationSHA256 = strings.Repeat("c", 64)
	data.networkAllocations[key] = rewritten
	if err := data.validateNetworkAllocationGraph(); !errors.Is(err, ErrInvariantViolation) {
		t.Fatalf("validateNetworkAllocationGraph(configuration split) error = %v, want ErrInvariantViolation", err)
	}
}

// TestNetworkAllocationGraphRejectsUnprovedAbsence verifies file-load and
// commit-wide validation catch reservation removal that bypassed the guarded
// Tx method during both active creation and retained Stopped lifecycle state.
func TestNetworkAllocationGraphRejectsUnprovedAbsence(t *testing.T) {
	t.Run("active create after reservation", func(t *testing.T) {
		store := NewMemoryStore()
		fixture := testBridgeAllocationFixture(t, "sandbox-graph-create-missing", "network-graph-create-missing", "10.44.3.2", nil)
		putBridgeAllocationFixture(t, store, fixture)
		appendBridgeNetworkReceipts(t, store, fixture)
		data := store.data.clone()
		delete(data.networkAllocations, fixture.allocation.key())
		if err := data.validateNetworkAllocationGraph(); !errors.Is(err, ErrInvariantViolation) {
			t.Fatalf("validateNetworkAllocationGraph(active create absence) error = %v, want ErrInvariantViolation", err)
		}
	})

	t.Run("stopped before delete proof", func(t *testing.T) {
		store := NewMemoryStore()
		fixture := testBridgeAllocationFixture(t, "sandbox-graph-stopped-missing", "network-graph-stopped-missing", "10.44.4.2", nil)
		_, ready, _ := putReadyBridgeAllocationFixture(t, store, fixture)
		transitionBridgeSandboxToStopped(t, store, ready)
		data := store.data.clone()
		delete(data.networkAllocations, fixture.allocation.key())
		if err := data.validateNetworkAllocationGraph(); !errors.Is(err, ErrInvariantViolation) {
			t.Fatalf("validateNetworkAllocationGraph(Stopped absence) error = %v, want ErrInvariantViolation", err)
		}
	})
}

// TestMemoryStoreConcurrentNetworkAllocationIsUnique starts competing atomic
// transactions and proves only one Sandbox can commit the same network address.
func TestMemoryStoreConcurrentNetworkAllocationIsUnique(t *testing.T) {
	const contenders = 24
	store := NewMemoryStore()
	fixtures := make([]bridgeAllocationFixture, contenders)
	for index := range fixtures {
		fixtures[index] = testBridgeAllocationFixture(t,
			fmt.Sprintf("sandbox-concurrent-%02d", index), "network-concurrent", "10.52.0.2", nil)
		if err := prepareBridgeAllocationFixture(store, fixtures[index]); err != nil {
			t.Fatalf("prepareBridgeAllocationFixture(%d) error = %v", index, err)
		}
	}
	start := make(chan struct{})
	results := make(chan error, contenders)
	var wait sync.WaitGroup
	for index := range fixtures {
		fixture := fixtures[index]
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			results <- putPreparedBridgeAllocation(store, fixture.allocation)
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	succeeded := 0
	conflicted := 0
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrNetworkAllocationConflict):
			conflicted++
		default:
			t.Fatalf("concurrent allocation error = %v", err)
		}
	}
	if succeeded != 1 || conflicted != contenders-1 {
		t.Fatalf("concurrent allocation results = %d succeeded/%d conflicted, want 1/%d", succeeded, conflicted, contenders-1)
	}
	err := store.View(context.Background(), func(reader Reader) error {
		records, listErr := reader.ListNetworkAllocations()
		if listErr == nil && len(records) != 1 {
			t.Fatalf("committed network allocations = %d, want 1", len(records))
		}
		return listErr
	})
	if err != nil {
		t.Fatalf("View(concurrent allocation result) error = %v", err)
	}
}

// TestMemoryStoreNetworkAllocationRollbackIsAtomic verifies a callback failure
// discards the Sandbox, owner operation, and reservation as one commit unit.
func TestMemoryStoreNetworkAllocationRollbackIsAtomic(t *testing.T) {
	store := NewMemoryStore()
	fixture := testBridgeAllocationFixture(t, "sandbox-allocation-abort", "network-allocation-abort", "10.53.0.2", nil)
	if err := prepareBridgeAllocationFixture(store, fixture); err != nil {
		t.Fatalf("prepareBridgeAllocationFixture() error = %v", err)
	}
	injected := errors.New("abort allocation transaction")
	err := store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutNetworkAllocation(fixture.allocation, 0); putErr != nil {
			return putErr
		}
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("Update(abort) error = %v, want injected failure", err)
	}
	err = store.View(context.Background(), func(reader Reader) error {
		if _, getErr := reader.GetNetworkAllocation(fixture.allocation.NetworkID, fixture.allocation.SandboxID); !errors.Is(getErr, ErrNotFound) {
			t.Fatalf("GetNetworkAllocation(after abort) error = %v, want ErrNotFound", getErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("View(after abort) error = %v", err)
	}
}

// TestMemoryStoreNetworkAllocationDeleteRequiresRollbackProof verifies a
// create rollback cannot free IPAM while any acquired dependent network effect
// lacks a successful inverse, then permits the allocation inverse once those
// later effects are durably absent and its own inverse is sealed as started.
func TestMemoryStoreNetworkAllocationDeleteRequiresRollbackProof(t *testing.T) {
	store := NewMemoryStore()
	fixture := testBridgeAllocationFixture(t, "sandbox-allocation-create-rollback", "network-create-rollback", "10.53.1.2", nil)
	allocation := putBridgeAllocationFixture(t, store, fixture)
	create := appendBridgeNetworkReceipts(t, store, fixture)

	cause, err := rollback.NewCause(operation.ReasonInternal, "injected bridge create failure")
	if err != nil {
		t.Fatalf("rollback.NewCause() error = %v", err)
	}
	sealed := create.Clone()
	sealed.Operation.Stage = operation.StageRollback
	sealed.RollbackCause = &cause
	for index := range sealed.Rollback {
		sealed.Rollback[index].Started = true
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		sealed, putErr = tx.PutOperation(sealed, create.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("PutOperation(seal network rollback) error = %v", err)
	}

	err = store.Update(context.Background(), func(tx Tx) error {
		return tx.DeleteNetworkAllocation(allocation.NetworkID, allocation.SandboxID, allocation.Revision)
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("DeleteNetworkAllocation(before dependent rollback) error = %v, want ErrInvalidRecord", err)
	}

	proved := sealed.Clone()
	for index := range proved.Rollback {
		receipt, _, receiptErr := ownership.ReceiptFromDescriptor(proved.Rollback[index].Descriptor)
		if receiptErr != nil {
			t.Fatalf("ReceiptFromDescriptor(%d) error = %v", index, receiptErr)
		}
		for _, kind := range networkAllocationDependentKinds {
			if receipt.Kind == kind {
				proved.Rollback[index].Succeeded = true
			}
		}
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		proved, putErr = tx.PutOperation(proved, sealed.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("PutOperation(prove dependent rollback) error = %v", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		return tx.DeleteNetworkAllocation(allocation.NetworkID, allocation.SandboxID, allocation.Revision)
	})
	if err != nil {
		t.Fatalf("DeleteNetworkAllocation(after dependent rollback) error = %v", err)
	}
	assertNetworkAllocationAbsent(t, store, allocation)
}

// TestMemoryStoreNetworkAllocationDeleteRequiresActiveDeleteProof verifies a
// Stopped Sandbox keeps its reservation until its active delete has exact
// provider absence evidence for firewall, configuration, attachment, and link.
func TestMemoryStoreNetworkAllocationDeleteRequiresActiveDeleteProof(t *testing.T) {
	store := NewMemoryStore()
	fixture := testBridgeAllocationFixture(t, "sandbox-allocation-delete", "network-delete", "10.53.2.2", nil)
	allocation, sandboxRecord, _ := putReadyBridgeAllocationFixture(t, store, fixture)
	sandboxRecord = transitionBridgeSandboxToStopped(t, store, sandboxRecord)
	deleteRecord := putActiveBridgeDelete(t, store, sandboxRecord.Sandbox.ID)

	err := store.Update(context.Background(), func(tx Tx) error {
		return tx.DeleteNetworkAllocation(allocation.NetworkID, allocation.SandboxID, allocation.Revision)
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("DeleteNetworkAllocation(before provider releases) error = %v, want ErrInvalidRecord", err)
	}

	for _, kind := range networkAllocationDependentKinds {
		receipt, exists := networkReceiptForKind(sandboxRecord.HostResources, kind)
		if !exists {
			t.Fatalf("Stopped Sandbox inventory has no %s receipt", kind)
		}
		release, releaseErr := ownership.NewRelease(deleteRecord.Operation.ID, receipt, map[string]any{
			"presence": "absent", "kind": kind,
		})
		if releaseErr != nil {
			t.Fatalf("NewRelease(%s) error = %v", kind, releaseErr)
		}
		next := deleteRecord.Clone()
		next.Releases = append(next.Releases, release)
		err = store.Update(context.Background(), func(tx Tx) error {
			var putErr error
			deleteRecord, putErr = tx.PutOperation(next, deleteRecord.Revision)
			return putErr
		})
		if err != nil {
			t.Fatalf("PutOperation(release %s) error = %v", kind, err)
		}
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		return tx.DeleteNetworkAllocation(allocation.NetworkID, allocation.SandboxID, allocation.Revision)
	})
	if err != nil {
		t.Fatalf("DeleteNetworkAllocation(after provider releases) error = %v", err)
	}
	assertNetworkAllocationAbsent(t, store, allocation)
}

// TestMemoryStoreRejectsPublishedNetworkStatusMutation verifies direct Store
// callers cannot rewrite a Ready gateway or clear the published projection
// after the Sandbox has reached Stopped.
func TestMemoryStoreRejectsPublishedNetworkStatusMutation(t *testing.T) {
	store := NewMemoryStore()
	fixture := testBridgeAllocationFixture(t, "sandbox-network-status-immutable", "network-status-immutable", "10.53.3.2", nil)
	_, ready, _ := putReadyBridgeAllocationFixture(t, store, fixture)
	drifted := ready.Clone()
	drifted.Sandbox.Status.Network.Attachments[0].Gateway = "10.53.3.254"
	err := store.Update(context.Background(), func(tx Tx) error {
		_, putErr := tx.PutSandbox(drifted, ready.Revision)
		return putErr
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("PutSandbox(Ready gateway drift) error = %v, want ErrInvalidRecord", err)
	}

	stopped := transitionBridgeSandboxToStopped(t, store, ready)
	cleared := stopped.Clone()
	cleared.Sandbox.Status.Network = domain.NetworkStatus{}
	err = store.Update(context.Background(), func(tx Tx) error {
		_, putErr := tx.PutSandbox(cleared, stopped.Revision)
		return putErr
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("PutSandbox(Stopped network clear) error = %v, want ErrInvalidRecord", err)
	}
}

// TestSandboxNetworkCreateProgressIgnoresOldSameIDIncarnations verifies a
// retained successful create selects network intent only when its journal is
// the current Sandbox inventory, so none/bridge same-ID rebuilds do not inherit
// an old incarnation's six- or eleven-receipt branch.
func TestSandboxNetworkCreateProgressIgnoresOldSameIDIncarnations(t *testing.T) {
	for _, test := range []struct {
		name      string
		oldBridge bool
		newBridge bool
	}{
		{name: "none to bridge", oldBridge: false, newBridge: true},
		{name: "bridge to none", oldBridge: true, newBridge: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			const sandboxID = "sandbox-rebuilt-network-branch"
			oldOperation := testOperation("op-old-"+strings.ReplaceAll(test.name, " ", "-"), sandboxID)
			oldReceipts, oldRollback := testStateProfile(t, oldOperation)
			if test.oldBridge {
				for _, kind := range networkAllocationDependentReceiptKinds() {
					receipt := testStateReceipt(t, oldOperation, kind, "old-"+string(kind))
					oldReceipts = append(oldReceipts, receipt)
					oldRollback = append(oldRollback, testNetworkRollback(t, receipt))
				}
			}
			oldRecord := NewOperationRecord(oldOperation)
			oldRecord.HostProfile = HostProfileLinuxM2
			oldRecord.Receipts = adoptReceiptsForNetworkTest(t, oldReceipts)
			oldRecord.Rollback = oldRollback
			oldRecord.Operation.State = operation.StateSucceeded
			oldRecord.Operation.Stage = operation.StageComplete
			oldRecord.Operation.Result = operation.ResultSucceeded
			oldRecord.Operation.Response = []byte(`{"created":true}`)

			intent := domain.NetworkIntent{Mode: domain.NetworkModeNone}
			if test.newBridge {
				intent = domain.NetworkIntent{Mode: domain.NetworkModeBridge, Attachments: []string{"network-rebuilt"}}
			}
			sandbox, err := domain.NewSandbox(sandboxID, domain.SandboxSpec{Network: intent})
			if err != nil {
				t.Fatalf("NewSandbox(rebuilt) error = %v", err)
			}
			newOperation := testOperation("op-new-"+strings.ReplaceAll(test.name, " ", "-"), sandboxID)
			newOperation.State = operation.StateRunning
			newOperation.Stage = operation.StagePersistIntent
			newRecord := NewOperationRecord(newOperation)
			newRecord.HostProfile = HostProfileLinuxM2
			data := newMemoryData()
			data.sandboxes[sandbox.ID] = NewSandboxRecord(sandbox)
			data.operations[oldRecord.Operation.ID] = oldRecord
			data.operations[newRecord.Operation.ID] = newRecord
			if err := data.validateSandboxNetworkCreateProgress(); err != nil {
				t.Fatalf("validateSandboxNetworkCreateProgress() error = %v", err)
			}
		})
	}
}

// TestSandboxNetworkCreateProgressAllowsSucceededNoop verifies an idempotent
// create replay with no acquisition journal is not mistaken for the successful
// operation that owns the current Sandbox inventory.
func TestSandboxNetworkCreateProgressAllowsSucceededNoop(t *testing.T) {
	sandbox, err := domain.NewSandbox("sandbox-network-create-noop", domain.SandboxSpec{Network: domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{"network-create-noop"},
	}})
	if err != nil {
		t.Fatalf("NewSandbox() error = %v", err)
	}
	noop := testOperation("op-network-create-noop", string(sandbox.ID))
	noop.State = operation.StateSucceeded
	noop.Stage = operation.StageComplete
	noop.Result = operation.ResultNoop
	noop.Response = []byte(`{"created":false}`)
	record := NewOperationRecord(noop)
	record.HostProfile = HostProfileLinuxM2
	data := newMemoryData()
	data.sandboxes[sandbox.ID] = NewSandboxRecord(sandbox)
	data.operations[noop.ID] = record
	if err := data.validateSandboxNetworkCreateProgress(); err != nil {
		t.Fatalf("validateSandboxNetworkCreateProgress(noop) error = %v", err)
	}
}

// TestMemoryStoreBridgeCreateRejectsSkippedNetworkCheckpoint verifies direct
// Store callers cannot wedge recovery by advancing a six-receipt bridge create
// beyond reserve_ip before the allocation receipt is durable.
func TestMemoryStoreBridgeCreateRejectsSkippedNetworkCheckpoint(t *testing.T) {
	store := NewMemoryStore()
	fixture := testBridgeAllocationFixture(t, "sandbox-skipped-network", "network-one", "10.43.0.8", nil)
	if err := prepareBridgeAllocationFixture(store, fixture); err != nil {
		t.Fatalf("prepareBridgeAllocationFixture() error = %v", err)
	}
	err := store.Update(context.Background(), func(tx Tx) error {
		current, getErr := tx.GetOperation(fixture.operation.Operation.ID)
		if getErr != nil {
			return getErr
		}
		current.Operation.Stage = operation.StageVerifyNetwork
		_, putErr := tx.PutOperation(current, current.Revision)
		return putErr
	})
	if !errors.Is(err, ErrInvariantViolation) {
		t.Fatalf("Update(skipped verify_network) error = %v, want ErrInvariantViolation", err)
	}
	if err := store.View(context.Background(), func(reader Reader) error {
		current, getErr := reader.GetOperation(fixture.operation.Operation.ID)
		if getErr != nil {
			return getErr
		}
		if current.Operation.Stage != operation.StagePrepareNamespaces || len(current.Receipts) != 6 {
			t.Fatalf("operation after rejected skip = stage %s/receipts %d", current.Operation.Stage, len(current.Receipts))
		}
		return nil
	}); err != nil {
		t.Fatalf("View(operation after rejected skip) error = %v", err)
	}
}

// TestReadyBridgeRequiresCompleteNetworkReceiptProfile proves the graph rejects
// a direct Ready projection that keeps only the legacy six Sandbox receipts.
func TestReadyBridgeRequiresCompleteNetworkReceiptProfile(t *testing.T) {
	store := NewMemoryStore()
	fixture := testBridgeAllocationFixture(t, "sandbox-ready-profile", "network-ready-profile", "10.54.0.2", nil)
	putBridgeAllocationFixture(t, store, fixture)
	data := store.data.clone()
	key := fixture.allocation.key()
	sandboxRecord := data.sandboxes[fixture.allocation.SandboxID]
	sandboxRecord.Sandbox.Status.Phase = domain.SandboxReady
	sandboxRecord.Sandbox.Status.ObservedGeneration = domain.InitialGeneration
	sandboxRecord.Sandbox.Status.Network = domain.NetworkStatus{
		Mode: domain.NetworkModeBridge,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID: fixture.allocation.NetworkID, Address: fixture.allocation.Address,
			Gateway: "10.54.0.1", Ready: true,
		}},
		Ready: true,
	}
	sandboxRecord.HostResources = adoptReceiptsForNetworkTest(t, fixture.operation.Receipts)
	data.sandboxes[fixture.allocation.SandboxID] = sandboxRecord
	ownerOperation := data.operations[fixture.operation.Operation.ID]
	ownerOperation.Receipts = adoptReceiptsForNetworkTest(t, ownerOperation.Receipts)
	ownerOperation.Operation.State = operation.StateSucceeded
	ownerOperation.Operation.Stage = operation.StageComplete
	ownerOperation.Operation.Result = operation.ResultSucceeded
	data.operations[fixture.operation.Operation.ID] = ownerOperation
	data.networkAllocations[key] = fixture.allocation
	data.networkAllocations[key] = func() NetworkAllocationRecord {
		record := data.networkAllocations[key]
		record.Revision = 1
		return record
	}()
	if err := data.validateNetworkAllocationGraph(); !errors.Is(err, ErrInvariantViolation) {
		t.Fatalf("validateNetworkAllocationGraph(legacy Ready profile) error = %v, want ErrInvariantViolation", err)
	}
}

// bridgeAllocationFixture groups one atomic creating Sandbox, its six-receipt
// owner journal, and the reservation derived from that namespace receipt.
type bridgeAllocationFixture struct {
	sandbox    SandboxRecord
	operation  OperationRecord
	allocation NetworkAllocationRecord
}

// testBridgeAllocationFixture constructs a valid pre-M4C-prefix create state
// without mutating a Store, allowing concurrent tests to prepare data safely.
func testBridgeAllocationFixture(t *testing.T, sandboxID, networkID, address string, mappings []domain.PortMapping) bridgeAllocationFixture {
	t.Helper()
	controlMappings, previewMappings := splitTestPortMappings(mappings)
	sandbox, err := domain.NewSandbox(domain.SandboxID(sandboxID), domain.SandboxSpec{Network: domain.NetworkIntent{
		Mode: domain.NetworkModeBridge, Attachments: []string{networkID}, RequestedAddress: address,
		ControlPortMappings: controlMappings, PreviewPortMappings: previewMappings,
	}})
	if err != nil {
		t.Fatalf("NewSandbox(bridge fixture) error = %v", err)
	}
	op := testOperation("op-"+sandboxID, sandboxID)
	op.State = operation.StateRunning
	op.Stage = operation.StagePrepareNamespaces
	receipts, rollbackRecords := testStateProfile(t, op)
	operationRecord := NewOperationRecord(op)
	operationRecord.HostProfile = HostProfileLinuxM2
	operationRecord.Receipts = receipts
	operationRecord.Rollback = rollbackRecords
	return bridgeAllocationFixture{
		sandbox:   NewSandboxRecord(sandbox),
		operation: operationRecord,
		allocation: NetworkAllocationRecord{
			SchemaVersion:       SchemaVersionV1,
			Owner:               receipts[5].Owner,
			SandboxID:           sandbox.ID,
			NetworkID:           networkID,
			ConfigurationSHA256: strings.Repeat("b", 64),
			Address:             address,
			ControlPortMappings: append([]domain.PortMapping(nil), controlMappings...),
			PreviewPortMappings: append([]domain.PortMapping(nil), previewMappings...),
			NetworkNamespace:    receipts[5].Clone(),
		},
	}
}

// splitTestPortMappings preserves legacy fixture intent while assigning
// wildcard mappings to preview and explicit bindings to the control surface.
func splitTestPortMappings(mappings []domain.PortMapping) ([]domain.PortMapping, []domain.PortMapping) {
	var control []domain.PortMapping
	var preview []domain.PortMapping
	for _, mapping := range mappings {
		if hostAddressWildcard(mapping.HostAddress) {
			preview = append(preview, mapping)
		} else {
			control = append(control, mapping)
		}
	}
	return control, preview
}

// putBridgeAllocationFixture commits one test fixture and returns its assigned
// allocation revision, failing immediately on unexpected setup errors.
func putBridgeAllocationFixture(t *testing.T, store Store, fixture bridgeAllocationFixture) NetworkAllocationRecord {
	t.Helper()
	if err := prepareBridgeAllocationFixture(store, fixture); err != nil {
		t.Fatalf("prepareBridgeAllocationFixture() error = %v", err)
	}
	var stored NetworkAllocationRecord
	err := store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		stored, putErr = tx.PutNetworkAllocation(fixture.allocation, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("Update(bridge allocation fixture) error = %v", err)
	}
	return stored
}

// updateBridgeAllocationFixture attempts one fixture commit and returns its
// typed conflict so uniqueness tests can inspect the atomic transaction result.
func updateBridgeAllocationFixture(store Store, fixture bridgeAllocationFixture) error {
	if err := prepareBridgeAllocationFixture(store, fixture); err != nil {
		return err
	}
	return putPreparedBridgeAllocation(store, fixture.allocation)
}

// prepareBridgeAllocationFixture persists side-effect-free intent first and
// then advances the canonical six-receipt namespace prefix one CAS at a time.
func prepareBridgeAllocationFixture(store Store, fixture bridgeAllocationFixture) error {
	desired := fixture.operation.Clone()
	intent := desired.Clone()
	intent.Operation.Stage = operation.StagePersistIntent
	intent.Receipts = nil
	intent.Rollback = nil
	var current OperationRecord
	err := store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutSandbox(fixture.sandbox, 0); putErr != nil {
			return putErr
		}
		var putErr error
		current, putErr = tx.PutOperation(intent, 0)
		return putErr
	})
	if err != nil {
		return err
	}
	rollbackIndex := 0
	for _, receipt := range desired.Receipts {
		next := current.Clone()
		next.Receipts = append(next.Receipts, receipt.Clone())
		if testStateReceiptNeedsInverse(receipt.Kind) {
			next.Rollback = append(next.Rollback, desired.Rollback[rollbackIndex].Clone())
			rollbackIndex++
		}
		next.Operation.Stage = minimumReceiptStage(receipt.Kind)
		err = store.Update(context.Background(), func(tx Tx) error {
			var putErr error
			current, putErr = tx.PutOperation(next, current.Revision)
			return putErr
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// putPreparedBridgeAllocation commits only the atomic reservation after its
// Sandbox and owner journal have already reached the namespace checkpoint.
func putPreparedBridgeAllocation(store Store, allocation NetworkAllocationRecord) error {
	return store.Update(context.Background(), func(tx Tx) error {
		_, err := tx.PutNetworkAllocation(allocation, 0)
		return err
	})
}

// appendBridgeNetworkReceipts advances an already reserved fixture through the
// five canonical M4C network acquisitions and returns the latest create record.
func appendBridgeNetworkReceipts(t *testing.T, store Store, fixture bridgeAllocationFixture) OperationRecord {
	t.Helper()
	var current OperationRecord
	err := store.View(context.Background(), func(reader Reader) error {
		var getErr error
		current, getErr = reader.GetOperation(fixture.operation.Operation.ID)
		return getErr
	})
	if err != nil {
		t.Fatalf("GetOperation(before network receipts) error = %v", err)
	}
	for _, kind := range networkAllocationDependentReceiptKinds() {
		receipt := testStateReceipt(t, current.Operation, kind, "fixture-"+string(kind))
		rollbackRecord := testNetworkRollback(t, receipt)
		current = appendTestOwnershipReceipt(t, store, current, receipt, &rollbackRecord)
	}
	return current
}

// networkAllocationDependentReceiptKinds returns the allocation followed by
// every dependent effect in canonical acquisition order for fixture setup.
func networkAllocationDependentReceiptKinds() []ownership.Kind {
	kinds := []ownership.Kind{ownership.KindNetworkAllocation}
	return append(kinds, networkAllocationDependentKinds[:]...)
}

// putReadyBridgeAllocationFixture publishes a complete eleven-receipt bridge
// create and its public network status in the same atomic confirmation commit.
func putReadyBridgeAllocationFixture(
	t *testing.T,
	store Store,
	fixture bridgeAllocationFixture,
) (NetworkAllocationRecord, SandboxRecord, OperationRecord) {
	t.Helper()
	allocation := putBridgeAllocationFixture(t, store, fixture)
	create := appendBridgeNetworkReceipts(t, store, fixture)
	verified := create.Clone()
	verified.Operation.Stage = operation.StageVerifyNetwork
	err := store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		verified, putErr = tx.PutOperation(verified, create.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("PutOperation(verify bridge network) error = %v", err)
	}
	var sandboxRecord SandboxRecord
	err = store.View(context.Background(), func(reader Reader) error {
		var getErr error
		sandboxRecord, getErr = reader.GetSandbox(fixture.sandbox.Sandbox.ID)
		return getErr
	})
	if err != nil {
		t.Fatalf("GetSandbox(before bridge confirmation) error = %v", err)
	}
	terminal := verified.Clone()
	terminal.Receipts = adoptReceiptsForNetworkTest(t, terminal.Receipts)
	terminal.Operation.State = operation.StateSucceeded
	terminal.Operation.Stage = operation.StageComplete
	terminal.Operation.Result = operation.ResultSucceeded
	terminal.Operation.Response = []byte(`{"created":true}`)
	sandboxRecord.HostResources = cloneReceipts(terminal.Receipts)
	sandboxRecord.Sandbox.Status.Network = domain.NetworkStatus{
		Mode: domain.NetworkModeBridge,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID:           fixture.allocation.NetworkID,
			Address:             fixture.allocation.Address,
			Gateway:             bridgeFixtureGateway(t, fixture.allocation.Address),
			ControlPortMappings: append([]domain.PortMapping(nil), fixture.allocation.ControlPortMappings...),
			PreviewPortMappings: append([]domain.PortMapping(nil), fixture.allocation.PreviewPortMappings...),
			EgressAllowlist:     append([]domain.EgressEndpoint(nil), fixture.allocation.EgressAllowlist...),
			Ready:               true,
		}},
		Ready: true,
	}
	if transitionErr := sandboxRecord.Sandbox.Transition(domain.SandboxReady); transitionErr != nil {
		t.Fatalf("Sandbox.Transition(Ready) error = %v", transitionErr)
	}
	var storedSandbox SandboxRecord
	var storedCreate OperationRecord
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		storedCreate, putErr = tx.PutOperation(terminal, verified.Revision)
		if putErr != nil {
			return putErr
		}
		storedSandbox, putErr = tx.PutSandbox(sandboxRecord, sandboxRecord.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("Update(confirm bridge create) error = %v", err)
	}
	return allocation, storedSandbox, storedCreate
}

// bridgeFixtureGateway derives a canonical same-prefix gateway for bridge
// fixture status without coupling tests to one hard-coded subnet.
func bridgeFixtureGateway(t *testing.T, address string) string {
	t.Helper()
	separator := strings.LastIndexByte(address, '.')
	if separator < 0 {
		t.Fatalf("bridge fixture address %q has no IPv4 prefix", address)
	}
	return address[:separator] + ".1"
}

// transitionBridgeSandboxToStopped persists the two legal Ready-to-Stopped
// edges while retaining the published network projection and host inventory.
func transitionBridgeSandboxToStopped(t *testing.T, store Store, current SandboxRecord) SandboxRecord {
	t.Helper()
	for _, phase := range []domain.SandboxPhase{domain.SandboxStopping, domain.SandboxStopped} {
		next := current.Clone()
		if err := next.Sandbox.Transition(phase); err != nil {
			t.Fatalf("Sandbox.Transition(%s) error = %v", phase, err)
		}
		err := store.Update(context.Background(), func(tx Tx) error {
			var putErr error
			current, putErr = tx.PutSandbox(next, current.Revision)
			return putErr
		})
		if err != nil {
			t.Fatalf("PutSandbox(%s) error = %v", phase, err)
		}
	}
	return current
}

// putActiveBridgeDelete persists a teardown-stage delete intent that can
// accumulate provider release evidence one receipt at a time.
func putActiveBridgeDelete(t *testing.T, store Store, sandboxID domain.SandboxID) OperationRecord {
	t.Helper()
	deleteOperation := testOperation("op-delete-"+string(sandboxID), string(sandboxID))
	deleteOperation.Type = operation.TypeDelete
	deleteOperation.State = operation.StateRunning
	deleteOperation.Stage = operation.StagePersistIntent
	deleteRecord := NewOperationRecord(deleteOperation)
	deleteRecord.HostProfile = HostProfileLinuxM2
	var stored OperationRecord
	err := store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		stored, putErr = tx.PutOperation(deleteRecord, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("PutOperation(active bridge delete) error = %v", err)
	}
	teardown := stored.Clone()
	teardown.Operation.Stage = operation.StageTeardown
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		stored, putErr = tx.PutOperation(teardown, stored.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("PutOperation(bridge teardown checkpoint) error = %v", err)
	}
	return stored
}

// assertNetworkAllocationAbsent checks the public Reader view after an
// authorized deletion, preserving ErrNotFound as part of the store contract.
func assertNetworkAllocationAbsent(t *testing.T, store Store, allocation NetworkAllocationRecord) {
	t.Helper()
	err := store.View(context.Background(), func(reader Reader) error {
		_, getErr := reader.GetNetworkAllocation(allocation.NetworkID, allocation.SandboxID)
		return getErr
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkAllocation(after delete) error = %v, want ErrNotFound", err)
	}
}

// adoptReceiptsForNetworkTest flips a complete fixture journal to its final
// inventory form without sharing nested attribute maps.
func adoptReceiptsForNetworkTest(t *testing.T, receipts []ownership.Receipt) []ownership.Receipt {
	t.Helper()
	adopted := make([]ownership.Receipt, len(receipts))
	for index, receipt := range receipts {
		var err error
		adopted[index], err = receipt.Adopt()
		if err != nil {
			t.Fatalf("Receipt.Adopt(%d) error = %v", index, err)
		}
	}
	return adopted
}

// testNetworkRollback builds the exact bounded inverse for one M4C receipt.
func testNetworkRollback(t *testing.T, receipt ownership.Receipt) rollback.Record {
	t.Helper()
	var action ownership.Action
	switch receipt.Kind {
	case ownership.KindNetworkAllocation:
		action = ownership.ActionReleaseNetworkAllocation
	case ownership.KindNetworkLink:
		action = ownership.ActionDeleteNetworkLink
	case ownership.KindBridgeAttachment:
		action = ownership.ActionDetachBridge
	case ownership.KindNetworkConfiguration:
		action = ownership.ActionRemoveNetworkConfiguration
	case ownership.KindFirewallRules:
		action = ownership.ActionRemoveFirewallRules
	default:
		t.Fatalf("network receipt kind %q has no network inverse", receipt.Kind)
	}
	descriptor, err := ownership.InverseDescriptor(receipt, action)
	if err != nil {
		t.Fatalf("InverseDescriptor(%s) error = %v", receipt.Kind, err)
	}
	return rollback.Record{Descriptor: descriptor}
}
