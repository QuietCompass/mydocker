package engine

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

// TestExecutorCleanupPreservesOriginalDependencies checks every prefix against
// the actor's real retirement dependencies rather than blind acquisition LIFO.
func TestExecutorCleanupPreservesOriginalDependencies(t *testing.T) {
	owner, err := ownership.NewOwnerKey("create-order", operation.Target{Kind: operation.TargetContainer, ID: "container-order"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	acquisition := []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindInitProcess, ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindMountNamespacePin, ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindBundle, ownership.KindRootfsMount, ownership.KindIOAdmission}
	var records []rollback.Record
	var recordKinds []ownership.Kind
	for _, kind := range acquisition {
		backend := ownership.ProviderLinux
		if kind == ownership.KindAttemptCgroup {
			backend = ownership.ProviderCgroupV2
		}
		if kind == ownership.KindSnapshot || kind == ownership.KindOverlayMount || kind == ownership.KindBundle {
			backend = ownership.ProviderFilesystem
		}
		receipt := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: backend, Kind: kind, Owner: owner, LocalID: "original-" + string(kind), EvidenceSHA256: strings.Repeat("a", 64)}
		action, ok := inverseAction(receipt)
		if !ok {
			continue
		}
		descriptor, err := ownership.InverseDescriptor(receipt, action)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rollback.Record{Descriptor: descriptor})
		recordKinds = append(recordKinds, kind)
	}
	for length := 0; length <= len(records); length++ {
		order, err := executorRollbackOrder(records[:length])
		if err != nil {
			t.Fatal(length, err)
		}
		var actual, want []ownership.Kind
		present := map[ownership.Kind]bool{}
		for _, kind := range recordKinds[:length] {
			present[kind] = true
		}
		for _, kind := range executorCleanupKinds() {
			if present[kind] {
				want = append(want, kind)
			}
		}
		for _, index := range order {
			receipt, _, err := ownership.ReceiptFromDescriptor(records[index].Descriptor)
			if err != nil {
				t.Fatal(err)
			}
			actual = append(actual, receipt.Kind)
		}
		if !reflect.DeepEqual(actual, want) {
			t.Fatal(length, actual, want)
		}
	}
	duplicate := append(append([]rollback.Record(nil), records...), records[0])
	if _, err := executorRollbackOrder(duplicate); err == nil {
		t.Fatal("duplicate original admitted")
	}
	changed := append([]rollback.Record(nil), records...)
	changed[3].Descriptor.Action = "arbitrary-action"
	if _, err := executorRollbackOrder(changed); err == nil {
		t.Fatal("unbounded action admitted")
	}
}

// TestExecutorRollbackMissingActorPreservesOriginals enters the real FileStore
// rollback transaction but never invokes old Snapshot cancellation or inverses
// while a newborn response may have been lost after its third checkpoint.
func TestExecutorRollbackMissingActorPreservesOriginals(t *testing.T) {
	engine, host, original, _ := executorAcquisitionFixture(t)
	before := append([]ownership.Kind(nil), host.callOrder...)
	failure := lifecycle.Failure{Reason: operation.ReasonInternal, Message: "newborn transport response unavailable"}
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := engine.RollbackCreate(context.Background(), original.Create.Operation.ID, failure); err == nil {
			t.Fatal("missing original actor treated as closed")
		}
		progress, err := engine.lifecycle.GetOperationProgress(context.Background(), original.Create.Operation.ID)
		if err != nil {
			t.Fatal(err)
		}
		if progress.Operation.Stage != operation.StageRollback || progress.RollbackCause == nil || len(progress.Receipts) != 3 {
			t.Fatal("durable rollback fence lost", progress)
		}
		for _, record := range progress.Rollback {
			if !record.Started || record.Succeeded {
				t.Fatal("unknown actor converted to removal", record)
			}
		}
		if !reflect.DeepEqual(host.callOrder, before) {
			t.Fatal("legacy provider reached for actor cleanup", host.callOrder, before)
		}
	}
}
