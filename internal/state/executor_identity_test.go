package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// executorLeaseFixture builds an owned Ready Sandbox view for admission-only
// tests; no fixture receipt is interpreted as actual kernel or file authority.
func executorLeaseFixture(t *testing.T, id string, uid, gid uint32) (*memoryView, ExecutorIdentityLease) {
	t.Helper()
	sandbox := testReadySandbox(t, id)
	op := testOperation("create-"+id, id)
	op.Target.Kind = operation.TargetSandbox
	receipts, _ := testStateProfile(t, op)
	for i := range receipts {
		receipts[i].Adopted = true
	}
	data := newMemoryData()
	data.sandboxes[sandbox.ID] = SandboxRecord{SchemaVersion: SchemaVersionV1, Revision: 1, Sandbox: sandbox, HostResources: receipts}
	lease, err := NewExecutorIdentityLease(receipts[0].Owner, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	return &memoryView{data: &data, writable: true}, lease
}

// TestExecutorIdentityLeaseNeverRecycles checks exact retry, independently
// exclusive UID/GID, deleted owners, same-ID new incarnations and immutable IDs.
func TestExecutorIdentityLeaseNeverRecycles(t *testing.T) {
	view, lease := executorLeaseFixture(t, "executor-first", 20000, 21000)
	if err := view.ReserveExecutorIdentityLease(lease); err != nil {
		t.Fatal(err)
	}
	if err := view.ReserveExecutorIdentityLease(lease); err != nil {
		t.Fatal(err)
	}
	for _, numbers := range [][2]uint32{{lease.UID, 22000}, {22000, lease.GID}, {22000, 22001}} {
		changed, err := NewExecutorIdentityLease(lease.SandboxOwner, numbers[0], numbers[1])
		if err != nil {
			t.Fatal(err)
		}
		if err := view.ReserveExecutorIdentityLease(changed); !errors.Is(err, ErrExecutorIdentityConflict) {
			t.Fatalf("same Sandbox acquired another lease: %v", err)
		}
	}
	delete(view.data.sandboxes, domain.SandboxID(lease.SandboxOwner.Target.ID))
	replacement, newLease := executorLeaseFixture(t, "executor-second", lease.UID, lease.GID)
	for id, record := range replacement.data.sandboxes {
		view.data.sandboxes[id] = record
	}
	if err := view.ReserveExecutorIdentityLease(newLease); !errors.Is(err, ErrExecutorIdentityConflict) {
		t.Fatalf("deleted owner's UID/GID reused: %v", err)
	}
	if got, err := view.GetExecutorIdentityLease(lease.ID); err != nil || got != lease {
		t.Fatalf("permanent history lost: %v", err)
	}
	if err := view.data.validateExecutorIdentityLeases(); err != nil {
		t.Fatal(err)
	}
	changed := lease
	changed.UID++
	if err := changed.Validate(); err == nil {
		t.Fatal("accepted changed numbers under original ID")
	}
	if _, err := NewExecutorIdentityLease(lease.SandboxOwner, 0, lease.GID); err == nil {
		t.Fatal("accepted root UID")
	}
	// A reused public Sandbox ID gets a new create operation and cannot borrow the old lease.
	record := replacement.data.sandboxes[domain.SandboxID(newLease.SandboxOwner.Target.ID)]
	record.Sandbox.ID = domain.SandboxID(lease.SandboxOwner.Target.ID)
	owner, err := ownership.NewOwnerKey("different-create", lease.SandboxOwner.Target, lease.SandboxOwner.Generation)
	if err != nil {
		t.Fatal(err)
	}
	for i := range record.HostResources {
		record.HostResources[i].Owner = owner
	}
	view.data.sandboxes[record.Sandbox.ID] = record
	if err := view.ReserveExecutorIdentityLease(lease); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("stale incarnation retry accepted: %v", err)
	}
}

// TestExecutorIdentityLeaseScopeRejectsIncompleteOwner checks that admission
// cannot turn a missing/non-Ready/unadopted or mixed owner into a reservation.
func TestExecutorIdentityLeaseScopeRejectsIncompleteOwner(t *testing.T) {
	for _, name := range []string{"missing", "not-ready", "unadopted", "mixed", "read-only", "closed"} {
		t.Run(name, func(t *testing.T) {
			view, lease := executorLeaseFixture(t, "executor-scope", 20000, 20000)
			id := domain.SandboxID(lease.SandboxOwner.Target.ID)
			record := view.data.sandboxes[id]
			switch name {
			case "missing":
				delete(view.data.sandboxes, id)
			case "not-ready":
				record.Sandbox.Status.Phase = domain.SandboxCreating
				view.data.sandboxes[id] = record
			case "unadopted":
				record.HostResources[0].Adopted = false
				view.data.sandboxes[id] = record
			case "mixed":
				record.HostResources[1].Owner.Token = "changed"
				view.data.sandboxes[id] = record
			case "read-only":
				view.writable = false
			case "closed":
				view.closed.Store(true)
			}
			if err := view.ReserveExecutorIdentityLease(lease); err == nil {
				t.Fatal("accepted incomplete admission")
			}
			if len(view.data.executorIdentityLeases) != 0 {
				t.Fatal("failed admission changed reservations")
			}
		})
	}
}

// TestExecutorIdentityLeasePersistsWithoutSandbox reopens actual checksummed
// v17 files after metadata deletion and preserves reserved numbers across boots.
func TestExecutorIdentityLeasePersistsWithoutSandbox(t *testing.T) {
	_, lease := executorLeaseFixture(t, "executor-deleted", 20000, 20001)
	data := newMemoryData()
	data.executorIdentityLeases[lease.ID] = lease
	payload := filePayloadFromMemory(data)
	path := filepath.Join(secureStateTestDir(t), "state.json")
	writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV17)
	for i := 0; i < 2; i++ {
		store, err := NewFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		err = store.View(context.Background(), func(reader Reader) error {
			all, err := reader.ListExecutorIdentityLeases()
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(all, []ExecutorIdentityLease{lease}) {
				return fmt.Errorf("reservation changed")
			}
			got, err := reader.GetExecutorIdentityLease(lease.ID)
			if err != nil {
				return err
			}
			if got != lease {
				return fmt.Errorf("identity changed")
			}
			return nil
		})
		closeFileStoreForTest(t, store)
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestExecutorIdentitySchemaCollection checks legacy migration and rejects
// absent/null/duplicate/colliding permanent reservations in current files.
func TestExecutorIdentitySchemaCollection(t *testing.T) {
	_, lease := executorLeaseFixture(t, "executor-schema", 20000, 20001)
	data := newMemoryData()
	payload := filePayloadFromMemory(data)
	for version := uint32(11); version <= 16; version++ {
		path := filepath.Join(secureStateTestDir(t), fmt.Sprintf("v%d.json", version))
		encoded := writeSchemaEnvelopeForTest(t, path, payload, version)
		if bytesContainsExecutorCollection(encoded) {
			t.Fatal("historical encoder injected new collection")
		}
		store, err := NewFileStore(path)
		if err != nil {
			t.Fatalf("v%d migration: %v", version, err)
		}
		closeFileStoreForTest(t, store)
	}
	for _, name := range []string{"missing", "null", "duplicate-id", "duplicate-uid", "duplicate-gid"} {
		t.Run(name, func(t *testing.T) {
			p := filePayloadFromMemory(newMemoryData())
			switch name {
			case "missing":
				p.executorIdentityLeasesPresent = false
			case "null":
				p.ExecutorIdentityLeases = nil
			case "duplicate-id":
				p.ExecutorIdentityLeases = []ExecutorIdentityLease{lease, lease}
			default:
				_, other := executorLeaseFixture(t, "executor-other", 22000, 22001)
				uid, gid := other.UID, other.GID
				if name == "duplicate-uid" {
					uid = lease.UID
				} else {
					gid = lease.GID
				}
				other, err := NewExecutorIdentityLease(other.SandboxOwner, uid, gid)
				if err != nil {
					t.Fatal(err)
				}
				p.ExecutorIdentityLeases = []ExecutorIdentityLease{lease, other}
			}
			if _, err := memoryDataFromPayload(p, fileSchemaVersionV17); err == nil {
				t.Fatal("accepted malformed permanent history")
			}
		})
	}
}

// bytesContainsExecutorCollection inspects only top-level payload fields and
// keeps checksum migration tests independent of string matching user content.
func bytesContainsExecutorCollection(raw []byte) bool {
	var envelope struct {
		Payload map[string]json.RawMessage `json:"payload"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return true
	}
	_, present := envelope.Payload["executor_identity_leases"]
	return present
}

// TestExecutorMigrationPreservesIOIntent verifies actual v16-to-v17 file
// migration retains the complete original v2 I/O join and grants no Executor lease.
func TestExecutorMigrationPreservesIOIntent(t *testing.T) {
	payload := testIORuntimeStatePayload(t)
	path := filepath.Join(secureStateTestDir(t), "state.json")
	writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV16)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileStoreForTest(t, store)
	err = store.View(context.Background(), func(reader Reader) error {
		pair, err := reader.GetContainerAttempt(payload.ContainerAttempts[0].ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		create, err := reader.GetOperation(payload.Operations[0].Operation.ID)
		if err != nil {
			return err
		}
		leases, err := reader.ListExecutorIdentityLeases()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(pair.IOIntent, payload.ContainerAttempts[0].IOIntent) || !reflect.DeepEqual(create.IOIntent, payload.Operations[0].IOIntent) || len(leases) != 0 || pair.ExecutorBinding != nil || create.ExecutorBinding != nil {
			return fmt.Errorf("migration changed original I/O intent or allocated Executor authority")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestExecutorSchemaRejectsNullAndHistoricalSelectors closes pointer-null and
// opaque replay vocabulary paths independently from the outer checksum.
func TestExecutorSchemaRejectsNullAndHistoricalSelectors(t *testing.T) {
	paths := []string{
		`{"executor_binding":null}`,
		`{"container_attempt":{"container":{"spec":{"process":{"executor":null}}}}}`,
		`{"operation":{"response":{"container_attempt":{"container":{"spec":{"process":{"executor":null}}}}}}}`,
	}
	for _, raw := range paths {
		if rejectNullExecutorBinding([]byte(raw)) == nil {
			t.Fatal("accepted null Executor vocabulary")
		}
	}
	for version := uint32(1); version <= 16; version++ {
		payload := filePayloadFromMemory(newMemoryData())
		payload.ExecutorIdentityLeases = nil
		payload.executorIdentityLeasesPresent = false
		payload.executorPresent = true
		if validateExecutorPayloadSchema(payload, version) == nil {
			t.Fatalf("v%d accepted raw new vocabulary", version)
		}
	}
	payload := testIOStatePayload(t)
	payload.ContainerAttempts[0].ContainerAttempt.Container.Spec.Process.Executor = &domain.ExecutorSpec{ArtifactID: "unapproved"}
	if validateContainerExecutorBinding(payload.ContainerAttempts[0]) == nil {
		t.Fatal("selector-only creating Attempt persisted")
	}
	if _, err := memoryDataFromPayload(payload, fileSchemaVersionV17); err == nil {
		t.Fatal("selector acquired unbound state")
	}
}

// executorBindingStateFixture joins actual domain validation, original create
// fingerprint, permanent lease and Linux operation in a synthetic state graph.
func executorBindingStateFixture(t *testing.T) (memoryData, domain.ContainerID, operation.OperationID) {
	t.Helper()
	view, lease := executorLeaseFixture(t, "executor-binding", 20000, 20001)
	if err := view.ReserveExecutorIdentityLease(lease); err != nil {
		t.Fatal(err)
	}
	sandbox := view.data.sandboxes[domain.SandboxID(lease.SandboxOwner.Target.ID)].Sandbox
	pair := testContainerAttempt(t, sandbox, "executor-container", "executor-attempt")
	pair.Container.Spec.ImageDigest = "sha256:" + strings.Repeat("a", 64)
	pair.Container.Spec.RootFS = ""
	process := &pair.Container.Spec.Process
	process.WorkingDirectory = "/"
	process.Executor = &domain.ExecutorSpec{ArtifactID: "approved"}
	process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: lease.UID, GID: lease.GID}
	digest, err := domain.ExecutorProcessDigest(*process)
	if err != nil {
		t.Fatal(err)
	}
	binding := &domain.ExecutorBinding{Version: domain.ExecutorBindingVersion, ArtifactID: process.Executor.ArtifactID, ImageDigest: pair.Container.Spec.ImageDigest, ExecutablePath: process.Argv[0], ExecutableSHA256: strings.Repeat("b", 64), ProcessSHA256: digest, ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, UID: lease.UID, GID: lease.GID, IdentityLeaseID: lease.ID}
	op := testOperation("executor-create", string(pair.Container.ID))
	op.Target.Kind = operation.TargetContainer
	op.State = operation.StateRunning
	op.Stage = operation.StagePersistIntent
	op.Fingerprint, err = failedCreateRequestFingerprint(pair)
	if err != nil {
		t.Fatal(err)
	}
	record := NewContainerAttemptRecord(pair)
	record.Revision = 1
	record.ExecutorBinding = binding.Clone()
	create, err := NewContainerCreateBinding(pair, op.ID, op.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	record.CreateBinding = &create
	operationRecord, err := NewOperationRecordForProfile(op, HostProfileLinuxM2)
	if err != nil {
		t.Fatal(err)
	}
	operationRecord.Revision = 1
	operationRecord.ExecutorBinding = binding.Clone()
	view.data.containerAttempts[pair.Container.ID] = record
	view.data.operations[op.ID] = operationRecord
	if err := validateContainerAttemptRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := validateOperationRecord(operationRecord); err != nil {
		t.Fatal(err)
	}
	if err := view.data.validateExecutorBindingGraph(); err != nil {
		t.Fatal(err)
	}
	return *view.data, pair.Container.ID, op.ID
}

// TestExecutorBindingGraphAndCAS rejects torn or changed authority, absent
// leases and replaced Sandbox incarnations while preserving independent clones.
func TestExecutorBindingGraphAndCAS(t *testing.T) {
	original, id, opID := executorBindingStateFixture(t)
	for _, name := range []string{"pair-process", "pair-binding", "create-binding", "lease-missing", "sandbox-unowned", "sandbox-owner", "lease-uid"} {
		t.Run(name, func(t *testing.T) {
			data := original.clone()
			pair, op := data.containerAttempts[id], data.operations[opID]
			switch name {
			case "pair-process":
				pair.ContainerAttempt.Container.Spec.Process.Environment = []domain.EnvVar{{Name: "LD_PRELOAD", Value: "/unapproved"}}
			case "pair-binding":
				pair.ExecutorBinding.ExecutableSHA256 = strings.Repeat("c", 64)
			case "create-binding":
				op.ExecutorBinding = nil
			case "lease-missing":
				delete(data.executorIdentityLeases, pair.ExecutorBinding.IdentityLeaseID)
			case "sandbox-unowned":
				sandbox := data.sandboxes[pair.ContainerAttempt.Container.SandboxID]
				sandbox.HostResources = nil
				data.sandboxes[sandbox.Sandbox.ID] = sandbox
			case "sandbox-owner":
				sandbox := data.sandboxes[pair.ContainerAttempt.Container.SandboxID]
				sandbox.HostResources[0].Owner.Token = "replaced"
				data.sandboxes[sandbox.Sandbox.ID] = sandbox
			case "lease-uid":
				lease := data.executorIdentityLeases[pair.ExecutorBinding.IdentityLeaseID]
				lease.UID++
				data.executorIdentityLeases[lease.ID] = lease
			}
			data.containerAttempts[id], data.operations[opID] = pair, op
			if err := data.validateExecutorBindingGraph(); err == nil {
				t.Fatal("accepted torn Executor authority")
			}
		})
	}
	data := original.clone()
	view := &memoryView{data: &data, writable: true}
	pair := data.containerAttempts[id].Clone()
	pair.ExecutorBinding.ExecutableSHA256 = strings.Repeat("c", 64)
	if _, err := view.PutContainerAttempt(pair, pair.Revision); !errors.Is(err, ErrInvalidRecord) {
		t.Fatal("CAS replaced original artifact", err)
	}
	op := data.operations[opID].Clone()
	op.ExecutorBinding.ExecutableSHA256 = strings.Repeat("c", 64)
	if _, err := view.PutOperation(op, op.Revision); !errors.Is(err, ErrInvalidRecord) {
		t.Fatal("CAS replaced operation artifact", err)
	}
	before, err := json.Marshal(filePayloadFromMemory(original))
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(filePayloadFromMemory(data))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("rejected mutation or cloned binding changed durable state")
	}
}
