package state

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
)

// executorProfilePayload models a complete admitted actor image prefix with
// original Sandbox provenance and v2 I/O metadata. Synthetic receipts never
// authorize actual process, namespace, mount or quota operations.
func executorProfilePayload(t *testing.T) filePayload {
	t.Helper()
	payload := testIORuntimeStatePayload(t)
	sandboxOp := testOperation("executor-sandbox-create", string(payload.Sandboxes[0].Sandbox.ID))
	sandboxCreate := testRunningProfileRecord(t, sandboxOp)
	sandboxCreate.Revision = 1
	sandboxCreate.Operation.State = operation.StateSucceeded
	sandboxCreate.Operation.Stage = operation.StageComplete
	sandboxCreate.Operation.Result = operation.ResultSucceeded
	sandboxCreate.Operation.Response = []byte(`{"created":true}`)
	for i := range sandboxCreate.Receipts {
		sandboxCreate.Receipts[i].Adopted = true
	}
	payload.Sandboxes[0].HostResources = cloneReceipts(sandboxCreate.Receipts)
	payload.Operations = append(payload.Operations, sandboxCreate)
	payload.LastTerminalOperationSequence++
	payload.TerminalOperationSequences = append(payload.TerminalOperationSequences, terminalOperationSequence{OperationID: sandboxCreate.Operation.ID, Sequence: payload.LastTerminalOperationSequence})
	pair, create := &payload.ContainerAttempts[0], &payload.Operations[0]
	process := &pair.ContainerAttempt.Container.Spec.Process
	process.Executor = &domain.ExecutorSpec{ArtifactID: "approved"}
	process.WorkingDirectory = "/"
	lease, err := NewExecutorIdentityLease(payload.Sandboxes[0].HostResources[0].Owner, process.Security.UID, process.Security.GID)
	if err != nil {
		t.Fatal(err)
	}
	payload.ExecutorIdentityLeases = []ExecutorIdentityLease{lease}
	payload.executorIdentityLeasesPresent = true
	digest, err := domain.ExecutorProcessDigest(*process)
	if err != nil {
		t.Fatal(err)
	}
	binding := &domain.ExecutorBinding{Version: 1, ArtifactID: "approved", ImageDigest: pair.ContainerAttempt.Container.Spec.ImageDigest, ExecutablePath: process.Argv[0], ExecutableSHA256: strings.Repeat("a", 64), ProcessSHA256: digest, ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, UID: lease.UID, GID: lease.GID, IdentityLeaseID: lease.ID}
	pair.ExecutorBinding, create.ExecutorBinding = binding.Clone(), binding.Clone()
	create.Operation.Fingerprint, err = failedCreateRequestFingerprint(pair.ContainerAttempt)
	if err != nil {
		t.Fatal(err)
	}
	original, err := NewContainerCreateBinding(pair.ContainerAttempt, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	pair.CreateBinding = &original
	old := cloneReceipts(create.Receipts)
	pin := testSchemaReceiptForKind(t, create.Operation, ownership.KindMountNamespacePin, "actor-pin")
	create.Receipts = []ownership.Receipt{old[0], old[1], old[2], old[5], old[6], old[7], pin, old[3], old[4], old[8], old[9]}
	for i := 3; i < len(create.Receipts); i++ {
		r := &create.Receipts[i]
		if r.Kind == ownership.KindBundle {
			continue
		}
		r.Attributes = map[string]string{"actor_incarnation": strings.Repeat("b", 64), "actor_birth_sha256": strings.Repeat("c", 64), "sandbox_id": string(pair.ContainerAttempt.Container.SandboxID), "attempt_id": string(pair.ContainerAttempt.Attempt.ID), "profile": "namespace-executor-v1"}
		switch r.Kind {
		case ownership.KindInitProcess:
			r.Attributes["profile"] = "executor-newborn-v1"
		case ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindMountNamespacePin:
			r.Attributes["profile"] = "executor-namespace-v1"
		}
	}
	create.Rollback = executorProfileInverses(t, create.Receipts)
	intent := create.IOIntent.Clone()
	intent.InitReceiptSHA256, err = ownership.OriginalReceiptDigest(create.Receipts[3])
	if err != nil {
		t.Fatal(err)
	}
	intent.RootfsReceiptSHA256, err = ownership.OriginalReceiptDigest(create.Receipts[10])
	if err != nil {
		t.Fatal(err)
	}
	pair.IOIntent, create.IOIntent = cloneIOIntent(&intent), cloneIOIntent(&intent)
	return payload
}

// executorProfileInverses keeps each actionable receipt's original inverse in
// acquisition order, including the distinct pin before Snapshot creation.
func executorProfileInverses(t *testing.T, receipts []ownership.Receipt) []rollback.Record {
	t.Helper()
	var inverses []rollback.Record
	for _, receipt := range receipts {
		action, ok := testSchemaInverseAction(receipt.Kind)
		if receipt.Kind == ownership.KindMountNamespacePin {
			action, ok = ownership.ActionUnpinMountNamespace, true
		}
		if receipt.Kind == ownership.KindIOAdmission {
			action, ok = ownership.ActionReleaseIO, true
		}
		if !ok {
			continue
		}
		descriptor, err := ownership.InverseDescriptor(receipt, action)
		if err != nil {
			t.Fatal(err)
		}
		inverses = append(inverses, rollback.Record{Descriptor: descriptor})
	}
	return inverses
}

// TestExecutorProfileCheckpointReopen covers every newborn-first partial journal
// through the current signed FileStore reader. Reopening preserves bytes and does
// not reinterpret metadata as permission to recreate lost originals.
func TestExecutorProfileCheckpointReopen(t *testing.T) {
	stages := []operation.Stage{operation.StagePersistIntent, operation.StagePrepareCgroup, operation.StagePrepareStartGate, operation.StagePrepareStreams, operation.StageExecutorNewborn, operation.StageExecutorNamespaces, operation.StageExecutorNamespaces, operation.StageExecutorNamespacePin, operation.StageSnapshotPrepare, operation.StageOverlayMount, operation.StageBundlePrepare, operation.StagePrepareRootfs}
	for n, stage := range stages {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			payload := executorProfilePayload(t)
			create := &payload.Operations[0]
			create.Receipts = create.Receipts[:n]
			create.Rollback = executorProfileInverses(t, create.Receipts)
			create.IOIntent, create.OOMBaseline, payload.ContainerAttempts[0].IOIntent = nil, nil, nil
			create.Operation.Stage = stage
			if err := validateOperationRecord(*create); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(secureStateTestDir(t), "state.json")
			before := writeSchemaEnvelopeForTest(t, path, payload, currentFileSchemaVersion)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			err = store.View(context.Background(), func(reader Reader) error {
				got, err := reader.GetOperation(create.Operation.ID)
				if err != nil {
					return err
				}
				if !sameReceiptSet(got.Receipts, create.Receipts) || !reflect.DeepEqual(got.ExecutorBinding, create.ExecutorBinding) {
					return fmt.Errorf("reopen changed original profile")
				}
				return nil
			})
			closeFileStoreForTest(t, store)
			if err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("same-schema reopen rewrote evidence", err)
			}
		})
	}
}

// TestExecutorProfileRejectsSkippedOrUnboundStages rejects source acquisition
// before the newborn pin, profile downgrades, missing exact inverses and foreign
// actor joins through the same record/graph validators used by transactions.
func TestExecutorProfileRejectsSkippedOrUnboundStages(t *testing.T) {
	for _, name := range []string{"before-birth", "before-pin", "unbound", "legacy-init", "wrong-pin-inverse", "missing-pin-inverse", "foreign-attempt", "foreign-sandbox", "birth-drift", "legacy-stage"} {
		t.Run(name, func(t *testing.T) {
			payload := executorProfilePayload(t)
			create, pair := &payload.Operations[0], payload.ContainerAttempts[0]
			create.IOIntent, create.OOMBaseline = nil, nil
			create.Operation.Stage = operation.StagePrepareRootfs
			switch name {
			case "before-birth":
				create.Receipts = create.Receipts[:3]
				create.Operation.Stage = operation.StageSnapshotPrepare
				create.Rollback = executorProfileInverses(t, create.Receipts)
			case "before-pin":
				create.Receipts = create.Receipts[:6]
				create.Operation.Stage = operation.StageSnapshotPrepare
				create.Rollback = executorProfileInverses(t, create.Receipts)
			case "unbound":
				create.ExecutorBinding = nil
			case "legacy-init":
				delete(create.Receipts[3].Attributes, "profile")
			case "wrong-pin-inverse":
				create.Rollback[4].Descriptor.Action = string(ownership.ActionUnpinWorkspaceNamespace)
			case "missing-pin-inverse":
				create.Rollback = append(create.Rollback[:4], create.Rollback[5:]...)
			case "foreign-attempt", "foreign-sandbox":
				key := "attempt_id"
				if name == "foreign-sandbox" {
					key = "sandbox_id"
				}
				for i := range create.Receipts {
					if i >= 3 && create.Receipts[i].Kind != ownership.KindBundle {
						create.Receipts[i].Attributes[key] = "foreign"
					}
				}
				create.Rollback = executorProfileInverses(t, create.Receipts)
			case "birth-drift":
				create.Receipts[7].Attributes["actor_birth_sha256"] = strings.Repeat("d", 64)
			case "legacy-stage":
				create.Operation.Stage = operation.StageCreateProcess
			}
			err := validateOperationRecord(*create)
			if err == nil {
				err = validateExecutorPairReceiptIdentity(pair, create.Receipts)
			}
			if err == nil {
				t.Fatal("accepted unsafe actor checkpoint")
			}
		})
	}
	for _, stage := range []operation.Stage{operation.StageExecutorNewborn, operation.StageExecutorNamespaces, operation.StageExecutorNamespacePin} {
		payload := executorProfilePayload(t)
		create := payload.Operations[0]
		create.ExecutorBinding, create.Receipts, create.Rollback, create.IOIntent, create.OOMBaseline = nil, nil, nil, nil, nil
		create.Operation.Stage = stage
		if validateOperationRecord(create) == nil {
			t.Fatal("unbound create selected Executor stage")
		}
	}
}

// TestExecutorProfileHistoricalVocabulary refuses actor authority in every
// pre-v17 schema, including release/rollback/event-only retained histories.
func TestExecutorProfileHistoricalVocabulary(t *testing.T) {
	base := executorProfilePayload(t)
	for _, name := range []string{"receipt", "release", "inverse", "stage", "event", "inventory"} {
		for version := uint32(1); version <= fileSchemaVersionV16; version++ {
			payload := filePayload{}
			pin := base.Operations[0].Receipts[6]
			switch name {
			case "receipt":
				payload.Operations = []OperationRecord{{Receipts: []ownership.Receipt{pin}}}
			case "release":
				payload.Operations = []OperationRecord{{Releases: []ownership.Release{{Resource: pin}}}}
			case "inverse":
				payload.Operations = []OperationRecord{{Rollback: executorProfileInverses(t, []ownership.Receipt{pin})}}
			case "stage":
				payload.Operations = []OperationRecord{{Operation: operation.Operation{Stage: operation.StageExecutorNewborn}}}
			case "event":
				payload.Events = []operation.Event{{Stage: operation.StageExecutorNamespacePin}}
			case "inventory":
				payload.ContainerAttempts = []ContainerAttemptRecord{{HostResources: []ownership.Receipt{pin}}}
			}
			if validateExecutorPayloadSchema(payload, version) == nil {
				t.Fatalf("v%d accepted %s", version, name)
			}
		}
	}
}

// TestExecutorProfileIOAdmissionUsesFinalSlot requires eleven base receipts and
// a twelfth exact admission while preserving original v2 intent on actual reopen.
func TestExecutorProfileIOAdmissionUsesFinalSlot(t *testing.T) {
	payload := executorProfilePayload(t)
	create := &payload.Operations[0]
	if err := validateOperationRecord(*create); err != nil {
		t.Fatal(err)
	}
	if RequireIOAdmitted(payload.ContainerAttempts[0], *create) == nil {
		t.Fatal("unsealed actor admitted I/O")
	}
	receipt, err := provider.NewIOAdmissionReceipt(*create.IOIntent)
	if err != nil {
		t.Fatal(err)
	}
	create.Receipts = append(create.Receipts, receipt)
	create.Rollback = executorProfileInverses(t, create.Receipts)
	create.Operation.Stage = operation.StageAdmitIO
	if err := validateOperationRecord(*create); err != nil {
		t.Fatal(err)
	}
	if err := RequireIOAdmitted(payload.ContainerAttempts[0], *create); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(secureStateTestDir(t), "state.json")
	before := writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV17)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	// Complete through the real transaction boundary so the final I/O inventory
	// and original create receipt journal transfer ownership together.
	err = store.Update(context.Background(), func(tx Tx) error {
		completed := create.Clone()
		for i := range completed.Receipts {
			completed.Receipts[i].Adopted = true
		}
		completed.Operation.State = operation.StateSucceeded
		completed.Operation.Result = operation.ResultSucceeded
		completed.Operation.Stage = operation.StageComplete
		completed.Operation.Response = []byte(`{"created":true}`)
		pair := payload.ContainerAttempts[0].Clone()
		pair.HostResources = cloneReceipts(completed.Receipts)
		if err := pair.ContainerAttempt.Transition(domain.AttemptCreated, domain.PendingOutcome()); err != nil {
			return err
		}
		if _, err := tx.PutOperation(completed, completed.Revision); err != nil {
			return err
		}
		_, err := tx.PutContainerAttempt(pair, pair.Revision)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	closeFileStoreForTest(t, store)
	after, err := os.ReadFile(path)
	if err != nil || bytes.Equal(before, after) {
		t.Fatal("completion did not persist actor I/O adoption", err)
	}
	store, err = NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	err = store.View(context.Background(), func(reader Reader) error {
		pair, err := reader.GetContainerAttempt(payload.ContainerAttempts[0].ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		completed, err := reader.GetOperation(create.Operation.ID)
		if err != nil {
			return err
		}
		if len(pair.HostResources) != 12 || !pair.HostResources[11].Adopted {
			return fmt.Errorf("final actor inventory lost")
		}
		return RequireIOAdmitted(pair, completed)
	})
	closeFileStoreForTest(t, store)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, reopened) {
		t.Fatal("reopen rewrote actor I/O proof", err)
	}
	create.Receipts[11].EvidenceSHA256 = strings.Repeat("e", 64)
	if RequireIOAdmitted(payload.ContainerAttempts[0], *create) == nil {
		t.Fatal("replacement I/O proof admitted")
	}
}
