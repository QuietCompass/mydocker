package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

// TestFileStoreMigratesValidV4StateToCurrent verifies an M4A-era file containing
// prepared-rootfs Containers and Images is accepted under v4 rules and then
// atomically republished with the current schema marker.
func TestFileStoreMigratesValidV4StateToCurrent(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	image := testStateImage('a', "example.test/schema-v4:latest")
	sandbox := testReadySandbox(t, "sandbox-schema-v4")
	pair := testContainerAttempt(t, sandbox, "container-schema-v4", "attempt-schema-v4")
	if err := sandbox.SetCurrentPair(pair.Container.ID, pair.Attempt.ID); err != nil {
		t.Fatalf("Sandbox.SetCurrentPair() error = %v", err)
	}
	create := testOperation("op-container-schema-v4", string(pair.Container.ID))
	create.Target.Kind = operation.TargetContainer
	create.State = operation.StateRunning
	create.Stage = operation.StagePersistIntent
	create.Fingerprint, err = failedCreateRequestFingerprint(pair)
	if err != nil {
		t.Fatalf("failedCreateRequestFingerprint() setup error = %v", err)
	}
	createRecord, err := NewOperationRecordForProfile(create, HostProfileLinuxM2)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile() setup error = %v", err)
	}
	createBinding, err := NewContainerCreateBinding(pair, create.ID, create.Fingerprint)
	if err != nil {
		t.Fatalf("NewContainerCreateBinding() setup error = %v", err)
	}
	pairRecord := NewContainerAttemptRecord(pair)
	pairRecord.CreateBinding = &createBinding
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutImage(NewImageRecord(image), 0); putErr != nil {
			return putErr
		}
		if _, putErr := tx.PutSandbox(NewSandboxRecord(sandbox), 0); putErr != nil {
			return putErr
		}
		if _, putErr := tx.PutOperation(createRecord, 0); putErr != nil {
			return putErr
		}
		_, putErr := tx.PutContainerAttempt(pairRecord, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("FileStore.Update(v4-compatible state) error = %v", err)
	}
	closeFileStoreForTest(t, store)

	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(current state) error = %v", err)
	}
	var envelope fileEnvelope
	if err := json.Unmarshal(current, &envelope); err != nil {
		t.Fatalf("Unmarshal(current state) error = %v", err)
	}
	writeSchemaEnvelopeForTest(t, path, *envelope.Payload, fileSchemaVersionV4)

	migrated, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(v4 migration) error = %v", err)
	}
	err = migrated.View(context.Background(), func(reader Reader) error {
		if _, getErr := reader.GetContainerAttempt(pair.Container.ID); getErr != nil {
			return getErr
		}
		_, getErr := reader.GetImage(image.Digest())
		return getErr
	})
	if err != nil {
		t.Fatalf("View(migrated v4 state) error = %v", err)
	}
	closeFileStoreForTest(t, migrated)

	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(migrated state) error = %v", err)
	}
	decoded, err := decodeFileEnvelope(encoded)
	if err != nil {
		t.Fatalf("decodeFileEnvelope(migrated state) error = %v", err)
	}
	if decoded.SchemaVersion != currentFileSchemaVersion {
		t.Fatalf("migrated schema = %d, want %d", decoded.SchemaVersion, currentFileSchemaVersion)
	}
}

// TestHistoricalFileSchemasRejectM4BVocabulary verifies independently
// checksummed v1-v4 files cannot opt into image-backed execution, filesystem
// ownership, or M4B stages without the schema-v5 marker.
func TestHistoricalFileSchemasRejectM4BVocabulary(t *testing.T) {
	tests := map[string]func(*filePayload){
		"image-backed container": func(payload *filePayload) {
			pair := testSchemaM4BContainerAttempt(t)
			payload.ContainerAttempts = []ContainerAttemptRecord{{
				SchemaVersion:    SchemaVersionV1,
				Revision:         1,
				ContainerAttempt: pair,
			}}
		},
		"container filesystem receipt": func(payload *filePayload) {
			op := testSchemaM4BOperation("op-vocabulary-inventory")
			receipt := testSchemaM4BReceipt(t, op, ownership.KindSnapshot, "snapshot-inventory")
			adopted, err := receipt.Adopt()
			if err != nil {
				t.Fatalf("Receipt.Adopt() error = %v", err)
			}
			pair := testSchemaM4BContainerAttempt(t)
			payload.ContainerAttempts = []ContainerAttemptRecord{{
				SchemaVersion:    SchemaVersionV1,
				Revision:         1,
				ContainerAttempt: pair,
				HostResources:    []ownership.Receipt{adopted},
			}}
		},
		"operation filesystem receipt": func(payload *filePayload) {
			op := testSchemaM4BOperation("op-vocabulary-receipt")
			receipt := testSchemaM4BReceipt(t, op, ownership.KindSnapshot, "snapshot-receipt")
			record := testSchemaM4BOperationRecord(op)
			record.Receipts = []ownership.Receipt{receipt}
			payload.Operations = []OperationRecord{record}
		},
		"filesystem rollback": func(payload *filePayload) {
			op := testSchemaM4BOperation("op-vocabulary-rollback")
			receipt := testSchemaM4BReceipt(t, op, ownership.KindSnapshot, "snapshot-rollback")
			descriptor, err := ownership.InverseDescriptor(receipt, ownership.ActionRemoveSnapshot)
			if err != nil {
				t.Fatalf("InverseDescriptor() error = %v", err)
			}
			record := testSchemaM4BOperationRecord(op)
			record.Rollback = []rollback.Record{{Descriptor: descriptor}}
			payload.Operations = []OperationRecord{record}
		},
		"filesystem rollback metadata": func(payload *filePayload) {
			op := testSchemaM4BOperation("op-vocabulary-rollback-metadata")
			receipt := testSchemaM4BReceipt(t, op, ownership.KindBundle, "bundle-rollback-metadata")
			descriptor, err := ownership.InverseDescriptor(receipt, ownership.ActionRemoveBundle)
			if err != nil {
				t.Fatalf("InverseDescriptor() error = %v", err)
			}
			descriptor.Action = "generic_cleanup"
			record := testSchemaM4BOperationRecord(op)
			record.Rollback = []rollback.Record{{Descriptor: descriptor}}
			payload.Operations = []OperationRecord{record}
		},
		"filesystem release": func(payload *filePayload) {
			create := testSchemaM4BOperation("op-vocabulary-release-owner")
			receipt := testSchemaM4BReceipt(t, create, ownership.KindBundle, "bundle-release")
			adopted, err := receipt.Adopt()
			if err != nil {
				t.Fatalf("Receipt.Adopt() error = %v", err)
			}
			deleteOp := testSchemaM4BOperation("op-vocabulary-release")
			deleteOp.Type = operation.TypeDelete
			release, err := ownership.NewRelease(deleteOp.ID, adopted, map[string]bool{"absent": true})
			if err != nil {
				t.Fatalf("NewRelease() error = %v", err)
			}
			record := testSchemaM4BOperationRecord(deleteOp)
			record.Releases = []ownership.Release{release}
			payload.Operations = []OperationRecord{record}
		},
		"operation stage": func(payload *filePayload) {
			op := testSchemaM4BOperation("op-vocabulary-stage")
			op.Stage = operation.StageSnapshotPrepare
			payload.Operations = []OperationRecord{testSchemaM4BOperationRecord(op)}
		},
		"event stage": func(payload *filePayload) {
			op := testSchemaM4BOperation("op-vocabulary-event")
			payload.Operations = []OperationRecord{testSchemaM4BOperationRecord(op)}
			event := testEvent(op)
			event.Sequence = 1
			event.Stage = operation.StageBundlePrepare
			payload.Events = []operation.Event{event}
			payload.LastEventSequence = 1
		},
	}

	for _, schema := range []uint32{fileSchemaVersionV1, fileSchemaVersionV2, fileSchemaVersionV3, fileSchemaVersionV4} {
		for name, mutate := range tests {
			t.Run(fmt.Sprintf("v%d/%s", schema, name), func(t *testing.T) {
				path := filepath.Join(secureStateTestDir(t), "state.json")
				payload := filePayloadFromMemory(newMemoryData())
				mutate(&payload)
				if schema == fileSchemaVersionV1 {
					payload.FirstEventSequence = 0
					payload.TerminalOperationSequences = nil
					payload.LastTerminalOperationSequence = 0
					payload.RetiredOperations = nil
				}
				if schema == fileSchemaVersionV1 || schema == fileSchemaVersionV2 {
					for index := range payload.Events {
						payload.Events[index].SchemaVersion = legacyEventSchemaVersionV1
					}
				}
				original := writeSchemaEnvelopeForTest(t, path, payload, schema)
				if _, err := NewFileStore(path); !errors.Is(err, ErrInvalidRecord) {
					t.Fatalf("NewFileStore(v%d M4B %s) error = %v, want ErrInvalidRecord", schema, name, err)
				}
				after, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("ReadFile(rejected fixture) error = %v", err)
				}
				if !bytes.Equal(after, original) {
					t.Fatal("rejected historical state was rewritten before vocabulary validation")
				}
			})
		}
	}
}

// TestFileStoreReopensCompleteM4BState verifies the current schema retains an
// image-backed Container, the complete ten-receipt filesystem profile, and
// all matching rollback descriptors across a daemon restart.
func TestFileStoreReopensCompleteM4BState(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, pair, create := writeCompleteM4BStateForTest(t, path)
	closeFileStoreForTest(t, store)

	reopened, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(reopen M4B state) error = %v", err)
	}
	defer closeFileStoreForTest(t, reopened)
	err = reopened.View(context.Background(), func(reader Reader) error {
		pairRecord, getErr := reader.GetContainerAttempt(pair.Container.ID)
		if getErr != nil {
			return getErr
		}
		if pairRecord.ContainerAttempt.Container.Spec.ImageDigest == "" || pairRecord.ContainerAttempt.Container.Spec.RootFS != "" {
			t.Fatalf("reopened Container source = image %q/rootfs %q, want image-only", pairRecord.ContainerAttempt.Container.Spec.ImageDigest, pairRecord.ContainerAttempt.Container.Spec.RootFS)
		}
		if len(pairRecord.HostResources) != 10 {
			t.Fatalf("reopened host resources = %d, want 10", len(pairRecord.HostResources))
		}
		if err := ownership.ValidateReceiptJournalProfile(operation.TargetContainer, pairRecord.HostResources); err != nil {
			t.Fatalf("ValidateReceiptJournalProfile(reopened) error = %v", err)
		}
		opRecord, getErr := reader.GetOperation(create.ID)
		if getErr != nil {
			return getErr
		}
		if len(opRecord.Receipts) != 10 || len(opRecord.Rollback) != 8 {
			t.Fatalf("reopened receipt/rollback counts = %d/%d, want 10/8", len(opRecord.Receipts), len(opRecord.Rollback))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("View(reopened M4B state) error = %v", err)
	}

	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(M4B state) error = %v", err)
	}
	envelope, err := decodeFileEnvelope(encoded)
	if err != nil {
		t.Fatalf("decodeFileEnvelope(M4B state) error = %v", err)
	}
	if envelope.SchemaVersion != currentFileSchemaVersion {
		t.Fatalf("M4B state schema = %d, want %d", envelope.SchemaVersion, currentFileSchemaVersion)
	}
}

// testSchemaM4BContainerAttempt constructs a valid image-backed pair without
// host state so vocabulary tests can isolate the ContainerSpec boundary.
func testSchemaM4BContainerAttempt(t *testing.T) domain.ContainerAttempt {
	t.Helper()
	sandbox := testReadySandbox(t, "sandbox-schema-m4b-vocabulary")
	pair, err := domain.NewContainerAttempt(
		sandbox,
		"container-schema-m4b-vocabulary",
		"attempt-schema-m4b-vocabulary",
		domain.ProcessSpec{},
		testStateDigest('a'),
		"",
	)
	if err != nil {
		t.Fatalf("NewContainerAttempt(image-backed vocabulary) error = %v", err)
	}
	return pair
}

// testSchemaM4BOperation builds one active Container create intent suitable
// for binding filesystem ownership evidence in schema tests.
func testSchemaM4BOperation(id string) operation.Operation {
	op := testOperation(id, "container-schema-m4b-vocabulary")
	op.Target.Kind = operation.TargetContainer
	op.State = operation.StateRunning
	op.Stage = operation.StagePersistIntent
	return op
}

// testSchemaM4BOperationRecord wraps an active Linux create intent and assigns
// the disk revision needed by direct persistence fixtures.
func testSchemaM4BOperationRecord(op operation.Operation) OperationRecord {
	record := NewOperationRecord(op)
	record.Revision = 1
	record.HostProfile = HostProfileLinuxM2
	return record
}

// testSchemaM4BReceipt constructs deterministic filesystem evidence bound to
// one Container create operation without embedding an authoritative host path.
func testSchemaM4BReceipt(t *testing.T, op operation.Operation, kind ownership.Kind, localID string) ownership.Receipt {
	t.Helper()
	owner, err := ownership.NewOwnerKey(op.ID, op.Target, domain.InitialGeneration)
	if err != nil {
		t.Fatalf("NewOwnerKey() error = %v", err)
	}
	evidence, err := ownership.EvidenceDigest(map[string]string{"kind": string(kind), "local_id": localID})
	if err != nil {
		t.Fatalf("EvidenceDigest() error = %v", err)
	}
	return ownership.Receipt{
		SchemaVersion:  ownership.SchemaVersion,
		Provider:       ownership.ProviderFilesystem,
		Kind:           kind,
		LocalID:        localID,
		Owner:          owner,
		EvidenceSHA256: evidence,
		Attributes:     map[string]string{"fixture": localID},
	}
}

// writeSchemaEnvelopeForTest writes historical vocabulary directly; v7-v10 exclude the v11 collections, and no migration routine is invoked.
func writeSchemaEnvelopeForTest(t *testing.T, path string, payload filePayload, schema uint32) []byte {
	t.Helper()
	var value any = payload
	if schema == fileSchemaVersionV1 || schema == fileSchemaVersionV2 || schema == fileSchemaVersionV3 {
		value = legacyFilePayloadFromCurrent(payload)
	} else if schema == fileSchemaVersionV4 || schema == fileSchemaVersionV5 {
		value = imageFilePayloadFromCurrent(payload)
	} else if schema == fileSchemaVersionV6 {
		value = networkFilePayloadFromCurrent(payload)
	} else if schema >= fileSchemaVersionV7 && schema <= fileSchemaVersionV10 {
		value = preWorkspacePayload(payload)
	} else if schema >= fileSchemaVersionV11 && schema <= fileSchemaVersionV16 {
		value = preExecutorPayload(payload)
	}
	payloadBytes, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("Marshal(v%d payload) error = %v", schema, err)
	}
	digest := sha256.Sum256(payloadBytes)
	envelope := struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}{
		SchemaVersion: schema,
		Payload:       payloadBytes,
		PayloadSHA256: fmt.Sprintf("%x", digest[:]),
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal(v%d envelope) error = %v", schema, err)
	}
	if err := os.WriteFile(path, encoded, filePermission); err != nil {
		t.Fatalf("WriteFile(v%d envelope) error = %v", schema, err)
	}
	return encoded
}

// writeCompleteM4BStateForTest persists one successful image-backed create
// through normal transactions so the reopen assertion covers real validators.
func writeCompleteM4BStateForTest(t *testing.T, path string) (*FileStore, domain.ContainerAttempt, operation.Operation) {
	t.Helper()
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	image := testStateImage('a', "example.test/schema-m4b:latest")
	sandbox := testReadySandbox(t, "sandbox-schema-m4b")
	pair, err := domain.NewContainerAttempt(
		sandbox,
		"container-schema-m4b",
		"attempt-schema-m4b",
		domain.ProcessSpec{},
		image.Digest(),
		"",
	)
	if err != nil {
		t.Fatalf("NewContainerAttempt(M4B state) error = %v", err)
	}
	if err := pair.SetProcessIdentity(domain.ProcessIdentity{Verified: true, Handle: "pidfd-m4b", Evidence: "starttime-m4b"}); err != nil {
		t.Fatalf("ContainerAttempt.SetProcessIdentity() error = %v", err)
	}
	if err := pair.SetStreams(domain.StreamReferences{Stdout: "stdout-m4b", Stderr: "stderr-m4b"}); err != nil {
		t.Fatalf("ContainerAttempt.SetStreams() error = %v", err)
	}
	if err := pair.Transition(domain.AttemptCreated, domain.PendingOutcome()); err != nil {
		t.Fatalf("ContainerAttempt.Transition(Created) error = %v", err)
	}
	if err := sandbox.SetCurrentPair(pair.Container.ID, pair.Attempt.ID); err != nil {
		t.Fatalf("Sandbox.SetCurrentPair() error = %v", err)
	}
	var pairRecord ContainerAttemptRecord
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutImage(NewImageRecord(image), 0); putErr != nil {
			return putErr
		}
		if _, putErr := tx.PutSandbox(NewSandboxRecord(sandbox), 0); putErr != nil {
			return putErr
		}
		var putErr error
		pairRecord, putErr = tx.PutContainerAttempt(NewContainerAttemptRecord(pair), 0)
		return putErr
	})
	if err != nil {
		closeFileStoreForTest(t, store)
		t.Fatalf("FileStore.Update(M4B resources) error = %v", err)
	}

	create := testSchemaM4BOperation("op-schema-m4b-create")
	create.Target.ID = string(pair.Container.ID)
	current := testSchemaM4BOperationRecord(create)
	current.Revision = 0
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		current, putErr = tx.PutOperation(current, 0)
		return putErr
	})
	if err != nil {
		closeFileStoreForTest(t, store)
		t.Fatalf("PutOperation(M4B intent) error = %v", err)
	}

	for index, kind := range []ownership.Kind{
		ownership.KindAttemptCgroup,
		ownership.KindStartGate,
		ownership.KindStreams,
		ownership.KindSnapshot,
		ownership.KindOverlayMount,
		ownership.KindInitProcess,
		ownership.KindPIDNamespace,
		ownership.KindMountNamespace,
		ownership.KindBundle,
		ownership.KindRootfsMount,
	} {
		next := current.Clone()
		receipt := testSchemaReceiptForKind(t, create, kind, fmt.Sprintf("m4b-%d-%s", index, kind))
		next.Receipts = append(next.Receipts, receipt)
		if action, actionable := testSchemaInverseAction(kind); actionable {
			descriptor, descriptorErr := ownership.InverseDescriptor(receipt, action)
			if descriptorErr != nil {
				closeFileStoreForTest(t, store)
				t.Fatalf("InverseDescriptor(%s) error = %v", kind, descriptorErr)
			}
			next.Rollback = append(next.Rollback, rollback.Record{Descriptor: descriptor})
		}
		next.Operation.Stage = minimumReceiptStage(kind)
		err = store.Update(context.Background(), func(tx Tx) error {
			var putErr error
			current, putErr = tx.PutOperation(next, current.Revision)
			return putErr
		})
		if err != nil {
			closeFileStoreForTest(t, store)
			t.Fatalf("PutOperation(M4B receipt %s) error = %v", kind, err)
		}
	}

	terminal := current.Clone()
	for index, receipt := range terminal.Receipts {
		terminal.Receipts[index], err = receipt.Adopt()
		if err != nil {
			closeFileStoreForTest(t, store)
			t.Fatalf("Receipt.Adopt(%d) error = %v", index, err)
		}
	}
	terminal.Operation.State = operation.StateSucceeded
	terminal.Operation.Stage = operation.StageComplete
	terminal.Operation.Result = operation.ResultSucceeded
	terminal.Operation.Response = json.RawMessage(`{"schema_version":1,"created":true}`)
	pairRecord.HostResources = cloneReceipts(terminal.Receipts)
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutOperation(terminal, current.Revision); putErr != nil {
			return putErr
		}
		_, putErr := tx.PutContainerAttempt(pairRecord, pairRecord.Revision)
		return putErr
	})
	if err != nil {
		closeFileStoreForTest(t, store)
		t.Fatalf("FileStore.Update(M4B ownership transfer) error = %v", err)
	}
	return store, pair, create
}

// testSchemaReceiptForKind constructs ownership evidence with the provider
// dictated by one entry in the complete M4B Container receipt profile.
func testSchemaReceiptForKind(t *testing.T, op operation.Operation, kind ownership.Kind, localID string) ownership.Receipt {
	t.Helper()
	provider := ownership.ProviderLinux
	if kind == ownership.KindAttemptCgroup {
		provider = ownership.ProviderCgroupV2
	} else if kind == ownership.KindSnapshot || kind == ownership.KindOverlayMount || kind == ownership.KindBundle {
		provider = ownership.ProviderFilesystem
	}
	owner, err := ownership.NewOwnerKey(op.ID, op.Target, domain.InitialGeneration)
	if err != nil {
		t.Fatalf("NewOwnerKey(%s) error = %v", kind, err)
	}
	evidence, err := ownership.EvidenceDigest(map[string]string{"kind": string(kind), "local_id": localID})
	if err != nil {
		t.Fatalf("EvidenceDigest(%s) error = %v", kind, err)
	}
	return ownership.Receipt{
		SchemaVersion:  ownership.SchemaVersion,
		Provider:       provider,
		Kind:           kind,
		LocalID:        localID,
		Owner:          owner,
		EvidenceSHA256: evidence,
		Attributes:     map[string]string{"fixture": localID},
	}
}

// testSchemaInverseAction maps every directly actionable M4B profile receipt
// to the bounded cleanup verb persisted beside it.
func testSchemaInverseAction(kind ownership.Kind) (ownership.Action, bool) {
	switch kind {
	case ownership.KindAttemptCgroup:
		return ownership.ActionRemoveCgroup, true
	case ownership.KindStartGate:
		return ownership.ActionCloseGate, true
	case ownership.KindStreams:
		return ownership.ActionCloseStreams, true
	case ownership.KindSnapshot:
		return ownership.ActionRemoveSnapshot, true
	case ownership.KindOverlayMount:
		return ownership.ActionUnmountOverlay, true
	case ownership.KindInitProcess:
		return ownership.ActionStopProcess, true
	case ownership.KindBundle:
		return ownership.ActionRemoveBundle, true
	case ownership.KindRootfsMount:
		return ownership.ActionUnmountRoot, true
	default:
		return "", false
	}
}
