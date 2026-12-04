package state

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
)

// TestMemoryStoreImageCRUDAndDeepCopy verifies deterministic digest/reference
// lookup and that every caller boundary owns independent image slices.
func TestMemoryStoreImageCRUDAndDeepCopy(t *testing.T) {
	store := NewMemoryStore()
	firstImage := testStateImage('b', "registry.example/team/app:stable")
	secondImage := testStateImage('a', "registry.example/team/app:latest")
	var firstRecord ImageRecord
	err := store.Update(context.Background(), func(tx Tx) error {
		var err error
		if firstRecord, err = tx.PutImage(NewImageRecord(firstImage), 0); err != nil {
			return err
		}
		_, err = tx.PutImage(NewImageRecord(secondImage), 0)
		return err
	})
	if err != nil {
		t.Fatalf("Update(images) error = %v", err)
	}
	firstImage.Layers[0].Digest = testStateDigest('f')
	firstImage.References[0] = "mutated:caller"

	err = store.View(context.Background(), func(reader Reader) error {
		records, err := reader.ListImages()
		if err != nil {
			return err
		}
		if len(records) != 2 || records[0].Image.Digest() != secondImage.Digest() || records[1].Image.Digest() != firstRecord.Image.Digest() {
			t.Fatalf("ListImages() digests = %v, want sorted [%s %s]", imageRecordDigests(records), secondImage.Digest(), firstRecord.Image.Digest())
		}
		resolved, err := reader.ResolveImage("registry.example/team/app:stable")
		if err != nil {
			return err
		}
		resolved.Image.Layers[0].Digest = testStateDigest('e')
		resolved.Image.References[0] = "mutated:result"
		fresh, err := reader.GetImage(firstRecord.Image.Digest())
		if err != nil {
			return err
		}
		if fresh.Image.Layers[0].Digest != firstRecord.Image.Layers[0].Digest || fresh.Image.References[0] != firstRecord.Image.References[0] {
			t.Fatal("Image read exposed mutable store memory")
		}
		if _, err := reader.ResolveImage("registry.example/missing:latest"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ResolveImage(missing) error = %v, want ErrNotFound", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("View(images) error = %v", err)
	}
}

// TestMemoryStoreImageCASAndUniqueness verifies references are the sole mutable
// metadata, stale writers lose, and one reference cannot name two digests.
func TestMemoryStoreImageCASAndUniqueness(t *testing.T) {
	store := NewMemoryStore()
	created := putStateImage(t, store, testStateImage('a', "example.test/app:v1"))
	updated := created.Clone()
	updated.Image.References = []string{"example.test/app:latest", "example.test/app:v1"}
	err := store.Update(context.Background(), func(tx Tx) error {
		var err error
		updated, err = tx.PutImage(updated, created.Revision)
		return err
	})
	if err != nil || updated.Revision != 2 {
		t.Fatalf("PutImage(reference CAS) = revision %d, error %v; want 2/nil", updated.Revision, err)
	}

	err = store.Update(context.Background(), func(tx Tx) error {
		_, err := tx.PutImage(created, created.Revision)
		return err
	})
	if !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("PutImage(stale CAS) error = %v, want ErrRevisionConflict", err)
	}

	immutableChange := updated.Clone()
	immutableChange.Image.Architecture = "arm64"
	err = store.Update(context.Background(), func(tx Tx) error {
		_, err := tx.PutImage(immutableChange, updated.Revision)
		return err
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("PutImage(immutable change) error = %v, want ErrInvalidRecord", err)
	}

	conflict := testStateImage('b', "example.test/app:latest")
	err = store.Update(context.Background(), func(tx Tx) error {
		_, err := tx.PutImage(NewImageRecord(conflict), 0)
		return err
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("PutImage(reference conflict) error = %v, want ErrInvalidRecord", err)
	}

	unsorted := testStateImage('c', "example.test/app:z", "example.test/app:a")
	err = store.Update(context.Background(), func(tx Tx) error {
		_, err := tx.PutImage(NewImageRecord(unsorted), 0)
		return err
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("PutImage(unsorted references) error = %v, want ErrInvalidRecord", err)
	}
}

// TestMemoryStoreImageConcurrentCAS verifies two writers based on one revision
// cannot both publish divergent reference sets.
func TestMemoryStoreImageConcurrentCAS(t *testing.T) {
	store := NewMemoryStore()
	created := putStateImage(t, store, testStateImage('c'))
	start := make(chan struct{})
	results := make(chan error, 2)
	var group sync.WaitGroup
	for _, reference := range []string{"example.test/app:left", "example.test/app:right"} {
		candidate := created.Clone()
		candidate.Image.References = []string{reference}
		group.Add(1)
		go func(record ImageRecord) {
			defer group.Done()
			<-start
			results <- store.Update(context.Background(), func(tx Tx) error {
				_, err := tx.PutImage(record, created.Revision)
				return err
			})
		}(candidate)
	}
	close(start)
	group.Wait()
	close(results)
	var successes, conflicts int
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrRevisionConflict):
			conflicts++
		default:
			t.Fatalf("concurrent PutImage() error = %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent PutImage() results = %d success/%d conflict, want 1/1", successes, conflicts)
	}
}

// TestMemoryStoreDeleteImageGuards verifies mutable references and every
// retained ContainerSpec protect an image until both dependencies are removed.
func TestMemoryStoreDeleteImageGuards(t *testing.T) {
	store := NewMemoryStore()
	created := putStateImage(t, store, testStateImage('d', "example.test/app:held"))
	err := store.Update(context.Background(), func(tx Tx) error {
		return tx.DeleteImage(created.Image.Digest(), created.Revision)
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("DeleteImage(with reference) error = %v, want ErrInvalidRecord", err)
	}

	unreferenced := created.Clone()
	unreferenced.Image.References = []string{}
	err = store.Update(context.Background(), func(tx Tx) error {
		var err error
		unreferenced, err = tx.PutImage(unreferenced, created.Revision)
		return err
	})
	if err != nil {
		t.Fatalf("PutImage(clear references) error = %v", err)
	}

	sandbox := testReadySandbox(t, "sandbox-image-delete")
	pair := testContainerAttempt(t, sandbox, "container-image-delete", "attempt-image-delete")
	pair.Container.Spec.ImageDigest = created.Image.Digest()
	pair.Container.Spec.RootFS = ""
	setPairPhase(&pair, domain.AttemptStopped)
	var pairRecord ContainerAttemptRecord
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, err := tx.PutSandbox(NewSandboxRecord(sandbox), 0); err != nil {
			return err
		}
		var err error
		pairRecord, err = tx.PutContainerAttempt(NewContainerAttemptRecord(pair), 0)
		return err
	})
	if err != nil {
		t.Fatalf("Update(container reference) error = %v", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		return tx.DeleteImage(created.Image.Digest(), unreferenced.Revision)
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("DeleteImage(container reference) error = %v, want ErrInvalidRecord", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		if err := tx.DeleteContainerAttempt(pair.Container.ID, pairRecord.Revision); err != nil {
			return err
		}
		return tx.DeleteImage(created.Image.Digest(), unreferenced.Revision)
	})
	if err != nil {
		t.Fatalf("DeleteImage(after dependency removal) error = %v", err)
	}
}

// TestMemoryStoreDeleteImageProtectsReplayableImport verifies a successful
// retained import response cannot outlive the Image object that it promises is available.
func TestMemoryStoreDeleteImageProtectsReplayableImport(t *testing.T) {
	store := NewMemoryStore()
	created := putStateImage(t, store, testStateImage('9'))
	importOperation := testStateImageOperation("op-image-delete-replay-guard", operation.TypeImport, created.Image.Digest())
	importOperation.State = operation.StateSucceeded
	importOperation.Stage = operation.StageComplete
	importOperation.Result = operation.ResultSucceeded
	importOperation.Reason = operation.ReasonNone
	importOperation.Response = json.RawMessage(`{"schema_version":1}`)
	importRecord, err := NewOperationRecordForProfile(importOperation, HostProfileStorageM4A)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile(import replay guard) error = %v", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, err := tx.PutOperation(importRecord, 0); err != nil {
			return err
		}
		return tx.DeleteImage(created.Image.Digest(), created.Revision)
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("DeleteImage(replayable import) error = %v, want ErrInvalidRecord", err)
	}
	if err := store.View(context.Background(), func(reader Reader) error {
		_, err := reader.GetImage(created.Image.Digest())
		return err
	}); err != nil {
		t.Fatalf("Image disappeared after rejected replay-unsafe delete: %v", err)
	}
}

// TestMemoryStoreStorageProfileAndImageEvents verifies M4A operations remain
// isolated from Linux ownership journals and image generations use 1/1 or 0/0.
func TestMemoryStoreStorageProfileAndImageEvents(t *testing.T) {
	store := NewMemoryStore()
	unpublishedDigest := testStateDigest('a')
	unpublishedOperation := testStateImageOperation("op-image-import-unpublished", operation.TypeImport, unpublishedDigest)
	unpublishedRecord, err := NewOperationRecordForProfile(unpublishedOperation, HostProfileStorageM4A)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile(unpublished import) error = %v", err)
	}
	unpublishedEvent := testEvent(unpublishedOperation)
	unpublishedEvent.Stage = unpublishedOperation.Stage
	unpublishedEvent.Result = unpublishedOperation.Result
	unpublishedEvent.Reason = unpublishedOperation.Reason
	unpublishedEvent.Generation = 0
	unpublishedEvent.ObservedGeneration = 0
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, err := tx.PutOperation(unpublishedRecord, 0); err != nil {
			return err
		}
		_, err := tx.AppendEvent(unpublishedEvent)
		return err
	})
	if err != nil {
		t.Fatalf("Update(unpublished image import event) error = %v", err)
	}

	image := testStateImage('e', "example.test/event:latest")
	importOperation := testStateImageOperation("op-image-import", operation.TypeImport, image.Digest())
	importRecord, err := NewOperationRecordForProfile(importOperation, HostProfileStorageM4A)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile(storage) error = %v", err)
	}
	importEvent := testEvent(importOperation)
	importEvent.Stage = importOperation.Stage
	importEvent.Result = importOperation.Result
	importEvent.Reason = importOperation.Reason
	importEvent.Generation = 1
	importEvent.ObservedGeneration = 1
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, err := tx.PutImage(NewImageRecord(image), 0); err != nil {
			return err
		}
		if _, err := tx.PutOperation(importRecord, 0); err != nil {
			return err
		}
		_, err := tx.AppendEvent(importEvent)
		return err
	})
	if err != nil {
		t.Fatalf("Update(image import event) error = %v", err)
	}

	deleteOperation := testStateImageOperation("op-image-delete", operation.TypeDelete, testStateDigest('f'))
	deleteRecord, err := NewOperationRecordForProfile(deleteOperation, HostProfileStorageM4A)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile(delete) error = %v", err)
	}
	deleteEvent := testEvent(deleteOperation)
	deleteEvent.Stage = deleteOperation.Stage
	deleteEvent.Result = deleteOperation.Result
	deleteEvent.Reason = deleteOperation.Reason
	deleteEvent.Generation = 0
	deleteEvent.ObservedGeneration = 0
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, err := tx.PutOperation(deleteRecord, 0); err != nil {
			return err
		}
		_, err := tx.AppendEvent(deleteEvent)
		return err
	})
	if err != nil {
		t.Fatalf("Update(absent image delete event) error = %v", err)
	}

	deadline := time.Date(2026, time.August, 31, 1, 0, 0, 0, time.UTC)
	for name, mutate := range map[string]func(*OperationRecord){
		"receipt":        func(record *OperationRecord) { record.Receipts = make([]ownership.Receipt, 1) },
		"release":        func(record *OperationRecord) { record.Releases = make([]ownership.Release, 1) },
		"rollback":       func(record *OperationRecord) { record.Rollback = make([]rollback.Record, 1) },
		"rollback cause": func(record *OperationRecord) { record.RollbackCause = &rollback.Cause{} },
		"OOM baseline":   func(record *OperationRecord) { record.OOMBaseline = &provider.OOMSnapshot{} },
		"deadline":       func(record *OperationRecord) { record.KillEscalationDeadline = &deadline },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := importRecord.Clone()
			mutate(&invalid)
			if err := validateHostProfileRecord(invalid); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("validateHostProfileRecord(storage %s) error = %v, want ErrInvalidRecord", name, err)
			}
		})
	}
}

// TestHostProfilesRejectCrossDomainAndUnrecoverableStorageOperations verifies
// only StorageM4A may own Image vocabulary and that its active state is exactly
// the import progression understood by image recovery.
func TestHostProfilesRejectCrossDomainAndUnrecoverableStorageOperations(t *testing.T) {
	digest := testStateDigest('a')
	imageImport := testStateImageOperation("op-profile-image-import", operation.TypeImport, digest)
	lifecycle := testOperation("op-profile-lifecycle", "sandbox-profile")
	lifecycle.State = operation.StateRunning
	lifecycle.Stage = operation.StageImageImport

	for _, profile := range []HostProfile{HostProfileAbstractM1, HostProfileLinuxM2} {
		for _, value := range []operation.Operation{imageImport, lifecycle} {
			record, err := NewOperationRecordForProfile(value, profile)
			if err != nil {
				t.Fatalf("NewOperationRecordForProfile(%s) error = %v", profile, err)
			}
			if err := validateHostProfileRecord(record); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("validateHostProfileRecord(%s, %#v) error = %v, want ErrInvalidRecord", profile, value, err)
			}
		}
	}

	activeDelete := testStateImageOperation("op-profile-active-delete", operation.TypeDelete, digest)
	activeDelete.State = operation.StateRunning
	activeDelete.Stage = operation.StagePersistIntent
	activeDelete.Result = operation.ResultPending
	activeDelete.Reason = operation.ReasonNone
	deleteRecord, err := NewOperationRecordForProfile(activeDelete, HostProfileStorageM4A)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile(active delete) error = %v", err)
	}
	if err := validateHostProfileRecord(deleteRecord); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("validateHostProfileRecord(active delete) error = %v, want ErrInvalidRecord", err)
	}

	invalidImport := imageImport.Clone()
	invalidImport.Stage = operation.StagePrepareCgroup
	invalidRecord, err := NewOperationRecordForProfile(invalidImport, HostProfileStorageM4A)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile(invalid import stage) error = %v", err)
	}
	if err := validateHostProfileRecord(invalidRecord); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("validateHostProfileRecord(invalid import stage) error = %v, want ErrInvalidRecord", err)
	}

	for _, stage := range []operation.Stage{operation.StagePersistIntent, operation.StageImageImport, operation.StageDigestVerification, operation.StageLayerUnpack} {
		valid := imageImport.Clone()
		valid.Stage = stage
		record, err := NewOperationRecordForProfile(valid, HostProfileStorageM4A)
		if err != nil {
			t.Fatalf("NewOperationRecordForProfile(valid import %s) error = %v", stage, err)
		}
		if err := validateHostProfileRecord(record); err != nil {
			t.Fatalf("validateHostProfileRecord(valid import %s) error = %v", stage, err)
		}
	}
}

// TestMemoryDataValidateImageInvariants verifies commit-boundary validation
// rejects mismatched digest keys and duplicate references even if maps are corrupted directly.
func TestMemoryDataValidateImageInvariants(t *testing.T) {
	first := NewImageRecord(testStateImage('a', "example.test/invariant:latest"))
	first.Revision = 1
	t.Run("digest key", func(t *testing.T) {
		data := newMemoryData()
		data.images[testStateDigest('b')] = first
		if err := data.validate(); !errors.Is(err, ErrInvariantViolation) {
			t.Fatalf("memoryData.validate(digest key) error = %v, want ErrInvariantViolation", err)
		}
	})
	t.Run("reference owner", func(t *testing.T) {
		data := newMemoryData()
		data.images[first.Image.Digest()] = first
		second := NewImageRecord(testStateImage('b', first.Image.References[0]))
		second.Revision = 1
		data.images[second.Image.Digest()] = second
		if err := data.validate(); !errors.Is(err, ErrInvariantViolation) {
			t.Fatalf("memoryData.validate(reference owner) error = %v, want ErrInvariantViolation", err)
		}
	})
}

// TestFileStoreImagesReopenAndEncodeDeterministically verifies current v6
// persists a non-null digest-ordered image array and restores reference lookup.
func TestFileStoreImagesReopenAndEncodeDeterministically(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	second := testStateImage('b', "example.test/reopen:b")
	first := testStateImage('a', "example.test/reopen:a")
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, err := tx.PutImage(NewImageRecord(second), 0); err != nil {
			return err
		}
		_, err := tx.PutImage(NewImageRecord(first), 0)
		return err
	})
	if err != nil {
		t.Fatalf("FileStore.Update(images) error = %v", err)
	}
	closeFileStoreForTest(t, store)

	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(state) error = %v", err)
	}
	envelope, err := decodeFileEnvelope(encoded)
	if err != nil {
		t.Fatalf("decodeFileEnvelope() error = %v", err)
	}
	if envelope.SchemaVersion != currentFileSchemaVersion || envelope.Payload.Images == nil || len(envelope.Payload.Images) != 2 {
		t.Fatalf("current images = schema %d/value %#v, want schema %d and two non-null records", envelope.SchemaVersion, envelope.Payload.Images, currentFileSchemaVersion)
	}
	if envelope.Payload.Images[0].Image.Digest() != first.Digest() || envelope.Payload.Images[1].Image.Digest() != second.Digest() {
		t.Fatalf("encoded image order = %v, want digest order", imageRecordDigests(envelope.Payload.Images))
	}

	reopened, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(reopen) error = %v", err)
	}
	defer closeFileStoreForTest(t, reopened)
	err = reopened.View(context.Background(), func(reader Reader) error {
		record, err := reader.ResolveImage("example.test/reopen:a")
		if err != nil {
			return err
		}
		if record.Image.Digest() != first.Digest() || record.Revision != 1 {
			t.Fatalf("ResolveImage(reopen) = %s/%d, want %s/1", record.Image.Digest(), record.Revision, first.Digest())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("View(reopened images) error = %v", err)
	}
}

// TestFileStoreMigratesV1ThroughV3ImagesToEmptyV6 verifies every pre-image
// envelope gains a non-null empty images collection in its current rewrite.
func TestFileStoreMigratesV1ThroughV3ImagesToEmptyV6(t *testing.T) {
	for _, schema := range []uint32{fileSchemaVersionV1, fileSchemaVersionV2, fileSchemaVersionV3} {
		t.Run(fmt.Sprintf("schema_%d", schema), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			writeEmptyLegacyImageFixture(t, path, schema)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatalf("NewFileStore(v%d migration) error = %v", schema, err)
			}
			closeFileStoreForTest(t, store)
			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile(migrated v%d) error = %v", schema, err)
			}
			envelope, err := decodeFileEnvelope(encoded)
			if err != nil {
				t.Fatalf("decodeFileEnvelope(migrated v%d) error = %v", schema, err)
			}
			if envelope.SchemaVersion != currentFileSchemaVersion || envelope.Payload.Images == nil || len(envelope.Payload.Images) != 0 {
				t.Fatalf("migrated v%d image collection = schema %d/%#v, want %d/non-null empty", schema, envelope.SchemaVersion, envelope.Payload.Images, currentFileSchemaVersion)
			}
		})
	}
}

// TestLegacyFileSchemasRejectM4AVocabulary verifies v1-v3 cannot adopt Image
// semantics merely by recomputing a valid legacy payload checksum.
func TestLegacyFileSchemasRejectM4AVocabulary(t *testing.T) {
	for _, schema := range []uint32{fileSchemaVersionV1, fileSchemaVersionV2, fileSchemaVersionV3} {
		t.Run(fmt.Sprintf("schema_%d", schema), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload := filePayloadFromMemory(newMemoryData())
			value := testStateImageOperation("op-legacy-m4a", operation.TypeImport, testStateDigest('d'))
			record, err := NewOperationRecordForProfile(value, HostProfileStorageM4A)
			if err != nil {
				t.Fatalf("NewOperationRecordForProfile(legacy smuggling) error = %v", err)
			}
			record.Revision = 1
			payload.Operations = []OperationRecord{record}
			if schema == fileSchemaVersionV1 {
				payload.FirstEventSequence = 0
				payload.TerminalOperationSequences = nil
				payload.LastTerminalOperationSequence = 0
				payload.RetiredOperations = nil
			}
			writeLegacyImagePayloadFixture(t, path, schema, payload)
			if _, err := NewFileStore(path); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("NewFileStore(v%d M4A smuggling) error = %v, want ErrInvalidRecord", schema, err)
			}
		})
	}

	payload := filePayloadFromMemory(newMemoryData())
	lifecycle := testOperation("op-legacy-event-stage", "sandbox-legacy-event-stage")
	lifecycle.State = operation.StateSucceeded
	lifecycle.Stage = operation.StageComplete
	lifecycle.Result = operation.ResultSucceeded
	record := NewOperationRecord(lifecycle)
	record.Revision = 1
	payload.Operations = []OperationRecord{record}
	event := testEvent(lifecycle)
	event.Sequence = 1
	event.Stage = operation.StageImageImport
	event.Result = operation.ResultPending
	event.SchemaVersion = operation.EventSchemaVersion
	payload.Events = []operation.Event{event}
	if err := validateFileSchemaVocabulary(payload, fileSchemaVersionV3); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("validateFileSchemaVocabulary(legacy event stage) error = %v, want ErrInvalidRecord", err)
	}
}

// TestFileStoreRejectsInvalidCurrentImageCollections verifies missing arrays,
// duplicate digests, and cross-record reference collisions all fail closed.
func TestFileStoreRejectsInvalidCurrentImageCollections(t *testing.T) {
	tests := map[string]func(*fileEnvelope){
		"duplicate digest": func(envelope *fileEnvelope) {
			envelope.Payload.Images = append(envelope.Payload.Images, envelope.Payload.Images[0].Clone())
		},
		"duplicate reference": func(envelope *fileEnvelope) {
			other := NewImageRecord(testStateImage('b', envelope.Payload.Images[0].Image.References[0]))
			other.Revision = 1
			envelope.Payload.Images = append(envelope.Payload.Images, other)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatalf("NewFileStore() error = %v", err)
			}
			putStateImageInStore(t, store, testStateImage('a', "example.test/tamper:latest"))
			closeFileStoreForTest(t, store)
			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile(state) error = %v", err)
			}
			mutated := mutateFileEnvelope(t, encoded, func(envelope *fileEnvelope) {
				mutate(envelope)
				envelope.PayloadSHA256 = digestFilePayloadForTest(t, *envelope.Payload)
			})
			if err := os.WriteFile(path, mutated, filePermission); err != nil {
				t.Fatalf("WriteFile(tampered state) error = %v", err)
			}
			if _, err := NewFileStore(path); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("NewFileStore(tampered images) error = %v, want ErrInvalidRecord", err)
			}
		})
	}

	t.Run("missing images", func(t *testing.T) {
		path := filepath.Join(secureStateTestDir(t), "state.json")
		payload := filePayloadFromMemory(newMemoryData())
		payload.Images = nil
		payload.imagesPresent = false
		legacyEncoded, err := json.Marshal(legacyFilePayloadFromCurrent(payload))
		if err != nil {
			t.Fatalf("Marshal(v5 missing images payload) error = %v", err)
		}
		digestBytes := sha256.Sum256(legacyEncoded)
		digest := fmt.Sprintf("%x", digestBytes[:])
		envelope := struct {
			SchemaVersion uint32          `json:"schema_version"`
			Payload       json.RawMessage `json:"payload"`
			PayloadSHA256 string          `json:"payload_sha256"`
		}{SchemaVersion: fileSchemaVersionV5, Payload: legacyEncoded, PayloadSHA256: digest}
		encoded, err := json.Marshal(envelope)
		if err != nil {
			t.Fatalf("Marshal(v5 missing images envelope) error = %v", err)
		}
		if err := os.WriteFile(path, encoded, filePermission); err != nil {
			t.Fatalf("WriteFile(v5 missing images) error = %v", err)
		}
		if _, err := NewFileStore(path); !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("NewFileStore(v5 missing images) error = %v, want ErrInvalidRecord", err)
		}
	})
}

// testStateDigest returns a deterministic valid SHA-256 digest for compact
// image fixtures without depending on content-store implementation details.
func testStateDigest(character byte) string {
	return "sha256:" + strings.Repeat(string(character), 64)
}

// testStateImage builds a valid available Linux image with one verified layer,
// one diff ID, and caller-provided already sorted references.
func testStateImage(character byte, references ...string) domain.Image {
	return domain.Image{
		SchemaVersion: domain.SchemaVersion,
		Manifest: domain.ImageDescriptor{
			MediaType: "application/vnd.oci.image.manifest.v1+json",
			Digest:    testStateDigest(character),
			Size:      512,
		},
		Config: domain.ImageDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    testStateDigest('c'),
			Size:      128,
		},
		Layers: []domain.ImageDescriptor{{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
			Digest:    testStateDigest('d'),
			Size:      1024,
		}},
		DiffIDs:      []string{testStateDigest('e')},
		ChainID:      testStateDigest('e'),
		References:   append([]string(nil), references...),
		OS:           "linux",
		Architecture: "amd64",
		Availability: domain.ImageAvailabilityAvailable,
		CreatedAt:    time.Date(2026, time.August, 31, 0, 0, 0, 0, time.UTC),
	}
}

// putStateImage commits one image to MemoryStore and fails the owning test on
// any validation or transaction error.
func putStateImage(t *testing.T, store *MemoryStore, image domain.Image) ImageRecord {
	t.Helper()
	var stored ImageRecord
	err := store.Update(context.Background(), func(tx Tx) error {
		var err error
		stored, err = tx.PutImage(NewImageRecord(image), 0)
		return err
	})
	if err != nil {
		t.Fatalf("PutImage(%s) error = %v", image.Digest(), err)
	}
	return stored
}

// putStateImageInStore commits one image through the common Store interface so
// FileStore tamper fixtures use only public transaction behavior.
func putStateImageInStore(t *testing.T, store Store, image domain.Image) ImageRecord {
	t.Helper()
	var stored ImageRecord
	err := store.Update(context.Background(), func(tx Tx) error {
		var err error
		stored, err = tx.PutImage(NewImageRecord(image), 0)
		return err
	})
	if err != nil {
		t.Fatalf("PutImage(%s) error = %v", image.Digest(), err)
	}
	return stored
}

// imageRecordDigests projects deterministic image identities for concise test
// diagnostics without exposing the full descriptor aggregate.
func imageRecordDigests(records []ImageRecord) []string {
	digests := make([]string, len(records))
	for index, record := range records {
		digests[index] = record.Image.Digest()
	}
	return digests
}

// testStateImageOperation builds a valid active M4A operation bound to one
// manifest digest while reusing the established deterministic fingerprint seam.
func testStateImageOperation(id string, operationType operation.Type, digest string) operation.Operation {
	value := testOperation(id, "image-operation-placeholder")
	value.Type = operationType
	value.Target = operation.Target{Kind: operation.TargetImage, ID: digest}
	if operationType == operation.TypeImport {
		value.State = operation.StateRunning
		value.Stage = operation.StagePersistIntent
	} else {
		value.State = operation.StateSucceeded
		value.Stage = operation.StageComplete
		value.Result = operation.ResultNoop
		value.Response = json.RawMessage(`{"schema_version":1,"removed":false}`)
	}
	return value
}

// writeEmptyLegacyImageFixture writes an independently checksummed v1-v3
// payload whose historical vocabulary intentionally has no images member.
func writeEmptyLegacyImageFixture(t *testing.T, path string, schema uint32) {
	t.Helper()
	payload := filePayloadFromMemory(newMemoryData())
	if schema == fileSchemaVersionV1 {
		payload.FirstEventSequence = 0
		payload.TerminalOperationSequences = nil
		payload.LastTerminalOperationSequence = 0
		payload.RetiredOperations = nil
	}
	legacyPayload, err := json.Marshal(legacyFilePayloadFromCurrent(payload))
	if err != nil {
		t.Fatalf("Marshal(v%d legacy payload) error = %v", schema, err)
	}
	digest := sha256.Sum256(legacyPayload)
	envelope := struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}{SchemaVersion: schema, Payload: legacyPayload, PayloadSHA256: fmt.Sprintf("%x", digest[:])}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal(v%d legacy envelope) error = %v", schema, err)
	}
	if err := os.WriteFile(path, encoded, filePermission); err != nil {
		t.Fatalf("WriteFile(v%d legacy envelope) error = %v", schema, err)
	}
}

// writeLegacyImagePayloadFixture writes caller-provided current structs using
// the exact v1-v3 top-level field and checksum vocabulary for migration tests.
func writeLegacyImagePayloadFixture(t *testing.T, path string, schema uint32, payload filePayload) {
	t.Helper()
	legacyPayload, err := json.Marshal(legacyFilePayloadFromCurrent(payload))
	if err != nil {
		t.Fatalf("Marshal(v%d legacy payload) error = %v", schema, err)
	}
	digest := sha256.Sum256(legacyPayload)
	envelope := struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}{SchemaVersion: schema, Payload: legacyPayload, PayloadSHA256: fmt.Sprintf("%x", digest[:])}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal(v%d legacy envelope) error = %v", schema, err)
	}
	if err := os.WriteFile(path, encoded, filePermission); err != nil {
		t.Fatalf("WriteFile(v%d legacy envelope) error = %v", schema, err)
	}
}
