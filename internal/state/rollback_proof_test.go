package state

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/rollback"
)

// deleteContainerAttemptAndClearCurrent mirrors the lifecycle delete
// transaction so state tests do not leave a dangling Sandbox current-pair
// reference when exercising proof-authorized metadata deletion directly.
func deleteContainerAttemptAndClearCurrent(tx Tx, record ContainerAttemptRecord) error {
	sandbox, err := tx.GetSandbox(record.ContainerAttempt.Container.SandboxID)
	if err != nil {
		return err
	}
	if err := sandbox.Sandbox.ClearCurrentPair(record.ContainerAttempt.Container.ID, record.ContainerAttempt.Attempt.ID); err != nil {
		return err
	}
	if _, err := tx.PutSandbox(sandbox, sandbox.Revision); err != nil {
		return err
	}
	return tx.DeleteContainerAttempt(record.ContainerAttempt.Container.ID, record.Revision)
}

// seedFailedCreateRollbackProof persists one stopped failure history together
// with its exact successful inverse journal and returns both durable records.
// An optional security value exercises the same proof construction for restricted intent.
func seedFailedCreateRollbackProof(t *testing.T, store Store, suffix string, security ...domain.ExecutionSecuritySpec) (ContainerAttemptRecord, OperationRecord) {
	t.Helper()
	sandbox := testReadySandbox(t, "sandbox-proof-"+suffix)
	pair := testContainerAttempt(t, sandbox, "container-proof-"+suffix, "attempt-proof-"+suffix)
	if len(security) > 1 {
		t.Fatal("proof fixture accepts at most one execution policy")
	}
	if len(security) == 1 {
		policy := security[0]
		pair.Container.Spec.Process.Security = &policy
	}
	return seedFailedCreateRollbackProofForPair(t, store, suffix, sandbox, pair)
}

// seedFailedCreateRollbackProofForPair binds an explicitly configured initial pair before recording the same exact rollback history used by legacy and view-policy tests.
func seedFailedCreateRollbackProofForPair(t *testing.T, store Store, suffix string, sandbox domain.Sandbox, pair domain.ContainerAttempt) (ContainerAttemptRecord, OperationRecord) {
	t.Helper()
	sandboxRecord := NewSandboxRecord(sandbox)
	err := store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		sandboxRecord, putErr = tx.PutSandbox(sandboxRecord, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("seed failed Container Sandbox: %v", err)
	}

	create := testOperation("op-proof-"+suffix, string(pair.Container.ID))
	create.Target.Kind = operation.TargetContainer
	create.Fingerprint, err = failedCreateRequestFingerprint(pair)
	if err != nil {
		t.Fatalf("failedCreateRequestFingerprint() setup error = %v", err)
	}
	desired := testRunningProfileRecord(t, create)
	active := putOwnershipIntent(t, store, desired)
	createBinding, err := NewContainerCreateBinding(pair, create.ID, create.Fingerprint)
	if err != nil {
		t.Fatalf("NewContainerCreateBinding() setup error = %v", err)
	}
	pairRecord := NewContainerAttemptRecord(pair)
	pairRecord.CreateBinding = &createBinding
	if err := sandboxRecord.Sandbox.SetCurrentPair(pair.Container.ID, pair.Attempt.ID); err != nil {
		t.Fatalf("Sandbox.SetCurrentPair() setup error = %v", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutSandbox(sandboxRecord, sandboxRecord.Revision); putErr != nil {
			return putErr
		}
		var putErr error
		pairRecord, putErr = tx.PutContainerAttempt(pairRecord, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("seed bound failed Container history: %v", err)
	}
	active = advanceOwnershipOperation(t, store, active, desired)
	cause, err := rollback.NewCause(operation.ReasonInternal, "fixture create failure")
	if err != nil {
		t.Fatalf("rollback.NewCause() setup error = %v", err)
	}
	rolledBack := active.Clone()
	rolledBack.Operation.Stage = operation.StageRollback
	rolledBack.RollbackCause = &cause
	for index := range rolledBack.Rollback {
		rolledBack.Rollback[index].Started = true
		rolledBack.Rollback[index].Succeeded = true
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		rolledBack, putErr = tx.PutOperation(rolledBack, active.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("persist completed rollback: %v", err)
	}
	failed := rolledBack.Clone()
	failed.Operation.State = operation.StateFailed
	failed.Operation.Stage = operation.StageComplete
	failed.Operation.Result = operation.ResultFailed
	failed.Operation.Reason = operation.ReasonInternal
	failed.Operation.Response = []byte(`{"failed":true}`)
	if err := pairRecord.ContainerAttempt.UpsertCondition(domain.Condition{
		Type: domain.ConditionFailure, Reason: string(operation.ReasonInternal), Message: "fixture create failure",
	}); err != nil {
		t.Fatalf("ContainerAttempt.UpsertCondition() setup error = %v", err)
	}
	if err := pairRecord.ContainerAttempt.Transition(domain.AttemptStopped, domain.NotApplicableOutcome()); err != nil {
		t.Fatalf("ContainerAttempt.Transition() setup error = %v", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		failed, putErr = tx.PutOperation(failed, rolledBack.Revision)
		if putErr != nil {
			return putErr
		}
		proof, proofErr := NewFailedCreateRollbackProof(pairRecord, failed)
		if proofErr != nil {
			return proofErr
		}
		pairRecord.FailedCreateRollbackProof = &proof
		pairRecord, putErr = tx.PutContainerAttempt(pairRecord, pairRecord.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("persist exact failed-create proof: %v", err)
	}
	return pairRecord, failed
}

// TestFailedCreateRollbackProofRejectsExactIncarnationTransplant verifies even
// complete identity and spec reuse cannot attach a prior incarnation's binding
// or proof to a newly inserted pair.
func TestFailedCreateRollbackProofRejectsExactIncarnationTransplant(t *testing.T) {
	store := NewMemoryStore()
	first, _ := seedFailedCreateRollbackProof(t, store, "exact-transplant")
	if err := store.Update(context.Background(), func(tx Tx) error {
		return deleteContainerAttemptAndClearCurrent(tx, first)
	}); err != nil {
		t.Fatalf("DeleteContainerAttempt(original proved incarnation) error = %v", err)
	}

	transplanted := NewContainerAttemptRecord(first.ContainerAttempt.Clone())
	binding := first.CreateBinding.Clone()
	proof := first.FailedCreateRollbackProof.Clone()
	transplanted.CreateBinding = &binding
	transplanted.FailedCreateRollbackProof = &proof
	err := store.Update(context.Background(), func(tx Tx) error {
		_, putErr := tx.PutContainerAttempt(transplanted, 0)
		return putErr
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("PutContainerAttempt(exact transplanted binding/proof) error = %v, want ErrInvalidRecord", err)
	}

	transplanted.FailedCreateRollbackProof = nil
	err = store.Update(context.Background(), func(tx Tx) error {
		_, putErr := tx.PutContainerAttempt(transplanted, 0)
		return putErr
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("PutContainerAttempt(exact terminal create binding) error = %v, want ErrInvalidRecord", err)
	}
}

// TestContainerCreateBindingRequiresInitialPersistIntent verifies a fresh pair
// cannot attach its otherwise exact binding after the operation has advanced
// beyond the side-effect-free publication boundary.
func TestContainerCreateBindingRequiresInitialPersistIntent(t *testing.T) {
	store := NewMemoryStore()
	sandbox := testReadySandbox(t, "sandbox-late-binding")
	pair := testContainerAttempt(t, sandbox, "container-late-binding", "attempt-late-binding")
	create := testOperation("op-late-binding", string(pair.Container.ID))
	create.Target.Kind = operation.TargetContainer
	var err error
	create.Fingerprint, err = failedCreateRequestFingerprint(pair)
	if err != nil {
		t.Fatalf("failedCreateRequestFingerprint() setup error = %v", err)
	}
	create.State = operation.StateRunning
	create.Stage = operation.StagePersistIntent
	intent, err := NewOperationRecordForProfile(create, HostProfileLinuxM2)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile() setup error = %v", err)
	}
	var stored OperationRecord
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutSandbox(NewSandboxRecord(sandbox), 0); putErr != nil {
			return putErr
		}
		var putErr error
		stored, putErr = tx.PutOperation(intent, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("publish create intent setup error = %v", err)
	}
	advanced := stored.Clone()
	advanced.Operation.Stage = operation.StageHostPreflight
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		stored, putErr = tx.PutOperation(advanced, stored.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("advance create setup error = %v", err)
	}
	binding, err := NewContainerCreateBinding(pair, create.ID, create.Fingerprint)
	if err != nil {
		t.Fatalf("NewContainerCreateBinding() setup error = %v", err)
	}
	record := NewContainerAttemptRecord(pair)
	record.CreateBinding = &binding
	err = store.Update(context.Background(), func(tx Tx) error {
		sandboxRecord, putErr := tx.GetSandbox(sandbox.ID)
		if putErr != nil {
			return putErr
		}
		if putErr = sandboxRecord.Sandbox.SetCurrentPair(pair.Container.ID, pair.Attempt.ID); putErr != nil {
			return putErr
		}
		if _, putErr = tx.PutSandbox(sandboxRecord, sandboxRecord.Revision); putErr != nil {
			return putErr
		}
		_, putErr = tx.PutContainerAttempt(record, 0)
		return putErr
	})
	if !errors.Is(err, ErrInvalidRecord) || !strings.Contains(err.Error(), "persist-intent") {
		t.Fatalf("PutContainerAttempt(binding after persist intent) error = %v, want persist-intent ErrInvalidRecord", err)
	}
}

// TestFailedCreateRollbackProofRejectsContainerIDReuse verifies a retained old
// create operation cannot authorize a new Attempt that reuses its Container ID.
func TestFailedCreateRollbackProofRejectsContainerIDReuse(t *testing.T) {
	store := NewMemoryStore()
	first, _ := seedFailedCreateRollbackProof(t, store, "reuse")
	err := store.Update(context.Background(), func(tx Tx) error {
		return deleteContainerAttemptAndClearCurrent(tx, first)
	})
	if err != nil {
		t.Fatalf("delete first proved incarnation: %v", err)
	}
	sandboxID := first.ContainerAttempt.Container.SandboxID
	var sandbox SandboxRecord
	err = store.View(context.Background(), func(reader Reader) error {
		var getErr error
		sandbox, getErr = reader.GetSandbox(sandboxID)
		return getErr
	})
	if err != nil {
		t.Fatalf("GetSandbox() error = %v", err)
	}
	pair := testContainerAttempt(t, sandbox.Sandbox, string(first.ContainerAttempt.Container.ID), "attempt-proof-reuse-next")
	if err := pair.UpsertCondition(domain.Condition{Type: domain.ConditionFailure, Reason: string(operation.ReasonInternal), Message: "new incarnation"}); err != nil {
		t.Fatal(err)
	}
	if err := pair.Transition(domain.AttemptStopped, domain.NotApplicableOutcome()); err != nil {
		t.Fatal(err)
	}
	newRecord := NewContainerAttemptRecord(pair)
	borrowed := first.FailedCreateRollbackProof.Clone()
	newRecord.FailedCreateRollbackProof = &borrowed
	err = store.Update(context.Background(), func(tx Tx) error {
		_, putErr := tx.PutContainerAttempt(newRecord, 0)
		return putErr
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("PutContainerAttempt(borrowed prior-Attempt proof) error = %v, want ErrInvalidRecord", err)
	}
	newRecord.FailedCreateRollbackProof = nil
	var stored ContainerAttemptRecord
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		stored, putErr = tx.PutContainerAttempt(newRecord, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("PutContainerAttempt(new unproved incarnation) error = %v", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		return tx.DeleteContainerAttempt(pair.Container.ID, stored.Revision)
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("DeleteContainerAttempt(new incarnation using retained old op) error = %v, want ErrInvalidRecord", err)
	}
}

// TestFileStoreFailedCreateProofSurvivesReopen verifies the exact pin remains
// actionable after close/reopen and still authorizes only metadata deletion.
func TestFileStoreFailedCreateProofSurvivesReopen(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	pair, operationRecord := seedFailedCreateRollbackProof(t, store, "reopen")
	if err := store.Close(); err != nil {
		t.Fatalf("FileStore.Close() error = %v", err)
	}
	reopened, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(reopen) error = %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	err = reopened.View(context.Background(), func(reader Reader) error {
		proof, getErr := reader.GetCompleteContainerCreateRollback(pair.ContainerAttempt.Container.ID)
		if getErr == nil && proof.Operation.ID != operationRecord.Operation.ID {
			t.Fatalf("proof operation = %q, want %q", proof.Operation.ID, operationRecord.Operation.ID)
		}
		return getErr
	})
	if err != nil {
		t.Fatalf("GetCompleteContainerCreateRollback(after reopen) error = %v", err)
	}
	err = reopened.Update(context.Background(), func(tx Tx) error {
		current, getErr := tx.GetContainerAttempt(pair.ContainerAttempt.Container.ID)
		if getErr != nil {
			return getErr
		}
		return deleteContainerAttemptAndClearCurrent(tx, current)
	})
	if err != nil {
		t.Fatalf("DeleteContainerAttempt(after reopen) error = %v", err)
	}
}

// TestFileStoreRejectsChecksumValidRollbackProofTampering verifies a recomputed
// envelope checksum cannot turn altered proof metadata into deletion authority.
func TestFileStoreRejectsChecksumValidRollbackProofTampering(t *testing.T) {
	tests := map[string]func(*FailedCreateRollbackProof){
		"container":   func(proof *FailedCreateRollbackProof) { proof.ContainerID = "container-proof-other" },
		"attempt":     func(proof *FailedCreateRollbackProof) { proof.AttemptID = "attempt-proof-other" },
		"operation":   func(proof *FailedCreateRollbackProof) { proof.CreateOperationID = "op-proof-other" },
		"fingerprint": func(proof *FailedCreateRollbackProof) { proof.RequestFingerprint.SHA256 = strings.Repeat("b", 64) },
		"spec":        func(proof *FailedCreateRollbackProof) { proof.SpecIdentitySHA256 = strings.Repeat("c", 64) },
		"journal":     func(proof *FailedCreateRollbackProof) { proof.JournalSHA256 = strings.Repeat("d", 64) },
		"inverse_count": func(proof *FailedCreateRollbackProof) {
			proof.ActionableInverseCount++
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatalf("NewFileStore() error = %v", err)
			}
			seedFailedCreateRollbackProof(t, store, "tamper-"+name)
			if err := store.Close(); err != nil {
				t.Fatalf("FileStore.Close() error = %v", err)
			}
			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile() error = %v", err)
			}
			envelope, err := decodeFileEnvelope(encoded)
			if err != nil {
				t.Fatalf("decodeFileEnvelope() error = %v", err)
			}
			proof := envelope.Payload.ContainerAttempts[0].FailedCreateRollbackProof
			if proof == nil {
				t.Fatal("persisted failed-create proof is nil")
			}
			mutate(proof)
			envelope.PayloadSHA256 = digestFilePayloadForTest(t, *envelope.Payload)
			tampered, err := json.Marshal(envelope)
			if err != nil {
				t.Fatalf("json.Marshal(tampered envelope) error = %v", err)
			}
			if err := os.WriteFile(path, tampered, filePermission); err != nil {
				t.Fatalf("WriteFile(tampered envelope) error = %v", err)
			}
			if reopened, openErr := NewFileStore(path); openErr == nil {
				_ = reopened.Close()
				t.Fatal("NewFileStore(checksum-valid tampered proof) error = nil")
			} else if !errors.Is(openErr, ErrInvalidRecord) && !errors.Is(openErr, ErrInvariantViolation) {
				t.Fatalf("NewFileStore(checksum-valid tampered proof) error = %v, want fail-closed state error", openErr)
			}
		})
	}
}

// TestFileStoreRejectsChecksumValidCreatingBindingTampering verifies the v7
// loader cannot recover a Creating pair after either its binding is removed or
// its bound original create is rewritten as terminal under a fresh checksum.
func TestFileStoreRejectsChecksumValidCreatingBindingTampering(t *testing.T) {
	tests := map[string]struct {
		mutate      func(*filePayload)
		wantMessage string
	}{
		"deleted binding": {
			wantMessage: "missing its original create binding",
			mutate: func(payload *filePayload) {
				payload.ContainerAttempts[0].CreateBinding = nil
			},
		},
		"terminal bound create": {
			wantMessage: "not restart-resumable",
			mutate: func(payload *filePayload) {
				create := &payload.Operations[0]
				create.HostProfile = HostProfileAbstractM1
				create.Operation.State = operation.StateSucceeded
				create.Operation.Stage = operation.StageComplete
				create.Operation.Result = operation.ResultSucceeded
				create.Operation.Response = []byte(`{"created":true}`)
				payload.TerminalOperationSequences = []terminalOperationSequence{{OperationID: create.Operation.ID, Sequence: 1}}
				payload.LastTerminalOperationSequence = 1
			},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload, _, _ := legacyActiveContainerCreatePayload(t, strings.ReplaceAll(name, " ", "-"))
			test.mutate(&payload)
			writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV7)
			if store, openErr := NewFileStore(path); openErr == nil {
				_ = store.Close()
				t.Fatal("NewFileStore(checksum-valid Creating binding tampering) error = nil")
			} else if !errors.Is(openErr, ErrInvalidRecord) && !errors.Is(openErr, ErrInvariantViolation) {
				t.Fatalf("NewFileStore(checksum-valid Creating binding tampering) error = %v, want fail-closed state error", openErr)
			} else if !strings.Contains(openErr.Error(), test.wantMessage) {
				t.Fatalf("NewFileStore(checksum-valid Creating binding tampering) error = %v, want %q", openErr, test.wantMessage)
			}
		})
	}
}

// TestFileStoreRejectsProofPinnedToDifferentExistingCreate verifies proof
// lookup cannot switch to another valid retained operation merely because it
// exists in the same checksummed store.
func TestFileStoreRejectsProofPinnedToDifferentExistingCreate(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	first, _ := seedFailedCreateRollbackProof(t, store, "different-op-a")
	_, secondOperation := seedFailedCreateRollbackProof(t, store, "different-op-b")
	if err := store.Close(); err != nil {
		t.Fatalf("FileStore.Close() error = %v", err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	envelope, err := decodeFileEnvelope(encoded)
	if err != nil {
		t.Fatalf("decodeFileEnvelope() error = %v", err)
	}
	for index := range envelope.Payload.ContainerAttempts {
		record := &envelope.Payload.ContainerAttempts[index]
		if record.ContainerAttempt.Container.ID == first.ContainerAttempt.Container.ID {
			record.FailedCreateRollbackProof.CreateOperationID = secondOperation.Operation.ID
		}
	}
	envelope.PayloadSHA256 = digestFilePayloadForTest(t, *envelope.Payload)
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("json.Marshal(tampered different-op proof) error = %v", err)
	}
	if err := os.WriteFile(path, tampered, filePermission); err != nil {
		t.Fatalf("WriteFile(tampered different-op proof) error = %v", err)
	}
	if reopened, openErr := NewFileStore(path); openErr == nil {
		_ = reopened.Close()
		t.Fatal("NewFileStore(proof pinned to different existing create) error = nil")
	} else if !errors.Is(openErr, ErrInvalidRecord) && !errors.Is(openErr, ErrInvariantViolation) {
		t.Fatalf("NewFileStore(proof pinned to different existing create) error = %v, want fail-closed state error", openErr)
	}
}

// TestFileStoreMigratesV6FailedHistoryWithoutDeletionAuthority verifies the
// migration preserves history but never infers a proof from retained operations.
func TestFileStoreMigratesV6FailedHistoryWithoutDeletionAuthority(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	legacy := NewMemoryStore()
	pair, _ := seedFailedCreateRollbackProof(t, legacy, "v6")
	payload := filePayloadFromMemory(legacy.data)
	payload.ContainerAttempts[0].FailedCreateRollbackProof = nil
	writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV6)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(v6 migration) error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var migrated ContainerAttemptRecord
	err = store.View(context.Background(), func(reader Reader) error {
		var getErr error
		migrated, getErr = reader.GetContainerAttempt(pair.ContainerAttempt.Container.ID)
		return getErr
	})
	if err != nil || migrated.FailedCreateRollbackProof != nil {
		t.Fatalf("migrated failed history/proof = (%#v, %v), want retained nil proof", migrated.FailedCreateRollbackProof, err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		return tx.DeleteContainerAttempt(pair.ContainerAttempt.Container.ID, migrated.Revision)
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("DeleteContainerAttempt(migrated v6 unproved history) error = %v, want ErrInvalidRecord", err)
	}
}

// legacyActiveContainerCreatePayload builds a current valid Creating pair and
// matching active create whose v6 projection strips the v7 authority fields.
func legacyActiveContainerCreatePayload(t *testing.T, suffix string) (filePayload, domain.ContainerAttempt, OperationRecord) {
	t.Helper()
	store := NewMemoryStore()
	sandbox := testReadySandbox(t, "sandbox-v6-active-"+suffix)
	pair := testContainerAttempt(t, sandbox, "container-v6-active-"+suffix, "attempt-v6-active-"+suffix)
	if err := sandbox.SetCurrentPair(pair.Container.ID, pair.Attempt.ID); err != nil {
		t.Fatalf("Sandbox.SetCurrentPair() setup error = %v", err)
	}
	create := testOperation("op-v6-active-"+suffix, string(pair.Container.ID))
	create.Target.Kind = operation.TargetContainer
	var err error
	create.Fingerprint, err = failedCreateRequestFingerprint(pair)
	if err != nil {
		t.Fatalf("failedCreateRequestFingerprint() setup error = %v", err)
	}
	create.State = operation.StateRunning
	create.Stage = operation.StagePersistIntent
	createRecord, err := NewOperationRecordForProfile(create, HostProfileLinuxM2)
	if err != nil {
		t.Fatalf("NewOperationRecordForProfile() setup error = %v", err)
	}
	binding, err := NewContainerCreateBinding(pair, create.ID, create.Fingerprint)
	if err != nil {
		t.Fatalf("NewContainerCreateBinding() setup error = %v", err)
	}
	pairRecord := NewContainerAttemptRecord(pair)
	pairRecord.CreateBinding = &binding
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutSandbox(NewSandboxRecord(sandbox), 0); putErr != nil {
			return putErr
		}
		var putErr error
		createRecord, putErr = tx.PutOperation(createRecord, 0)
		if putErr != nil {
			return putErr
		}
		_, putErr = tx.PutContainerAttempt(pairRecord, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("seed active v6 Container create: %v", err)
	}
	return filePayloadFromMemory(store.data), pair, createRecord
}

// TestFileStoreMigratesV6ActiveContainerCreateForRecovery verifies migration
// derives only the exact binding and that it can later anchor a completed
// rollback proof without inventing one during reopen.
func TestFileStoreMigratesV6ActiveContainerCreateForRecovery(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	payload, pair, create := legacyActiveContainerCreatePayload(t, "success")
	writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV6)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(active v6 migration) error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var migrated ContainerAttemptRecord
	err = store.View(context.Background(), func(reader Reader) error {
		var getErr error
		migrated, getErr = reader.GetContainerAttempt(pair.Container.ID)
		return getErr
	})
	if err != nil {
		t.Fatalf("GetContainerAttempt(migrated active v6) error = %v", err)
	}
	if migrated.CreateBinding == nil || migrated.FailedCreateRollbackProof != nil ||
		migrated.CreateBinding.ContainerID != pair.Container.ID || migrated.CreateBinding.AttemptID != pair.Attempt.ID ||
		migrated.CreateBinding.CreateOperationID != create.Operation.ID ||
		!migrated.CreateBinding.RequestFingerprint.Equal(create.Operation.Fingerprint) {
		t.Fatalf("migrated active v6 binding/proof = %#v/%#v", migrated.CreateBinding, migrated.FailedCreateRollbackProof)
	}

	cause, err := rollback.NewCause(operation.ReasonInternal, "recover migrated create rollback")
	if err != nil {
		t.Fatalf("rollback.NewCause() setup error = %v", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		current, getErr := tx.GetOperation(create.Operation.ID)
		if getErr != nil {
			return getErr
		}
		current.Operation.Stage = operation.StageRollback
		current.RollbackCause = &cause
		_, putErr := tx.PutOperation(current, current.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("checkpoint migrated create rollback: %v", err)
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		pairRecord, getErr := tx.GetContainerAttempt(pair.Container.ID)
		if getErr != nil {
			return getErr
		}
		if conditionErr := pairRecord.ContainerAttempt.UpsertCondition(domain.Condition{
			Type: domain.ConditionFailure, Reason: string(operation.ReasonInternal), Message: cause.Message,
		}); conditionErr != nil {
			return conditionErr
		}
		if transitionErr := pairRecord.ContainerAttempt.Transition(domain.AttemptStopped, domain.NotApplicableOutcome()); transitionErr != nil {
			return transitionErr
		}
		pairRecord, putErr := tx.PutContainerAttempt(pairRecord, pairRecord.Revision)
		if putErr != nil {
			return putErr
		}
		operationRecord, getErr := tx.GetOperation(create.Operation.ID)
		if getErr != nil {
			return getErr
		}
		operationRecord.Operation.State = operation.StateFailed
		operationRecord.Operation.Stage = operation.StageComplete
		operationRecord.Operation.Result = operation.ResultFailed
		operationRecord.Operation.Reason = operation.ReasonInternal
		operationRecord.Operation.Response = []byte(`{"failed":true}`)
		operationRecord, putErr = tx.PutOperation(operationRecord, operationRecord.Revision)
		if putErr != nil {
			return putErr
		}
		proof, proofErr := NewFailedCreateRollbackProof(pairRecord, operationRecord)
		if proofErr != nil {
			return proofErr
		}
		pairRecord.FailedCreateRollbackProof = &proof
		_, putErr = tx.PutContainerAttempt(pairRecord, pairRecord.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("complete migrated create rollback: %v", err)
	}
	err = store.View(context.Background(), func(reader Reader) error {
		_, getErr := reader.GetCompleteContainerCreateRollback(pair.Container.ID)
		return getErr
	})
	if err != nil {
		t.Fatalf("GetCompleteContainerCreateRollback(migrated active v6) error = %v", err)
	}
}

// TestFileStoreRejectsUnsafeV6ActiveContainerCreateRecovery verifies migration
// fails closed when the active operation cannot uniquely and exactly prove the
// Creating pair's original durable create intent.
func TestFileStoreRejectsUnsafeV6ActiveContainerCreateRecovery(t *testing.T) {
	tests := map[string]func(*filePayload){
		"fingerprint mismatch": func(payload *filePayload) {
			payload.Operations[0].Operation.Fingerprint.SHA256 = strings.Repeat("b", 64)
		},
		"not a create": func(payload *filePayload) {
			payload.Operations[0].Operation.Type = operation.TypeState
		},
		"before persist intent": func(payload *filePayload) {
			payload.Operations[0].Operation.State = operation.StatePending
			payload.Operations[0].Operation.Stage = operation.StageValidate
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload, _, _ := legacyActiveContainerCreatePayload(t, strings.ReplaceAll(name, " ", "-"))
			mutate(&payload)
			writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV6)
			if store, openErr := NewFileStore(path); openErr == nil {
				_ = store.Close()
				t.Fatal("NewFileStore(unsafe active v6 recovery) error = nil")
			} else if !errors.Is(openErr, ErrInvalidRecord) {
				t.Fatalf("NewFileStore(unsafe active v6 recovery) error = %v, want ErrInvalidRecord", openErr)
			}
		})
	}
}

// TestFileStoreRejectsV6RollbackProofVocabulary verifies an old schema cannot
// carry a proof member whose bytes are deliberately excluded from its checksum.
func TestFileStoreRejectsV6RollbackProofVocabulary(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	legacy := NewMemoryStore()
	seedFailedCreateRollbackProof(t, legacy, "v6-smuggled-proof")
	payload := filePayloadFromMemory(legacy.data)
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal(v6 proof payload) error = %v", err)
	}
	envelope := struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}{
		SchemaVersion: fileSchemaVersionV6,
		Payload:       payloadBytes,
		PayloadSHA256: digestFilePayloadForSchemaForTest(t, payload, fileSchemaVersionV6),
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("json.Marshal(v6 proof envelope) error = %v", err)
	}
	if err := os.WriteFile(path, encoded, filePermission); err != nil {
		t.Fatalf("WriteFile(v6 proof envelope) error = %v", err)
	}
	if store, openErr := NewFileStore(path); openErr == nil {
		_ = store.Close()
		t.Fatal("NewFileStore(v6 proof vocabulary) error = nil")
	} else if !errors.Is(openErr, ErrInvalidRecord) {
		t.Fatalf("NewFileStore(v6 proof vocabulary) error = %v, want ErrInvalidRecord", openErr)
	}
}
