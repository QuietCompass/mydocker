package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
)

// TestFileStoreMigratesV1ThroughV8WithoutImplicitSecurity exercises real
// historical create recovery while pinning process intent, operation replay,
// fingerprint, and the independently reconstructed original create binding while migrating to the current envelope.
func TestFileStoreMigratesV1ThroughV8WithoutImplicitSecurity(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV8; schema++ {
		t.Run(fmt.Sprintf("v%d", schema), func(t *testing.T) {
			payload, pair, create := legacyActiveContainerCreatePayload(t, fmt.Sprintf("security-v%d", schema))
			if schema == fileSchemaVersionV1 {
				payload.FirstEventSequence = 0
			}
			response, err := json.Marshal(struct {
				ContainerAttempt domain.ContainerAttempt `json:"container_attempt"`
			}{pair})
			if err != nil {
				t.Fatal(err)
			}
			payload.Operations[0].Operation.Response = response
			originalBinding := *payload.ContainerAttempts[0].CreateBinding
			path := filepath.Join(secureStateTestDir(t), "state.json")
			writeSchemaEnvelopeForTest(t, path, payload, schema)
			for reopen := 0; reopen < 2; reopen++ {
				store, err := NewFileStore(path)
				if err != nil {
					t.Fatalf("reopen %d: %v", reopen, err)
				}
				err = store.View(context.Background(), func(reader Reader) error {
					record, err := reader.GetContainerAttempt(pair.Container.ID)
					if err != nil {
						return err
					}
					if record.ContainerAttempt.Container.Spec.Process.Security != nil || record.CreateBinding == nil ||
						*record.CreateBinding != originalBinding || !reflect.DeepEqual(record.ContainerAttempt.Container.Spec.Process, pair.Container.Spec.Process) {
						t.Fatalf("migration changed original process or binding: %#v", record)
					}
					operation, err := reader.GetOperation(create.Operation.ID)
					if err == nil && (operation.Operation.Fingerprint != create.Operation.Fingerprint || !bytes.Equal(operation.Operation.Response, response)) {
						t.Fatal("migration changed fingerprint or opaque replay bytes")
					}
					return err
				})
				closeFileStoreForTest(t, store)
				if err != nil {
					t.Fatal(err)
				}
			}
			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			envelope, err := decodeFileEnvelope(encoded)
			if err != nil || envelope.SchemaVersion != currentFileSchemaVersion {
				t.Fatalf("migrated envelope version = %d, error %v", envelope.SchemaVersion, err)
			}
		})
	}
}

// TestHistoricalSchemasRejectSecurityVocabularyWithValidChecksum ensures
// both typed records and opaque replay results reject explicit null or policy
// objects before migration, even when checksum verification itself succeeds.
func TestHistoricalSchemasRejectSecurityVocabularyWithValidChecksum(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV8; schema++ {
		for _, slot := range []string{"record", "replay"} {
			for name, security := range map[string]json.RawMessage{
				"null":   json.RawMessage(`null`),
				"policy": json.RawMessage(`{"profile":"restricted-v1","uid":65532,"gid":65532}`),
			} {
				t.Run(fmt.Sprintf("v%d/%s/%s", schema, slot, name), func(t *testing.T) {
					path := filepath.Join(secureStateTestDir(t), "state.json")
					payload, _, _ := legacyActiveContainerCreatePayload(t, "security-wire")
					if schema == fileSchemaVersionV1 {
						payload.FirstEventSequence = 0
					}
					base := writeSchemaEnvelopeForTest(t, path, payload, schema)
					encoded := injectSecurityWireForTest(t, base, slot, security)
					if _, err := decodeFileEnvelope(encoded); err != nil {
						t.Fatalf("negative fixture must pass checksum first: %v", err)
					}
					if err := os.WriteFile(path, encoded, filePermission); err != nil {
						t.Fatal(err)
					}
					assertFileStoreOpenError(t, path, ErrInvalidRecord)
					after, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(after, encoded) {
						t.Fatalf("rejected snapshot was rewritten: %v", err)
					}
				})
			}
		}
	}
}

// injectSecurityWireForTest edits raw nested JSON rather than Go pointers so
// null cannot disappear; checksums still use the enclosing historical contract.
func injectSecurityWireForTest(t *testing.T, encoded []byte, slot string, security json.RawMessage) []byte {
	t.Helper()
	var envelope struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(envelope.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	var records []map[string]json.RawMessage
	if err := json.Unmarshal(payload["container_attempts"], &records); err != nil {
		t.Fatal(err)
	}
	pair := securityWireObjectForTest(t, records[0]["container_attempt"])
	container := securityWireObjectForTest(t, pair["container"])
	spec := securityWireObjectForTest(t, container["spec"])
	process := securityWireObjectForTest(t, spec["process"])
	process["security"] = security
	spec["process"] = marshalSecurityWireForTest(t, process)
	container["spec"] = marshalSecurityWireForTest(t, spec)
	pair["container"] = marshalSecurityWireForTest(t, container)
	if slot == "record" {
		records[0]["container_attempt"] = marshalSecurityWireForTest(t, pair)
		payload["container_attempts"] = marshalSecurityWireForTest(t, records)
	} else {
		var operations []map[string]json.RawMessage
		if err := json.Unmarshal(payload["operations"], &operations); err != nil {
			t.Fatal(err)
		}
		operation := securityWireObjectForTest(t, operations[0]["operation"])
		operation["response"] = marshalSecurityWireForTest(t, map[string]json.RawMessage{"container_attempt": marshalSecurityWireForTest(t, pair)})
		operations[0]["operation"] = marshalSecurityWireForTest(t, operation)
		payload["operations"] = marshalSecurityWireForTest(t, operations)
	}
	envelope.Payload = marshalSecurityWireForTest(t, payload)
	var decoded filePayload
	if err := json.Unmarshal(envelope.Payload, &decoded); err != nil {
		t.Fatal(err)
	}
	digest, err := filePayloadDigestForSchema(decoded, envelope.SchemaVersion)
	if err != nil {
		t.Fatal(err)
	}
	if slot == "record" && digest != envelope.PayloadSHA256 {
		t.Fatal("pre-v9 checksum projection unexpectedly included security")
	}
	envelope.PayloadSHA256 = digest
	return marshalSecurityWireForTest(t, envelope)
}

// securityWireObjectForTest requires the raw object shape used by the targeted
// historical fixture without broad recursive key matching.
func securityWireObjectForTest(t *testing.T, raw json.RawMessage) map[string]json.RawMessage {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		t.Fatalf("decode security fixture object: %v", err)
	}
	return object
}

// marshalSecurityWireForTest preserves explicit null members in raw schema
// fixtures and fails immediately if the fixture cannot be encoded.
func marshalSecurityWireForTest(t *testing.T, value any) json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// TestRestrictedSecurityRoundTripAndRollbackBinding verifies v9 can reopen
// an exact restricted failed-create proof, rejects policy transplantation, and
// retains the original proof's metadata-deletion authority after restart.
func TestRestrictedSecurityRoundTripAndRollbackBinding(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := seedFailedCreateRollbackProof(t, store, "restricted", domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65531})
	closeFileStoreForTest(t, store)
	store, err = NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileStoreForTest(t, store)
	var retained ContainerAttemptRecord
	if err := store.View(context.Background(), func(reader Reader) error {
		var err error
		retained, err = reader.GetContainerAttempt(original.ContainerAttempt.Container.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(retained.ContainerAttempt, original.ContainerAttempt) ||
		!reflect.DeepEqual(retained.CreateBinding, original.CreateBinding) ||
		!reflect.DeepEqual(retained.FailedCreateRollbackProof, original.FailedCreateRollbackProof) {
		t.Fatal("reopen changed security intent or proof")
	}
	for name, mutate := range map[string]func(*domain.ProcessSpec){
		"uid":     func(process *domain.ProcessSpec) { process.Security.UID++ },
		"gid":     func(process *domain.ProcessSpec) { process.Security.GID++ },
		"profile": func(process *domain.ProcessSpec) { process.Security.Profile = "restricted-v2" },
		"nil":     func(process *domain.ProcessSpec) { process.Security = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := retained.Clone()
			mutate(&changed.ContainerAttempt.Container.Spec.Process)
			fingerprint, err := failedCreateRequestFingerprint(changed.ContainerAttempt)
			if err != nil || fingerprint == retained.CreateBinding.RequestFingerprint {
				t.Fatalf("changed request fingerprint = %#v, %v", fingerprint, err)
			}
			digest, err := failedCreateSpecIdentitySHA256(changed.ContainerAttempt)
			if err != nil || digest == retained.CreateBinding.SpecIdentitySHA256 {
				t.Fatalf("changed spec identity = %q, %v", digest, err)
			}
			if err := validateFailedCreateRollbackProofForRecord(changed, *retained.FailedCreateRollbackProof); err == nil {
				t.Fatal("old rollback proof authorized changed execution policy")
			}
			if err := store.Update(context.Background(), func(tx Tx) error {
				_, err := tx.PutContainerAttempt(changed, retained.Revision)
				return err
			}); err == nil {
				t.Fatal("Store accepted changed immutable security")
			}
		})
	}
	if err := store.Update(context.Background(), func(tx Tx) error {
		return deleteContainerAttemptAndClearCurrent(tx, retained)
	}); err != nil {
		t.Fatalf("exact restricted proof cannot clean metadata: %v", err)
	}
}

// TestV8MigrationPreservesLegacyRollbackProof proves a schema upgrade does
// not harden an old nil workload or revoke an already validated cleanup proof.
func TestV8MigrationPreservesLegacyRollbackProof(t *testing.T) {
	legacy := NewMemoryStore()
	original, operation := seedFailedCreateRollbackProof(t, legacy, "legacy-security")
	path := filepath.Join(secureStateTestDir(t), "state.json")
	writeSchemaEnvelopeForTest(t, path, filePayloadFromMemory(legacy.data), fileSchemaVersionV8)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileStoreForTest(t, store)
	if err := store.Update(context.Background(), func(tx Tx) error {
		record, err := tx.GetContainerAttempt(original.ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		retainedOperation, err := tx.GetOperation(operation.Operation.ID)
		if err != nil {
			return err
		}
		if record.ContainerAttempt.Container.Spec.Process.Security != nil ||
			!reflect.DeepEqual(record.CreateBinding, original.CreateBinding) ||
			!reflect.DeepEqual(record.FailedCreateRollbackProof, original.FailedCreateRollbackProof) ||
			!bytes.Equal(retainedOperation.Operation.Response, operation.Operation.Response) {
			t.Fatal("migration changed legacy security, proof, or terminal replay")
		}
		return deleteContainerAttemptAndClearCurrent(tx, record)
	}); err != nil {
		t.Fatalf("legacy proof recovery/cleanup: %v", err)
	}
}

// TestLegacySecurityMigrationVerifiesChecksumFirst proves migration never
// rewrites an otherwise valid old snapshot whose authenticated bytes changed.
func TestLegacySecurityMigrationVerifiesChecksumFirst(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	payload, _, _ := legacyActiveContainerCreatePayload(t, "checksum-security")
	encoded := writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV8)
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["payload_sha256"] = json.RawMessage(`"0000000000000000000000000000000000000000000000000000000000000000"`)
	encoded = marshalSecurityWireForTest(t, envelope)
	if err := os.WriteFile(path, encoded, filePermission); err != nil {
		t.Fatal(err)
	}
	assertFileStoreOpenError(t, path, ErrInvalidRecord)
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(encoded, after) {
		t.Fatalf("bad-checksum snapshot was rewritten: %v", err)
	}
}

// TestReplaySecurityCannotBypassRecordValidation rejects invalid security in
// opaque results at the common MemoryStore/FileStore record validation boundary.
func TestReplaySecurityCannotBypassRecordValidation(t *testing.T) {
	for name, security := range map[string]string{
		"null":     `null`,
		"valid":    `{"profile":"restricted-v1","uid":1,"gid":1}`,
		"root":     `{"profile":"restricted-v1","uid":0,"gid":1}`,
		"unknown":  `{"profile":"restricted-v2","uid":1,"gid":1}`,
		"override": `{"profile":"restricted-v1","uid":1,"gid":1,"groups":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			record := NewOperationRecord(testOperation("op-replay-security", "sandbox-replay-security"))
			record.Operation.Response = json.RawMessage(`{"container_attempt":{"container":{"spec":{"process":{"security":` + security + `}}}}}`)
			store := NewMemoryStore()
			err := store.Update(context.Background(), func(tx Tx) error {
				_, err := tx.PutOperation(record, 0)
				return err
			})
			valid := name == "null" || name == "valid"
			if (err == nil) != valid || (!valid && !errors.Is(err, ErrInvalidRecord)) {
				t.Fatalf("replay security validation = %v, want valid %t", err, valid)
			}
		})
	}
}

// TestSecurityVocabularyDetectionIgnoresOpaqueUserValues ensures an argv,
// environment value, or unrelated response key named security is not policy.
func TestSecurityVocabularyDetectionIgnoresOpaqueUserValues(t *testing.T) {
	fields := map[string]json.RawMessage{
		"container_attempts": json.RawMessage(`[{"container_attempt":{"container":{"spec":{"process":{"argv":["/bin/security"],"environment":[{"name":"security","value":"restricted-v1"}]}}}}}]`),
		"operations":         json.RawMessage(`[{"operation":{"response":{"security":null}}}]`),
	}
	if payloadWireUsesExecutionSecurity(fields) {
		t.Fatal("vocabulary detector treated opaque user data as ProcessSpec security")
	}
}

// TestLegacySecurityMigrationPreservesOpaqueReplayShapes pins the preexisting
// arbitrary-JSON response contract, including primitive and unrelated nested values.
func TestLegacySecurityMigrationPreservesOpaqueReplayShapes(t *testing.T) {
	for index, response := range []string{
		`null`, `true`, `23`, `"legacy"`, `[]`, `{"container_attempt":"opaque marker"}`,
		`{"container_attempt":{"container":{"spec":{"process":["security"]}}}}`,
	} {
		t.Run(fmt.Sprint(index), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload, _, create := legacyActiveContainerCreatePayload(t, "opaque-security")
			payload.Operations[0].Operation.Response = json.RawMessage(response)
			writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV8)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatalf("legacy opaque response %s: %v", response, err)
			}
			defer closeFileStoreForTest(t, store)
			if err := store.View(context.Background(), func(reader Reader) error {
				record, err := reader.GetOperation(create.Operation.ID)
				if err == nil && !bytes.Equal(record.Operation.Response, []byte(response)) {
					t.Fatal("legacy opaque response changed during migration")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
