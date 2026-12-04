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
	"strings"
	"testing"

	"mydocker/internal/domain"
)

// TestRootfsViewMigrationPreservesV1ThroughV9Intent verifies every historical envelope reopens without changing nil view, create identity, fingerprint, or opaque response bytes.
func TestRootfsViewMigrationPreservesV1ThroughV9Intent(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV9; schema++ {
		t.Run(fmt.Sprintf("v%d", schema), func(t *testing.T) {
			payload, pair, create := legacyActiveContainerCreatePayload(t, fmt.Sprintf("view-v%d", schema))
			if schema == 1 {
				payload.FirstEventSequence = 0
			}
			original := *payload.ContainerAttempts[0].CreateBinding
			response := marshalSecurityWireForTest(t, map[string]any{"container_attempt": pair})
			payload.Operations[0].Operation.Response = response
			path := filepath.Join(secureStateTestDir(t), "state.json")
			writeSchemaEnvelopeForTest(t, path, payload, schema)
			for reopen := 0; reopen < 2; reopen++ {
				store, err := NewFileStore(path)
				if err != nil {
					t.Fatal(err)
				}
				err = store.View(context.Background(), func(reader Reader) error {
					record, err := reader.GetContainerAttempt(pair.Container.ID)
					if err != nil {
						return err
					}
					if record.ContainerAttempt.Container.Spec.RootfsView != nil || record.CreateBinding == nil || *record.CreateBinding != original {
						t.Fatal("migration changed view or original binding")
					}
					operation, err := reader.GetOperation(create.Operation.ID)
					if err == nil && (operation.Operation.Fingerprint != create.Operation.Fingerprint || !bytes.Equal(operation.Operation.Response, response)) {
						t.Fatal("migration changed replay/fingerprint")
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
				t.Fatalf("migrated schema=%d %v", envelope.SchemaVersion, err)
			}
		})
	}
}

// injectRootfsViewWireForTest preserves raw null and recalculates only the old checksum projection, proving rejection is vocabulary-based instead of accidental checksum failure.
func injectRootfsViewWireForTest(t *testing.T, encoded []byte, slot string, view json.RawMessage) []byte {
	t.Helper()
	var envelope struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	payload := securityWireObjectForTest(t, envelope.Payload)
	var records []map[string]json.RawMessage
	if err := json.Unmarshal(payload["container_attempts"], &records); err != nil {
		t.Fatal(err)
	}
	pair := securityWireObjectForTest(t, records[0]["container_attempt"])
	container := securityWireObjectForTest(t, pair["container"])
	spec := securityWireObjectForTest(t, container["spec"])
	spec["rootfs_view"] = view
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
		t.Fatal("legacy checksum acquired rootfs_view")
	}
	envelope.PayloadSHA256 = digest
	return marshalSecurityWireForTest(t, envelope)
}

// TestHistoricalSchemasRejectExplicitRootfsViewVocabulary checks every v1-v9 record and replay slot, including null, before any migration rewrite.
func TestHistoricalSchemasRejectExplicitRootfsViewVocabulary(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV9; schema++ {
		for _, slot := range []string{"record", "replay"} {
			for name, view := range map[string]json.RawMessage{"null": json.RawMessage(`null`), "profile": json.RawMessage(`{"profile":"private-devpts-v1"}`)} {
				t.Run(fmt.Sprintf("v%d/%s/%s", schema, slot, name), func(t *testing.T) {
					payload, _, _ := legacyActiveContainerCreatePayload(t, "view-wire")
					if schema == 1 {
						payload.FirstEventSequence = 0
					}
					path := filepath.Join(secureStateTestDir(t), "state.json")
					base := writeSchemaEnvelopeForTest(t, path, payload, schema)
					encoded := injectRootfsViewWireForTest(t, base, slot, view)
					if _, err := decodeFileEnvelope(encoded); err != nil {
						t.Fatalf("fixture checksum invalid: %v", err)
					}
					if err := os.WriteFile(path, encoded, filePermission); err != nil {
						t.Fatal(err)
					}
					assertFileStoreOpenError(t, path, ErrInvalidRecord)
					after, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(encoded, after) {
						t.Fatalf("rejected file changed: %v", err)
					}
				})
			}
		}
	}
}

// TestRootfsViewCurrentReplayRequiresImageAndSecurity validates the exact opaque response slot without letting replay bypass current view prerequisites.
func TestRootfsViewCurrentReplayRequiresImageAndSecurity(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for name, fixture := range map[string]struct {
		view, security, image, rootfs string
		valid                         bool
	}{
		"null": {"null", "null", "", "", true}, "valid": {`{"profile":"private-devpts-v1"}`, `{"profile":"restricted-v1","uid":1,"gid":2}`, digest, "", true},
		"legacy security": {`{"profile":"private-devpts-v1"}`, "null", digest, "", false}, "prepared": {`{"profile":"private-devpts-v1"}`, `{"profile":"restricted-v1","uid":1,"gid":2}`, "", "prepared", false},
		"unknown view": {`{"profile":"private-devpts-v2"}`, `{"profile":"restricted-v1","uid":1,"gid":2}`, digest, "", false}, "mount option": {`{"profile":"private-devpts-v1","options":[]}`, `{"profile":"restricted-v1","uid":1,"gid":2}`, digest, "", false},
		"root uid": {`{"profile":"private-devpts-v1"}`, `{"profile":"restricted-v1","uid":0,"gid":2}`, digest, "", false}, "unknown security": {`{"profile":"private-devpts-v1"}`, `{"profile":"restricted-v2","uid":1,"gid":2}`, digest, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			record := NewOperationRecord(testOperation("op-view-replay", "sandbox-view-replay"))
			record.Operation.Response = json.RawMessage(fmt.Sprintf(`{"container_attempt":{"container":{"spec":{"rootfs_view":%s,"image_digest":%q,"rootfs":%q,"process":{"security":%s}}}}}`, fixture.view, fixture.image, fixture.rootfs, fixture.security))
			store := NewMemoryStore()
			err := store.Update(context.Background(), func(tx Tx) error { _, err := tx.PutOperation(record, 0); return err })
			if (err == nil) != fixture.valid || (!fixture.valid && !errors.Is(err, ErrInvalidRecord)) {
				t.Fatalf("replay=%v want valid=%t", err, fixture.valid)
			}
		})
	}
}

// TestRootfsViewVocabularyIgnoresUnrelatedOpaqueValues preserves pre-v10 response primitives, arrays and user objects outside the precise ContainerSpec slot.
func TestRootfsViewVocabularyIgnoresUnrelatedOpaqueValues(t *testing.T) {
	for index, response := range []string{`null`, `false`, `42`, `"rootfs_view"`, `[]`, `{"rootfs_view":null}`, `{"container_attempt":{"container":{"spec":["rootfs_view"]}}}`, `{"container_attempt":{"container":{"spec":{"process":{"rootfs_view":null}}}}}`} {
		t.Run(fmt.Sprint(index), func(t *testing.T) {
			payload, _, create := legacyActiveContainerCreatePayload(t, "opaque-view")
			payload.Operations[0].Operation.Response = json.RawMessage(response)
			path := filepath.Join(secureStateTestDir(t), "state.json")
			writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV9)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFileStoreForTest(t, store)
			if err := store.View(context.Background(), func(reader Reader) error {
				record, err := reader.GetOperation(create.Operation.ID)
				if err == nil && !bytes.Equal(record.Operation.Response, []byte(response)) {
					t.Fatal("opaque replay changed")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestRootfsViewRollbackBindingSurvivesReopen rejects changed or removed view intent against the original exact proof and retains only that proof's cleanup authority.
func TestRootfsViewRollbackBindingSurvivesReopen(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	sandbox := testReadySandbox(t, "sandbox-proof-view")
	pair := testContainerAttempt(t, sandbox, "container-proof-view", "attempt-proof-view")
	pair.Container.Spec.RootFS = ""
	pair.Container.Spec.ImageDigest = testStateDigest('a')
	pair.Container.Spec.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2}
	pair.Container.Spec.RootfsView = &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	original, _ := seedFailedCreateRollbackProofForPair(t, store, "view", sandbox, pair)
	closeFileStoreForTest(t, store)
	store, err = NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileStoreForTest(t, store)
	var retained ContainerAttemptRecord
	if err := store.View(context.Background(), func(reader Reader) error {
		var err error
		retained, err = reader.GetContainerAttempt(pair.Container.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(retained.ContainerAttempt, original.ContainerAttempt) ||
		!reflect.DeepEqual(retained.CreateBinding, original.CreateBinding) ||
		!reflect.DeepEqual(retained.FailedCreateRollbackProof, original.FailedCreateRollbackProof) || retained.Revision != original.Revision {
		t.Fatal("reopen changed view/proof/binding")
	}
	for _, profile := range []string{"", "private-devpts-v2"} {
		changed := retained.Clone()
		if profile == "" {
			changed.ContainerAttempt.Container.Spec.RootfsView = nil
		} else {
			changed.ContainerAttempt.Container.Spec.RootfsView.Profile = profile
		}
		fingerprint, err := failedCreateRequestFingerprint(changed.ContainerAttempt)
		if err != nil || fingerprint == retained.CreateBinding.RequestFingerprint {
			t.Fatalf("view not in fingerprint: %v", err)
		}
		spec, err := failedCreateSpecIdentitySHA256(changed.ContainerAttempt)
		if err != nil || spec == retained.CreateBinding.SpecIdentitySHA256 {
			t.Fatalf("view not in spec digest: %v", err)
		}
		if err := validateFailedCreateRollbackProofForRecord(changed, *retained.FailedCreateRollbackProof); err == nil {
			t.Fatal("proof authorized different view")
		}
		if err := store.Update(context.Background(), func(tx Tx) error { _, err := tx.PutContainerAttempt(changed, retained.Revision); return err }); err == nil {
			t.Fatal("store accepted changed immutable view")
		}
	}
	if err := store.Update(context.Background(), func(tx Tx) error { return deleteContainerAttemptAndClearCurrent(tx, retained) }); err != nil {
		t.Fatalf("exact view proof cleanup failed: %v", err)
	}
}

// TestV9MigrationPreservesRestrictedNilViewRollback proves schema v10 neither adds mounts to old restricted Attempts nor invalidates retained exact cleanup/replay facts.
func TestV9MigrationPreservesRestrictedNilViewRollback(t *testing.T) {
	legacy := NewMemoryStore()
	original, operation := seedFailedCreateRollbackProof(t, legacy, "nil-view", domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2})
	path := filepath.Join(secureStateTestDir(t), "state.json")
	writeSchemaEnvelopeForTest(t, path, filePayloadFromMemory(legacy.data), fileSchemaVersionV9)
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
		saved, err := tx.GetOperation(operation.Operation.ID)
		if err != nil {
			return err
		}
		if record.ContainerAttempt.Container.Spec.RootfsView != nil || !reflect.DeepEqual(record.CreateBinding, original.CreateBinding) || !reflect.DeepEqual(record.FailedCreateRollbackProof, original.FailedCreateRollbackProof) || !bytes.Equal(saved.Operation.Response, operation.Operation.Response) {
			t.Fatal("legacy restricted migration changed view or cleanup authority")
		}
		return deleteContainerAttemptAndClearCurrent(tx, record)
	}); err != nil {
		t.Fatal(err)
	}
}
