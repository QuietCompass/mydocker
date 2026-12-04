package state

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/outputquota"
)

// TestOutputQuotaLegacyMigrationAndVocabulary exercises real v1-v12 file
// reopen, retaining original binding/fingerprint/replay and forbidding new
// quota vocabulary even when historical checksum projection ignores it.
func TestOutputQuotaLegacyMigrationAndVocabulary(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV12; schema++ {
		t.Run(fmt.Sprintf("v%d", schema), func(t *testing.T) {
			payload, pair, create := legacyActiveContainerCreatePayload(t, "quota")
			if schema == fileSchemaVersionV1 {
				payload.FirstEventSequence = 0
			}
			response := marshalSecurityWireForTest(t, map[string]any{"container_attempt": pair})
			payload.Operations[0].Operation.Response = response
			path := filepath.Join(secureStateTestDir(t), "state.json")
			base := writeSchemaEnvelopeForTest(t, path, payload, schema)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			err = store.View(context.Background(), func(reader Reader) error {
				got, err := reader.GetContainerAttempt(pair.Container.ID)
				if err != nil {
					return err
				}
				if got.ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes != nil || got.CreateBinding == nil || *got.CreateBinding != *payload.ContainerAttempts[0].CreateBinding {
					t.Fatal("migration changed immutable intent")
				}
				op, err := reader.GetOperation(create.Operation.ID)
				if err == nil && (op.Operation.Fingerprint != create.Operation.Fingerprint || !bytes.Equal(op.Operation.Response, response)) {
					t.Fatal("migration rewrote original replay")
				}
				return err
			})
			closeFileStoreForTest(t, store)
			if err != nil {
				t.Fatal(err)
			}
			for _, slot := range []string{"sandbox", "container", "sandbox_replay", "container_replay"} {
				for _, raw := range []string{"null", "131072"} {
					bad := quotaInjectWire(t, base, slot, json.RawMessage(raw))
					if err := os.WriteFile(path, bad, filePermission); err != nil {
						t.Fatal(err)
					}
					assertFileStoreOpenError(t, path, ErrInvalidRecord)
					after, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(after, bad) {
						t.Fatal("rejected file was changed")
					}
				}
			}
		})
	}
}

// quotaInjectWire adds exact nested quota vocabulary and re-signs parseable
// values with the enclosing legacy checksum, without normalizing null away.
func quotaInjectWire(t *testing.T, encoded []byte, slot string, value json.RawMessage) []byte {
	t.Helper()
	root := securityWireObjectForTest(t, encoded)
	payload := securityWireObjectForTest(t, root["payload"])
	collection := "container_attempts"
	path := []string{"container_attempt", "container", "spec", "limits"}
	if slot == "sandbox" || slot == "sandbox_replay" {
		collection = "sandboxes"
		path = []string{"sandbox", "spec", "resources", "limits"}
	}
	var records []json.RawMessage
	if err := json.Unmarshal(payload[collection], &records); err != nil {
		t.Fatal(err)
	}
	var edit func(json.RawMessage, []string) json.RawMessage
	edit = func(raw json.RawMessage, keys []string) json.RawMessage {
		object := securityWireObjectForTest(t, raw)
		if len(keys) == 0 {
			object["output_spool_limit_bytes"] = value
		} else {
			object[keys[0]] = edit(object[keys[0]], keys[1:])
		}
		return marshalSecurityWireForTest(t, object)
	}
	changed := edit(records[0], path)
	if slot == "sandbox_replay" || slot == "container_replay" {
		object := securityWireObjectForTest(t, changed)
		var ops []map[string]json.RawMessage
		_ = json.Unmarshal(payload["operations"], &ops)
		op := securityWireObjectForTest(t, ops[0]["operation"])
		op["response"] = marshalSecurityWireForTest(t, map[string]json.RawMessage{path[0]: object[path[0]]})
		ops[0]["operation"] = marshalSecurityWireForTest(t, op)
		payload["operations"] = marshalSecurityWireForTest(t, ops)
	} else {
		records[0] = changed
		payload[collection] = marshalSecurityWireForTest(t, records)
	}
	root["payload"] = marshalSecurityWireForTest(t, payload)
	var decoded filePayload
	if json.Unmarshal(root["payload"], &decoded) == nil {
		var version uint32
		_ = json.Unmarshal(root["schema_version"], &version)
		digest, err := filePayloadDigestForSchema(decoded, version)
		if err != nil {
			t.Fatal(err)
		}
		root["payload_sha256"] = marshalSecurityWireForTest(t, digest)
	}
	return marshalSecurityWireForTest(t, root)
}

// TestOutputQuotaV13Reopen retains copied limits and rejects malformed replay
// quota while accepting an unrelated label with the same spelling.
func TestOutputQuotaV13Reopen(t *testing.T) {
	payload, pair, create := legacyActiveContainerCreatePayload(t, "quota13")
	n := outputquota.MinSpoolBytes
	payload.Sandboxes[0].Sandbox.Spec.Resources.Limits.OutputSpoolLimitBytes = &n
	payload.ContainerAttempts[0].ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes = &n
	binding, err := NewContainerCreateBinding(payload.ContainerAttempts[0].ContainerAttempt, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	payload.ContainerAttempts[0].CreateBinding = &binding
	path := filepath.Join(secureStateTestDir(t), "state.json")
	writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV13)
	for i := 0; i < 2; i++ {
		store, err := NewFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		err = store.View(context.Background(), func(reader Reader) error {
			got, err := reader.GetContainerAttempt(pair.Container.ID)
			if err == nil && (got.ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes == nil || *got.ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes != n) {
				t.Fatal("quota lost after reopen")
			}
			return err
		})
		closeFileStoreForTest(t, store)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"null", "0", "131071", "1073741825", "9223372036854775808", "1.5"} {
		response := json.RawMessage(`{"container_attempt":{"container":{"spec":{"limits":{"output_spool_limit_bytes":` + raw + `}}}}}`)
		if validateReplayOutputQuota(response) == nil {
			t.Fatalf("accepted replay %s", raw)
		}
	}
	if validateReplayOutputQuota(json.RawMessage(`{"container_attempt":{"container":{"spec":{"limits":{"OUTPUT_SPOOL_LIMIT_BYTES":131072}}}}}`)) == nil {
		t.Fatal("opaque replay accepted quota case alias")
	}
	if err := validateReplayOutputQuota(json.RawMessage(`{"sandbox":{"spec":{"labels":{"output_spool_limit_bytes":"null"}}}}`)); err != nil {
		t.Fatal(err)
	}
}
