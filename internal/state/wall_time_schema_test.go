package state

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/walltime"
)

// TestWallTimeLegacyMigrationAndVocabulary exercises real v1-v13 file
// reopen, retaining original binding/fingerprint/replay and forbidding new
// wall-time vocabulary even when historical checksum projection ignores it.
func TestWallTimeLegacyMigrationAndVocabulary(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV13; schema++ {
		t.Run(fmt.Sprintf("v%d", schema), func(t *testing.T) {
			payload, pair, create := legacyActiveContainerCreatePayload(t, "wall-time")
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
				if got.ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds != nil || got.CreateBinding == nil || *got.CreateBinding != *payload.ContainerAttempts[0].CreateBinding {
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
				for _, raw := range []string{"null", "1000"} {
					bad := wallTimeInjectWire(t, base, slot, json.RawMessage(raw))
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

// wallTimeInjectWire adds exact nested wall-time vocabulary and re-signs parseable
// values with the enclosing legacy checksum, without normalizing null away.
func wallTimeInjectWire(t *testing.T, encoded []byte, slot string, value json.RawMessage) []byte {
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
			object["wall_time_limit_ms"] = value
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

// TestWallTimeV14Reopen retains copied limits and rejects malformed replay
// wall-time while accepting an unrelated label with the same spelling.
func TestWallTimeV14Reopen(t *testing.T) {
	payload, pair, create := legacyActiveContainerCreatePayload(t, "wall-time14")
	n := walltime.MinLimitMilliseconds
	pair.Container.Spec.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	payload.ContainerAttempts[0].ContainerAttempt = pair
	create.Operation.Fingerprint, _ = failedCreateRequestFingerprint(pair)
	payload.Operations[0].Operation.Fingerprint = create.Operation.Fingerprint
	payload.Sandboxes[0].Sandbox.Spec.Resources.Limits.WallTimeLimitMilliseconds = &n
	payload.ContainerAttempts[0].ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds = &n
	binding, err := NewContainerCreateBinding(payload.ContainerAttempts[0].ContainerAttempt, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	payload.ContainerAttempts[0].CreateBinding = &binding
	path := filepath.Join(secureStateTestDir(t), "state.json")
	writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV14)
	for i := 0; i < 2; i++ {
		store, err := NewFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		err = store.View(context.Background(), func(reader Reader) error {
			got, err := reader.GetContainerAttempt(pair.Container.ID)
			if err == nil && (got.ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds == nil || *got.ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds != n) {
				t.Fatal("wall-time lost after reopen")
			}
			return err
		})
		closeFileStoreForTest(t, store)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"null", "0", "999", "604800001", "9223372036854775808", "1.5"} {
		response := json.RawMessage(`{"container_attempt":{"container":{"spec":{"limits":{"wall_time_limit_ms":` + raw + `}}}}}`)
		if validateReplayWallTime(response) == nil {
			t.Fatalf("accepted replay %s", raw)
		}
	}
	if validateReplayWallTime(json.RawMessage(`{"container_attempt":{"container":{"spec":{"limits":{"WALL_TIME_LIMIT_MS":1000}}}}}`)) == nil {
		t.Fatal("opaque replay accepted wall-time case alias")
	}
	if err := validateReplayWallTime(json.RawMessage(`{"sandbox":{"spec":{"labels":{"wall_time_limit_ms":"null"}}}}`)); err != nil {
		t.Fatal(err)
	}
}

// TestWallTimeReplayRequiresRestrictedProcess prevents retained responses from
// bypassing the final-process requirement after a live Container was removed.
func TestWallTimeReplayRequiresRestrictedProcess(t *testing.T) {
	for _, security := range []string{``, `,"security":null`, `,"security":{"profile":"restricted-v1","uid":0,"gid":1}`, `,"security":{"profile":"future","uid":1,"gid":1}`} {
		raw := json.RawMessage(`{"container_attempt":{"container":{"spec":{"limits":{"wall_time_limit_ms":1000},"process":{"argv":["/bin/true"]` + security + `}}}}}`)
		if err := validateReplayWallTime(raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, raw := range []string{
		`{"container_attempt":{"container":{"spec":{"limits":{"wall_time_limit_ms":1000},"process":{"security":{"profile":"restricted-v1","uid":1,"gid":1}}}}}}`,
		`{"sandbox":{"spec":{"resources":{"limits":{"wall_time_limit_ms":1000}}}}}`,
	} {
		if err := validateReplayWallTime(json.RawMessage(raw)); err != nil {
			t.Fatal(err)
		}
	}
}
