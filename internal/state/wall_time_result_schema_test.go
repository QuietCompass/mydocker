package state

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
)

// TestWallTimeResultLegacyFilesPreserveReplayAndRejectVocabulary reads every old schema and rejects newly injected final fields without rewriting the original file.
func TestWallTimeResultLegacyFilesPreserveReplayAndRejectVocabulary(t *testing.T) {
	for version := fileSchemaVersionV1; version <= fileSchemaVersionV14; version++ {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			payload, pair, create := legacyActiveContainerCreatePayload(t, "wall-result")
			if version == fileSchemaVersionV1 {
				payload.FirstEventSequence = 0
			}
			response := marshalSecurityWireForTest(t, map[string]any{"container_attempt": pair})
			payload.Operations[0].Operation.Response = response
			path := filepath.Join(secureStateTestDir(t), "state.json")
			original := writeSchemaEnvelopeForTest(t, path, payload, version)
			for iteration := 0; iteration < 2; iteration++ {
				store, err := NewFileStore(path)
				if err != nil {
					t.Fatal(err)
				}
				err = store.View(context.Background(), func(r Reader) error {
					got, err := r.GetContainerAttempt(pair.Container.ID)
					if err != nil {
						return err
					}
					if got.ContainerAttempt.Attempt.Outcome.WallTime != nil || !reflect.DeepEqual(got.CreateBinding, payload.ContainerAttempts[0].CreateBinding) {
						t.Fatal("old intent or nil result changed")
					}
					op, err := r.GetOperation(create.Operation.ID)
					if err == nil && (op.Operation.Fingerprint != create.Operation.Fingerprint || !bytes.Equal(op.Operation.Response, response)) {
						t.Fatal("old request or opaque replay changed")
					}
					return err
				})
				closeFileStoreForTest(t, store)
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, replay := range []bool{false, true} {
				for _, slot := range []string{"status", "attempt"} {
					for _, key := range []string{"wall_time", "WALL_TIME"} {
						for _, raw := range []string{"null", `{"schema_version":1,"limit_milliseconds":1000,"state":"unknown"}`} {
							bad := injectWallTimeResultForTest(t, original, replay, slot, key, json.RawMessage(raw))
							if err := os.WriteFile(path, bad, filePermission); err != nil {
								t.Fatal(err)
							}
							assertFileStoreOpenError(t, path, ErrInvalidRecord)
							after, err := os.ReadFile(path)
							if err != nil || !bytes.Equal(after, bad) {
								t.Fatal("rejected old file changed")
							}
						}
					}
				}
			}
		})
	}
}

// injectWallTimeResultForTest edits the live or opaque pair's actual outcome slot and signs any parseable envelope using its original schema.
func injectWallTimeResultForTest(t *testing.T, encoded []byte, replay bool, slot, key string, value json.RawMessage) []byte {
	t.Helper()
	root := securityWireObjectForTest(t, encoded)
	payload := securityWireObjectForTest(t, root["payload"])
	collection := "container_attempts"
	if replay {
		collection = "operations"
	}
	var records []map[string]json.RawMessage
	if err := json.Unmarshal(payload[collection], &records); err != nil {
		t.Fatal(err)
	}
	holder := records[0]
	if replay {
		op := securityWireObjectForTest(t, holder["operation"])
		holder = securityWireObjectForTest(t, op["response"])
	}
	pair := securityWireObjectForTest(t, holder["container_attempt"])
	branch := "attempt"
	if slot == "status" {
		branch = "container"
	}
	obj := securityWireObjectForTest(t, pair[branch])
	outcomeParent := obj
	if slot == "status" {
		outcomeParent = securityWireObjectForTest(t, obj["status"])
	}
	outcome := securityWireObjectForTest(t, outcomeParent["outcome"])
	outcome[key] = value
	outcomeParent["outcome"] = marshalSecurityWireForTest(t, outcome)
	if slot == "status" {
		obj["status"] = marshalSecurityWireForTest(t, outcomeParent)
	} else {
		obj = outcomeParent
	}
	pair[branch] = marshalSecurityWireForTest(t, obj)
	holder["container_attempt"] = marshalSecurityWireForTest(t, pair)
	if replay {
		op := securityWireObjectForTest(t, records[0]["operation"])
		op["response"] = marshalSecurityWireForTest(t, holder)
		records[0]["operation"] = marshalSecurityWireForTest(t, op)
	} else {
		records[0] = holder
	}
	payload[collection] = marshalSecurityWireForTest(t, records)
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

// wallTimeFinalPayloadForTest creates an ordinary metadata-only stopped pair with a bound immutable limit and exact retained replay.
func wallTimeFinalPayloadForTest(t *testing.T) (filePayload, domain.ContainerAttempt) {
	t.Helper()
	payload, pair, create := legacyActiveContainerCreatePayload(t, "wall-final")
	n := int64(1000)
	pair.Container.Spec.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	pair.Container.Spec.Limits.WallTimeLimitMilliseconds = &n
	payload.Sandboxes[0].Sandbox.Spec.Resources.Limits.WallTimeLimitMilliseconds = &n
	setPairPhase(&pair, domain.AttemptStopped)
	pair.Attempt.Outcome.WallTime = &domain.WallTimeResult{SchemaVersion: 1, LimitMilliseconds: n, State: domain.WallTimeUnknown}
	pair.Container.Status.Outcome = pair.Attempt.Outcome.Clone()
	if err := pair.Validate(); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := failedCreateRequestFingerprint(pair)
	if err != nil {
		t.Fatal(err)
	}
	payload.Operations[0].Operation.Fingerprint = fingerprint
	payload.Operations[0].HostProfile = HostProfileAbstractM1
	payload.Operations[0].Operation.State = operation.StateSucceeded
	payload.Operations[0].Operation.Stage = operation.StageComplete
	payload.Operations[0].Operation.Result = operation.ResultSucceeded
	payload.TerminalOperationSequences = []terminalOperationSequence{{OperationID: create.Operation.ID, Sequence: 1}}
	payload.LastTerminalOperationSequence = 1
	binding, err := NewContainerCreateBinding(pair, create.Operation.ID, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	payload.ContainerAttempts[0].ContainerAttempt = pair
	payload.ContainerAttempts[0].CreateBinding = &binding
	payload.Operations[0].Operation.Response = marshalSecurityWireForTest(t, map[string]any{"container_attempt": pair})
	return payload, pair
}

// TestWallTimeResultV15ReopenAndTamper preserves real result/replay bytes and rejects mismatched limits, torn projections and invented pending results.
func TestWallTimeResultV15ReopenAndTamper(t *testing.T) {
	payload, pair := wallTimeFinalPayloadForTest(t)
	path := filepath.Join(secureStateTestDir(t), "state.json")
	original := writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV15)
	for iteration := 0; iteration < 2; iteration++ {
		store, err := NewFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		err = store.View(context.Background(), func(r Reader) error {
			got, err := r.GetContainerAttempt(pair.Container.ID)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(got.ContainerAttempt.Attempt.Outcome, pair.Attempt.Outcome) {
				t.Fatal("final result lost")
			}
			got.ContainerAttempt.Attempt.Outcome.WallTime.State = "changed"
			op, err := r.GetOperation(payload.Operations[0].Operation.ID)
			if err == nil && !bytes.Equal(op.Operation.Response, payload.Operations[0].Operation.Response) {
				t.Fatal("replay bytes changed")
			}
			return err
		})
		closeFileStoreForTest(t, store)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, replay := range []bool{false, true} {
		for _, raw := range []string{
			"null", `{"schema_version":1,"limit_milliseconds":1001,"state":"unknown"}`, `{"schema_version":1,"limit_milliseconds":1000,"state":"reached"}`,
			`{"schema_version":1,"limit_milliseconds":1000,"state":"unknown","State":"unknown"}`,
		} {
			bad := injectWallTimeResultForTest(t, original, replay, "attempt", "wall_time", json.RawMessage(raw))
			if err := os.WriteFile(path, bad, filePermission); err != nil {
				t.Fatal(err)
			}
			store, err := NewFileStore(path)
			if err == nil {
				closeFileStoreForTest(t, store)
				t.Fatalf("accepted inconsistent result: %s", raw)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, bad) {
				t.Fatal("rejected current file changed")
			}
		}
	}
	for version := fileSchemaVersionV1; version <= fileSchemaVersionV14; version++ {
		if validateFileSchemaVocabulary(payload, version) == nil {
			t.Fatal("typed migration accepted new result", version)
		}
	}
	projected := filePayloadWithoutWallTimeResult(payload)
	if projected.ContainerAttempts[0].ContainerAttempt.Attempt.Outcome.WallTime != nil || payload.ContainerAttempts[0].ContainerAttempt.Attempt.Outcome.WallTime == nil {
		t.Fatal("old digest projection mutated caller")
	}
	if !bytes.Equal(projected.Operations[0].Operation.Response, payload.Operations[0].Operation.Response) {
		t.Fatal("old projection rewrote opaque bytes")
	}
	pending := pair.Clone()
	pending.Attempt.Outcome = domain.PendingOutcome()
	pending.Attempt.Outcome.WallTime = pair.Attempt.Outcome.WallTime
	pending.Container.Status.Outcome = pending.Attempt.Outcome.Clone()
	if validateReplayWallTimeResult(marshalSecurityWireForTest(t, map[string]any{"container_attempt": pending})) == nil {
		t.Fatal("pending replay has final result")
	}
	if err := validateReplayWallTimeResult(json.RawMessage(`{"labels":{"wall_time":null}}`)); err != nil {
		t.Fatal("unrelated labels are not outcome vocabulary", err)
	}
}

// TestWallTimeEventAndOpaqueAliases distinguishes actual observation vocabulary from user text, including historical aliases without the new final field.
func TestWallTimeEventAndOpaqueAliases(t *testing.T) {
	for _, key := range []string{"Outcome", "outcome"} {
		for _, field := range []string{"wall_time", "WALL_TIME"} {
			raw := json.RawMessage(`{"` + key + `":{"presence":"unknown","oom":"unknown","` + field + `":null}}`)
			payload, _, _ := legacyActiveContainerCreatePayload(t, "event-wall")
			payload.Events = append(payload.Events, operation.Event{Details: raw})
			for version := uint32(1); version <= 14; version++ {
				if validateFileSchemaVocabulary(payload, version) == nil {
					t.Fatal("legacy event acquired new outcome", version, string(raw))
				}
			}
			if validateEventWallTimeResult(raw) == nil {
				t.Fatal("malformed current event result accepted")
			}
		}
	}
	for _, raw := range []json.RawMessage{json.RawMessage(`{"Outcome":{"presence":"unknown","oom":"unknown"}}`), json.RawMessage(`{"outcome":{"presence":"unknown","oom":"unknown"}}`), json.RawMessage(`{"labels":{"Outcome":{"wall_time":null}}}`)} {
		values, err := eventWallTimeResultWire(raw)
		if err != nil || len(values) != 0 {
			t.Fatal("nil legacy diagnostic changed", string(raw), err)
		}
	}
	oldReplay := json.RawMessage(`{"Container_Attempt":{"Container":{"status":{"outcome":{"presence":"unknown","oom":"unknown"}}}}}`)
	if err := validateReplayWallTimeResult(oldReplay); err != nil {
		t.Fatal("new validator changed absent legacy result", err)
	}
	raw := json.RawMessage(`{"Outcome":{"presence":"unknown","oom":"unknown","wall_time":{"schema_version":1,"limit_milliseconds":1000,"state":"unknown"}}}`)
	if err := validateEventWallTimeResult(raw); err != nil {
		t.Fatal(err)
	}
}
