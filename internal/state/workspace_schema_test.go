package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// TestWorkspaceMigrationPreservesV1ThroughV10 verifies real reopen/migration retains exact create binding and opaque replay while adding only empty Workspace collections.
func TestWorkspaceMigrationPreservesV1ThroughV10(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV10; schema++ {
		t.Run(fmt.Sprintf("v%d", schema), func(t *testing.T) {
			payload, pair, create := legacyActiveContainerCreatePayload(t, fmt.Sprintf("workspace-v%d", schema))
			if schema == fileSchemaVersionV1 {
				payload.FirstEventSequence = 0
			}
			raw := json.RawMessage(`{"legacy":"opaque","value":null}`)
			payload.Operations[0].Operation.Response = raw
			binding := *payload.ContainerAttempts[0].CreateBinding
			path := filepath.Join(secureStateTestDir(t), "state.json")
			writeSchemaEnvelopeForTest(t, path, payload, schema)
			for reopen := 0; reopen < 2; reopen++ {
				store, err := NewFileStore(path)
				if err != nil {
					t.Fatal(err)
				}
				err = store.View(context.Background(), func(reader Reader) error {
					workspaces, err := reader.ListWorkspaces("")
					if err != nil {
						return err
					}
					leases, err := reader.ListWorkspaceAttachments()
					if err != nil {
						return err
					}
					if workspaces == nil || leases == nil || len(workspaces)+len(leases) != 0 {
						t.Fatal("migration must create empty non-null collections")
					}
					record, err := reader.GetContainerAttempt(pair.Container.ID)
					if err != nil {
						return err
					}
					if record.ContainerAttempt.Container.Spec.Workspace != nil || record.CreateBinding == nil || *record.CreateBinding != binding {
						t.Fatal("migration changed original create authority")
					}
					op, err := reader.GetOperation(create.Operation.ID)
					if err == nil && (op.Operation.Fingerprint != create.Operation.Fingerprint || !bytes.Equal(op.Operation.Response, raw)) {
						t.Fatalf("legacy replay changed: %s", op.Operation.Response)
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
				t.Fatalf("migration version=%d %v", envelope.SchemaVersion, err)
			}
		})
	}
}

// TestWorkspaceV10ChecksumGolden pins historical bytes independently of the evolving filePayload struct and verifies optional input stripping cannot change them.
func TestWorkspaceV10ChecksumGolden(t *testing.T) {
	payload := filePayloadFromMemory(newMemoryData())
	expected := sha256.Sum256([]byte(`{"sandboxes":[],"container_attempts":[],"images":[],"network_allocations":[],"operations":[],"events":[],"last_event_sequence":0,"first_event_sequence":1}`))
	digest, err := filePayloadDigestForSchema(payload, fileSchemaVersionV10)
	if err != nil || digest != fmt.Sprintf("%x", expected) {
		t.Fatalf("v10 checksum=%s %v", digest, err)
	}
}

// workspaceRawInjection adds exact new vocabulary without updating typed records, preserving null so old-schema rejection cannot rely on pointer values.
func workspaceRawInjection(t *testing.T, encoded []byte, slot string) []byte {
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
	switch slot {
	case "workspaces", "workspace_attachments":
		payload[slot] = json.RawMessage("null")
	case "record":
		var records []map[string]json.RawMessage
		if err := json.Unmarshal(payload["container_attempts"], &records); err != nil {
			t.Fatal(err)
		}
		var pair map[string]json.RawMessage
		_ = json.Unmarshal(records[0]["container_attempt"], &pair)
		var container map[string]json.RawMessage
		_ = json.Unmarshal(pair["container"], &container)
		var spec map[string]json.RawMessage
		_ = json.Unmarshal(container["spec"], &spec)
		spec["workspace"] = json.RawMessage("null")
		container["spec"], _ = json.Marshal(spec)
		pair["container"], _ = json.Marshal(container)
		records[0]["container_attempt"], _ = json.Marshal(pair)
		payload["container_attempts"], _ = json.Marshal(records)
	case "replay":
		var records []map[string]json.RawMessage
		_ = json.Unmarshal(payload["operations"], &records)
		var op map[string]json.RawMessage
		_ = json.Unmarshal(records[0]["operation"], &op)
		op["response"] = json.RawMessage(`{"container_attempt":{"container":{"spec":{"workspace":null}}}}`)
		records[0]["operation"], _ = json.Marshal(op)
		payload["operations"], _ = json.Marshal(records)
	default:
		t.Fatal("unknown injection slot")
	}
	envelope.Payload, _ = json.Marshal(payload)
	var typed filePayload
	if err := json.Unmarshal(envelope.Payload, &typed); err != nil {
		t.Fatal(err)
	}
	var err error
	envelope.PayloadSHA256, err = filePayloadDigestForSchema(typed, envelope.SchemaVersion)
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// TestWorkspaceLegacyVocabularyRejectsNullWithValidChecksum covers both new arrays and canonical record/replay slots for every historical schema, preserving rejected bytes.
func TestWorkspaceLegacyVocabularyRejectsNullWithValidChecksum(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV10; schema++ {
		for _, slot := range []string{"workspaces", "workspace_attachments", "record", "replay"} {
			t.Run(fmt.Sprintf("v%d/%s", schema, slot), func(t *testing.T) {
				payload, _, _ := legacyActiveContainerCreatePayload(t, "workspace-wire")
				if schema == fileSchemaVersionV1 {
					payload.FirstEventSequence = 0
				}
				path := filepath.Join(secureStateTestDir(t), "state.json")
				base := writeSchemaEnvelopeForTest(t, path, payload, schema)
				raw := workspaceRawInjection(t, base, slot)
				if _, err := decodeFileEnvelope(raw); err != nil {
					t.Fatalf("negative fixture did not pass checksum: %v", err)
				}
				if err := os.WriteFile(path, raw, filePermission); err != nil {
					t.Fatal(err)
				}
				if store, err := NewFileStore(path); err == nil {
					store.Close()
					t.Fatal("historical workspace vocabulary accepted")
				}
				after, _ := os.ReadFile(path)
				if !bytes.Equal(after, raw) {
					t.Fatal("rejected legacy file was rewritten")
				}
			})
		}
	}
}

// TestWorkspaceV11RequiresBothNonNullCollections rejects incomplete envelopes even when their checksum is valid under the new schema.
func TestWorkspaceV11RequiresBothNonNullCollections(t *testing.T) {
	for _, field := range []string{"workspaces", "workspace_attachments"} {
		for _, missing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/missing=%v", field, missing), func(t *testing.T) {
				payload := filePayloadFromMemory(newMemoryData())
				encoded, err := json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(encoded, &fields)
				if missing {
					delete(fields, field)
				} else {
					fields[field] = json.RawMessage("null")
				}
				encoded, _ = json.Marshal(fields)
				var decoded filePayload
				if err := json.Unmarshal(encoded, &decoded); err != nil {
					t.Fatal(err)
				}
				if _, err := memoryDataFromPayload(decoded, fileSchemaVersionV11); err == nil {
					t.Fatal("missing/null collection accepted")
				}
			})
		}
	}
}

// TestWorkspaceAttachmentEffectFenceJSON rejects missing/null/case aliases or duplicate effects_started instead of inventing side-effect-free state.
func TestWorkspaceAttachmentEffectFenceJSON(t *testing.T) {
	for _, raw := range []string{`{}`, `{"effects_started":null}`, `{"Effects_Started":false}`, `{"effects_started":false,"effects_started":true}`, `{"effects_started":"false"}`} {
		var record WorkspaceAttachmentRecord
		if err := json.Unmarshal([]byte(raw), &record); err == nil {
			t.Fatalf("accepted invalid effect fence: %s", raw)
		}
	}
}

// TestWorkspaceLegacyRejectsNewOperationKinds prevents widening an old FileStore envelope through otherwise valid embedded operation schema numbers.
func TestWorkspaceLegacyRejectsNewOperationKinds(t *testing.T) {
	payload := filePayloadFromMemory(newMemoryData())
	payload.Workspaces = nil
	payload.WorkspaceAttachments = nil
	payload.workspacesPresent = false
	payload.workspaceAttachmentsPresent = false
	fingerprint, _ := operation.CanonicalRequestFingerprint(struct {
		ID string `json:"id"`
	}{"workspace"})
	payload.Operations = []OperationRecord{NewOperationRecord(operation.Operation{SchemaVersion: operation.SchemaVersion, ID: "workspace-create", Type: operation.TypeCreate, Target: operation.Target{Kind: operation.TargetWorkspace, ID: "workspace"}, Fingerprint: fingerprint, State: operation.StateRunning, Stage: operation.StagePersistIntent, Result: operation.ResultPending, Reason: operation.ReasonNone})}
	if err := validateWorkspacePayloadSchema(payload, fileSchemaVersionV10); err == nil {
		t.Fatal("v10 adopted Workspace operation target")
	}
}

// TestWorkspaceReleasedProofShape rejects source/owner/target mismatches without touching a filesystem or accepting ordinary missing-PID errors.
func TestWorkspaceReleasedProofShape(t *testing.T) {
	owner, _ := ownership.NewOwnerKey("workspace-create", operation.Target{Kind: operation.TargetWorkspace, ID: "workspace"}, 1)
	source := ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: "workspace", Owner: owner, UID: 1, GID: 2, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 1}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 2}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 3}, FilesystemUUID: strings.Repeat("ab", 16), FilesystemType: "ext4"}
	containerOwner, _ := ownership.NewOwnerKey("container-create", operation.Target{Kind: operation.TargetContainer, ID: "container"}, 1)
	fp, _ := operation.CanonicalRequestFingerprint("fixture")
	lease := WorkspaceAttachmentRecord{SchemaVersion: SchemaVersionV1, WorkspaceID: "workspace", WorkspaceGeneration: 1, SandboxID: "sandbox", ContainerID: "container", AttemptID: "attempt", Owner: containerOwner, Fingerprint: fp, Source: source, Mode: domain.WorkspaceReadOnly, Target: domain.WorkspaceTarget, State: WorkspaceLeaseReserved}
	if err := lease.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*WorkspaceAttachmentRecord){func(r *WorkspaceAttachmentRecord) { r.Target = "/" }, func(r *WorkspaceAttachmentRecord) { r.WorkspaceID = "other" }, func(r *WorkspaceAttachmentRecord) { r.Owner = owner }, func(r *WorkspaceAttachmentRecord) { r.State = WorkspaceLeaseAttached }, func(r *WorkspaceAttachmentRecord) { r.State = WorkspaceLeaseReleased }} {
		bad := lease.Clone()
		mutate(&bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("invalid lease accepted: %+v", bad)
		}
	}
}

// TestQuotaSourceRequiresV19 checks the three independently persisted copies
// before any historical snapshot can be migrated to a source-bearing envelope.
func TestQuotaSourceRequiresV19(t *testing.T) {
	for _, where := range []string{"workspace", "lease", "replay"} {
		p := filePayloadFromMemory(newMemoryData())
		source := ownership.WorkspaceSourceAuthority{SchemaVersion: 2, QuotaSHA256: strings.Repeat("b", 64)}
		switch where {
		case "workspace":
			p.Workspaces = []WorkspaceRecord{{Source: &source}}
		case "lease":
			p.WorkspaceAttachments = []WorkspaceAttachmentRecord{{Source: source}}
		case "replay":
			src, _ := json.Marshal(source)
			p.Operations = []OperationRecord{{Operation: operation.Operation{Target: operation.Target{Kind: operation.TargetWorkspace, ID: "quota-source"}, Response: json.RawMessage(`{"workspace":{"source":` + string(src) + `}}`)}}}
		}
		for _, version := range []uint32{fileSchemaVersionV17, fileSchemaVersionV18, currentFileSchemaVersion} {
			err := validateWorkspacePayloadSchema(p, version)
			if (err != nil) != (version < fileSchemaVersionV19) {
				t.Fatal(where, version, err)
			}
		}
	}
}
