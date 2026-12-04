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
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

// TestFileStoreMigratesV1ThroughV5ToEmptyNetworkCollection verifies every
// historical schema is fully validated and atomically rewritten with one
// present, non-null, empty schema-v6 network allocation collection.
func TestFileStoreMigratesV1ThroughV5ToEmptyNetworkCollection(t *testing.T) {
	for _, schema := range []uint32{
		fileSchemaVersionV1, fileSchemaVersionV2, fileSchemaVersionV3,
		fileSchemaVersionV4, fileSchemaVersionV5,
	} {
		t.Run(fmt.Sprintf("schema_%d", schema), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			if schema <= fileSchemaVersionV3 {
				writeEmptyLegacyImageFixture(t, path, schema)
			} else {
				writeSchemaEnvelopeForTest(t, path, filePayloadFromMemory(newMemoryData()), schema)
			}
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
			if envelope.SchemaVersion != currentFileSchemaVersion || envelope.Payload.NetworkAllocations == nil ||
				len(envelope.Payload.NetworkAllocations) != 0 {
				t.Fatalf("migrated v%d network collection = schema %d/%#v, want %d/non-null empty",
					schema, envelope.SchemaVersion, envelope.Payload.NetworkAllocations, currentFileSchemaVersion)
			}
		})
	}
}

// TestFileStoreSchemaV6RequiresNonNullNetworkCollection distinguishes a
// missing field from a present null field and rejects both after validating a
// checksum computed from the decoded schema-v6 payload.
func TestFileStoreSchemaV6RequiresNonNullNetworkCollection(t *testing.T) {
	payload := filePayloadFromMemory(newMemoryData())
	payload.NetworkAllocations = nil
	digest, err := filePayloadDigestForSchema(payload, fileSchemaVersionV6)
	if err != nil {
		t.Fatalf("filePayloadDigestForSchema(v6 null collection) error = %v", err)
	}
	tests := map[string]json.RawMessage{}
	missingBytes, err := json.Marshal(imageFilePayloadFromCurrent(payload))
	if err != nil {
		t.Fatalf("Marshal(v6 missing collection payload) error = %v", err)
	}
	tests["missing"] = missingBytes
	nullBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("Marshal(v6 null collection payload) error = %v", err)
	}
	tests["null"] = nullBytes
	for name, payloadBytes := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			writeRawEnvelopeWithDigestForNetworkTest(t, path, fileSchemaVersionV6, payloadBytes, digest)
			assertFileStoreOpenError(t, path, ErrInvalidRecord)
		})
	}
}

// TestFileStoreMigratesV6AndV7WithoutLegacyPortMappings verifies the two
// pre-policy M4C schemas remain readable only when migration cannot silently
// reinterpret an old generic publication as control or preview authority.
func TestFileStoreMigratesV6AndV7WithoutLegacyPortMappings(t *testing.T) {
	for _, schema := range []uint32{fileSchemaVersionV6, fileSchemaVersionV7} {
		t.Run(fmt.Sprintf("schema_%d", schema), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload := filePayloadFromMemory(newMemoryData())
			writeSchemaEnvelopeForTest(t, path, payload, schema)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatalf("NewFileStore(v%d policy migration) error = %v", schema, err)
			}
			closeFileStoreForTest(t, store)

			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile(migrated v%d policy state) error = %v", schema, err)
			}
			envelope, err := decodeFileEnvelope(encoded)
			if err != nil {
				t.Fatalf("decodeFileEnvelope(migrated v%d policy state) error = %v", schema, err)
			}
			if envelope.SchemaVersion != currentFileSchemaVersion {
				t.Fatalf("migrated v%d schema = %d, want %d", schema, envelope.SchemaVersion, currentFileSchemaVersion)
			}
		})
	}
}

// TestFileStoreV6V7RejectExplicitPolicyFields verifies even empty new members
// cannot be checksum-smuggled under a schema whose authorization semantics did
// not distinguish control, preview, and default-deny egress.
func TestFileStoreV6V7RejectExplicitPolicyFields(t *testing.T) {
	for _, schema := range []uint32{fileSchemaVersionV6, fileSchemaVersionV7} {
		t.Run(fmt.Sprintf("schema_%d", schema), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload := filePayloadFromMemory(newMemoryData())
			payload.NetworkAllocations = []NetworkAllocationRecord{{}}
			payloadBytes, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("Marshal(v%d explicit policy fixture) error = %v", schema, err)
			}
			const oldFragment = `"address":"","network_namespace"`
			const newFragment = `"address":"","control_port_mappings":[],"network_namespace"`
			payloadBytes = []byte(strings.Replace(string(payloadBytes), oldFragment, newFragment, 1))
			if !strings.Contains(string(payloadBytes), `"control_port_mappings":[]`) {
				t.Fatal("explicit policy fixture did not contain injected member")
			}
			digest, err := filePayloadDigestForSchema(payload, schema)
			if err != nil {
				t.Fatalf("filePayloadDigestForSchema(v%d explicit policy fixture) error = %v", schema, err)
			}
			writeRawEnvelopeWithDigestForNetworkTest(t, path, schema, payloadBytes, digest)
			assertFileStoreOpenError(t, path, ErrInvalidRecord)
		})
	}
}

// TestFileStoreRejectsLegacyGenericPortMappingField records the intentional
// fail-closed boundary: a v7 generic publication is never guessed to be a v8
// control or preview permission during startup.
func TestFileStoreRejectsLegacyGenericPortMappingField(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	payload := filePayloadFromMemory(newMemoryData())
	payload.NetworkAllocations = []NetworkAllocationRecord{{}}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("Marshal(legacy generic mapping fixture) error = %v", err)
	}
	const oldFragment = `"address":"","network_namespace"`
	const newFragment = `"address":"","port_mappings":[{"protocol":"tcp","host_port":18080,"container_port":80}],"network_namespace"`
	payloadBytes = []byte(strings.Replace(string(payloadBytes), oldFragment, newFragment, 1))
	digest, err := filePayloadDigestForSchema(payload, fileSchemaVersionV7)
	if err != nil {
		t.Fatalf("filePayloadDigestForSchema(v7 legacy mapping fixture) error = %v", err)
	}
	writeRawEnvelopeWithDigestForNetworkTest(t, path, fileSchemaVersionV7, payloadBytes, digest)
	assertFileStoreOpenError(t, path, ErrInvalidRecord)
}

// TestFileStoreMigratesHistoricalNoneAndLoopbackSandboxes verifies schema-v6
// migration preserves both previously implemented network modes without
// inventing bridge status or an allocation record.
func TestFileStoreMigratesHistoricalNoneAndLoopbackSandboxes(t *testing.T) {
	tests := []struct {
		schema uint32
		mode   string
	}{
		{schema: fileSchemaVersionV1, mode: domain.NetworkModeNone},
		{schema: fileSchemaVersionV2, mode: domain.NetworkModeLoopback},
		{schema: fileSchemaVersionV3, mode: domain.NetworkModeNone},
		{schema: fileSchemaVersionV4, mode: domain.NetworkModeLoopback},
		{schema: fileSchemaVersionV5, mode: domain.NetworkModeNone},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("v%d_%s", test.schema, test.mode), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload := historicalNetworkPayload(t, test.schema, test.mode)
			writeSchemaEnvelopeForTest(t, path, payload, test.schema)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatalf("NewFileStore(v%d %s migration) error = %v", test.schema, test.mode, err)
			}
			defer closeFileStoreForTest(t, store)
			err = store.View(context.Background(), func(reader Reader) error {
				sandbox, getErr := reader.GetSandbox(domain.SandboxID(fmt.Sprintf("sandbox-v%d-%s", test.schema, test.mode)))
				if getErr != nil {
					return getErr
				}
				if sandbox.Sandbox.Spec.Network.Mode != test.mode || sandbox.Sandbox.Status.Network.Mode != "" {
					t.Fatalf("migrated Sandbox network = intent %q/status %#v, want %q/empty",
						sandbox.Sandbox.Spec.Network.Mode, sandbox.Sandbox.Status.Network, test.mode)
				}
				allocations, listErr := reader.ListNetworkAllocations()
				if listErr == nil && len(allocations) != 0 {
					t.Fatalf("migrated historical Sandbox gained allocations: %#v", allocations)
				}
				return listErr
			})
			if err != nil {
				t.Fatalf("View(migrated historical Sandbox) error = %v", err)
			}
		})
	}
}

// TestHistoricalSchemasRejectM4CVocabulary verifies v1-v5 files cannot opt
// into bridge intent or network provider journals merely by recomputing a
// checksum over values whose embedded record schema stayed at version one.
func TestHistoricalSchemasRejectM4CVocabulary(t *testing.T) {
	tests := map[string]func(*filePayload){
		"bridge intent": func(payload *filePayload) {
			sandbox, err := domain.NewSandbox("sandbox-smuggled-bridge", domain.SandboxSpec{Network: domain.NetworkIntent{
				Mode: domain.NetworkModeBridge, Attachments: []string{"network-smuggled"},
			}})
			if err != nil {
				t.Fatalf("NewSandbox(bridge smuggling) error = %v", err)
			}
			payload.Sandboxes = []SandboxRecord{{SchemaVersion: SchemaVersionV1, Revision: 1, Sandbox: sandbox}}
		},
		"sandbox network receipt": func(payload *filePayload) {
			op := testOperation("op-smuggled-sandbox-receipt", "sandbox-smuggled-sandbox-receipt")
			receipt := testStateReceipt(t, op, ownership.KindNetworkAllocation, "network-smuggled-sandbox-receipt")
			payload.Sandboxes = []SandboxRecord{{
				SchemaVersion: SchemaVersionV1, Revision: 1,
				HostResources: []ownership.Receipt{receipt},
			}}
		},
		"operation network receipt": func(payload *filePayload) {
			op := testOperation("op-smuggled-operation-receipt", "sandbox-smuggled-operation-receipt")
			record := NewOperationRecord(op)
			record.Revision = 1
			record.Receipts = []ownership.Receipt{testStateReceipt(t, op, ownership.KindNetworkLink, "network-smuggled-operation-receipt")}
			payload.Operations = []OperationRecord{record}
		},
		"network inverse": func(payload *filePayload) {
			op := testOperation("op-smuggled-inverse", "sandbox-smuggled-inverse")
			record := NewOperationRecord(op)
			record.Revision = 1
			record.Rollback = []rollback.Record{{Descriptor: rollback.Descriptor{
				SchemaVersion: rollback.SchemaVersion, Name: "smuggled", Action: string(ownership.ActionDeleteNetworkLink), Target: "smuggled",
			}}}
			payload.Operations = []OperationRecord{record}
		},
		"network release": func(payload *filePayload) {
			op := testOperation("op-smuggled-release-owner", "sandbox-smuggled-release")
			receipt, err := testStateReceipt(t, op, ownership.KindFirewallRules, "network-smuggled-release").Adopt()
			if err != nil {
				t.Fatalf("Receipt.Adopt(smuggled release) error = %v", err)
			}
			record := NewOperationRecord(op)
			record.Revision = 1
			record.Releases = []ownership.Release{{SchemaVersion: ownership.SchemaVersion, Resource: receipt}}
			payload.Operations = []OperationRecord{record}
		},
		"network stage": func(payload *filePayload) {
			op := testOperation("op-smuggled-stage", "sandbox-smuggled-stage")
			op.Stage = operation.StageConfigureFirewall
			record := NewOperationRecord(op)
			record.Revision = 1
			payload.Operations = []OperationRecord{record}
		},
	}
	for _, schema := range []uint32{
		fileSchemaVersionV1, fileSchemaVersionV2, fileSchemaVersionV3,
		fileSchemaVersionV4, fileSchemaVersionV5,
	} {
		for name, mutate := range tests {
			t.Run(fmt.Sprintf("v%d/%s", schema, name), func(t *testing.T) {
				path := filepath.Join(secureStateTestDir(t), "state.json")
				payload := historicalEmptyPayload(schema)
				mutate(&payload)
				writeSchemaEnvelopeForTest(t, path, payload, schema)
				assertFileStoreOpenError(t, path, ErrInvalidRecord)
			})
		}
	}
}

// TestHistoricalSchemasRejectM4CNestedAndTopLevelChecksumSmuggling verifies
// old checksum projection does not authorize explicit status.network or
// network_allocations members, including zero-valued collections.
func TestHistoricalSchemasRejectM4CNestedAndTopLevelChecksumSmuggling(t *testing.T) {
	for _, schema := range []uint32{
		fileSchemaVersionV1, fileSchemaVersionV2, fileSchemaVersionV3,
		fileSchemaVersionV4, fileSchemaVersionV5,
	} {
		t.Run(fmt.Sprintf("v%d/nested network status", schema), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload := historicalNetworkPayload(t, schema, domain.NetworkModeNone)
			writeM4CSandboxWireEnvelope(t, path, payload, schema)
			assertFileStoreOpenError(t, path, ErrInvalidRecord)
		})
		t.Run(fmt.Sprintf("v%d/top-level allocation collection", schema), func(t *testing.T) {
			path := filepath.Join(secureStateTestDir(t), "state.json")
			payload := historicalEmptyPayload(schema)
			payload.NetworkAllocations = make([]NetworkAllocationRecord, 0)
			writeRawNetworkEnvelope(t, path, payload, schema)
			assertFileStoreOpenError(t, path, ErrInvalidRecord)
		})
	}
}

// TestV4V5ChecksumProjectionExcludesM4CFields proves historical checksums use
// their exact pre-v6 wire even though the decoded Go structs know new fields.
func TestV4V5ChecksumProjectionExcludesM4CFields(t *testing.T) {
	base := historicalEmptyPayload(fileSchemaVersionV5)
	for _, schema := range []uint32{fileSchemaVersionV4, fileSchemaVersionV5} {
		without, err := filePayloadDigestForSchema(base, schema)
		if err != nil {
			t.Fatalf("filePayloadDigestForSchema(v%d base) error = %v", schema, err)
		}
		withM4C := base
		withM4C.NetworkAllocations = []NetworkAllocationRecord{{NetworkID: "ignored-by-old-wire"}}
		with, err := filePayloadDigestForSchema(withM4C, schema)
		if err != nil {
			t.Fatalf("filePayloadDigestForSchema(v%d M4C fields) error = %v", schema, err)
		}
		if with != without {
			t.Fatalf("v%d checksum changed after M4C-only field: %s != %s", schema, with, without)
		}
	}
}

// TestFileStoreReopensCompleteM4CState verifies schema v6 retains a Ready
// bridge Sandbox, its complete eleven-receipt profile, and exact reservation
// identity across a daemon restart.
func TestFileStoreReopensCompleteM4CState(t *testing.T) {
	path := filepath.Join(secureStateTestDir(t), "state.json")
	store, want := writeCompleteM4CStateForTest(t, path)
	closeFileStoreForTest(t, store)

	reopened, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(reopen M4C state) error = %v", err)
	}
	defer closeFileStoreForTest(t, reopened)
	err = reopened.View(context.Background(), func(reader Reader) error {
		allocation, getErr := reader.GetNetworkAllocation(want.NetworkID, want.SandboxID)
		if getErr != nil {
			return getErr
		}
		if allocation.Revision != want.Revision || !sameNetworkAllocationValue(allocation, want) {
			t.Fatalf("reopened allocation = %#v, want %#v", allocation, want)
		}
		sandbox, getErr := reader.GetSandbox(want.SandboxID)
		if getErr != nil {
			return getErr
		}
		if sandbox.Sandbox.Status.Phase != domain.SandboxReady || !sandbox.Sandbox.Status.Network.Ready || len(sandbox.HostResources) != 11 {
			t.Fatalf("reopened bridge Sandbox = phase %s/network %#v/receipts %d, want Ready/ready/11",
				sandbox.Sandbox.Status.Phase, sandbox.Sandbox.Status.Network, len(sandbox.HostResources))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("View(reopened M4C state) error = %v", err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(M4C state) error = %v", err)
	}
	envelope, err := decodeFileEnvelope(encoded)
	if err != nil {
		t.Fatalf("decodeFileEnvelope(M4C state) error = %v", err)
	}
	if envelope.SchemaVersion != currentFileSchemaVersion || envelope.Payload.NetworkAllocations == nil || len(envelope.Payload.NetworkAllocations) != 1 {
		t.Fatalf("M4C envelope = schema %d/allocations %#v, want %d/one non-null record",
			envelope.SchemaVersion, envelope.Payload.NetworkAllocations, currentFileSchemaVersion)
	}
}

// historicalEmptyPayload prepares the required collection and retention shape
// for one old schema before its exact wire projection is encoded.
func historicalEmptyPayload(schema uint32) filePayload {
	payload := filePayloadFromMemory(newMemoryData())
	if schema == fileSchemaVersionV1 {
		payload.FirstEventSequence = 0
		payload.TerminalOperationSequences = nil
		payload.LastTerminalOperationSequence = 0
		payload.RetiredOperations = nil
	}
	return payload
}

// historicalNetworkPayload adds one valid Ready none/loopback Sandbox to an
// old-schema payload without adding any M4C public status.
func historicalNetworkPayload(t *testing.T, schema uint32, mode string) filePayload {
	t.Helper()
	id := domain.SandboxID(fmt.Sprintf("sandbox-v%d-%s", schema, mode))
	sandbox, err := domain.NewSandbox(id, domain.SandboxSpec{Network: domain.NetworkIntent{Mode: mode}})
	if err != nil {
		t.Fatalf("NewSandbox(historical %s) error = %v", mode, err)
	}
	sandbox.Status.Phase = domain.SandboxReady
	sandbox.Status.ObservedGeneration = domain.InitialGeneration
	if err := sandbox.Validate(); err != nil {
		t.Fatalf("Sandbox.Validate(historical %s) error = %v", mode, err)
	}
	payload := historicalEmptyPayload(schema)
	payload.Sandboxes = []SandboxRecord{{SchemaVersion: SchemaVersionV1, Revision: 1, Sandbox: sandbox}}
	return payload
}

// writeM4CSandboxWireEnvelope retains current nested Sandbox JSON while
// omitting the v6 top-level allocation field, isolating nested checksum theft.
func writeM4CSandboxWireEnvelope(t *testing.T, path string, payload filePayload, schema uint32) {
	t.Helper()
	var value any
	if schema <= fileSchemaVersionV3 {
		value = struct {
			Sandboxes                     []SandboxRecord             `json:"sandboxes"`
			ContainerAttempts             []ContainerAttemptRecord    `json:"container_attempts"`
			Operations                    []OperationRecord           `json:"operations"`
			Events                        []operation.Event           `json:"events"`
			LastEventSequence             EventSequence               `json:"last_event_sequence"`
			FirstEventSequence            EventSequence               `json:"first_event_sequence,omitempty"`
			TerminalOperationSequences    []terminalOperationSequence `json:"terminal_operation_sequences,omitempty"`
			LastTerminalOperationSequence uint64                      `json:"last_terminal_operation_sequence,omitempty"`
			RetiredOperations             []retiredOperation          `json:"retired_operations,omitempty"`
		}{
			payload.Sandboxes, payload.ContainerAttempts, payload.Operations, payload.Events,
			payload.LastEventSequence, payload.FirstEventSequence, payload.TerminalOperationSequences,
			payload.LastTerminalOperationSequence, payload.RetiredOperations,
		}
	} else {
		value = struct {
			Sandboxes                     []SandboxRecord             `json:"sandboxes"`
			ContainerAttempts             []ContainerAttemptRecord    `json:"container_attempts"`
			Images                        []ImageRecord               `json:"images"`
			Operations                    []OperationRecord           `json:"operations"`
			Events                        []operation.Event           `json:"events"`
			LastEventSequence             EventSequence               `json:"last_event_sequence"`
			FirstEventSequence            EventSequence               `json:"first_event_sequence,omitempty"`
			TerminalOperationSequences    []terminalOperationSequence `json:"terminal_operation_sequences,omitempty"`
			LastTerminalOperationSequence uint64                      `json:"last_terminal_operation_sequence,omitempty"`
			RetiredOperations             []retiredOperation          `json:"retired_operations,omitempty"`
		}{
			payload.Sandboxes, payload.ContainerAttempts, payload.Images, payload.Operations, payload.Events,
			payload.LastEventSequence, payload.FirstEventSequence, payload.TerminalOperationSequences,
			payload.LastTerminalOperationSequence, payload.RetiredOperations,
		}
	}
	writeRawPayloadEnvelopeForNetworkTest(t, path, schema, value)
}

// writeRawNetworkEnvelope writes the current top-level payload vocabulary
// under a historical marker to test explicit collection-field rejection.
func writeRawNetworkEnvelope(t *testing.T, path string, payload filePayload, schema uint32) {
	t.Helper()
	writeRawPayloadEnvelopeForNetworkTest(t, path, schema, payload)
}

// writeRawPayloadEnvelopeForNetworkTest hashes the exact supplied JSON value
// so rejection cannot be attributed to a stale or accidentally wrong checksum.
func writeRawPayloadEnvelopeForNetworkTest(t *testing.T, path string, schema uint32, payload any) {
	t.Helper()
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("Marshal(v%d raw payload) error = %v", schema, err)
	}
	digest := sha256.Sum256(payloadBytes)
	writeRawEnvelopeWithDigestForNetworkTest(t, path, schema, payloadBytes, fmt.Sprintf("%x", digest[:]))
}

// writeRawEnvelopeWithDigestForNetworkTest writes caller-supplied payload and
// checksum bytes so missing-field presence checks can be isolated from hashing.
func writeRawEnvelopeWithDigestForNetworkTest(t *testing.T, path string, schema uint32, payloadBytes json.RawMessage, digest string) {
	t.Helper()
	envelope := struct {
		SchemaVersion uint32          `json:"schema_version"`
		Payload       json.RawMessage `json:"payload"`
		PayloadSHA256 string          `json:"payload_sha256"`
	}{SchemaVersion: schema, Payload: payloadBytes, PayloadSHA256: digest}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal(v%d raw envelope) error = %v", schema, err)
	}
	if err := os.WriteFile(path, encoded, filePermission); err != nil {
		t.Fatalf("WriteFile(v%d raw envelope) error = %v", schema, err)
	}
}

// assertFileStoreOpenError checks fail-closed startup and releases an
// unexpectedly opened store before failing the scenario.
func assertFileStoreOpenError(t *testing.T, path string, want error) {
	t.Helper()
	store, err := NewFileStore(path)
	if store != nil {
		closeFileStoreForTest(t, store)
	}
	if !errors.Is(err, want) {
		t.Fatalf("NewFileStore(smuggled state) error = %v, want %v", err, want)
	}
}

// writeCompleteM4CStateForTest advances the real FileStore through the legacy
// namespace prefix, five M4C receipts, final readback, and atomic adoption.
func writeCompleteM4CStateForTest(t *testing.T, path string) (*FileStore, NetworkAllocationRecord) {
	t.Helper()
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore(M4C fixture) error = %v", err)
	}
	mappings := []domain.PortMapping{
		{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 28080, ContainerPort: 8080},
		{Protocol: "tcp", HostPort: 28081, ContainerPort: 8081},
	}
	egress := []domain.EgressEndpoint{{IPv4Address: "198.51.100.20", Protocol: "tcp", Port: 443}}
	fixture := testBridgeAllocationFixture(t, "sandbox-schema-m4c", "network-schema-m4c", "10.60.0.2", mappings)
	fixture.sandbox.Sandbox.Spec.Network.EgressAllowlist = append([]domain.EgressEndpoint(nil), egress...)
	fixture.allocation.EgressAllowlist = append([]domain.EgressEndpoint(nil), egress...)
	allocation := putBridgeAllocationFixture(t, store, fixture)
	var current OperationRecord
	err = store.View(context.Background(), func(reader Reader) error {
		var getErr error
		current, getErr = reader.GetOperation(fixture.operation.Operation.ID)
		return getErr
	})
	if err != nil {
		closeFileStoreForTest(t, store)
		t.Fatalf("View(M4C owner operation) error = %v", err)
	}
	for index, kind := range []ownership.Kind{
		ownership.KindNetworkAllocation, ownership.KindNetworkLink, ownership.KindBridgeAttachment,
		ownership.KindNetworkConfiguration, ownership.KindFirewallRules,
	} {
		receipt := testStateReceipt(t, current.Operation, kind, fmt.Sprintf("m4c-%d-%s", index, kind))
		rollbackRecord := testNetworkRollback(t, receipt)
		current = appendTestOwnershipReceipt(t, store, current, receipt, &rollbackRecord)
	}
	verified := current.Clone()
	verified.Operation.Stage = operation.StageVerifyNetwork
	err = store.Update(context.Background(), func(tx Tx) error {
		var putErr error
		current, putErr = tx.PutOperation(verified, current.Revision)
		return putErr
	})
	if err != nil {
		closeFileStoreForTest(t, store)
		t.Fatalf("PutOperation(verify network) error = %v", err)
	}

	var sandboxRecord SandboxRecord
	err = store.View(context.Background(), func(reader Reader) error {
		var getErr error
		sandboxRecord, getErr = reader.GetSandbox(allocation.SandboxID)
		return getErr
	})
	if err != nil {
		closeFileStoreForTest(t, store)
		t.Fatalf("View(M4C Sandbox before adoption) error = %v", err)
	}
	terminal := current.Clone()
	terminal.Receipts = adoptReceiptsForNetworkTest(t, terminal.Receipts)
	terminal.Operation.State = operation.StateSucceeded
	terminal.Operation.Stage = operation.StageComplete
	terminal.Operation.Result = operation.ResultSucceeded
	terminal.Operation.Response = json.RawMessage(`{"schema_version":1,"created":true}`)
	sandboxRecord.HostResources = cloneReceipts(terminal.Receipts)
	sandboxRecord.Sandbox.Status.Phase = domain.SandboxReady
	sandboxRecord.Sandbox.Status.ObservedGeneration = domain.InitialGeneration
	sandboxRecord.Sandbox.Status.Network = domain.NetworkStatus{
		Mode: domain.NetworkModeBridge,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID: allocation.NetworkID, Address: allocation.Address, Gateway: "10.60.0.1",
			ControlPortMappings: append([]domain.PortMapping(nil), allocation.ControlPortMappings...),
			PreviewPortMappings: append([]domain.PortMapping(nil), allocation.PreviewPortMappings...),
			EgressAllowlist:     append([]domain.EgressEndpoint(nil), allocation.EgressAllowlist...),
			Ready:               true,
		}},
		Ready: true,
	}
	err = store.Update(context.Background(), func(tx Tx) error {
		if _, putErr := tx.PutOperation(terminal, current.Revision); putErr != nil {
			return putErr
		}
		_, putErr := tx.PutSandbox(sandboxRecord, sandboxRecord.Revision)
		return putErr
	})
	if err != nil {
		closeFileStoreForTest(t, store)
		t.Fatalf("FileStore.Update(M4C adoption) error = %v", err)
	}
	allocation.Revision = 1
	allocation.ConfigurationSHA256 = strings.Repeat("b", 64)
	return store, allocation
}
