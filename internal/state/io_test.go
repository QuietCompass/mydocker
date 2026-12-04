package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/rollback"
)

// testIOStatePayload constructs a complete Creating checkpoint with no claimed
// kernel enforcement; synthetic identities test persistence, never native authority.
func testIOStatePayload(t *testing.T) filePayload {
	t.Helper()
	payload, pair, create := legacyActiveContainerCreatePayload(t, "io")
	policy := domain.IOPolicy{Profile: domain.ProfileManagedOCIIOV1, ReadBytesPerSecond: domain.IOScalar{Value: 1 << 20}, WriteBytesPerSecond: domain.IOScalar{Unlimited: true}, ReadIOPS: domain.IOScalar{Value: 128}, WriteIOPS: domain.IOScalar{Unlimited: true}}
	payload.Sandboxes[0].Sandbox.Spec.Resources.Limits.IO = policy.Clone()
	pair.Container.Spec.Limits.IO = policy.Clone()
	pair.Container.Spec.RootFS = ""
	pair.Container.Spec.ImageDigest = testStateDigest('a')
	pair.Container.Spec.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	pair.Container.Spec.RootfsView = &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	payload.Images = []ImageRecord{NewImageRecord(testStateImage('a', "test.local/io:latest"))}
	payload.Images[0].Revision = 1
	var err error
	create.Operation.Fingerprint, err = failedCreateRequestFingerprint(pair)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewContainerCreateBinding(pair, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	payload.ContainerAttempts[0].ContainerAttempt = pair
	payload.ContainerAttempts[0].CreateBinding = &binding
	create.Operation.Stage = operation.StageAttachCgroup
	for i, kind := range []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams, ownership.KindSnapshot, ownership.KindOverlayMount, ownership.KindInitProcess, ownership.KindPIDNamespace, ownership.KindMountNamespace, ownership.KindBundle, ownership.KindRootfsMount} {
		receipt := testSchemaReceiptForKind(t, create.Operation, kind, fmt.Sprintf("io-%d", i))
		create.Receipts = append(create.Receipts, receipt)
		if action, ok := testSchemaInverseAction(kind); ok {
			descriptor, err := ownership.InverseDescriptor(receipt, action)
			if err != nil {
				t.Fatal(err)
			}
			create.Rollback = append(create.Rollback, rollback.Record{Descriptor: descriptor})
		}
	}
	owner := create.Receipts[0].Owner
	baseline, err := provider.NewOOMSnapshot(provider.OwnedReceiptRequest{Owner: owner, Receipt: create.Receipts[0]}, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	create.OOMBaseline = &baseline
	directory := ownership.IOObjectIdentity{Device: 1, Inode: 2, MountID: 3, UniqueMountID: 4, Mode: 0o40700}
	source := directory
	source.Inode = 5
	source.Mode = 0o100600
	target := source
	target.MountID = 6
	target.UniqueMountID = 7
	rawMount := "1 0 8:0 / / rw - ext4 /dev/test rw\n"
	mountHash := sha256.Sum256([]byte(rawMount))
	hash := hex.EncodeToString(mountHash[:])
	policyHash, err := policy.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	initHash, err := ownership.OriginalReceiptDigest(create.Receipts[5])
	if err != nil {
		t.Fatal(err)
	}
	cgroupHash, err := ownership.OriginalReceiptDigest(create.Receipts[0])
	if err != nil {
		t.Fatal(err)
	}
	rootfsHash, err := ownership.OriginalReceiptDigest(create.Receipts[9])
	if err != nil {
		t.Fatal(err)
	}
	intent := ownership.IOIntent{SchemaVersion: 1, Owner: owner, SandboxID: pair.Attempt.SandboxID, AttemptID: pair.Attempt.ID, Policy: policy, PolicySHA256: policyHash, BootID: "11111111-1111-4111-8111-111111111111", InitReceiptSHA256: initHash, CgroupReceiptSHA256: cgroupHash, RootfsReceiptSHA256: rootfsHash, RootfsPreparationSHA256: strings.Repeat("a", 64), Cgroup: directory, HostMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 1, Inode: 8}, OverlayRoot: ownership.IOObjectIdentity{Device: 40, Inode: 42, MountID: 40, UniqueMountID: 4040, Mode: 0o40755}, Root: ownership.IOObjectIdentity{Device: 40, Inode: 42, MountID: 41, UniqueMountID: 4141, Mode: 0o40755}, MountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 1, Inode: 9}, MountInfo: rawMount, MountInfoSHA256: hash, DNS: ownership.IODNSOrigin{RuntimeDirectory: directory, Source: source, Target: target}}
	for _, role := range []string{"lower", "runtime", "upper", "work"} {
		intent.Sources = append(intent.Sources, ownership.IOSourceIdentity{Role: role, Object: directory, FilesystemUUID: strings.Repeat("a", 32), MountSHA256: hash, DiskMajor: 8, DiskMinor: 0, DiskSequence: 1, SysfsDevice: 1, SysfsInode: 1, SysfsPath: "/sys/devices/pci/test"})
	}
	if err := intent.Validate(); err != nil {
		t.Fatal(err)
	}
	create.IOIntent = &intent
	payload.Operations[0] = create
	payload.ContainerAttempts[0].IOIntent = cloneIOIntent(&intent)
	return payload
}

// TestIOIntentFileReopenPreservesOriginal proves schema-v16 stores the full
// pre-effect plan unchanged without inventing admission after daemon restart.
func TestIOIntentFileReopenPreservesOriginal(t *testing.T) {
	payload := testIOStatePayload(t)
	path := filepath.Join(secureStateTestDir(t), "state.json")
	writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV16)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileStoreForTest(t, store)
	err = store.View(context.Background(), func(reader Reader) error {
		pair, err := reader.GetContainerAttempt(payload.ContainerAttempts[0].ContainerAttempt.Container.ID)
		if err != nil {
			return err
		}
		create, err := reader.GetOperation(payload.Operations[0].Operation.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(pair.IOIntent, payload.ContainerAttempts[0].IOIntent) || !reflect.DeepEqual(create.IOIntent, pair.IOIntent) {
			t.Fatal("reopen rewrote original I/O intent")
		}
		if err := RequireIOAdmitted(pair, create); err == nil {
			t.Fatal("pre-effect intent was mistaken for completed admission")
		}
		create.IOIntent.Sources[0].DiskSequence++
		again, err := reader.GetOperation(create.Operation.ID)
		if err == nil && again.IOIntent.Sources[0].DiskSequence != 1 {
			t.Fatal("read borrowed mutable sources")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestIOIntentCASAndAtomicGraph rejects replacement, removal, and a torn
// pair/operation update while permitting an exact replay at the original revision.
func TestIOIntentCASAndAtomicGraph(t *testing.T) {
	payload := testIOStatePayload(t)
	data, err := memoryDataFromPayload(payload, currentFileSchemaVersion)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	store.data = data
	id := payload.Operations[0].Operation.ID
	for _, kind := range []string{"remove", "replace", "torn"} {
		t.Run(kind, func(t *testing.T) {
			err := store.Update(context.Background(), func(tx Tx) error {
				record, err := tx.GetOperation(id)
				if err != nil {
					return err
				}
				if kind == "remove" {
					record.IOIntent = nil
				} else {
					record.IOIntent.Sources[0].DiskSequence++
				}
				if kind == "torn" {
					pair, err := tx.GetContainerAttempt(payload.ContainerAttempts[0].ContainerAttempt.Container.ID)
					if err != nil {
						return err
					}
					pair.IOIntent = cloneIOIntent(record.IOIntent)
					_, err = tx.PutContainerAttempt(pair, pair.Revision)
					return err
				}
				_, err = tx.PutOperation(record, record.Revision)
				return err
			})
			if !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("mutation=%v", err)
			}
		})
	}
	if err := store.Update(context.Background(), func(tx Tx) error {
		record, err := tx.GetOperation(id)
		if err != nil {
			return err
		}
		_, err = tx.PutOperation(record, record.Revision)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	bad := testIOStatePayload(t)
	bad.ContainerAttempts[0].IOIntent = nil
	if _, err := memoryDataFromPayload(bad, currentFileSchemaVersion); !errors.Is(err, ErrInvariantViolation) {
		t.Fatalf("torn reload=%v", err)
	}
}

// TestIOLegacySchemasRejectVocabulary covers all earlier schemas and both
// explicit null journal fields and opaque replay policies without altering bytes.
func TestIOLegacySchemasRejectVocabulary(t *testing.T) {
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV15; schema++ {
		t.Run(fmt.Sprint(schema), func(t *testing.T) {
			payload, _, _ := legacyActiveContainerCreatePayload(t, "io-legacy")
			if schema == 1 {
				payload.FirstEventSequence = 0
			}
			path := filepath.Join(secureStateTestDir(t), "state.json")
			base := writeSchemaEnvelopeForTest(t, path, payload, schema)
			store, err := NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			closeFileStoreForTest(t, store)
			for _, slot := range []string{"container_attempts", "operations"} {
				var root map[string]json.RawMessage
				_ = json.Unmarshal(base, &root)
				var body map[string]json.RawMessage
				_ = json.Unmarshal(root["payload"], &body)
				var records []map[string]json.RawMessage
				_ = json.Unmarshal(body[slot], &records)
				records[0]["io_intent"] = json.RawMessage("null")
				body[slot], _ = json.Marshal(records)
				root["payload"], _ = json.Marshal(body)
				bad, _ := json.Marshal(root)
				if err := os.WriteFile(path, bad, filePermission); err != nil {
					t.Fatal(err)
				}
				assertFileStoreOpenError(t, path, ErrInvalidRecord)
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(after, bad) {
					t.Fatal("rejected historical snapshot changed")
				}
			}
			for _, reply := range []string{`{"sandbox":{"spec":{"resources":{"limits":{"io":null}}}}}`, `{"container_attempt":{"container":{"spec":{"limits":{"IO":null}}}}}`} {
				payload.Operations[0].Operation.Response = json.RawMessage(reply)
				if !payloadUsesIO(payload) {
					t.Fatal("opaque replay I/O hidden from historical gate")
				}
			}
		})
	}
}

// TestIOIntentReceiptBindingRejectsForeignScope prevents a valid checksum or
// complete source list from substituting another owner, OOM baseline or rootfs.
func TestIOIntentReceiptBindingRejectsForeignScope(t *testing.T) {
	base := testIOStatePayload(t).Operations[0]
	if err := validateOperationIOIntent(base); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*OperationRecord){"rootfs": func(r *OperationRecord) { r.IOIntent.RootfsReceiptSHA256 = strings.Repeat("f", 64) }, "baseline": func(r *OperationRecord) { r.OOMBaseline = nil }, "early": func(r *OperationRecord) { r.Operation.Stage = operation.StagePrepareRootfs }, "missing image": func(r *OperationRecord) { r.Receipts = r.Receipts[:3] }, "unsealed": func(r *OperationRecord) { r.Operation.Stage = operation.StageAdmitIO }} {
		t.Run(name, func(t *testing.T) {
			record := base.Clone()
			mutate(&record)
			if validateOperationIOIntent(record) == nil {
				t.Fatal("unbound I/O evidence accepted")
			}
		})
	}
}

// TestIOIntentRawAndLegacyBytes refuses null/alias journals and verifies nil
// additions preserve the exact v15 checksum and typed JSON representation.
func TestIOIntentRawAndLegacyBytes(t *testing.T) {
	payload, _, _ := legacyActiveContainerCreatePayload(t, "io-bytes")
	old, err := filePayloadDigestForSchema(payload, fileSchemaVersionV15)
	if err != nil {
		t.Fatal(err)
	}
	current, err := filePayloadDigestForSchema(payload, fileSchemaVersionV16)
	if err != nil || old != current {
		t.Fatal("nil intent changed legacy digest", err)
	}
	pairRaw, err := json.Marshal(payload.ContainerAttempts[0])
	if err != nil {
		t.Fatal(err)
	}
	opRaw, err := json.Marshal(payload.Operations[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"io_intent", "IOIntent", "IO_INTENT"} {
		for _, kind := range []string{"pair", "operation"} {
			raw := pairRaw
			if kind == "operation" {
				raw = opRaw
			}
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(raw, &fields)
			fields[key] = json.RawMessage("null")
			bad, _ := json.Marshal(fields)
			var result error
			if kind == "pair" {
				var value ContainerAttemptRecord
				result = json.Unmarshal(bad, &value)
			} else {
				var value OperationRecord
				result = json.Unmarshal(bad, &value)
			}
			if result == nil {
				t.Fatalf("%s accepted %s:null", kind, key)
			}
		}
	}
	for _, raw := range []string{`{"sandbox":{"spec":{"resources":{"limits":{"io":null}}}}}`, `{"container_attempt":{"container":{"spec":{"limits":{"io":{}}}}}}`, `{"sandbox":{"spec":{"resources":{"limits":{"IO":{}}}}}}`} {
		if validateReplayIO(json.RawMessage(raw)) == nil {
			t.Fatal("malformed replay policy accepted")
		}
	}
	if err := validateReplayIO(json.RawMessage(`{"sandbox":{"spec":{"labels":{"io":"unrelated"}}}}`)); err != nil {
		t.Fatal(err)
	}
}

// TestIOAdmissionStageOrder checks the persistence order independently from
// lifecycle's separate stage table, so admission cannot precede its prerequisites.
func TestIOAdmissionStageOrder(t *testing.T) {
	stages := []operation.Stage{operation.StageBundlePrepare, operation.StagePrepareRootfs, operation.StageAttachCgroup, operation.StageAdmitIO, operation.StageReleaseStartGate, operation.StageSignalProcess, operation.StageObserveProcess, operation.StageTeardown, operation.StageTransition, operation.StagePersistState, operation.StageRollback, operation.StagePersistResult, operation.StageComplete}
	for index := 1; index < len(stages); index++ {
		if operationStageRank(stages[index-1]) >= operationStageRank(stages[index]) {
			t.Fatalf("unordered I/O checkpoint stages %s -> %s", stages[index-1], stages[index])
		}
	}
}

// TestIOOpaqueVocabularyPreservesLegacyShapes verifies only real policy slots
// count as I/O vocabulary; opaque values remain byte-for-byte legacy payloads.
func TestIOOpaqueVocabularyPreservesLegacyShapes(t *testing.T) {
	for _, raw := range []string{`null`, `false`, `23`, `"io"`, `[]`, `{"io":null}`, `{"container_attempt":"marker"}`, `{"container_attempt":{"container":{"spec":["io"]}}}`, `{"sandbox":{"spec":{"resources":{"limits":"io"}}}}`} {
		values, err := replayIOWire(json.RawMessage(raw))
		if err != nil || len(values) != 0 {
			t.Fatalf("opaque value %s treated as new IO: %v", raw, err)
		}
	}
	for _, raw := range []string{`{"container_attempt":{"container":{"spec":{"limits":{"io":null}}}}}`, `{"sandbox":{"spec":{"resources":{"limits":{"io":null}}}}}`} {
		values, err := replayIOWire(json.RawMessage(raw))
		if err != nil || len(values) != 1 || string(values[0]) != "null" {
			t.Fatalf("real IO slot lost: %s %v", raw, err)
		}
	}
	if _, err := replayIOWire(json.RawMessage(`{"sandbox":{"spec":{"resources":{"limits":{"IO":null}}}}}`)); err == nil {
		t.Fatal("real policy alias accepted")
	}
}

// TestIOOpaqueAliasPrefixesMigrate checks actual legacy checksummed files: an
// unrelated case-insensitive prefix remains opaque bytes, whereas any complete
// I/O path (canonical or alias, including null) is forbidden before schema 16.
func TestIOOpaqueAliasPrefixesMigrate(t *testing.T) {
	harmless := []string{`{"Sandbox":{"unrelated":1}}`, `{"sandbox":{"Spec":{"labels":{"x":"y"}}}}`, `{"Sandbox":{"spec":{"resources":{"Limits":{"other":true}}}}}`, `{"sandbox":{"spec":{"resources":{"limits":{"other":1}}}},"Sandbox":{"irrelevant":1}}`}
	for schema := fileSchemaVersionV1; schema <= fileSchemaVersionV15; schema++ {
		for index, response := range harmless {
			t.Run(fmt.Sprintf("schema%d/opaque%d", schema, index), func(t *testing.T) {
				payload, _, create := legacyActiveContainerCreatePayload(t, "io-prefix")
				if schema == fileSchemaVersionV1 {
					payload.FirstEventSequence = 0
				}
				payload.Operations[0].Operation.Response = json.RawMessage(response)
				path := filepath.Join(secureStateTestDir(t), "state.json")
				writeSchemaEnvelopeForTest(t, path, payload, schema)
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
	for _, response := range []string{`{"Sandbox":{"spec":{"resources":{"limits":{"io":null}}}}}`, `{"sandbox":{"Spec":{"resources":{"limits":{"io":null}}}}}`, `{"sandbox":{"spec":{"resources":{"limits":{"IO":null}}}}}`, `{"sandbox":{"spec":{"resources":{"limits":{"io":null}}}},"Sandbox":{"spec":{"resources":{"limits":{"IO":null}}}}}`} {
		if _, err := replayIOWire(json.RawMessage(response)); err == nil {
			t.Fatal("complete alias I/O path accepted", response)
		}
		payload, _, _ := legacyActiveContainerCreatePayload(t, "io-prefix-reject")
		payload.Operations[0].Operation.Response = json.RawMessage(response)
		path := filepath.Join(secureStateTestDir(t), "state.json")
		writeSchemaEnvelopeForTest(t, path, payload, fileSchemaVersionV15)
		store, err := NewFileStore(path)
		if err == nil {
			closeFileStoreForTest(t, store)
			t.Fatal("legacy raw alias I/O replay accepted")
		}
	}
}
