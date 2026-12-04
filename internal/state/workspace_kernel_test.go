package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// workspaceKernelPinJSONFixture supplies complete modeled pre-effect authority for wire and transaction tests without claiming kernel readback.
func workspaceKernelPinJSONFixture(t *testing.T) *ownership.WorkspacePinIntent {
	t.Helper()
	owner, err := ownership.NewOwnerKey("container-create", operation.Target{Kind: operation.TargetContainer, ID: "container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	a := strings.Repeat("a", 64)
	return &ownership.WorkspacePinIntent{SchemaVersion: 1, BindingSHA256: a, Owner: owner, AttemptID: "attempt", BootID: "11111111-2222-3333-4444-555555555555", HostMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 4, Inode: 100}, TargetMountNamespace: ownership.WorkspaceNamespaceIdentity{Device: 4, Inode: 101}, InitReceiptSHA256: a, MountNamespaceReceiptSHA256: a, PinRoot: ownership.WorkspacePathIdentity{Device: 10, Inode: 20, MountID: 30}, PinKey: "workspace-pin-" + a}
}

// TestWorkspaceKernelBindsLinuxCheckpointReceipts rejects absent, duplicate and changed original receipts before the backend can use a Linux intent; actual namespace/boot readback remains a separate backend duty.
func TestWorkspaceKernelBindsLinuxCheckpointReceipts(t *testing.T) {
	pin := workspaceKernelPinJSONFixture(t)
	op := operation.Operation{ID: pin.Owner.OperationID, Type: operation.TypeCreate, Target: pin.Owner.Target}
	init := testStateReceipt(t, op, ownership.KindInitProcess, "init")
	ns := testStateReceipt(t, op, ownership.KindMountNamespace, "mnt")
	root := testStateReceipt(t, op, ownership.KindRootfsMount, "root")
	pin.InitReceiptSHA256, _ = ownership.EvidenceDigest(init)
	pin.MountNamespaceReceiptSHA256, _ = ownership.EvidenceDigest(ns)
	lease := WorkspaceAttachmentRecord{Owner: pin.Owner, Kernel: &WorkspaceAttachmentKernelJournal{SchemaVersion: 1, PinIntent: pin}}
	create := OperationRecord{Operation: op, HostProfile: HostProfileLinuxM2, Receipts: []ownership.Receipt{init, ns}}
	if err := validateWorkspaceKernelOperation(lease, create, nil); err != nil {
		t.Fatal(err)
	}
	adopted := create.Clone()
	for i := range adopted.Receipts {
		adopted.Receipts[i].Adopted = true
	}
	if err := validateWorkspaceKernelOperation(lease, adopted, nil); err != nil {
		t.Fatalf("adoption changed acquisition authority: %v", err)
	}
	for _, change := range []func(*OperationRecord){
		func(r *OperationRecord) { r.Receipts = r.Receipts[:1] },
		func(r *OperationRecord) { r.Receipts = append(r.Receipts, ns.Clone()) },
		func(r *OperationRecord) { r.Receipts[0].EvidenceSHA256 = strings.Repeat("b", 64) },
		func(r *OperationRecord) { r.Receipts[0].LocalID = "different-init" },
		func(r *OperationRecord) { r.Receipts[0].Provider = ownership.ProviderFilesystem },
		func(r *OperationRecord) {
			r.Receipts[0].Attributes["wrapper_evidence_sha256"] = strings.Repeat("b", 64)
		},
		func(r *OperationRecord) {
			r.Receipts[1].Owner, _ = ownership.NewOwnerKey("foreign", pin.Owner.Target, 1)
		},
	} {
		bad := adopted.Clone()
		change(&bad)
		if err := validateWorkspaceKernelOperation(lease, bad, nil); err == nil {
			t.Fatal("Linux pre-effect authority accepted different checkpoint")
		}
	}
	rootSHA, _ := ownership.EvidenceDigest(root)
	lease.Kernel.MountIntent = &ownership.WorkspaceMountIntent{RootfsReceiptSHA256: rootSHA}
	if err := validateWorkspaceKernelOperation(lease, create, nil); err == nil {
		t.Fatal("mount authorized before rootfs checkpoint")
	}
	create.Receipts = append(create.Receipts, root)
	if err := validateWorkspaceKernelOperation(lease, create, nil); err != nil {
		t.Fatal(err)
	}
	for i := range create.Receipts {
		create.Receipts[i].Adopted = true
	}
	if err := validateWorkspaceKernelOperation(lease, create, nil); err != nil {
		t.Fatalf("rootfs adoption changed intent: %v", err)
	}
	create.Receipts[2].EvidenceSHA256 = strings.Repeat("d", 64)
	if err := validateWorkspaceKernelOperation(lease, create, nil); err == nil {
		t.Fatal("rootfs evidence changed after mount intent")
	}
}

// TestWorkspaceKernelJournalStrictJSON rejects ambiguous optional observations and incomplete headers while retaining an absent historical kernel field.
func TestWorkspaceKernelJournalStrictJSON(t *testing.T) {
	journal := WorkspaceAttachmentKernelJournal{SchemaVersion: 1, PinIntent: workspaceKernelPinJSONFixture(t)}
	raw, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	var decoded WorkspaceAttachmentKernelJournal
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`null`, `{}`, `{"schema_version":1}`, `{"schema_version":1,"pin_intent":null}`,
		strings.Replace(string(raw), `"schema_version":1`, `"Schema_Version":1`, 1),
		strings.Replace(string(raw), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		string(raw) + ` {}`, strings.TrimSuffix(string(raw), "}") + `,"unknown":true}`,
	} {
		if err := json.Unmarshal([]byte(bad), &decoded); err == nil {
			t.Fatalf("incomplete journal accepted: %s", bad)
		}
	}
	for _, key := range []string{"mount_intent", "cleanup_intent", "mount_absent", "pin_absent"} {
		bad := strings.TrimSuffix(string(raw), "}") + `,"` + key + `":null}`
		if err := json.Unmarshal([]byte(bad), &decoded); err == nil {
			t.Fatalf("null %s erased", key)
		}
	}
	var lease WorkspaceAttachmentRecord
	if err := json.Unmarshal([]byte(`{"effects_started":false}`), &lease); err != nil || lease.Kernel != nil {
		t.Fatalf("legacy nil journal changed: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"effects_started":false,"kernel":null}`), &lease); err == nil {
		t.Fatal("explicit null kernel accepted")
	}
}

// TestWorkspaceV11ChecksumGolden fixes pre-kernel struct-order bytes independently of the new filePayload fields.
func TestWorkspaceV11ChecksumGolden(t *testing.T) {
	payload := filePayloadFromMemory(newMemoryData())
	golden := `{"sandboxes":[],"container_attempts":[],"images":[],"network_allocations":[],"workspaces":[],"workspace_attachments":[],"operations":[],"events":[],"last_event_sequence":0,"first_event_sequence":1}`
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(golden)))
	got, err := filePayloadDigestForSchema(payload, fileSchemaVersionV11)
	if err != nil || got != want {
		t.Fatalf("v11 checksum=%s wanted=%s err=%v", got, want, err)
	}
}

// TestWorkspaceV11RejectsKernelVocabulary checks both raw kernel presence and intent receipt attributes under a checksum-valid historical envelope without rewriting rejected evidence.
func TestWorkspaceV11RejectsKernelVocabulary(t *testing.T) {
	for _, slot := range []string{"kernel", "kernel_null", "pin_attribute", "mount_attribute"} {
		t.Run(slot, func(t *testing.T) {
			payload := filePayloadFromMemory(newMemoryData())
			lease := WorkspaceAttachmentRecord{EffectsStarted: true}
			if slot == "kernel" || slot == "kernel_null" {
				lease.Kernel = &WorkspaceAttachmentKernelJournal{SchemaVersion: 1, PinIntent: workspaceKernelPinJSONFixture(t)}
			} else {
				receipt := &ownership.Receipt{Attributes: map[string]string{strings.TrimSuffix(slot, "_attribute") + "_intent_sha256": strings.Repeat("a", 64)}}
				if slot == "pin_attribute" {
					lease.Pin = receipt
				} else {
					lease.Mount = receipt
				}
			}
			payload.WorkspaceAttachments = []WorkspaceAttachmentRecord{lease}
			digest, err := filePayloadDigestForSchema(payload, fileSchemaVersionV11)
			if err != nil {
				t.Fatal(err)
			}
			rawPayload, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			if slot == "kernel_null" {
				kernel, _ := json.Marshal(lease.Kernel)
				rawPayload = bytes.Replace(rawPayload, kernel, []byte("null"), 1)
			}
			envelope, err := json.Marshal(struct {
				SchemaVersion uint32          `json:"schema_version"`
				Payload       json.RawMessage `json:"payload"`
				PayloadSHA256 string          `json:"payload_sha256"`
			}{11, rawPayload, digest})
			if err != nil {
				t.Fatal(err)
			}
			if slot != "kernel_null" {
				if _, err := decodeFileEnvelope(envelope); err != nil {
					t.Fatalf("fixture checksum failed before vocabulary: %v", err)
				}
			}
			path := filepath.Join(secureStateTestDir(t), "state.json")
			if err := os.WriteFile(path, envelope, filePermission); err != nil {
				t.Fatal(err)
			}
			store, err := NewFileStore(path)
			if err == nil {
				_ = store.Close()
				t.Fatal("v11 admitted v12 kernel vocabulary")
			}
			if !strings.Contains(err.Error(), "workspace kernel") {
				t.Fatalf("did not reach exact version fence: %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, envelope) {
				t.Fatal("rejected v11 bytes were modified")
			}
		})
	}
}
