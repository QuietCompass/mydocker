package ownership

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
)

// workspaceKernelJSONFixtures constructs valid complete wire shapes without performing any namespace, mount, or source operation.
func workspaceKernelJSONFixtures(t *testing.T) []any {
	t.Helper()
	owner, err := NewOwnerKey("create", operation.Target{Kind: operation.TargetContainer, ID: "container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	boot := "11111111-2222-3333-4444-555555555555"
	host := WorkspaceNamespaceIdentity{Device: 4, Inode: 100}
	target := WorkspaceNamespaceIdentity{Device: 4, Inode: 101}
	root := WorkspacePathIdentity{Device: 10, Inode: 200, MountID: 3}
	return []any{
		WorkspacePinIntent{SchemaVersion: 1, BindingSHA256: a, Owner: owner, AttemptID: "attempt", BootID: boot, HostMountNamespace: host, TargetMountNamespace: target, InitReceiptSHA256: a, MountNamespaceReceiptSHA256: b, PinRoot: root, PinKey: "workspace-pin-" + a},
		WorkspaceMountIntent{SchemaVersion: 1, BindingSHA256: a, PinIntentSHA256: a, PinReceiptSHA256: b, SourceSHA256: a, RootfsReceiptSHA256: b, Root: root, TargetDirectory: WorkspacePathIdentity{Device: 10, Inode: 201, MountID: 3}, Target: domain.WorkspaceTarget, Mode: domain.WorkspaceReadOnly},
		WorkspaceAttachmentCleanupIntent{SchemaVersion: 1, BindingSHA256: a, Owner: owner, AttemptID: "attempt", OperationID: "delete", StartRevision: 2, PinIntentSHA256: b, MountIntentSHA256: ""},
		WorkspaceMountAbsenceProof{SchemaVersion: 1, CleanupIntentSHA256: a, Method: WorkspaceMountNeverAuthorized, ObservationBootID: boot, HostMountNamespace: host, TargetMountNamespace: target, SourceSHA256: b, SourceVerified: true, MountTableComplete: false, TargetAbsent: false, SourceMountsAbsent: false, EvidenceSHA256: a},
		WorkspacePinAbsenceProof{SchemaVersion: 1, Method: WorkspacePinInventoryReadback, CleanupIntentSHA256: a, MountAbsenceSHA256: b, ObservationBootID: boot, HostMountNamespace: host, PinRoot: root, PinKey: "workspace-pin-" + a, SourceSHA256: b, SourceVerified: true, InventoryComplete: true, PinMountAbsent: true, TargetEntryAbsent: true, HelpersClosed: true, ReferencesClosed: true, EvidenceSHA256: b},
	}
}

// TestWorkspaceKernelJSONRequiresEveryObservation rejects missing and null fields, duplicates, case aliases, trailing values and unknown vocabulary for every new authority type.
func TestWorkspaceKernelJSONRequiresEveryObservation(t *testing.T) {
	for _, fixture := range workspaceKernelJSONFixtures(t) {
		t.Run(reflect.TypeOf(fixture).Name(), func(t *testing.T) {
			raw, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			fresh := func() any { return reflect.New(reflect.TypeOf(fixture)).Interface() }
			value := fresh()
			if err := json.Unmarshal(raw, value); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(reflect.ValueOf(value).Elem().Interface(), fixture) {
				t.Fatal("complete wire changed explicit values")
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			for key := range fields {
				for _, kind := range []string{"missing", "null"} {
					t.Run(key+"/"+kind, func(t *testing.T) {
						var changed map[string]json.RawMessage
						_ = json.Unmarshal(raw, &changed)
						if kind == "missing" {
							delete(changed, key)
						} else {
							changed[key] = json.RawMessage("null")
						}
						encoded, _ := json.Marshal(changed)
						if err := json.Unmarshal(encoded, fresh()); err == nil {
							t.Fatal("incomplete authority accepted")
						}
					})
				}
			}
			for _, bad := range []string{"null", strings.Replace(string(raw), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1), strings.Replace(string(raw), `"schema_version"`, `"Schema_Version"`, 1), string(raw) + " {}", strings.TrimSuffix(string(raw), "}") + `,"extra":true}`} {
				if err := json.Unmarshal([]byte(bad), fresh()); err == nil {
					t.Fatalf("ambiguous authority accepted: %s", bad)
				}
			}
		})
	}
}

// TestWorkspaceKernelProofsCannotInventReadback distinguishes explicit non-observations from complete namespace and pin absence facts.
func TestWorkspaceKernelProofsCannotInventReadback(t *testing.T) {
	fixtures := workspaceKernelJSONFixtures(t)
	mount := fixtures[3].(WorkspaceMountAbsenceProof)
	for _, change := range []func(*WorkspaceMountAbsenceProof){func(p *WorkspaceMountAbsenceProof) { p.MountTableComplete = true }, func(p *WorkspaceMountAbsenceProof) { p.Method = WorkspaceMountNamespaceReadback }, func(p *WorkspaceMountAbsenceProof) { p.SourceVerified = false }, func(p *WorkspaceMountAbsenceProof) { p.ObservationBootID = "00000000-0000-0000-0000-000000000000" }} {
		bad := mount
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("false mount readback accepted")
		}
	}
	pin := fixtures[4].(WorkspacePinAbsenceProof)
	for _, change := range []func(*WorkspacePinAbsenceProof){func(p *WorkspacePinAbsenceProof) { p.InventoryComplete = false }, func(p *WorkspacePinAbsenceProof) { p.PinMountAbsent = false }, func(p *WorkspacePinAbsenceProof) { p.TargetEntryAbsent = false }, func(p *WorkspacePinAbsenceProof) { p.HelpersClosed = false }, func(p *WorkspacePinAbsenceProof) { p.ReferencesClosed = false }, func(p *WorkspacePinAbsenceProof) { p.SourceVerified = false }} {
		bad := pin
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("incomplete pin readback accepted")
		}
	}
}
