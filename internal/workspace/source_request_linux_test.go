//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
)

// workspaceProvenanceGolden pins the exact request/owner/delete wire captured
// from 8b8af9c before the internal provenance projection was added.
var workspaceProvenanceGolden = map[string]string{
	"request": `{"workspace_id":"workspace-golden","spec":{"sandbox_id":"sandbox-golden","uid":1000,"gid":1001},"owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"}}`,
	"owner1":  `{"schema_version":1,"request":{"workspace_id":"workspace-golden","spec":{"sandbox_id":"sandbox-golden","uid":1000,"gid":1001},"owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"}},"filesystem_uuid":"12121212121212121212121212121212","storage_root":{"inode":2,"generation":7},"parent":{"inode":3,"generation":8},"checksum":"987f4b8cd1228c300f423fd7f9ff0c95bedeb47f52986df885976839fa2d9ee5"}`,
	"delete1": `{"schema_version":1,"request":{"workspace_id":"workspace-golden","spec":{"sandbox_id":"sandbox-golden","uid":1000,"gid":1001},"owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"}},"authority":{"workspace_id":"workspace-golden","owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"},"delete_operation_id":"delete-golden","state_revision":4},"filesystem_uuid":"12121212121212121212121212121212","storage_root":{"inode":2,"generation":7},"parent":{"schema_version":1,"request":{"workspace_id":"workspace-golden","spec":{"sandbox_id":"sandbox-golden","uid":1000,"gid":1001},"owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"}},"filesystem_uuid":"12121212121212121212121212121212","storage_root":{"inode":2,"generation":7},"parent":{"inode":3,"generation":8},"checksum":"987f4b8cd1228c300f423fd7f9ff0c95bedeb47f52986df885976839fa2d9ee5"},"checksum":"b948395d3c22ad4f3916a289aff53d4ebcb468bdded17628287aa35d150fee71"}`,
	"owner2":  `{"schema_version":2,"request":{"workspace_id":"workspace-golden","spec":{"sandbox_id":"sandbox-golden","uid":1000,"gid":1001},"owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"}},"filesystem_uuid":"12121212121212121212121212121212","storage_root":{"inode":2,"generation":7},"parent":{"inode":3,"generation":8},"checksum":"146cae0fe9a6d814f0983b28b351fd97ed0c1e3fd8cea934d575f44fcf201182"}`,
	"delete2": `{"schema_version":2,"request":{"workspace_id":"workspace-golden","spec":{"sandbox_id":"sandbox-golden","uid":1000,"gid":1001},"owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"}},"authority":{"workspace_id":"workspace-golden","owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"},"delete_operation_id":"delete-golden","state_revision":4},"filesystem_uuid":"12121212121212121212121212121212","storage_root":{"inode":2,"generation":7},"parent":{"schema_version":2,"request":{"workspace_id":"workspace-golden","spec":{"sandbox_id":"sandbox-golden","uid":1000,"gid":1001},"owner":{"operation_id":"create-golden","target":{"kind":"workspace","id":"workspace-golden"},"generation":1,"token":"7a84ffdb8b32a7f65a949d8e7b4540cc5f71eeab48aa059bdbbf0e9f7a4225a9"}},"filesystem_uuid":"12121212121212121212121212121212","storage_root":{"inode":2,"generation":7},"parent":{"inode":3,"generation":8},"checksum":"146cae0fe9a6d814f0983b28b351fd97ed0c1e3fd8cea934d575f44fcf201182"},"checksum":"d354675d67a95e289b4dc7a4f911264706b07ddb36f2a2c44413516d4e3ee9c5"}`,
}

// provenanceGoldenRequest decodes fixed historical bytes while independently
// checking the canonical create digest, not a newly persisted fingerprint field.
func provenanceGoldenRequest(t *testing.T) Request {
	t.Helper()
	var request Request
	if err := strictjson.Decode([]byte(workspaceProvenanceGolden["request"]), &request); err != nil {
		t.Fatal(err)
	}
	if request.Fingerprint != (operation.RequestFingerprint{Version: 1, SHA256: "eb83259c9a0851ed6d28ed1b06985a97f55923a4bb7b8d553a5ea383e122010e"}) {
		t.Fatalf("historical semantic projection = %+v", request.Fingerprint)
	}
	return request
}

// TestWorkspaceProvenanceHistoricalWireAndChecksums preserves exact schema1/2
// bytes and checksums after fresh decoding into separately allocated records.
func TestWorkspaceProvenanceHistoricalWireAndChecksums(t *testing.T) {
	expected := provenanceGoldenRequest(t)
	for name, raw := range workspaceProvenanceGolden {
		t.Run(name, func(t *testing.T) {
			var decoded any
			switch {
			case name == "request":
				decoded = new(Request)
			case strings.HasPrefix(name, "owner"):
				decoded = new(ownerRecord)
			default:
				decoded = new(deleteRecord)
			}
			if err := strictjson.Decode([]byte(raw), decoded); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(decoded)
			if err != nil || string(encoded) != raw {
				t.Fatalf("historical bytes changed: %s %v", encoded, err)
			}
			switch value := decoded.(type) {
			case *Request:
				if *value != expected {
					t.Fatal("separate decoding changed create identity")
				}
			case *ownerRecord:
				if value.Request != expected {
					t.Fatal("owner lost original create fingerprint")
				}
				sum := value.Checksum
				value.Checksum = ""
				if actual, err := recordChecksum(*value); err != nil || actual != sum {
					t.Fatalf("owner checksum changed: %s %v", actual, err)
				}
			case *deleteRecord:
				if value.Request != expected || value.Parent == nil || value.Parent.Request != expected {
					t.Fatal("cleanup lost original create fingerprint")
				}
				sum := value.Checksum
				value.Checksum = ""
				if actual, err := recordChecksum(*value); err != nil || actual != sum {
					t.Fatalf("delete checksum changed: %s %v", actual, err)
				}
			}
		})
	}
}

// TestWorkspaceProvenanceHistoricalDecodeRejectsAmbiguity checks the same strict
// vocabulary through direct requests and nested owner/delete journals; none may
// introduce a wire fingerprint, alternate casing, null identity or duplicate key.
func TestWorkspaceProvenanceHistoricalDecodeRejectsAmbiguity(t *testing.T) {
	request := workspaceProvenanceGolden["request"]
	mutations := map[string]string{
		"wire-fingerprint": strings.TrimSuffix(request, "}") + `,"fingerprint":null}`,
		"wire-storage":     strings.TrimSuffix(request, "}") + `,"storage":null}`,
		"duplicate":        strings.TrimSuffix(request, "}") + `,"workspace_id":"workspace-golden"}`,
		"case":             strings.Replace(request, `"workspace_id"`, `"Workspace_ID"`, 1),
		"nested-case":      strings.Replace(request, `"uid"`, `"UID"`, 1),
		"null-spec":        strings.Replace(request, `{"sandbox_id":"sandbox-golden","uid":1000,"gid":1001}`, `null`, 1),
		"null-id":          strings.Replace(request, `"workspace-golden"`, `null`, 1),
		"missing-gid":      strings.Replace(request, `,"gid":1001`, "", 1),
		"null":             `null`,
	}
	for name, changed := range mutations {
		t.Run(name, func(t *testing.T) {
			for _, outer := range []string{"request", "owner1", "owner2", "delete1", "delete2"} {
				raw := changed
				var decoded any = new(Request)
				if outer != "request" {
					raw = strings.Replace(workspaceProvenanceGolden[outer], request, changed, 1)
					if strings.HasPrefix(outer, "owner") {
						decoded = new(ownerRecord)
					} else {
						decoded = new(deleteRecord)
					}
				}
				if err := strictjson.Decode([]byte(raw), decoded); err == nil {
					t.Fatalf("%s accepted ambiguous original request", outer)
				}
			}
		})
	}
}

// TestWorkspaceProvenanceSourceRequestDoesNotRepairRecord requires projection
// to retain a supplied durable fingerprint verbatim so mismatched metadata fails
// validation instead of being silently repaired from otherwise valid fields.
func TestWorkspaceProvenanceSourceRequestDoesNotRepairRecord(t *testing.T) {
	request := provenanceGoldenRequest(t)
	record := state.WorkspaceRecord{Workspace: domain.Workspace{ID: request.WorkspaceID, Spec: request.Spec}, Owner: request.Owner, Fingerprint: request.Fingerprint}
	for _, fingerprint := range []operation.RequestFingerprint{{}, {Version: 1, SHA256: strings.Repeat("f", 64)}} {
		record.Fingerprint = fingerprint
		projected := sourceRequest(record)
		if projected.Fingerprint != fingerprint {
			t.Fatal("source request repaired the retained create fingerprint")
		}
		if err := projected.Validate(); !errors.Is(err, ErrConflict) {
			t.Fatalf("source request accepted mismatched durable provenance: %v", err)
		}
	}
}

// TestWorkspaceProvenanceRejectsFingerprintBeforeStorage observes every source
// entry point with an otherwise owned source; malformed, different-version,
// foreign and delete fingerprints must fail before even identity or sync calls.
func TestWorkspaceProvenanceRejectsFingerprintBeforeStorage(t *testing.T) {
	f := newWorkspaceRemoveFixture(t)
	source := prepareWorkspaceTestSource(t, f)
	authority := workspaceRemoveAuthority(t, f, &source)
	original := readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "owner.json"))
	deleteFingerprint, err := operation.CanonicalRequestFingerprint(struct {
		WorkspaceID domain.WorkspaceID `json:"workspace_id"`
	}{f.request.WorkspaceID})
	if err != nil {
		t.Fatal(err)
	}
	invalid := map[string]operation.RequestFingerprint{
		"missing": {}, "different-version": {Version: 2, SHA256: f.request.Fingerprint.SHA256},
		"foreign": {Version: 1, SHA256: strings.Repeat("a", 64)}, "delete": deleteFingerprint,
	}
	reads, syncs := 0, 0
	oldRead, oldSync := f.store.readIdentity, f.store.syncFile
	f.store.readIdentity = func(file *os.File) (directoryIdentity, error) { reads++; return oldRead(file) }
	f.store.syncFile = func(file *os.File) error { syncs++; return oldSync(file) }
	for name, fingerprint := range invalid {
		t.Run(name, func(t *testing.T) {
			request := f.request
			request.Fingerprint = fingerprint
			_, prepareErr := f.store.Prepare(context.Background(), request)
			inspectErr := f.store.Inspect(context.Background(), request, source)
			fd, openErr := f.store.OpenSource(context.Background(), request, source)
			if fd != nil {
				_ = fd.Close()
				t.Fatal("invalid create provenance returned a usable source FD")
			}
			_, discoverErr := f.store.Discover(context.Background(), SourceDiscoveryRequest{Request: request, Expected: &source})
			proof, removeErr := f.store.Remove(context.Background(), request, &source, authority)
			for _, err := range []error{prepareErr, inspectErr, openErr, discoverErr, removeErr} {
				if !errors.Is(err, ErrConflict) {
					t.Fatalf("invalid create provenance reached storage: %v", err)
				}
			}
			if proof != (ownership.WorkspaceSourceAbsenceProof{}) {
				t.Fatal("invalid create provenance returned cleanup authority")
			}
			if reads != 0 || syncs != 0 {
				t.Fatalf("invalid fingerprint reached filesystem: reads=%d syncs=%d", reads, syncs)
			}
		})
	}
	if !bytes.Equal(original, readWorkspaceTestFile(t, filepath.Join(f.parentPath(), "owner.json"))) {
		t.Fatal("rejected provenance rewrote original owner")
	}
	if _, err := os.Lstat(filepath.Join(f.root, deletionName(f.request))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected provenance published cleanup journal: %v", err)
	}
}

// TestWorkspaceProvenanceServiceReopenUsesOriginalCreate exercises real state
// and source stores through interrupted explicit delete and create rollback;
// every discovery, prepare and resumed cleanup receives the retained create
// fingerprint even when the active delete has its own distinct fingerprint.
func TestWorkspaceProvenanceServiceReopenUsesOriginalCreate(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		name := "delete"
		if rollback {
			name = "rollback"
		}
		t.Run(name, func(t *testing.T) {
			path := sourceServiceStatePath(t)
			persistence, err := state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := persistence.Close(); err != nil {
					t.Error(err)
				}
			})
			f := newSourceServiceFixture(t, persistence)
			original := f.storage.request
			check := func(request Request) {
				t.Helper()
				if request != original {
					t.Fatalf("backend lost durable create provenance: %+v, want %+v", request, original)
				}
			}
			discovered, prepared, removed := 0, 0, 0
			discover := func(request SourceDiscoveryRequest, observation SourceDiscovery, err error) (SourceDiscovery, error) {
				check(request.Request)
				discovered++
				return observation, err
			}
			f.backend.discover = discover
			f.backend.prepare = func(_ context.Context, request Request, source ownership.WorkspaceSourceAuthority, err error) (ownership.WorkspaceSourceAuthority, error) {
				check(request)
				prepared++
				if len(f.state.last.Workspaces) != 1 || f.state.last.Workspaces[0].Fingerprint != request.Fingerprint {
					t.Fatal("Prepare fingerprint differs from committed WorkspaceRecord")
				}
				if rollback {
					return source, errors.Join(err, errors.New("provenance fault after source preparation"))
				}
				return source, err
			}
			stopped := errors.New("pause cleanup before unlink")
			f.backend.remove = func(_ context.Context, request Request, _ *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) error {
				check(request)
				removed++
				return stopped
			}
			result, createErr := f.service.Create(context.Background(), f.create)
			if rollback {
				if createErr == nil || !errors.Is(createErr, stopped) {
					t.Fatalf("rollback did not retain original cleanup: %+v %v", result, createErr)
				}
			} else {
				if createErr != nil {
					t.Fatal(createErr)
				}
				result, err = f.service.Delete(context.Background(), lifecycle.WorkspaceDeleteRequest{OperationID: "provenance-delete", WorkspaceID: f.create.WorkspaceID})
				if !errors.Is(err, stopped) || result.Fingerprint == original.Fingerprint {
					t.Fatalf("delete fingerprint fixture did not differ: %+v %v", result, err)
				}
			}
			if prepared != 1 || removed != 1 || result.Workspace == nil || sourceRequest(*result.Workspace) != original {
				t.Fatalf("unexpected retained provenance: %+v", result)
			}
			if err := errors.Join(persistence.Close(), f.storage.store.Close()); err != nil {
				t.Fatal(err)
			}
			persistence, err = state.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			f.storage.store = openWorkspaceRemoveStore(t, f.storage.root)
			f.state = &sourceServiceState{Store: persistence}
			f.backend = &sourceServiceBackend{SourceStore: f.storage.store, discover: discover}
			f.backend.remove = func(_ context.Context, request Request, _ *ownership.WorkspaceSourceAuthority, authority ownership.WorkspaceDeleteAuthority) error {
				check(request)
				removed++
				if authority.Owner != original.Owner {
					t.Fatal("cleanup adopted a new create owner")
				}
				return nil
			}
			f.service, err = NewService(f.state, f.backend)
			if err != nil {
				t.Fatal(err)
			}
			report, err := f.service.Reconcile(context.Background())
			if err != nil || len(report.Results) != 1 || !report.Results[0].Removed || removed != 2 || prepared != 1 || discovered == 0 {
				t.Fatalf("original cleanup failed after reopen: %+v %v", report, err)
			}
		})
	}
}

// TestWorkspaceProvenanceAttachmentUsesWorkspaceCreate verifies real source
// opening from complete retained lease semantics, distinguishes Container's
// fingerprint and rejects a well-formed foreign Sandbox before returning an FD.
func TestWorkspaceProvenanceAttachmentUsesWorkspaceCreate(t *testing.T) {
	f := newWorkspaceStoreFixture(t)
	source := prepareWorkspaceTestSource(t, f)
	owner, err := ownership.NewOwnerKey("container-provenance", operation.Target{Kind: operation.TargetContainer, ID: "container-provenance"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	containerFingerprint, err := operation.CanonicalRequestFingerprint(map[string]string{"container": "different-create"})
	if err != nil {
		t.Fatal(err)
	}
	binding := ownership.WorkspaceAttachmentBinding{WorkspaceID: f.request.WorkspaceID, WorkspaceGeneration: domain.InitialGeneration, SandboxID: f.request.Spec.SandboxID, ContainerID: "container-provenance", AttemptID: "attempt-provenance", Owner: owner, Fingerprint: containerFingerprint, Source: source, Mode: domain.WorkspaceReadOnly, Target: domain.WorkspaceTarget}
	request, err := attachmentSourceRequest(binding)
	if err != nil || request != f.request || request.Fingerprint == containerFingerprint {
		t.Fatalf("attachment used wrong create provenance: %+v %v", request, err)
	}
	fd, err := f.store.OpenSource(context.Background(), request, source)
	if err != nil {
		t.Fatal(err)
	}
	if err := fd.Close(); err != nil {
		t.Fatal(err)
	}
	binding.SandboxID = "foreign-sandbox"
	request, err = attachmentSourceRequest(binding)
	if err != nil {
		t.Fatal(err)
	}
	fd, err = f.store.OpenSource(context.Background(), request, source)
	if err == nil || fd != nil {
		if fd != nil {
			_ = fd.Close()
		}
		t.Fatalf("foreign immutable lease opened original source: %v", err)
	}
}
