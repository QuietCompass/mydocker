package ownership

import (
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/operation"
)

// workspaceAuthorityFixture supplies the fixed persistent identity contract without filesystem or ioctl operations.
func workspaceAuthorityFixture(t *testing.T) WorkspaceSourceAuthority {
	t.Helper()
	owner, err := NewOwnerKey("create-workspace", operation.Target{Kind: operation.TargetWorkspace, ID: "workspace"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	return WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: "workspace", Owner: owner, UID: 1, GID: 2, StorageRoot: WorkspaceDirectoryIdentity{Inode: 11}, Parent: WorkspaceDirectoryIdentity{Inode: 12, Generation: ^uint32(0)}, Data: WorkspaceDirectoryIdentity{Inode: 13, Generation: 3}, FilesystemType: "ext4", FilesystemUUID: strings.Repeat("ab", 16)}
}

// TestWorkspacePersistentIdentityJSON requires full UUID and explicit unsigned inode generations, preserving valid zero/all-ones observations.
func TestWorkspacePersistentIdentityJSON(t *testing.T) {
	source := workspaceAuthorityFixture(t)
	encoded, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	var decoded WorkspaceSourceAuthority
	if err := json.Unmarshal(encoded, &decoded); err != nil || decoded != source {
		t.Fatalf("roundtrip=%+v %v", decoded, err)
	}
	digest, err := source.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*WorkspaceSourceAuthority){func(s *WorkspaceSourceAuthority) { s.FilesystemUUID = strings.Repeat("AB", 16) }, func(s *WorkspaceSourceAuthority) { s.FilesystemUUID = strings.Repeat("a", 16) }, func(s *WorkspaceSourceAuthority) { s.Parent.Inode = s.Data.Inode }, func(s *WorkspaceSourceAuthority) { s.UID = 0 }, func(s *WorkspaceSourceAuthority) { s.FilesystemType = "xfs" }, func(s *WorkspaceSourceAuthority) { s.Owner.Target.ID = "other" }} {
		bad := source
		mutate(&bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("invalid source accepted: %+v", bad)
		}
	}
	changed := source
	changed.Data.Generation++
	next, err := changed.EvidenceDigest()
	if err != nil || next == digest {
		t.Fatal("stable generation not bound by source digest")
	}
	for _, raw := range []string{`{"inode":1}`, `{"inode":1,"generation":null}`, `{"inode":1,"Generation":0}`, `{"inode":1,"generation":0,"generation":1}`, `{"inode":1,"generation":0,"device":9}`, `{"inode":1,"generation":-1}`} {
		var identity WorkspaceDirectoryIdentity
		if err := json.Unmarshal([]byte(raw), &identity); err == nil {
			t.Fatalf("invalid identity JSON accepted: %s", raw)
		}
	}
}

// TestWorkspaceDeleteProofScope validates a typed backend deletion fence and rejects missing state revision or absence digest.
func TestWorkspaceDeleteProofScope(t *testing.T) {
	source := workspaceAuthorityFixture(t)
	digest, _ := source.EvidenceDigest()
	authority := WorkspaceDeleteAuthority{WorkspaceID: source.WorkspaceID, Owner: source.Owner, DeleteOperationID: "delete-workspace", StateRevision: 3, SourceSHA256: digest}
	proof := WorkspaceSourceAbsenceProof{Authority: authority, EvidenceSHA256: strings.Repeat("c", 64)}
	if err := proof.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := proof
	bad.Authority.StateRevision = 0
	if err := bad.Validate(); err == nil {
		t.Fatal("missing deleting CAS fence accepted")
	}
	bad = proof
	bad.EvidenceSHA256 = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("missing backend absence accepted")
	}
}

// TestWorkspaceQuotaSourceVersion checks exact optional-field semantics and
// keeps old v1 source/lease/replay JSON unchanged across the v19 migration.
func TestWorkspaceQuotaSourceVersion(t *testing.T) {
	source := workspaceAuthorityFixture(t)
	old, err := json.Marshal(source)
	if err != nil || strings.Contains(string(old), "quota_sha256") {
		t.Fatal("legacy encoding", err)
	}
	source.SchemaVersion = 2
	if source.Validate() == nil {
		t.Fatal("missing quota original accepted")
	}
	source.QuotaSHA256 = strings.Repeat("a", 64)
	data, err := json.Marshal(source)
	if source.Validate() != nil || err != nil {
		t.Fatal("v2", err)
	}
	var other WorkspaceSourceAuthority
	if err = json.Unmarshal(data, &other); err != nil || other != source {
		t.Fatal("v2 round trip", err)
	}
	for _, invalid := range []string{strings.Replace(string(data), `"schema_version":2`, `"schema_version":1`, 1), strings.Replace(string(old), `"schema_version":1`, `"schema_version":2`, 1), strings.Replace(string(old), `"schema_version":1`, `"schema_version":1,"quota_sha256":null`, 1)} {
		if json.Unmarshal([]byte(invalid), &other) == nil {
			t.Fatal("version crossing accepted", invalid)
		}
	}
}
