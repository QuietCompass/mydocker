package provider

import (
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// snapshotProvenanceRequest constructs a complete transport fixture without
// pretending its shape validation authenticates any independently stored pair.
func snapshotProvenanceRequest(t *testing.T) SnapshotRequest {
	t.Helper()
	owner, err := ownership.NewOwnerKey("original-create", operation.Target{Kind: operation.TargetContainer, ID: "container-one"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(map[string]string{"original": "create"})
	if err != nil {
		t.Fatal(err)
	}
	return SnapshotRequest{
		Owner: owner, SandboxID: "sandbox-one", AttemptID: "attempt-one", ImageDigest: "sha256:" + strings.Repeat("a", 64),
		CreateBinding: SnapshotCreateBinding{SchemaVersion: 1, ContainerID: "container-one", AttemptID: "attempt-one", CreateOperationID: owner.OperationID, RequestFingerprint: fingerprint, SpecIdentitySHA256: strings.Repeat("b", 64)},
	}
}

// TestSnapshotRequestRequiresCompleteCreateProvenance rejects missing original
// evidence and crossed identities instead of accepting legacy-shaped requests.
func TestSnapshotRequestRequiresCompleteCreateProvenance(t *testing.T) {
	valid := snapshotProvenanceRequest(t)
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*SnapshotRequest){
		"missing-binding":          func(r *SnapshotRequest) { r.CreateBinding = SnapshotCreateBinding{} },
		"missing-sandbox":          func(r *SnapshotRequest) { r.SandboxID = "" },
		"binding-schema":           func(r *SnapshotRequest) { r.CreateBinding.SchemaVersion++ },
		"binding-container":        func(r *SnapshotRequest) { r.CreateBinding.ContainerID = "container-other" },
		"binding-attempt":          func(r *SnapshotRequest) { r.CreateBinding.AttemptID = "attempt-other" },
		"binding-operation":        func(r *SnapshotRequest) { r.CreateBinding.CreateOperationID = "later-create" },
		"missing-fingerprint":      func(r *SnapshotRequest) { r.CreateBinding.RequestFingerprint = operation.RequestFingerprint{} },
		"fingerprint-version":      func(r *SnapshotRequest) { r.CreateBinding.RequestFingerprint.Version++ },
		"missing-spec-digest":      func(r *SnapshotRequest) { r.CreateBinding.SpecIdentitySHA256 = "" },
		"noncanonical-spec-digest": func(r *SnapshotRequest) { r.CreateBinding.SpecIdentitySHA256 = strings.Repeat("B", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			request := valid
			change(&request)
			if err := request.Validate(); err == nil {
				t.Fatal("incomplete or crossed create provenance was accepted")
			}
		})
	}
}

// TestSnapshotRequestProvenanceValueRoundTrip keeps the complete binding in
// retry comparisons and requires explicit evidence even for decoded old shapes.
func TestSnapshotRequestProvenanceValueRoundTrip(t *testing.T) {
	request := snapshotProvenanceRequest(t)
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var restored SnapshotRequest
	if err := json.Unmarshal(payload, &restored); err != nil || restored != request {
		t.Fatalf("complete provenance changed through transport: %v", err)
	}
	for _, member := range []string{"sandbox_id", "create_binding"} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(payload, &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, member)
		legacy, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		var omitted SnapshotRequest
		if err := json.Unmarshal(legacy, &omitted); err != nil {
			t.Fatal(err)
		}
		if err := omitted.Validate(); err == nil {
			t.Fatalf("decoded request omitted %s but remained valid", member)
		}
	}
}
