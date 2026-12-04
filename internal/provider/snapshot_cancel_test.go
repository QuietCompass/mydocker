package provider

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
)

// snapshotCancellationFixture supplies a complete transport shape for provider
// validation tests; engine tests prove the separate authoritative Store source.
func snapshotCancellationFixture(t *testing.T) SnapshotCancelRequest {
	t.Helper()
	request := snapshotProvenanceRequest(t)
	cancel := SnapshotCancelRequest{Request: request, Fence: SnapshotRollbackFence{
		SchemaVersion: 1,
		CreateOperation: operation.Operation{SchemaVersion: operation.SchemaVersion, ID: request.Owner.OperationID,
			Type: operation.TypeCreate, Target: request.Owner.Target, Fingerprint: request.CreateBinding.RequestFingerprint,
			State: operation.StateRunning, Stage: operation.StageRollback, Result: operation.ResultPending, Reason: operation.ReasonNone},
		RollbackCause: rollback.Cause{Reason: operation.ReasonInternal, Message: "original prepare failure"},
	}}
	for index, kind := range []ownership.Kind{ownership.KindAttemptCgroup, ownership.KindStartGate, ownership.KindStreams} {
		backend := ownership.ProviderLinux
		if index == 0 {
			backend = ownership.ProviderCgroupV2
		}
		cancel.Fence.Receipts[index] = ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: backend, Kind: kind,
			LocalID: string(kind), Owner: request.Owner, EvidenceSHA256: strings.Repeat("c", 64), Attributes: map[string]string{"original": string(kind)}}
	}
	if err := cancel.Validate(); err != nil {
		t.Fatal(err)
	}
	return cancel
}

// TestSnapshotCancelRequiresOriginalRollback rejects crossed operation identity,
// missing causes and noncanonical receipt prefixes before provider observation.
func TestSnapshotCancelRequiresOriginalRollback(t *testing.T) {
	original := snapshotCancellationFixture(t)
	for name, change := range map[string]func(*SnapshotCancelRequest){
		"missing-fence":       func(r *SnapshotCancelRequest) { r.Fence = SnapshotRollbackFence{} },
		"schema":              func(r *SnapshotCancelRequest) { r.Fence.SchemaVersion++ },
		"create-schema":       func(r *SnapshotCancelRequest) { r.Fence.CreateOperation.SchemaVersion++ },
		"cleanup-operation":   func(r *SnapshotCancelRequest) { r.Fence.CreateOperation.ID = "later-cleanup" },
		"cleanup-type":        func(r *SnapshotCancelRequest) { r.Fence.CreateOperation.Type = operation.TypeDelete },
		"cleanup-fingerprint": func(r *SnapshotCancelRequest) { r.Fence.CreateOperation.Fingerprint.SHA256 = strings.Repeat("d", 64) },
		"target":              func(r *SnapshotCancelRequest) { r.Fence.CreateOperation.Target.ID = "other-container" },
		"unfenced-stage":      func(r *SnapshotCancelRequest) { r.Fence.CreateOperation.Stage = operation.StageSnapshotPrepare },
		"completed-create": func(r *SnapshotCancelRequest) {
			r.Fence.CreateOperation.State = operation.StateSucceeded
			r.Fence.CreateOperation.Stage = operation.StageComplete
			r.Fence.CreateOperation.Result = operation.ResultSucceeded
		},
		"missing-cause":   func(r *SnapshotCancelRequest) { r.Fence.RollbackCause = rollback.Cause{} },
		"invalid-cause":   func(r *SnapshotCancelRequest) { r.Fence.RollbackCause.Message = "" },
		"missing-receipt": func(r *SnapshotCancelRequest) { r.Fence.Receipts[2] = ownership.Receipt{} },
		"receipt-order": func(r *SnapshotCancelRequest) {
			r.Fence.Receipts[1], r.Fence.Receipts[2] = r.Fence.Receipts[2], r.Fence.Receipts[1]
		},
		"adopted-receipt":          func(r *SnapshotCancelRequest) { r.Fence.Receipts[2].Adopted = true },
		"invalid-receipt-evidence": func(r *SnapshotCancelRequest) { r.Fence.Receipts[2].EvidenceSHA256 = "" },
		"crossed-receipt-owner": func(r *SnapshotCancelRequest) {
			owner, err := ownership.NewOwnerKey("later-cleanup", r.Request.Owner.Target, 1)
			if err != nil {
				t.Fatal(err)
			}
			r.Fence.Receipts[2].Owner = owner
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := original.Clone()
			change(&changed)
			if err := changed.Validate(); err == nil {
				t.Fatal("incomplete or substituted rollback facts were accepted")
			}
		})
	}
}

// TestSnapshotCancelCloneAndRoundTrip retains every original receipt and the
// whole operation response while detaching mutable maps and response bytes.
func TestSnapshotCancelCloneAndRoundTrip(t *testing.T) {
	original := snapshotCancellationFixture(t)
	original.Fence.CreateOperation.Response = json.RawMessage(`{"diagnostic":"original"}`)
	clone := original.Clone()
	clone.Fence.CreateOperation.Response[2] = 'X'
	for index := range clone.Fence.Receipts {
		clone.Fence.Receipts[index].Attributes["original"] = "changed"
		if original.Fence.Receipts[index].Attributes["original"] == "changed" {
			t.Fatal("cloned cancellation borrowed receipt attributes")
		}
	}
	if string(original.Fence.CreateOperation.Response) != `{"diagnostic":"original"}` {
		t.Fatal("cloned cancellation borrowed operation response")
	}
	payload, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var restored SnapshotCancelRequest
	if err := json.Unmarshal(payload, &restored); err != nil || !reflect.DeepEqual(original, restored) || restored.Validate() != nil {
		t.Fatalf("original cancellation lost complete evidence in round trip: %v", err)
	}
}
