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

// executorCancellationFixture supplies a canonical pending prefix, optionally
// including the accepted Init original. It asserts no real process or mount.
func executorCancellationFixture(t *testing.T, accepted bool) ExecutorCancelRequest {
	t.Helper()
	birth := executorNewbornFixture(t)
	request := ExecutorCancelRequest{SchemaVersion: 1, Birth: birth, StateRevision: 7,
		CreateOperation: operation.Operation{SchemaVersion: operation.SchemaVersion, ID: birth.Owner.OperationID, Type: operation.TypeCreate, Target: birth.Owner.Target, Fingerprint: birth.CreateBinding.RequestFingerprint, State: operation.StateRunning, Stage: operation.StageRollback, Result: operation.ResultPending, Reason: operation.ReasonNone},
		RollbackCause:   rollback.Cause{Reason: operation.ReasonInternal, Message: "original finalization failure"}, Receipts: []ownership.Receipt{birth.Cgroup.Clone(), birth.Gate.Clone(), birth.Streams.Clone()}}
	if accepted {
		digest, err := birth.EvidenceDigest()
		if err != nil {
			t.Fatal(err)
		}
		ref := ExecutorActorReference{SchemaVersion: 1, Incarnation: strings.Repeat("1", 64), Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, BirthSHA256: digest}
		init := testReceipt(t, birth.Owner, ownership.KindInitProcess, "executor-init", false)
		init.Attributes = map[string]string{"profile": "executor-newborn-v1", "actor_incarnation": ref.Incarnation, "actor_birth_sha256": ref.BirthSHA256, "sandbox_id": string(birth.SandboxID), "attempt_id": string(birth.AttemptID)}
		request.Receipts = append(request.Receipts, init)
		request.Reference = &ref
	}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	return request
}

// TestExecutorCancelRequiresOriginalFence covers response loss as well as a
// published Init, rejecting stage/cause/revision/prefix/actor substitutions.
func TestExecutorCancelRequiresOriginalFence(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		good := executorCancellationFixture(t, accepted)
		for name, change := range map[string]func(*ExecutorCancelRequest){
			"version":        func(r *ExecutorCancelRequest) { r.SchemaVersion++ },
			"revision":       func(r *ExecutorCancelRequest) { r.StateRevision = 0 },
			"unfenced":       func(r *ExecutorCancelRequest) { r.CreateOperation.Stage = operation.StagePrepareRootfs },
			"operation":      func(r *ExecutorCancelRequest) { r.CreateOperation.ID = "other-create" },
			"fingerprint":    func(r *ExecutorCancelRequest) { r.CreateOperation.Fingerprint.SHA256 = strings.Repeat("f", 64) },
			"cause":          func(r *ExecutorCancelRequest) { r.RollbackCause = rollback.Cause{} },
			"missing-prefix": func(r *ExecutorCancelRequest) { r.Receipts = r.Receipts[:2] },
			"gate-swapped":   func(r *ExecutorCancelRequest) { r.Receipts[1].EvidenceSHA256 = strings.Repeat("f", 64) },
			"adopted":        func(r *ExecutorCancelRequest) { r.Receipts[0].Adopted = true },
			"scope":          func(r *ExecutorCancelRequest) { r.Receipts[0].Owner = r.Birth.SandboxNamespaces.UTS.Owner },
			"reference-presence": func(r *ExecutorCancelRequest) {
				if r.Reference == nil {
					r.Reference = &ExecutorActorReference{}
				} else {
					r.Reference = nil
				}
			},
		} {
			t.Run(name, func(t *testing.T) {
				changed := good.Clone()
				change(&changed)
				if changed.Validate() == nil {
					t.Fatal("changed fence authorized cancellation")
				}
			})
		}
	}
}

// TestExecutorCancelClosedObservationIsNotAbsence requires every original actor
// and journal binding while keeping resource removal outside this response type.
func TestExecutorCancelClosedObservationIsNotAbsence(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		request := executorCancellationFixture(t, accepted)
		birthSHA, _ := request.Birth.EvidenceDigest()
		requestSHA, _ := request.EvidenceDigest()
		ref := ExecutorActorReference{SchemaVersion: 1, Incarnation: strings.Repeat("1", 64), Owner: request.Birth.Owner, SandboxID: request.Birth.SandboxID, AttemptID: request.Birth.AttemptID, BirthSHA256: birthSHA}
		good := ExecutorAcquisitionClosedObservation{SchemaVersion: 1, Reference: ref, RequestSHA256: requestSHA, JournalIndex: 3, JournalSHA256: strings.Repeat("2", 64), Phase: "acquisition-closed"}
		if err := good.ValidateFor(request, ref.Incarnation); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*ExecutorAcquisitionClosedObservation){
			"request": func(v *ExecutorAcquisitionClosedObservation) { v.RequestSHA256 = strings.Repeat("3", 64) },
			"journal": func(v *ExecutorAcquisitionClosedObservation) { v.JournalSHA256 = "" },
			"index":   func(v *ExecutorAcquisitionClosedObservation) { v.JournalIndex = 0 },
			"phase":   func(v *ExecutorAcquisitionClosedObservation) { v.Phase = "removed" },
			"actor":   func(v *ExecutorAcquisitionClosedObservation) { v.Reference.Incarnation = strings.Repeat("4", 64) },
			"birth":   func(v *ExecutorAcquisitionClosedObservation) { v.Reference.BirthSHA256 = strings.Repeat("4", 64) },
		} {
			t.Run(name, func(t *testing.T) {
				v := good
				change(&v)
				if v.ValidateFor(request, ref.Incarnation) == nil {
					t.Fatal("changed closure accepted")
				}
			})
		}
	}
}

// TestExecutorCancelReplayKeepsClosureImmutable allows later inverse revision
// only, preserving all original request bytes and detaching clone aliases.
func TestExecutorCancelReplayKeepsClosureImmutable(t *testing.T) {
	original := executorCancellationFixture(t, true)
	replay := original.Clone()
	replay.StateRevision++
	if err := replay.ValidateReplay(original); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ExecutorCancelRequest){
		"older":  func(r *ExecutorCancelRequest) { r.StateRevision = original.StateRevision - 1 },
		"cause":  func(r *ExecutorCancelRequest) { r.RollbackCause.Message = "different failure" },
		"prefix": func(r *ExecutorCancelRequest) { r.Receipts[3].EvidenceSHA256 = strings.Repeat("f", 64) },
		"dns":    func(r *ExecutorCancelRequest) { r.Birth.DNS = []string{"192.0.2.53"} },
	} {
		t.Run(name, func(t *testing.T) {
			v := replay.Clone()
			change(&v)
			if v.ValidateReplay(original) == nil {
				t.Fatal("changed original replayed acquisition closure")
			}
		})
	}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var roundtrip ExecutorCancelRequest
	if err := json.Unmarshal(raw, &roundtrip); err != nil || !reflect.DeepEqual(original, roundtrip) || roundtrip.Validate() != nil {
		t.Fatal("cancellation transport changed originals", err)
	}
	replay.Receipts[0].Attributes["changed"] = "yes"
	replay.Birth.Process.Argv[0] = "/changed"
	if original.Receipts[0].Attributes["changed"] != "" || original.Birth.Process.Argv[0] == "/changed" {
		t.Fatal("clone aliases original cancellation")
	}
}
