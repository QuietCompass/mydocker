package daemon

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// TestIOAdmissionStageProjection verifies the public operation/event vocabulary
// accepts admit_io while stripping private receipt details. This is a schema
// fixture derived from pure lifecycle facts, not evidence of kernel admission.
func TestIOAdmissionStageProjection(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	value, err := coordinator.GetOperation(context.Background(), "op-container-create")
	if err != nil {
		t.Fatal(err)
	}
	value.State = operation.StateRunning
	value.Stage = operation.StageAdmitIO
	value.Result = operation.ResultPending
	value.Response = nil
	projected, err := projectOperation(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := (v1.OperationResponse{Operation: projected}).Validate(); err != nil {
		t.Fatalf("public operation rejected admit_io: %v", err)
	}
	if projected.Stage != "admit_io" || projected.ID != string(value.ID) || len(projected.Response) != 0 {
		t.Fatalf("operation projection lost stage or exposed private data: %+v", projected)
	}
	fact := ioAdmissionStageFact(t)
	event, err := projectEvent(fact)
	if err != nil {
		t.Fatal(err)
	}
	if err := event.Validate(); err != nil {
		t.Fatalf("public event rejected admit_io: %v", err)
	}
	if event.Stage != "admit_io" || event.Sequence != uint64(fact.Sequence) || len(event.Details) != 0 {
		t.Fatalf("event projection lost stage or exposed private details: %+v", event)
	}
	projected.Stage = "admit_io_unknown"
	if err := projected.Validate(); err == nil {
		t.Fatal("public operation accepted an unknown stage")
	}
	event.Stage = "admit_io_unknown"
	if err := event.Validate(); err == nil {
		t.Fatal("public event accepted an unknown stage")
	}
}

// TestIOAdmissionStageWatchThroughPublicUDS checks the real server/client watch
// decoder and resume cursor for admit_io, including exact transport replay and
// an empty suffix. The controlled query supplies no kernel or admission proof.
func TestIOAdmissionStageWatchThroughPublicUDS(t *testing.T) {
	fact := ioAdmissionStageFact(t)
	service := &Service{queries: eventWatchQuery{read: func(_ context.Context, after state.EventSequence, limit int) ([]operation.Event, error) {
		if limit != 2 {
			t.Errorf("watch lookahead limit = %d, want 2", limit)
		}
		if after < fact.Sequence {
			return []operation.Event{fact.Clone()}, nil
		}
		return nil, nil
	}}}
	before := v1.NewResumeToken(uint64(fact.Sequence - 1))
	first := watchEventsThroughUDS(t, service, before)
	if err := first.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(first.Events) != 1 || first.Events[0].Stage != "admit_io" ||
		first.Events[0].Sequence != uint64(fact.Sequence) || len(first.Events[0].Details) != 0 ||
		first.HasMore || first.NextResumeToken != v1.NewResumeToken(uint64(fact.Sequence)) {
		t.Fatalf("watch lost admission fact or cursor: %+v", first)
	}
	replay := watchEventsThroughUDS(t, service, before)
	if !reflect.DeepEqual(first, replay) {
		t.Fatalf("same resume position changed public facts: first=%+v replay=%+v", first, replay)
	}
	empty := watchEventsThroughUDS(t, service, first.NextResumeToken)
	if len(empty.Events) != 0 || empty.HasMore || empty.NextResumeToken != first.NextResumeToken {
		t.Fatalf("empty suffix lost durable cursor: %+v", empty)
	}
}

// ioAdmissionStageFact adapts a validated container-create event solely for
// projection tests and includes private details that must never reach clients.
func ioAdmissionStageFact(t *testing.T) operation.Event {
	t.Helper()
	for _, fact := range eventWatchFacts(t) {
		if fact.OperationID != "op-container-create" {
			continue
		}
		fact = fact.Clone()
		fact.Stage = operation.StageAdmitIO
		fact.Result = operation.ResultPending
		fact.Reason = operation.ReasonNone
		fact.Details = json.RawMessage(`{"host_source":"/private/managed-root","device":"259:4"}`)
		if err := fact.Validate(); err != nil {
			t.Fatal(err)
		}
		return fact
	}
	t.Fatal("lifecycle fixture lacks a container-create event")
	return operation.Event{}
}
